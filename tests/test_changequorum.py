import copy
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from changequorum.engine import Finding, audit, regressions, report, sarif, uncovered
from changequorum.model import InputError, Span, instant, load, parse_plan, parse_policy

ROOT = Path(__file__).resolve().parents[1]


def example(name):
    return json.loads((ROOT / 'examples' / f'{name}.json').read_text(encoding='utf-8'))


def check(policy, plan):
    p = parse_policy(policy)
    return audit(p, parse_plan(plan, p))


def empty():
    return {'schema_version': 1, 'changes': []}


def at(h, m=0):
    return f'2026-12-12T{h:02}:{m:02}:00Z'


def interval(a, b):
    return Span(instant(a), instant(b))


class ModelTests(unittest.TestCase):
    def setUp(self):
        self.p = example('policy')
        self.c = example('baseline')

    def policy_bad(self, edit):
        edit(self.p)
        with self.assertRaises(InputError):
            parse_policy(self.p)

    def plan_bad(self, edit):
        edit(self.c)
        with self.assertRaises(InputError):
            parse_plan(self.c, parse_policy(self.p))

    def test_unknown_policy_field(self): self.policy_bad(lambda x: x.update(extra=True))
    def test_unknown_asset_field(self): self.policy_bad(lambda x: x['assets'][0].update(secret='x'))
    def test_schema_bool_rejected(self): self.policy_bad(lambda x: x.update(schema_version=True))
    def test_schema_future_rejected(self): self.policy_bad(lambda x: x.update(schema_version=2))
    def test_invalid_id(self): self.policy_bad(lambda x: x['assets'][0].update(id='a\n'))
    def test_invalid_domain(self): self.policy_bad(lambda x: x['assets'][0].update(domain='zone/a'))
    def test_initial_state_type(self): self.policy_bad(lambda x: x['assets'][0].update(initially_down=1))
    def test_duplicate_asset(self): self.policy_bad(lambda x: x['assets'].append(copy.deepcopy(x['assets'][0])))
    def test_duplicate_member(self): self.policy_bad(lambda x: x['services'][0]['members'].append('db-a'))
    def test_unknown_member(self): self.policy_bad(lambda x: x['services'][0]['members'].append('missing'))
    def test_unmapped_asset(self): self.policy_bad(lambda x: x['assets'].append({'id':'orphan','domain':'z','initially_down':False}))
    def test_impossible_quorum(self): self.policy_bad(lambda x: x['services'][0].update(min_available=4))
    def test_impossible_domains(self): self.policy_bad(lambda x: x['services'][0].update(min_domains=4))
    def test_independent_domain_quorum(self):
        self.p['services'][0].update(min_available=1,min_domains=3)
        self.assertEqual(parse_policy(self.p).services['database'].min_domains, 3)
    def test_dependency_cycle(self): self.policy_bad(lambda x: x['services'][0].update(requires=['api']))
    def test_dependency_self_cycle(self): self.policy_bad(lambda x: x['services'][0].update(requires=['database']))
    def test_unknown_dependency(self): self.policy_bad(lambda x: x['services'][0].update(requires=['missing']))
    def test_no_windows(self): self.policy_bad(lambda x: x['services'][0].update(windows=[]))
    def test_window_outside(self): self.policy_bad(lambda x: x['services'][0]['windows'][0].update(end='2026-12-14T00:00:00Z'))
    def test_horizon_bound(self): self.policy_bad(lambda x: x['horizon'].update(end='2027-02-01T00:00:00Z'))
    def test_inverted_interval(self): self.policy_bad(lambda x: x['horizon'].update(end=at(0)))
    def test_offset_rejected(self): self.policy_bad(lambda x: x['horizon'].update(start='2026-12-12T00:00:00+00:00'))
    def test_leap_second_rejected(self): self.policy_bad(lambda x: x['horizon'].update(start='2026-12-12T00:00:60Z'))
    def test_duplicate_owner(self): self.policy_bad(lambda x: x['owners'].append(x['owners'][0]))
    def test_bad_owner_limit(self): self.policy_bad(lambda x: x['owners'][0].update(max_parallel=0))
    def test_unknown_freeze_target(self): self.policy_bad(lambda x: x['freezes'][0].update(services=['missing']))
    def test_duplicate_freeze(self): self.policy_bad(lambda x: x['freezes'].append(x['freezes'][0]))
    def test_unknown_plan_field(self): self.plan_bad(lambda x: x.update(ignored=True))
    def test_unknown_change_field(self): self.plan_bad(lambda x: x['changes'][0].update(command='ignored'))
    def test_unknown_owner(self): self.plan_bad(lambda x: x['changes'][0].update(owner='nobody'))
    def test_unknown_asset(self): self.plan_bad(lambda x: x['changes'][0].update(assets=['missing']))
    def test_duplicate_change(self): self.plan_bad(lambda x: x['changes'].append(x['changes'][0]))
    def test_duplicate_change_asset(self): self.plan_bad(lambda x: x['changes'][0].update(assets=['db-a','db-a']))
    def test_negative_rollback(self): self.plan_bad(lambda x: x['changes'][0].update(rollback_minutes=-1))
    def test_rollback_bool(self): self.plan_bad(lambda x: x['changes'][0].update(rollback_minutes=True))
    def test_rollback_horizon_overrun(self): self.plan_bad(lambda x: x['changes'][0].update(end='2026-12-13T00:00:00Z'))
    def test_unknown_prerequisite(self): self.plan_bad(lambda x: x['changes'][0].update(requires=['missing']))
    def test_change_cycle(self): self.plan_bad(lambda x: x['changes'][0].update(requires=['db-patch-b']))
    def test_change_count_limit(self): self.plan_bad(lambda x: x.update(changes=[x['changes'][0]]*257))
    def test_relation_budget(self):
        with patch('changequorum.model.MAX_RELATIONS', 1):
            with self.assertRaises(InputError): parse_policy(self.p)
        p = parse_policy(self.p)
        with patch('changequorum.model.MAX_RELATIONS', 1):
            with self.assertRaises(InputError): parse_plan(self.c,p)

    def test_regular_file_only(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(InputError): load(d)
            if hasattr(os, "mkfifo"):
                f=Path(d)/"fifo"; os.mkfifo(f)
                with self.assertRaises(InputError): load(f)
            target=Path(d)/"target"; target.write_text("{}",encoding="utf-8")
            link=Path(d)/"link"
            try: link.symlink_to(target)
            except (OSError,NotImplementedError): return
            with self.assertRaises(InputError): load(link)

    def test_timestamp_overflow(self):
        self.p['horizon'] = {'start':'9999-12-30T00:00:00Z','end':'9999-12-31T23:59:59Z'}
        for s in self.p['services']: s['windows']=[self.p['horizon']]
        self.p['freezes']=[]
        self.c['changes']=[dict(self.c['changes'][0],start='9999-12-31T23:00:00Z',end='9999-12-31T23:59:59Z')]
        with self.assertRaises(InputError): parse_plan(self.c,parse_policy(self.p))

    def test_strict_json(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d)/'input'
            for raw in [b'{"a":1,"a":2}', b'{"x":NaN}', b'{"x":1.2}', b'\xff', b'{', b'['*3000, b'0'*1048577]:
                with self.subTest(raw=raw[:20]):
                    f.write_bytes(raw)
                    with self.assertRaises(InputError): load(f)
            f.write_bytes(b'{"x":1}')
            self.assertEqual(load(f), {'x':1})
            with self.assertRaises(InputError): load(f.with_name('missing'))


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.p=example('policy');self.base=example('baseline');self.bad=example('candidate')

    def test_healthy(self): self.assertEqual(check(self.p,self.base),[])
    def test_all_eight_rules(self):
        f=check(self.p,self.bad)
        self.assertEqual({x.rule for x in f},{f'CQ00{i}' for i in range(1,9)})
        self.assertEqual(len(f),9)
    def test_rollback_boundary(self):
        self.base['changes'][1]['start']=at(1,44)
        f=check(self.p,self.base)
        self.assertEqual({x.rule for x in f},{'CQ001','CQ002','CQ003','CQ007','CQ008'})
        self.assertTrue(all(x.interval==interval(at(1,44),at(1,45)) for x in f))
    def test_no_overlap_at_exact_end(self): self.assertFalse(check(self.p,self.base))
    def test_initial_down_without_change(self):
        for a in self.p['assets'][:2]: a['initially_down']=True
        f=check(self.p,empty())
        self.assertEqual({x.rule for x in f},{'CQ001','CQ002','CQ003'})
        self.assertTrue(all(x.interval==parse_policy(self.p).horizon for x in f))
    def test_same_domain_not_independent(self):
        self.p['assets'][1]['domain']='zone-a'
        c=self.base['changes'][0]; c.update(assets=['db-c'])
        self.base['changes']=[c]
        self.assertEqual({f.rule for f in check(self.p,self.base)},{'CQ002','CQ003'})
    def test_shared_asset_not_double_counted(self):
        self.base['changes'][1].update(assets=['db-a'],start=at(1,10),requires=[])
        self.assertEqual({f.rule for f in check(self.p,self.base)},{'CQ006','CQ007'})
    def test_shared_asset_cross_service(self):
        self.p['services'][1]['members'].append('db-a')
        self.p['services'][1]['min_available']=4
        self.assertTrue(any(f.rule=='CQ001' and f.subject==('api',) for f in check(self.p,self.base)))
    def test_freeze_propagates_even_when_healthy(self):
        self.base['changes']=[dict(self.base['changes'][0],start=at(3),end=at(3,5),rollback_minutes=0)]
        f=check(self.p,self.base)
        self.assertEqual([(x.rule,x.subject) for x in f],[('CQ005',('db-patch-a','api','business-close'))])
    def test_rollback_outside_window(self):
        self.base['changes']=[dict(self.base['changes'][0],start=at(3,45),end=at(3,55),rollback_minutes=15)]
        f=check(self.p,self.base)
        self.assertEqual([(x.rule,x.interval) for x in f],[('CQ004',interval(at(4),at(4,10)))])
    def test_adjacent_windows_cover(self):
        self.p['services'][0]['windows']=[{'start':at(1),'end':at(1,20)},{'start':at(1,20),'end':at(5)}]
        self.assertFalse(check(self.p,self.base))
    def test_disjoint_windows_report_gap(self):
        self.p['services'][0]['windows']=[{'start':at(1),'end':at(1,20)},{'start':at(1,25),'end':at(5)}]
        f=check(self.p,self.base)
        self.assertEqual([(x.rule,x.interval) for x in f],[('CQ004',interval(at(1,20),at(1,25)))])
    def test_freeze_exact_boundary(self):
        self.base['changes']=[dict(self.base['changes'][0],start=at(2),end=at(3),rollback_minutes=0)]
        self.assertFalse(check(self.p,self.base))
    def test_transitive_dependency(self):
        self.p['assets'].append({'id':'front-a','domain':'zone-a','initially_down':False})
        self.p['services'].append({'id':'frontend','members':['front-a'],'requires':['api'],'min_available':1,'min_domains':1,'windows':[{'start':at(1),'end':at(5)}]})
        self.assertTrue(any(f.rule=='CQ003' and f.subject==('frontend',) for f in check(self.p,self.bad)))
    def test_future_prerequisite(self):
        self.base['changes'][1].update(start=at(0,10),end=at(0,20),rollback_minutes=0)
        f=check(self.p,self.base)
        self.assertTrue(any(x.rule=='CQ008' and x.interval==interval(at(0,10),at(0,20)) for x in f))
    def test_order_invariance(self):
        f=check(self.p,self.bad)
        for key in ('assets','services','owners','freezes'): self.p[key].reverse()
        self.bad['changes'].reverse()
        self.assertEqual(f,check(self.p,self.bad))
    def test_empty_plan_healthy(self): self.assertFalse(check(self.p,empty()))
    def test_finding_limit_fail_closed(self):
        with patch('changequorum.engine.MAX_FINDINGS',1):
            with self.assertRaises(InputError): check(self.p,self.bad)
    def test_evidence_budget(self):
        with patch("changequorum.engine.MAX_EVIDENCE_IDS",0):
            with self.assertRaises(InputError): check(self.p,self.bad)
        f=check(self.p,self.bad)
        with patch("changequorum.engine.MAX_EVIDENCE_IDS",0):
            with self.assertRaises(InputError): regressions([],f)
    def test_report_threshold(self):
        p=parse_policy(self.p);f=check(self.p,self.bad)
        self.assertEqual(report(p,f,'none','audit')['gate'],'passed')
        self.assertEqual(report(p,f,'critical','audit')['gate'],'blocked')
        highs=[x for x in f if x.severity=='high']
        self.assertEqual(report(p,highs,'critical','audit')['gate'],'passed')
    def test_sarif(self):
        data=report(parse_policy(self.p),check(self.p,self.bad),'high','audit')
        s=sarif(data)
        self.assertEqual(s['version'],'2.1.0')
        self.assertEqual(len(s['runs'][0]['results']),9)
        self.assertEqual(s['runs'][0]['properties']['gate'],'blocked')
    def test_compare_identical(self):
        f=check(self.p,self.bad);self.assertFalse(regressions(f,f))
    def test_compare_new(self): self.assertEqual(regressions([],check(self.p,self.bad)),check(self.p,self.bad))
    def test_compare_shift(self):
        f=Finding('CQ001',('db',),interval(at(1),at(2)),1,())
        g=Finding('CQ001',('db',),interval(at(1,30),at(2,30)),1,())
        self.assertEqual(regressions([f],[g])[0].interval,interval(at(2),at(2,30)))
    def test_compare_worsened_deficit(self):
        f=Finding('CQ001',('db',),interval(at(1),at(2)),1,())
        g=Finding('CQ001',('db',),f.interval,2,())
        self.assertEqual(regressions([f],[g]),[g])
        self.assertFalse(regressions([g],[f]))
    def test_compare_union(self):
        f=Finding('CQ001',('db',),interval(at(1),at(2)),1,())
        g=Finding('CQ001',('db',),interval(at(2),at(3)),1,())
        h=Finding('CQ001',('db',),interval(at(1),at(3)),1,())
        self.assertFalse(regressions([f,g],[h]))
    def test_comparison_limit(self):
        f=check(self.p,self.bad)
        with patch('changequorum.engine.MAX_COMPARISON_STEPS',0):
            with self.assertRaises(InputError): regressions(f,f)
    def test_regression_output_limit(self):
        f=check(self.p,self.bad)
        with patch('changequorum.engine.MAX_FINDINGS',1):
            with self.assertRaises(InputError): regressions([],f)
    def test_random_window_union_against_minute_oracle(self):
        rng=random.Random(271828); start=instant(at(1))
        for _ in range(300):
            spans=[Span(start+timedelta(minutes=a),start+timedelta(minutes=b)) for a,b in (sorted(rng.sample(range(61),2)) for _ in range(rng.randrange(12)))]
            target=Span(start,start+timedelta(minutes=60)); gaps=list(uncovered(target,spans))
            for m in range(60):
                t=start+timedelta(minutes=m)
                self.assertEqual(any(g.start<=t<g.end for g in gaps),not any(s.start<=t<s.end for s in spans))
    def test_random_sweep_against_minute_oracle(self):
        rng=random.Random(13); start=instant(at(1))
        for _ in range(60):
            c=[]
            for i in range(6):
                a,b=sorted(rng.sample(range(61),2)); c.append(dict(id=f'c{i}',owner='ops',assets=[rng.choice(['db-a','db-b','db-c'])],start=(start+timedelta(minutes=a)).strftime('%Y-%m-%dT%H:%M:%SZ'),end=(start+timedelta(minutes=b)).strftime('%Y-%m-%dT%H:%M:%SZ'),rollback_minutes=0,requires=[]))
            p=parse_policy(self.p); parsed=parse_plan({'schema_version':1,'changes':c},p); findings=audit(p,parsed)
            for m in range(60):
                t=start+timedelta(minutes=m); down={aid for ch in parsed.values() if ch.reserved.start<=t<ch.reserved.end for aid in ch.assets}
                self.assertEqual(len(down)>1,any(f.rule=='CQ001' and f.subject==('database',) and f.interval.start<=t<f.interval.end for f in findings))


class CLITests(unittest.TestCase):
    def run_cli(self,*args):
        env=dict(os.environ,PYTHONPATH=str(ROOT/'src'))
        return subprocess.run([sys.executable,'-m','changequorum',*args],cwd=ROOT,env=env,capture_output=True,text=True,timeout=10)
    def test_version(self):
        p=self.run_cli('--version'); self.assertEqual(p.returncode,0);self.assertEqual(p.stdout.strip(),'ChangeQuorum 1.0.0')
    def test_help(self): self.assertEqual(self.run_cli('--help').returncode,0)
    def test_baseline(self):
        p=self.run_cli('audit','--policy','examples/policy.json','--plan','examples/baseline.json','--format','json');self.assertEqual(p.returncode,0);self.assertEqual(json.loads(p.stdout)['finding_count'],0)
    def test_candidate(self):
        p=self.run_cli('compare','--policy','examples/policy.json','--plan','examples/candidate.json','--baseline','examples/baseline.json','--format','json');self.assertEqual(p.returncode,1);self.assertEqual(json.loads(p.stdout)['finding_count'],9)
    def test_sarif(self):
        p=self.run_cli('audit','--policy','examples/policy.json','--plan','examples/candidate.json','--format','sarif','--fail-on','none'); self.assertEqual(p.returncode,0);self.assertEqual(json.loads(p.stdout)['version'],'2.1.0')
    def test_invalid_path_no_leak(self):
        p=self.run_cli('audit','--policy','SECRET_PATH','--plan','examples/baseline.json');self.assertEqual(p.returncode,2);self.assertNotIn('SECRET_PATH',p.stderr);self.assertEqual(p.stdout,'')
    def test_argument_abbreviation_rejected(self):
        p=self.run_cli('audit','--pol','sensitive','--plan','examples/baseline.json');self.assertEqual(p.returncode,2);self.assertNotIn('sensitive',p.stderr)
    def test_bad_json_no_leak(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'bad';f.write_text('{"SECRET":}',encoding='utf-8')
            p=self.run_cli('audit','--policy',str(f),'--plan','examples/baseline.json');self.assertEqual(p.returncode,2);self.assertNotIn('SECRET',p.stderr)
    def test_deterministic(self):
        args=('audit','--policy','examples/policy.json','--plan','examples/candidate.json','--format','json')
        self.assertEqual(self.run_cli(*args).stdout,self.run_cli(*args).stdout)

if __name__=='__main__': unittest.main()
