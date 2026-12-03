"""Deterministic interval analysis; never schedules or executes changes."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace
from hashlib import sha256
import json

from .model import InputError, Span, iso

SEVERITIES = {"medium": 1, "high": 2, "critical": 3}
RULES = {
    "CQ001": ("critical", "Service member quorum is below policy"),
    "CQ002": ("critical", "Service failure-domain quorum is below policy"),
    "CQ003": ("critical", "Required service is unavailable in the model"),
    "CQ004": ("high", "Change reservation is outside approved maintenance windows"),
    "CQ005": ("critical", "Change reservation intersects a freeze"),
    "CQ006": ("high", "Multiple changes reserve the same asset"),
    "CQ007": ("high", "Owner parallel-change limit exceeded"),
    "CQ008": ("high", "Change starts before prerequisite rollback reservation ends"),
}
MAX_FINDINGS = 12_000
MAX_EVIDENCE_IDS = 100_000
MAX_COMPARISON_STEPS = 2_000_000


@dataclass(frozen=True)
class Finding:
    rule: str
    subject: tuple[str, ...]
    interval: Span
    deficit: int
    evidence: tuple[str, ...]

    @property
    def severity(self):
        return RULES[self.rule][0]

    @property
    def fingerprint(self):
        return sha256(json.dumps([self.rule, self.subject], separators=(",", ":")).encode()).hexdigest()

    def json(self):
        return {"rule": self.rule, "severity": self.severity, "message": RULES[self.rule][1],
                "subject": list(self.subject), "interval": self.interval.json(), "deficit": self.deficit,
                "evidence": list(self.evidence), "fingerprint": self.fingerprint}


def intersection(a, b):
    start, end = max(a.start, b.start), min(a.end, b.end)
    return Span(start, end) if start < end else None


def uncovered(target, windows):
    """Subtract the union of windows, honoring half-open endpoints."""
    cursor = target.start
    for w in sorted(windows):
        if w.end <= cursor or w.start >= target.end:
            continue
        if w.start > cursor:
            yield Span(cursor, min(w.start, target.end))
        cursor = max(cursor, min(w.end, target.end))
        if cursor >= target.end:
            return
    if cursor < target.end:
        yield Span(cursor, target.end)


def _normalize(findings):
    groups = defaultdict(list)
    for f in findings:
        groups[(f.rule, f.subject, f.deficit, f.evidence)].append(f)
    result = []
    for key in sorted(groups):
        merged = []
        for f in sorted(groups[key], key=lambda f: f.interval):
            if merged and f.interval.start <= merged[-1].interval.end:
                old = merged[-1]
                merged[-1] = replace(old, interval=Span(old.interval.start, max(old.interval.end, f.interval.end)))
            else:
                merged.append(f)
        result.extend(merged)
    return sorted(result, key=lambda f: (f.interval, f.rule, f.subject, f.deficit, f.evidence))


def audit(policy, changes):
    findings = []
    evidence_count = 0

    def add(rule, subject, interval, deficit=1, evidence=()):
        nonlocal evidence_count
        evidence = tuple(sorted(set(evidence)))
        evidence_count += len(evidence)
        if evidence_count > MAX_EVIDENCE_IDS:
            raise InputError("evidence budget exceeded; analysis incomplete")
        if len(findings) >= MAX_FINDINGS:
            raise InputError("finding budget exceeded; analysis incomplete")
        findings.append(Finding(rule, tuple(subject), interval, deficit, evidence))

    # Reverse transitive impact: maintenance on an asset touches every service
    # using it and every dependent service, even if redundancy absorbs the outage.
    for cid, change in changes.items():
        impacted = set()
        for sid in policy.order:
            service = policy.services[sid]
            if set(service.members).intersection(change.assets) or impacted.intersection(service.requires):
                impacted.add(sid)
        for sid in sorted(impacted):
            for gap in uncovered(change.reserved, policy.services[sid].windows):
                add("CQ004", (cid, sid), gap, evidence=(cid,))
        for freeze in policy.freezes:
            overlap = intersection(change.reserved, freeze.interval)
            if overlap:
                for sid in sorted(impacted.intersection(freeze.services)):
                    add("CQ005", (cid, sid, freeze.id), overlap, evidence=(cid,))
        for predecessor in change.requires:
            finish = changes[predecessor].reserved.end
            if change.reserved.start < finish:
                add("CQ008", (cid, predecessor), Span(change.reserved.start, min(change.reserved.end, finish)),
                    evidence=(cid, predecessor))

    # Sweep event endpoints; no per-second sampling. Concurrent changes on the
    # same asset count only once against capacity, but get a separate collision.
    starts, ends = defaultdict(list), defaultdict(list)
    for cid, c in changes.items():
        starts[c.reserved.start].append(cid)
        ends[c.reserved.end].append(cid)
    times = sorted({policy.horizon.start, policy.horizon.end, *starts, *ends})
    active = set()
    initially_down = {a.id for a in policy.assets.values() if a.initially_down}
    for left, right in zip(times, times[1:]):
        active.difference_update(ends[left])
        active.update(starts[left])
        interval = Span(left, right)
        by_asset, by_owner = defaultdict(list), defaultdict(list)
        for cid in sorted(active):
            change = changes[cid]
            by_owner[change.owner].append(cid)
            for aid in change.assets:
                by_asset[aid].append(cid)
        for aid, cids in sorted(by_asset.items()):
            if len(cids) > 1:
                add("CQ006", (aid,), interval, len(cids)-1, cids)
        for owner, cids in sorted(by_owner.items()):
            deficit = len(cids) - policy.owners[owner]
            if deficit > 0:
                add("CQ007", (owner,), interval, deficit, cids)
        down = initially_down | by_asset.keys()
        unavailable = set()
        for sid in policy.order:
            service = policy.services[sid]
            available = set(service.members) - down
            domains = {policy.assets[aid].domain for aid in available}
            evidence = [cid for aid in service.members for cid in by_asset.get(aid, ())]
            evidence += [f"initial:{aid}" for aid in service.members if aid in initially_down]
            deficit = service.min_available - len(available)
            domain_deficit = service.min_domains - len(domains)
            if deficit > 0:
                add("CQ001", (sid,), interval, deficit, evidence)
            if domain_deficit > 0:
                add("CQ002", (sid,), interval, domain_deficit, evidence)
            failed_dependencies = sorted(set(service.requires).intersection(unavailable))
            if failed_dependencies:
                add("CQ003", (sid,), interval, len(failed_dependencies), failed_dependencies)
            if deficit > 0 or domain_deficit > 0 or failed_dependencies:
                unavailable.add(sid)
    return _normalize(findings)


def regressions(baseline, candidate):
    """Candidate time not already covered at the same or greater deficit.

    Identity is rule + subject (not evidence or wall clock). Shifted intervals
    and larger deficits are new; unchanged failures remain visible in audit.
    """
    old = defaultdict(list)
    for f in baseline:
        old[f.fingerprint].append(f)
    result = []
    steps = 0
    evidence_count = 0
    for f in candidate:
        matches = old[f.fingerprint]
        steps += len(matches)
        if steps > MAX_COMPARISON_STEPS:
            raise InputError("comparison budget exceeded; analysis incomplete")
        covers = [b.interval for b in matches if b.deficit >= f.deficit]
        for gap in uncovered(f.interval, covers):
            evidence_count += len(f.evidence)
            if evidence_count > MAX_EVIDENCE_IDS:
                raise InputError("regression evidence budget exceeded; analysis incomplete")
            if len(result) >= MAX_FINDINGS:
                raise InputError("regression budget exceeded; analysis incomplete")
            result.append(replace(f, interval=gap))
    return _normalize(result)


def report(policy, findings, threshold, mode, baseline_count=None, candidate_count=None):
    blocked = threshold != "none" and any(SEVERITIES[f.severity] >= SEVERITIES[threshold] for f in findings)
    data = {"schema_version": 1, "mode": mode, "horizon": policy.horizon.json(), "threshold": threshold,
            "gate": "blocked" if blocked else "passed", "finding_count": len(findings),
            "findings": [f.json() for f in findings]}
    if mode == "compare":
        data.update(baseline_finding_count=baseline_count, candidate_finding_count=candidate_count)
    return data


def sarif(data):
    levels = {"medium": "warning", "high": "error", "critical": "error"}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "ChangeQuorum", "rules": [
            {"id": k, "shortDescription": {"text": v[1]}} for k, v in sorted(RULES.items())]}},
        "properties": {k: v for k, v in data.items() if k != "findings"},
        "results": [{"ruleId": f["rule"], "level": levels[f["severity"]], "message": {"text": f["message"]},
                     "partialFingerprints": {"changequorum/v1": f["fingerprint"]},
                     "properties": {k: v for k, v in f.items() if k not in ("rule", "message", "fingerprint")}}
                    for f in data["findings"]]}]}
