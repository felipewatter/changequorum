"""CLI entry point. No network, subprocess, credential or environment access."""
import argparse
import json
import sys

from . import __version__
from .engine import audit, regressions, report, sarif
from .model import InputError, load, parse_plan, parse_policy


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "ChangeQuorum: invalid arguments; use --help\n")


def main(argv=None):
    parser = Parser(prog="changequorum", description="Offline change safety gate; advisory model only", allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"ChangeQuorum {__version__}")
    sub = parser.add_subparsers(dest="mode", required=True, parser_class=Parser)
    for mode in ("audit", "compare"):
        p = sub.add_parser(mode, allow_abbrev=False)
        p.add_argument("--policy", required=True)
        p.add_argument("--plan", required=True)
        if mode == "compare":
            p.add_argument("--baseline", required=True)
        p.add_argument("--format", choices=("text", "json", "sarif"), default="text")
        p.add_argument("--fail-on", choices=("none", "medium", "high", "critical"), default="high")
    args = parser.parse_args(argv)
    try:
        policy = parse_policy(load(args.policy))
        candidate = audit(policy, parse_plan(load(args.plan), policy))
        if args.mode == "compare":
            base = audit(policy, parse_plan(load(args.baseline), policy))
            data = report(policy, regressions(base, candidate), args.fail_on, "compare", len(base), len(candidate))
        else:
            data = report(policy, candidate, args.fail_on, "audit")
        if args.format == "json":
            print(json.dumps(data, indent=2, sort_keys=True))
        elif args.format == "sarif":
            print(json.dumps(sarif(data), indent=2, sort_keys=True))
        else:
            print(f"ChangeQuorum {__version__} | {data['mode']} | {data['gate']} | {data['finding_count']} findings")
            for f in data["findings"]:
                print(f"{f['rule']} [{f['severity']}] {' / '.join(f['subject'])} "
                      f"{f['interval']['start']} .. {f['interval']['end']} deficit={f['deficit']} | {f['message']}")
        return 1 if data["gate"] == "blocked" else 0
    except InputError as exc:
        print(f"ChangeQuorum: {exc}", file=sys.stderr)
        return 2
    except (OSError, UnicodeError, OverflowError, RecursionError):
        print("ChangeQuorum: operational failure; no approval", file=sys.stderr)
        return 2
