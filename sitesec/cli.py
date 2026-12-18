"""Commands: scan, history, explain."""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from . import report
from .knowledge import ISSUES
from .scan import run_scan
from .scope import load_targets
from .store import Store, compare, open_findings

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "data" / "scans.db"


def cmd_scan(args: argparse.Namespace) -> int:
    targets = load_targets(ROOT / "targets.yaml")
    if args.target not in targets:
        print(f"'{args.target}' is not in targets.yaml. Known targets: {', '.join(targets)}")
        return 2
    target = targets[args.target]
    print(f"Scanning {target.url} ({target.mode}, up to {target.max_rps:g} requests per second)")
    scan = run_scan(target, quick=args.quick)
    if args.triage and scan.findings:
        from .triage import SYSTEMS, load_system, triage_scan
        model = load_system(args.triage)
        if model is None:
            print(f"  {SYSTEMS[args.triage]} isn't available, so findings were not triaged")
        else:
            triage_scan(scan, target, model)

    store = Store(DB)
    earlier = store.history(target.name)
    diff = compare(open_findings(earlier), scan) if earlier else None
    store.save(scan)
    store.close()

    print()
    new = {f.id for f in diff.new} if diff else set()
    for f in scan.findings:
        name = f"{f.title} ({f.param})" if f.param else f.title
        v = scan.verdicts.get(f.id)
        judged = f"  -> {v.verdict}, {v.severity}" if v else ""
        print(f"  {f.severity:<7} {name}  [{', '.join(f.tools)}]{judged}{'  NEW' if f.id in new else ''}")
    for r in scan.runs:
        if r.status != "ok":
            print(f"  {r.tool} {r.status}: {r.detail}")
    if diff:
        print(f"\n  {len(diff.new)} new, {len(diff.still)} still open, {len(diff.fixed)} fixed, "
              f"{len(diff.unknown)} not rechecked")
        for f in diff.fixed:
            print(f"  fixed: {f.title}{f' ({f.param})' if f.param else ''}")
    print(f"\nReport: {report.write(ROOT / 'reports', target, scan, diff)}")
    return 1 if any(r.status == "failed" for r in scan.runs) else 0


def cmd_history(args: argparse.Namespace) -> int:
    store = Store(DB)
    for s in store.history(args.target):
        n = Counter(f.severity for f in s.findings)
        counts = ", ".join(f"{n[k]} {k}" for k in ("high", "medium", "low", "info"))
        print(f"  {s.id:>4}  {s.started[:16]}  {counts}  (ran: {', '.join(sorted(s.ok_tools))})")
    store.close()
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    if args.issue not in ISSUES:
        print("Issues you can ask about:")
        for key, issue in ISSUES.items():
            print(f"  {key:<28} {issue.title}")
        return 0 if args.issue is None else 2
    issue = ISSUES[args.issue]
    print(f"{issue.title} (default severity: {issue.severity})\n\nWhy it matters: {issue.why}\n\nFix: {issue.fix}")
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    import uvicorn

    from .web import PORT, app
    print(f"Open http://127.0.0.1:{PORT}  (Ctrl+C to stop)")
    uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")  # 127.0.0.1: this computer only
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")  # old Windows consoles can't print everything
    p = argparse.ArgumentParser(prog="sitesec", description="Passive security scanner for sites you own.")
    sub = p.add_subparsers(required=True)
    s = sub.add_parser("scan", help="scan a target from targets.yaml")
    s.add_argument("target")
    s.add_argument("--quick", action="store_true", help="only our own checks, without Docker")
    s.add_argument("--triage", choices=["rules", "lora", "qwen3"], help="judge each finding: rules scored best in our tests")
    s.set_defaults(run=cmd_scan)
    h = sub.add_parser("history", help="list past scans")
    h.add_argument("target")
    h.set_defaults(run=cmd_history)
    e = sub.add_parser("explain", help="explain an issue, or list them all")
    e.add_argument("issue", nargs="?")
    e.set_defaults(run=cmd_explain)
    u = sub.add_parser("ui", help="open the web UI on this computer")
    u.set_defaults(run=cmd_ui)
    args = p.parse_args(argv)
    return args.run(args)
