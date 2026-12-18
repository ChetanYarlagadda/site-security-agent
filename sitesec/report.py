"""Turns a scan into an HTML page.

Evidence comes from the scanned site, so it's untrusted. autoescape=True turns
<script> into harmless text; without it, a hostile site could attack the report.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from .models import SEVERITY_ORDER
from .scope import Target
from .store import Diff, Scan

ENV = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                  autoescape=True, undefined=StrictUndefined)


def render(target: Target, scan: Scan, diff: Diff | None) -> str:
    counts = Counter(f.severity for f in scan.findings)
    return ENV.get_template("report.html").render(
        target=target, scan=scan, diff=diff,
        counts=[(s, counts[s]) for s in SEVERITY_ORDER],
        new_ids={f.id for f in diff.new} if diff else set())


def write(folder: Path, target: Target, scan: Scan, diff: Diff | None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{target.name}-{scan.id:04d}.html"
    path.write_text(render(target, scan, diff), encoding="utf-8")
    return path
