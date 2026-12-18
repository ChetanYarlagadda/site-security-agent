"""Turns lab scans into rows a model can learn from. Lesson 10.

One row = one issue on one page. Scanners repeat themselves, so near-identical
rows inside an app are capped; otherwise the dataset looks bigger than it is.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

from .http import GuardedClient
from .models import Finding, merge
from .scope import Target
from .store import Scan
from .triage import auto_checks, describe_site, measure, render

PER_SIGNATURE = 2  # near-identical rows kept per app


def _path(url: str) -> str:
    return re.sub(r"\d+", "N", urlsplit(url).path or "/") if url.startswith("http") else url


def _signature(f: Finding, facts: list[str]) -> str:
    detail = re.sub(r"[\d\s]+", " ", f.evidence[0].detail)[:50]
    kind = re.search(r"content type ([\w/+.-]+)", " ".join(facts))
    return "|".join((f.issue, f.param, detail, kind[1] if kind else ""))


def build_rows(app: str, split: str, kind: str, target: Target, scan: Scan) -> list[dict]:
    pages: dict[tuple, list[Finding]] = defaultdict(list)
    for f in scan.raw:  # regroup by page, where the scan itself groups by site
        pages[(f.issue, _path(f.evidence[0].url), f.param)].append(f)
    site = describe_site(target, scan)
    rows, seen = [], defaultdict(int)
    with GuardedClient(target) as client:
        for (issue, path, param), group in sorted(pages.items()):
            f = merge([g.model_copy(update={"param": param}) for g in group])[0]
            facts = [measure(name, f, target, client) for name in auto_checks(f)]
            sig = _signature(f, facts)
            seen[sig] += 1
            if seen[sig] > PER_SIGNATURE:
                continue
            rows.append({
                "id": hashlib.sha256(f"{app}|{issue}|{path}|{param}".encode()).hexdigest()[:12],
                "app": app, "split": split, "app_kind": kind, "issue": issue, "title": f.title, "param": param,
                "path": path, "scanner_severity": f.severity, "tools": f.tools,
                "evidence": [e.model_dump() for e in f.evidence[:4]], "facts": facts,
                "text": render(site, f, facts), "duplicates_dropped": 0,
            })
    return rows


def save(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
