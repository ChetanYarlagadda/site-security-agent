"""Runs every tool against one target and records what happened to each. Lesson 3."""
from __future__ import annotations

import time
from typing import Callable

from .checks import dns, tls, web
from .http import GuardedClient
from .models import Finding, merge
from .scanners import docker, nuclei, zap
from .scope import Target, is_loopback
from .store import Scan, ToolRun


def run_scan(target: Target, quick: bool = False, say: Callable[[str], None] = print) -> Scan:
    scan, found = Scan(target.name), []

    def attempt(tool: str, job: Callable[[], list[Finding]]) -> bool:
        """One broken tool must not stop the others, or look like a clean result."""
        say(f"  {tool} ...")
        start = time.monotonic()
        try:
            results = job()
            scan.runs.append(ToolRun(tool, "ok", "", time.monotonic() - start))
            found.extend(results)
            return True
        except Exception as exc:
            detail = f"{type(exc).__name__}: {exc}"
            scan.runs.append(ToolRun(tool, "failed", detail, time.monotonic() - start))
            say(f"    failed: {detail}")
            return False

    def skip(tool: str, reason: str) -> None:
        scan.runs.append(ToolRun(tool, "skipped", reason))

    with GuardedClient(target) as client:
        reachable = attempt(web.TOOL, lambda: web.run(target, client))

    if target.url.startswith("https://"):
        attempt(tls.TOOL, lambda: tls.run(target))
    else:
        skip(tls.TOOL, "the target uses http")

    if is_loopback(target.host):
        skip(dns.TOOL, "a local address has no public DNS")
    else:
        attempt(dns.TOOL, lambda: dns.run(target))

    use_docker = not quick and reachable and docker.available()  # asked once, before the heavy work
    for tool in (zap, nuclei):
        if quick:
            skip(tool.TOOL, "quick scan")
        elif not reachable:
            skip(tool.TOOL, "the first check couldn't read the site")
        elif not use_docker:
            skip(tool.TOOL, "Docker isn't running")
        else:
            attempt(tool.TOOL, lambda t=tool: t.run(target))

    scan.raw = found  # one entry per tool observation, before merging (used to build the dataset)
    scan.findings = merge(found)
    return scan
