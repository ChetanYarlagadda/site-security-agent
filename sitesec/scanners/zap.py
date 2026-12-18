"""OWASP ZAP: crawl a few pages, then inspect the responses.

We write ZAP a plan containing a spider (crawler) and the passive rules. For a
passive target there is no "activeScan" job, so ZAP never sends attack requests.
An active target (lab apps on this computer only) also gets the attack job.
"""
from __future__ import annotations

import html
import json
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from ..models import Evidence, Finding, known
from ..scope import OutOfScope, Target, is_loopback
from . import docker

TOOL = "zap"
IMAGE = "ghcr.io/zaproxy/zaproxy:stable"

# ZAP's rule number -> our issue name, so duplicates merge.
SAME_AS = {
    "10038-1": "csp-missing",
    "10020-1": "frame-protection-missing",
    "10021": "nosniff-missing",
    "10035-1": "hsts-missing",
    "10063-1": "permissions-policy-missing",
    "10036-2": "version-disclosed",
    "10010": "cookie-no-httponly",
    "10011": "cookie-no-secure",
    "10054-1": "cookie-no-samesite",
}
RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}
SPIDER_MINUTES, ATTACK_MINUTES = 2, 5


def build_plan(target: Target) -> dict:
    active = target.mode == "active"
    if active and not all(is_loopback(h) for h in target.hosts):
        raise ValueError("active scans are only for this computer")  # checked again here on purpose
    url = docker.to_container(target.url)
    hosts = [urlsplit(url).hostname or ""] + [h for h in target.also_allow]
    port = urlsplit(url).port
    origin = "|".join(re.escape(h) for h in hosts) + ")" + (f":{port}" if port else "(:80|:443)?")
    base = f"https?://({origin}"
    jobs = [
        {"type": "passiveScan-config", "parameters": {"scanOnlyInScope": True, "maxAlertsPerRule": 10}},
        {"type": "spider", "parameters": {
            "context": "site", "url": url, "maxDuration": SPIDER_MINUTES, "maxDepth": 3, "maxChildren": 20,
            "threadCount": 1, "processForm": active, "postForm": active}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 2}},
    ]
    if active:
        jobs.append({
            "type": "activeScan",
            "parameters": {"context": "site", "maxScanDurationInMins": ATTACK_MINUTES,
                           "maxRuleDurationInMins": 1, "threadPerHost": 2},
            # Rule 40026 (DOM XSS) launches headless browsers: thousands of processes, then out of memory.
            "policyDefinition": {"rules": [{"id": 40026, "threshold": "off"}]},
        })
    jobs.append({"type": "report", "parameters": {
        "template": "traditional-json", "reportDir": "/zap/wrk", "reportFile": "zap.json"}})
    return {
        "env": {
            "contexts": [{
                "name": "site", "urls": [url],
                "includePaths": [f"{base}(/.*)?"],
                "excludePaths": [f"{base}{re.escape(p)}.*" for p in target.exclude_paths],
            }],
            "parameters": {"failOnError": True, "failOnWarning": False, "progressToStdout": True},
        },
        "jobs": jobs,
    }


def speed_limit(target: Target) -> list[str]:
    """ZAP's own rate limiter, applied to every host it contacts.

    ZAP silently ignores misspelled settings, so if you change these, check the
    real speed in the practice site's log.
    """
    rule = "network.ratelimit.rules.rule(0)"
    settings = {"description": "sitesec", "enabled": "true", "regex": "true", "matchStr": ".*",
                "reqsPerSec": str(max(1, int(target.max_rps))), "groupBy": "RULE"}
    return [a for k, v in settings.items() for a in ("-config", f"{rule}.{k}={v}")]


def _plain(text: str) -> str:
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", text)).split())


def parse(data: dict, target: Target) -> list[Finding]:
    out = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            ref = str(alert.get("alertRef") or alert["pluginid"])
            issue = SAME_AS.get(ref) or SAME_AS.get(str(alert["pluginid"]))
            for seen in alert.get("instances", []):
                url = docker.from_container(seen["uri"], target.host)
                try:
                    target.check(url)
                except OutOfScope:
                    continue
                host = urlsplit(url).hostname or ""
                detail = seen.get("evidence") or seen.get("otherinfo") or alert["alert"]
                if seen.get("attack"):  # active scans: what ZAP sent, then what came back
                    detail = f"sent: {seen['attack'][:120]} | got: {detail}"
                param = seen.get("param", "")
                if "cookie" in alert["alert"].lower():
                    detail = f"cookie {param}"  # the evidence can contain the value
                # Keep evidence exactly as seen: it is often an HTML tag, which _plain would erase.
                ev = Evidence(tool=TOOL, rule=ref, url=url, detail=" ".join(detail.split())[:300])
                if issue:
                    if issue == "version-disclosed":
                        param = "server"
                    elif not issue.startswith("cookie-"):
                        param = ""
                    out.append(known(issue, host, ev, param))
                else:
                    out.append(Finding(
                        issue=f"zap-{ref}", host=host, title=alert["alert"], param=param[:60],
                        severity=RISK.get(str(alert.get("riskcode")), "info"),
                        why=_plain(alert.get("desc", ""))[:600], fix=_plain(alert.get("solution", ""))[:600],
                        evidence=[ev]))
    return out


def run(target: Target) -> list[Finding]:
    with tempfile.TemporaryDirectory(prefix="sitesec-") as tmp:
        work = Path(tmp)
        (work / "plan.yaml").write_text(yaml.safe_dump(build_plan(target)), encoding="utf-8")
        result = docker.run(IMAGE, [
            "zap.sh", "-cmd", "-silent", "-autorun", "/zap/wrk/plan.yaml", *speed_limit(target)],
            volumes={str(work): "/zap/wrk"}, memory="5g" if target.mode == "active" else "3g",
            timeout=420 + (ATTACK_MINUTES * 60 + 300 if target.mode == "active" else 0))
        report = work / "zap.json"
        if result.returncode == 137:
            raise RuntimeError("ZAP ran out of memory and was stopped")
        if not report.exists():
            raise RuntimeError("ZAP wrote no report: " + (result.stdout + result.stderr)[-400:])
        if result.returncode != 0:
            raise RuntimeError("ZAP reported an error: " + (result.stdout + result.stderr)[-400:])
        return parse(json.loads(report.read_text(encoding="utf-8")), target)
