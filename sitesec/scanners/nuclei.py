"""Nuclei with a short, hand-picked list of templates.

Nuclei has thousands of templates, and many probe for specific holes. We name
the few that only read a normal response or handshake.
"""
from __future__ import annotations

import json
import math
from urllib.parse import urlsplit

from ..models import Evidence, Finding, known
from ..scope import Target
from . import docker

TOOL = "nuclei"
IMAGE = "projectdiscovery/nuclei:latest"
VOLUME = "sitesec-nuclei"  # keeps the templates between runs

TEMPLATES = ["http/misconfiguration/http-missing-security-headers.yaml", "http/technologies/tech-detect.yaml"]
TLS_TEMPLATES = ["ssl/deprecated-tls.yaml", "ssl/expired-ssl.yaml", "ssl/mismatched-ssl-certificate.yaml",
                 "ssl/self-signed-ssl.yaml", "ssl/weak-cipher-suites.yaml"]

SAME_AS = {
    "content-security-policy": "csp-missing",
    "strict-transport-security": "hsts-missing",
    "x-content-type-options": "nosniff-missing",
    "referrer-policy": "referrer-policy-missing",
    "permissions-policy": "permissions-policy-missing",
    "deprecated-tls": "tls-old-version",
    "expired-ssl": "tls-cert-invalid",
    "mismatched-ssl-certificate": "tls-cert-invalid",
    "self-signed-ssl": "tls-cert-invalid",
}
SEVERITIES = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}


def parse(lines: str, target: Target) -> list[Finding]:
    out = []
    for line in lines.splitlines():
        if not line.startswith("{"):
            continue
        hit = json.loads(line)
        template, matcher = hit["template-id"], hit.get("matcher-name", "")
        headers = template == "http-missing-security-headers"
        if headers and matcher == "strict-transport-security" and not target.url.startswith("https://"):
            continue  # HSTS means nothing over http
        if headers and matcher == "x-frame-options":
            continue  # it ignores CSP frame-ancestors, the modern replacement; our check handles both
        where = docker.from_container(hit.get("matched-at", target.url), target.host)
        host = urlsplit(where).hostname or target.host
        ev = Evidence(tool=TOOL, rule=f"{template}:{matcher}".rstrip(":"), url=where,
                      detail=", ".join(hit.get("extracted-results") or []) or matcher or template)
        issue = SAME_AS.get(matcher if headers else template)
        if issue:
            out.append(known(issue, host, ev))
            continue
        info = hit["info"]
        out.append(Finding(
            issue=f"nuclei-{template}", host=host, param=matcher,
            title=info["name"],
            severity=SEVERITIES.get(info.get("severity", ""), "info"),
            why=" ".join((info.get("description") or "An observation, not necessarily a problem.").split()),
            fix=" ".join((info.get("remediation") or "Decide whether it matters for this site.").split()),
            evidence=[ev]))
    return out


def run(target: Target) -> list[Finding]:
    chosen = TEMPLATES + (TLS_TEMPLATES if target.url.startswith("https://") else [])
    args = ["-u", docker.to_container(target.url), "-jsonl", "-silent", "-no-color",
            "-disable-redirects",       # our scope guard can't watch redirects inside a container
            "-no-interactsh",           # don't contact the third-party callback server
            "-disable-update-check", "-no-httpx", "-omit-raw",
            "-rate-limit", str(max(1, math.floor(target.max_rps))), "-concurrency", "1"]
    for t in chosen:
        args += ["-t", f"/root/nuclei-templates/{t}"]
    for path in (["-update-templates", "-silent"], args):
        result = docker.run(IMAGE, path, volumes={VOLUME: "/root"}, timeout=300)
        if result.returncode != 0:
            raise RuntimeError("Nuclei failed: " + (result.stderr or result.stdout)[-400:])
    return parse(result.stdout, target)
