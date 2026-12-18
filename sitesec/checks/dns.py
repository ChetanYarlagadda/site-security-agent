"""DNS checks: email forgery protection (SPF, DMARC), CAA and DNSSEC.

These ask a DNS resolver about the domain and never contact the website.
"""
from __future__ import annotations

from typing import Callable

import dns.resolver

from ..models import Evidence, Finding, known
from ..scope import Target

TOOL = "dns"
Lookup = Callable[[str, str], list[str]]


def lookup(name: str, kind: str) -> list[str]:
    """Return records, or [] if there are none. Timeouts raise: no answer isn't 'missing'."""
    try:
        answer = dns.resolver.resolve(name, kind, lifetime=10)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []
    if kind == "TXT":  # long TXT records arrive in pieces
        return [b"".join(r.strings).decode("utf-8", "replace") for r in answer]
    return [r.to_text() for r in answer]


def run(target: Target, ask: Lookup = lookup) -> list[Finding]:
    domain = target.host.removeprefix("www.")
    out: list[Finding] = []

    def missing(issue: str, name: str, kind: str) -> None:
        out.append(known(issue, domain, Evidence(
            tool=TOOL, rule=issue, url=f"dns:{name}", detail=f"no matching {kind} record at {name}")))

    if not any(t.lower().startswith("v=spf1") for t in ask(domain, "TXT")):
        missing("spf-missing", domain, "TXT")
    if not any(t.lower().startswith("v=dmarc1") for t in ask(f"_dmarc.{domain}", "TXT")):
        missing("dmarc-missing", f"_dmarc.{domain}", "TXT")
    if not ask(domain, "CAA"):
        missing("caa-missing", domain, "CAA")
    if not ask(domain, "DS"):
        missing("dnssec-missing", domain, "DS")
    return out
