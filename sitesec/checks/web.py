"""HTTP header and cookie checks. They only read normal responses. Lesson 2."""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from ..http import GuardedClient, Hop, Visit
from ..models import Evidence, Finding, known
from ..scope import Target

TOOL = "headers"


def _found(issue: str, hop: Hop, detail: str, param: str = "") -> Finding:
    host = urlsplit(hop.url).hostname or ""
    return known(issue, host, Evidence(tool=TOOL, rule=issue, url=hop.url, detail=detail), param)


def parse_csp(value: str) -> dict[str, list[str]]:
    """"default-src 'self'; img-src *" -> {"default-src": ["'self'"], "img-src": ["*"]}"""
    policy: dict[str, list[str]] = {}
    for part in value.split(";"):
        words = part.lower().split()
        if words:
            policy.setdefault(words[0], words[1:])
    return policy


def check_headers(hop: Hop) -> list[Finding]:
    h, out = hop.headers, []
    csp = parse_csp(h.get("content-security-policy", ""))
    if not csp:
        out.append(_found("csp-missing", hop, "header Content-Security-Policy is absent"))
    else:
        scripts = csp.get("script-src", csp.get("default-src", []))
        strict = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in scripts)
        # Browsers ignore 'unsafe-inline' when a nonce or hash is present.
        if "'unsafe-inline'" in scripts and not strict:
            out.append(_found("csp-unsafe-inline", hop, "script policy: " + " ".join(scripts)))

    xfo = h.get("x-frame-options", "").strip().lower()
    if "frame-ancestors" not in csp and xfo not in ("deny", "sameorigin"):
        out.append(_found("frame-protection-missing", hop, "no frame-ancestors and no valid X-Frame-Options"))
    if h.get("x-content-type-options", "").strip().lower() != "nosniff":
        out.append(_found("nosniff-missing", hop, "header X-Content-Type-Options: nosniff is absent"))
    if "referrer-policy" not in h:
        out.append(_found("referrer-policy-missing", hop, "header Referrer-Policy is absent"))
    if "permissions-policy" not in h:
        out.append(_found("permissions-policy-missing", hop, "header Permissions-Policy is absent"))

    if hop.url.startswith("https://"):  # browsers ignore HSTS sent over http
        age = re.search(r"max-age\s*=\s*\"?(\d+)", h.get("strict-transport-security", ""), re.I)
        if not age or int(age[1]) == 0:
            out.append(_found("hsts-missing", hop, "no Strict-Transport-Security with a positive max-age"))
        elif int(age[1]) < 180 * 86400:
            out.append(_found("hsts-short", hop, f"max-age={age[1]}"))

    for name in ("server", "x-powered-by"):
        if re.search(r"\d+\.\d+", h.get(name, "")):
            out.append(_found("version-disclosed", hop, f"{name}: {h[name]}", name))
    return out


def check_cookies(hop: Hop) -> list[Finding]:
    out = []
    for raw in hop.headers.get_list("set-cookie"):
        first, *rest = raw.split(";")
        name = first.split("=", 1)[0].strip()
        attrs = {a.split("=", 1)[0].strip().lower() for a in rest}
        # Report the cookie's name and attributes, never its value: it may be a live session.
        shown = f"{name}=<hidden>; attributes: {', '.join(sorted(attrs)) or 'none'}"
        for attr in ("secure", "httponly", "samesite"):
            if attr not in attrs:
                out.append(_found(f"cookie-no-{attr}", hop, shown, name))
    return out


def check_https_redirect(visit: Visit) -> list[Finding]:
    """`visit` started at the http:// address. Did it end on https?"""
    if visit.final.url.startswith("https://"):
        return []
    detail = f"http request ended at {visit.final.url} with status {visit.final.status}"
    if visit.blocked:
        raise RuntimeError(f"could not finish: {detail}; next redirect blocked ({visit.blocked})")
    return [_found("no-https-redirect", visit.hops[0], detail)]


def run(target: Target, client: GuardedClient) -> list[Finding]:
    visit = client.visit(target.url)
    if visit.blocked:
        raise RuntimeError(f"redirect blocked: {visit.blocked}")
    if visit.final.status >= 400:
        # An error page's headers say little about the real site.
        raise RuntimeError(f"site answered with status {visit.final.status}")
    out = check_headers(visit.final)
    for hop in visit.hops:
        out += check_cookies(hop)
    parts = urlsplit(target.url)
    if parts.scheme == "https" and not parts.port:
        plain = urlunsplit(("http", parts.netloc, parts.path, parts.query, ""))
        out += check_https_redirect(client.visit(plain))
    return out
