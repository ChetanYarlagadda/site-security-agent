"""The only extra actions the model may request. Lesson 7.

The model picks a check by NAME. Our code decides the URL and arguments, sends
the request through the scope guard, and returns short facts (counts, host
names), never raw page text.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from typing import Callable
from urllib.parse import urlsplit

from .checks import dns
from .http import GuardedClient
from .models import Finding
from .scope import OutOfScope, Target


def _visit(f: Finding, target: Target, client: GuardedClient):
    url = next((e.url for e in f.evidence if e.url.startswith("http")), target.url)
    try:
        return client.visit(url).final
    except OutOfScope:
        return client.visit(target.url).final


def _page(f: Finding, target: Target, client: GuardedClient) -> str:
    return _visit(f, target, client).body


def page_facts(f: Finding, target: Target, client: GuardedClient) -> str:
    hop = _visit(f, target, client)
    kind = hop.headers.get("content-type", "unknown").split(";")[0].strip().lower()
    kind = kind if re.fullmatch(r"[\w.+/-]{1,60}", kind) else "unknown"
    body = hop.body.lower()
    forms = len(re.findall(r"<form\b", body))
    posts = len(re.findall(r"<form\b[^>]*method\s*=\s*[\"']?post", body))
    passwords = len(re.findall(r"<input\b[^>]*type\s*=\s*[\"']?password", body))
    return (f"status {hop.status}, content type {kind}, forms: {forms}, "
            f"forms that send data (POST): {posts}, password fields: {passwords}")


def script_hosts(f: Finding, target: Target, client: GuardedClient) -> str:
    tags = re.findall(r"<script\b[^>]*\bsrc\s*=\s*[\"']([^\"']+)[\"'][^>]*>", _page(f, target, client), re.I)
    hosts = Counter((urlsplit(src).hostname or "same site") for src in tags)
    safe = {h: n for h, n in hosts.items() if re.fullmatch(r"[\w.\- ]{1,80}", h)}
    return "scripts loaded from: " + (", ".join(f"{h} ({n})" for h, n in safe.items()) or "none")


def cookie_shape(f: Finding, target: Target, client: GuardedClient) -> str:
    for raw in client.visit(target.url).final.headers.get_list("set-cookie"):
        name, _, value = raw.split(";")[0].partition("=")
        if name.strip() != f.param:
            continue
        value = value.strip()
        counts = Counter(value)
        entropy = -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values()) if value else 0
        looks = "random token (typical of a login session)" if len(value) >= 16 and entropy > 3.5 \
            else "short or readable value (typical of a preference)"
        return f"cookie value length: {len(value)}, looks like: {looks}"  # never the value itself
    return "the home page does not set this cookie"


def mail_setup(f: Finding, target: Target, client: GuardedClient) -> str:
    mx = dns.lookup(target.host.removeprefix("www."), "MX")
    return f"mail servers (MX records): {len(mx)}" + ("" if mx else "; this domain does not receive email")


Check = Callable[[Finding, Target, GuardedClient], str]
CHECKS: dict[str, tuple[str, Check]] = {
    "page_facts": ("gives the page's status, content type, forms and password fields", page_facts),
    "script_hosts": ("lists which hosts the page loads scripts from", script_hosts),
    "cookie_shape": ("says whether the cookie looks like a session token or a preference", cookie_shape),
    "mail_setup": ("says whether the domain has mail servers", mail_setup),
}
