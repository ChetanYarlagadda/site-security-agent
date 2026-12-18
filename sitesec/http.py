"""The only place our own checks send HTTP requests from. Lesson 1.

It checks scope before every request, including each redirect, and slows down
to the target's max_rps.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from .scope import OutOfScope, Target

USER_AGENT = "site-security-agent/0.1 (passive self-scan)"
MAX_BODY = 512 * 1024
MAX_HOPS = 5


@dataclass
class Hop:
    """One request and its response."""
    url: str
    status: int
    headers: httpx.Headers
    body: str


@dataclass
class Visit:
    """A request plus the redirects we were allowed to follow."""
    hops: list[Hop] = field(default_factory=list)
    blocked: str | None = None  # why we stopped, if a redirect left scope

    @property
    def final(self) -> Hop:
        return self.hops[-1]


class GuardedClient:
    def __init__(self, target: Target, transport: httpx.BaseTransport | None = None):
        self.target = target
        self._gap = 1 / target.max_rps
        self._last = 0.0
        self._seen: dict[str, Visit] = {}  # ask each page once per scan
        self._client = httpx.Client(
            follow_redirects=False,  # we follow them ourselves, after checking
            timeout=10, trust_env=False, transport=transport,
            headers={"User-Agent": USER_AGENT},
        )

    def __enter__(self) -> "GuardedClient":
        return self

    def __exit__(self, *_: object) -> None:
        self._client.close()

    def _send(self, url: str) -> Hop:
        self.target.check(url)
        wait = self._last + self._gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        with self._client.stream("GET", url) as r:
            body = b""
            for chunk in r.iter_bytes():
                body += chunk
                if len(body) >= MAX_BODY:
                    break
            return Hop(url, r.status_code, r.headers, body[:MAX_BODY].decode("utf-8", "replace"))

    def visit(self, url: str) -> Visit:
        if url not in self._seen:
            self._seen[url] = self._visit(url)
        return self._seen[url]

    def _visit(self, url: str) -> Visit:
        visit = Visit([self._send(url)])
        while len(visit.hops) <= MAX_HOPS:
            hop = visit.final
            location = hop.headers.get("location")
            if hop.status not in (301, 302, 303, 307, 308) or not location:
                return visit
            try:
                visit.hops.append(self._send(urljoin(hop.url, location)))
            except OutOfScope as exc:
                visit.blocked = str(exc)
                return visit
        visit.blocked = "too many redirects"
        return visit
