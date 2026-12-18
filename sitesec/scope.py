"""Scope guard: decides whether the tool may contact a URL. Lesson 1.

Everything is refused unless targets.yaml allows it (an "allowlist").
"""
from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class OutOfScope(Exception):
    """Raised instead of sending a request."""


def is_loopback(host: str) -> bool:
    """True only for this computer."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Target(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a typo in the config is an error

    name: str
    url: str
    also_allow: list[str] = []
    mode: Literal["passive", "active"] = "passive"
    max_rps: float = Field(default=2, gt=0, le=50)
    exclude_paths: list[str] = []

    @model_validator(mode="after")
    def _validate(self) -> "Target":
        parts = urlsplit(self.url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("url must be a full http(s) address")
        if self.mode == "active" and not all(is_loopback(h) for h in self.hosts):
            raise ValueError("active mode is only allowed for this computer (loopback)")
        return self

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""

    @property
    def hosts(self) -> set[str]:
        return {self.host, *(h.lower() for h in self.also_allow)}

    @property
    def ports(self) -> set[int]:
        port = urlsplit(self.url).port
        return {port} if port else {80, 443}  # both, so we can test http -> https

    def check(self, url: str) -> str:
        """Return the URL if allowed, otherwise raise OutOfScope."""
        try:
            parts = urlsplit(url)
            port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
        except ValueError as exc:
            raise OutOfScope(f"unreadable URL: {url!r}") from exc
        if parts.scheme not in ("http", "https"):
            raise OutOfScope(f"scheme not allowed: {url!r}")
        if parts.username is not None or parts.password is not None or "\\" in url:
            # https://mysite.com@evil.com really goes to evil.com
            raise OutOfScope(f"misleading URL: {url!r}")
        # Exact match. "endswith" would let evil-mysite.com through.
        if (parts.hostname or "").lower() not in self.hosts:
            raise OutOfScope(f"host not in targets.yaml: {parts.hostname}")
        if port not in self.ports:
            raise OutOfScope(f"port not allowed: {port}")
        if any((parts.path or "/").startswith(p) for p in self.exclude_paths):
            raise OutOfScope(f"excluded path: {parts.path}")
        return url


def load_targets(path: Path) -> dict[str, Target]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {name: Target(name=name, **cfg) for name, cfg in raw.get("targets", {}).items()}
