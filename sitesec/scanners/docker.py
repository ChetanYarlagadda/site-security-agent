"""Runs a scanner container. No shell is involved and every argument is built by our code."""
from __future__ import annotations

import os
import subprocess
import uuid
from urllib.parse import urlsplit, urlunsplit

from ..scope import is_loopback

INSIDE = "host.docker.internal"  # how a container reaches this computer


def available() -> bool:
    try:
        # Docker can take a while to answer when the computer is busy.
        return subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                              capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def to_container(url: str) -> str:
    """Inside a container, 127.0.0.1 means the container itself, so swap the name."""
    parts = urlsplit(url)
    if not is_loopback(parts.hostname or ""):
        return url
    port = f":{parts.port}" if parts.port else ""
    return urlunsplit((parts.scheme, INSIDE + port, parts.path, parts.query, ""))


def from_container(text: str, host: str) -> str:
    return text.replace(INSIDE, host) if is_loopback(host) else text


def run(image: str, args: list[str], *, volumes: dict[str, str], timeout: int,
        memory: str = "3g") -> subprocess.CompletedProcess:
    name = f"sitesec-{uuid.uuid4().hex[:8]}"
    cmd = ["docker", "run", "--rm", "--name", name, "--memory", memory,
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
    for source, inside in volumes.items():
        cmd += ["-v", f"{source}:{inside}"]
    try:
        return subprocess.run([*cmd, image, *args], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout,
                              env={**os.environ, "MSYS_NO_PATHCONV": "1"})
    except subprocess.TimeoutExpired as exc:
        subprocess.run(["docker", "kill", name], capture_output=True)  # only our own container
        raise RuntimeError(f"stopped after {timeout} seconds") from exc
