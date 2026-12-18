"""Deliberately vulnerable and ordinary apps, run one at a time on this computer. Lesson 10.

Each app is published on 127.0.0.1 only, so nothing else on your network can
reach it. Never expose these: they are built to be broken into.
"""
from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass, field

import httpx

from .scope import Target

PORT = 8480
NAME = "sitesec-lab"


@dataclass(frozen=True)
class App:
    image: str
    port: int                      # the port inside the container
    split: str                     # "train" or "test": whole apps, never single findings
    kind: str                      # "vulnerable" or "ordinary"
    env: dict[str, str] = field(default_factory=dict)
    path: str = "/"
    setup: str = ""                # a page to open once so the app creates its database


APPS: dict[str, App] = {}  # filled in below


def target(name: str) -> Target:
    return Target(name=name, url=f"http://127.0.0.1:{PORT}{APPS[name].path}", mode="active", max_rps=20)


def down() -> None:
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)


def up(name: str, wait: int = 180) -> None:
    app = APPS[name]
    down()
    cmd = ["docker", "run", "-d", "--rm", "--name", NAME, "--memory", "2g", "-p", f"127.0.0.1:{PORT}:{app.port}"]
    for key, value in app.env.items():
        cmd += ["-e", f"{key}={value}"]
    started = subprocess.run([*cmd, app.image], capture_output=True, text=True)
    if started.returncode != 0:
        raise RuntimeError(started.stderr.strip()[-300:])
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        try:
            if httpx.get(f"http://127.0.0.1:{PORT}{app.path}", timeout=5, follow_redirects=True).status_code < 400:
                time.sleep(3)  # let it finish starting
                if app.setup:
                    httpx.get(f"http://127.0.0.1:{PORT}{app.setup}", timeout=60, follow_redirects=True)
                return
        except httpx.HTTPError:
            pass
        time.sleep(2)
    down()
    raise RuntimeError(f"{name} did not answer within {wait} seconds")


# Train and test are split by whole app, so no test finding has a near-copy in training.
APPS.update({
    # vulnerable on purpose
    "bodgeit": App("psiinon/bodgeit", 8080, "train", "vulnerable", path="/bodgeit/"),
    "juice-shop": App("bkimminich/juice-shop", 3000, "train", "vulnerable"),
    "dvwa": App("vulnerables/web-dvwa", 80, "train", "vulnerable", setup="/setup.php"),
    "webgoat": App("webgoat/webgoat", 8080, "train", "vulnerable", {"WEBGOAT_HOST": "0.0.0.0"}, "/WebGoat/login"),
    "mutillidae": App("citizenstig/nowasp", 80, "train", "vulnerable", path="/", setup="/set-up-database.php"),
    "bwapp": App("raesene/bwapp", 80, "train", "vulnerable", path="/login.php", setup="/install.php?install=yes"),
    "dsvw": App("appsecco/dsvw", 8000, "train", "vulnerable"),
    "wackopicko": App("adamdoupe/wackopicko", 80, "test", "vulnerable"),
    "altoro": App("eystsen/altoro", 8080, "test", "vulnerable"),
    "vampi": App("erev0s/vampi", 5000, "test", "vulnerable", {"vulnerable": "1"}),
    # ordinary software, for contrast
    "grafana": App("grafana/grafana:latest", 3000, "train", "ordinary", path="/login"),
    "nginx": App("nginx:alpine", 80, "train", "ordinary"),
    "petstore": App("swaggerapi/petstore3:unstable", 8080, "train", "ordinary"),
    "gitea": App("gitea/gitea:latest", 3000, "test", "ordinary", {"GITEA__security__INSTALL_LOCK": "true"}),
    "ghost": App("ghost:5-alpine", 2368, "test", "ordinary",
                 {"NODE_ENV": "development", "url": f"http://127.0.0.1:{PORT}"}),
    "httpd": App("httpd:alpine", 80, "test", "ordinary"),
})
