"""A deliberately weak website to practise on. It listens on this computer only.

    python lab/practice_site.py

Port 8471 is the site. Port 8472 is a "tripwire" that stands for someone else's
site: /leave redirects there, and a correct scanner must never visit it.

EXERCISE: change one value in FIXES to True, restart, scan again, and predict
which findings will disappear before you look.
"""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FIXES = {
    "csp": False,
    "nosniff": False,
    "referrer_policy": False,
    "permissions_policy": False,
    "hide_version": False,
    "safe_cookie": False,
}
SITE, TRIPWIRE = 8471, 8472
PAGES = {
    "/": '<h1>Practice site</h1><a href="/about">About</a> <a href="/leave">Partner</a>',
    "/about": '<h1>About</h1><p>Nothing here is real.</p><a href="/">Home</a>',
}


class Site(BaseHTTPRequestHandler):
    def version_string(self) -> str:
        return "practice" if FIXES["hide_version"] else "PracticeServer/1.2.3"

    def do_GET(self) -> None:
        path = self.path.split("?")[0]
        if path == "/leave":
            host = self.headers.get("Host", "127.0.0.1").split(":")[0]
            self.send_response(302)
            self.send_header("Location", f"http://{host}:{TRIPWIRE}/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        page = PAGES.get(path)
        body = f"<!doctype html><title>Practice</title>{page or 'Not found'}".encode()
        self.send_response(200 if page else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if FIXES["csp"]:
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        if FIXES["nosniff"]:
            self.send_header("X-Content-Type-Options", "nosniff")
        if FIXES["referrer_policy"]:
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        if FIXES["permissions_policy"]:
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        flags = "; Secure; HttpOnly; SameSite=Lax" if FIXES["safe_cookie"] else ""
        self.send_header("Set-Cookie", f"session=practice-only{flags}")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"{time.time():.2f} site     {args[0]}", flush=True)


class Tripwire(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"{time.time():.2f} TRIPWIRE a scanner left its scope: {args[0]}", flush=True)


if __name__ == "__main__":
    other = ThreadingHTTPServer(("127.0.0.1", TRIPWIRE), Tripwire)
    threading.Thread(target=other.serve_forever, daemon=True).start()
    print(f"Practice site: http://127.0.0.1:{SITE}/  (Ctrl+C to stop)", flush=True)
    try:
        ThreadingHTTPServer(("127.0.0.1", SITE), Site).serve_forever()
    except KeyboardInterrupt:
        pass
