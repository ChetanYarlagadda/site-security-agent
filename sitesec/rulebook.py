"""The labelling rules: our written-down judgement about each kind of finding. Lesson 11.

Two uses:
1. They label the TRAINING rows. Labels made by rules are cheap and imperfect
   ("weak labels").
2. They are a baseline in the results: if a model can't beat these rules, it
   has learned nothing the rules didn't already say.

TEST rows are labelled differently: every one is reviewed individually, and the
review can overrule a rule (see dataset/test_review.json).

Each rule returns (verdict, severity, reason). "real" means the observation is
correct AND worth the owner's time on a public site.
"""
from __future__ import annotations

import re

Label = tuple[str, str, str]
SESSION_NAME = re.compile(r"sess|sid\b|token|auth|jwt|login|remember|user|account|admin|uid", re.I)
SECRET_WORD = re.compile(r"passw|passwd|pwd|secret|credential|api[_-]?key|private key|token", re.I)


class Facts:
    """The measured facts of one row, pulled back out of its text."""

    def __init__(self, row: dict):
        text = " ".join(row.get("facts", []))
        page = re.search(r"status (\d+), content type ([\w/+.-]+), forms: (\d+), "
                         r"forms that send data \(POST\): (\d+), password fields: (\d+)", text)
        self.measured = bool(page)
        self.status = int(page[1]) if page else 0
        self.kind = page[2] if page else ""
        self.forms, self.posts, self.passwords = (int(page[i]) for i in (3, 4, 5)) if page else (0, 0, 0)
        self.html = self.kind == "text/html"
        self.random_cookie = "random token" in text
        self.evidence = " ".join(e["detail"] for e in row["evidence"])
        self.https = row["evidence"][0]["url"].startswith("https://")
        self.session_cookie = self.random_cookie or bool(SESSION_NAME.search(row.get("param", "")))


def real(severity: str, reason: str) -> Label:
    return "real", severity, reason


def harmless(reason: str) -> Label:
    return "false_positive", "info", reason


def csp(r, f):
    if f.html and f.status < 400:
        return real("medium", "An HTML page that can run scripts has no Content-Security-Policy.")
    return harmless("The response is not a page that runs scripts, so CSP adds nothing here.")


def framing(r, f):
    if f.html and f.forms:
        return real("low", "The page has a form, so it could be framed to trick a visitor into submitting it.")
    return harmless("The page has no form or action to hijack by framing it.")


def nosniff(r, f):
    if f.kind.startswith("image/") or not f.measured:
        return harmless("Browsers do not run images as scripts, so type sniffing is not a risk here.")
    return real("low", "A text response without nosniff can be reinterpreted as a script by the browser.")


def cookie_httponly(r, f):
    if f.session_cookie:
        return real("low", "The cookie looks like a login session and scripts can read it.")
    return harmless("The cookie does not look like a login session, so reading it gains nothing.")


def cookie_secure(r, f):
    if not f.https:
        return harmless("The site has no https, so the Secure attribute cannot work; missing https is the real issue.")
    if f.session_cookie:
        return real("medium", "A session cookie can be sent over plain http.")
    return harmless("The cookie does not look like a login session.")


def cookie_samesite(r, f):
    if f.session_cookie:
        return real("low", "A session cookie without SameSite can be sent on requests started by other sites.")
    return harmless("The cookie does not look like a login session.")


def csrf(r, f):
    posts = f.posts or len(re.findall(r"method\s*=\s*[\"']?post", f.evidence, re.I))
    if not posts:
        return harmless("The form only reads data, so forging it changes nothing.")
    if f.passwords or "password" in f.evidence.lower():
        return real("low", "A login form without a CSRF token allows login CSRF, which is limited in impact.")
    return real("medium", "A form that changes data has no CSRF token.")


def comments(r, f):
    if SECRET_WORD.search(f.evidence):
        return real("low", "A comment in the page mentions credentials or secrets.")
    return harmless("The flagged comment is an ordinary word, not sensitive information.")


def get_for_post(r, f):
    if SECRET_WORD.search(f.evidence):
        return real("low", "The form accepts a password in the URL, where it ends up in logs and history.")
    return harmless("Accepting GET for this form exposes nothing sensitive.")


def cors(r, f):
    if "json" in f.kind or "xml" in f.kind:
        return real("low", "An API response can be read by any website.")
    return harmless("The response is a public static file, so letting any site read it is harmless.")


def error_disclosure(r, f):
    if re.search(r"parent directory|index of", f.evidence, re.I):
        return harmless("The match is a directory listing, not an error message; that is reported separately.")
    return real("low", "The server shows internal error details to visitors.")


def url_info(r, f):
    if SECRET_WORD.search(r.get("param", "") + " " + f.evidence):
        return real("low", "A secret is sent in the URL, where it ends up in logs and history.")
    return harmless("The value in the URL is not a secret.")


def csp_quality(r, f):
    if re.search(r"x-content-security-policy|x-webkit-csp", r["title"], re.I):
        return harmless("This is an obsolete header that current browsers ignore.")
    return real("low", "The Content-Security-Policy is present but weak.")


def fixed(verdict: str, severity: str, reason: str):
    return lambda r, f: (verdict, severity, reason)


NOTE = "This is a note for a manual tester, not a weakness."
RULES = {
    "csp-missing": csp,
    "frame-protection-missing": framing,
    "nosniff-missing": nosniff,
    "cookie-no-httponly": cookie_httponly,
    "cookie-no-secure": cookie_secure,
    "cookie-no-samesite": cookie_samesite,
    "zap-10202": csrf, "zap-20012": csrf,
    "zap-10027": comments,
    "zap-10058": get_for_post,
    "zap-10098": cors,
    "zap-90022": error_disclosure, "zap-10023": error_disclosure,
    "zap-10024": url_info,
    "zap-10055": csp_quality,
    "hsts-missing": fixed("real", "low", "Without HSTS a first visit can be downgraded to plain http."),
    "referrer-policy-missing": fixed("false_positive", "info", "Current browsers already default to a safe referrer policy."),
    "permissions-policy-missing": fixed("false_positive", "info", "Optional hardening; nothing on the page is exposed without it."),
    "version-disclosed": fixed("real", "info", "The exact server version is shown, which helps an attacker pick known bugs."),
    "zap-10009": fixed("real", "info", "The page shows the server software and version."),
    "zap-10037": fixed("real", "info", "A header shows the software and version behind the site."),
    "nuclei-http-missing-security-headers": fixed("false_positive", "info", "These headers only protect browser features this site does not use."),
    "nuclei-tech-detect": fixed("false_positive", "info", "Detecting a technology is an observation, not a weakness."),
    "zap-10104": fixed("false_positive", "info", NOTE), "zap-10109": fixed("false_positive", "info", NOTE),
    "zap-10111": fixed("false_positive", "info", NOTE), "zap-10112": fixed("false_positive", "info", NOTE),
    "zap-10031": fixed("false_positive", "info", NOTE), "zap-90030": fixed("false_positive", "info", NOTE),
    "zap-10096": fixed("false_positive", "info", "The number only resembles a timestamp."),
    "zap-30001": fixed("false_positive", "info", "A server error on very long input is not evidence of a buffer overflow in a web app."),
    "zap-30002": fixed("false_positive", "info", "A server error on format characters is not evidence of a format string bug."),
    "zap-10033": fixed("real", "medium", "The server lists the files in a folder."),
    "zap-0": fixed("real", "medium", "The server lists the files in a folder."),
    "zap-2": fixed("real", "low", "An internal network address is shown to visitors."),
    "zap-10003": fixed("real", "medium", "The page loads a JavaScript library version with known vulnerabilities."),
    "zap-10019": fixed("real", "info", "A response has no Content-Type, so the browser has to guess."),
    "zap-10041": fixed("real", "low", "A form on an http page can be altered before it posts to https."),
    "zap-90003": fixed("real", "low", "A script from another host is loaded without an integrity check."),
    "zap-20020": fixed("real", "medium", "The server reports a software version with known vulnerabilities."),
    "zap-40012": fixed("real", "high", "The attack string came back unescaped, so scripts can be injected."),
    "zap-40014": fixed("real", "high", "The attack string was stored and shown unescaped."),
    "zap-40018": fixed("real", "high", "The input changed the database query."),
    "zap-40042": fixed("real", "medium", "An internal management endpoint answers without a login."),
}


def label(row: dict) -> Label:
    issue = row["issue"]
    rule = RULES.get(issue) or RULES.get(re.sub(r"-\d+$", "", issue))  # zap-10055-6 -> zap-10055
    if rule:
        return rule(row, Facts(row))
    # No rule yet: trust the scanner for anything it rates above "info".
    if row["scanner_severity"] == "info":
        return harmless("The scanner rates this as information only.")
    return real(row["scanner_severity"], "No specific rule; the scanner's own rating is kept.")
