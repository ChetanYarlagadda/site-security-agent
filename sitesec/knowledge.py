"""What each issue means, why it matters and how to fix it.

`python -m sitesec explain <issue>` prints these. Severities are defaults for a
small site. Context can raise or lower them, which is phase 2's job.
"""
from __future__ import annotations

from typing import NamedTuple


class Issue(NamedTuple):
    title: str
    severity: str
    why: str
    fix: str


ISSUES: dict[str, Issue] = {
    "csp-missing": Issue(
        "No Content-Security-Policy", "medium",
        "CSP tells the browser which scripts may run. Without it, one injected script (XSS) runs with full access to the page.",
        "Send a Content-Security-Policy header. Start with Content-Security-Policy-Report-Only to see what would break."),
    "csp-unsafe-inline": Issue(
        "CSP allows inline scripts", "low",
        "'unsafe-inline' lets injected inline scripts run, which removes most of CSP's protection against XSS.",
        "Move inline scripts to files, or allow specific ones with a nonce or hash."),
    "frame-protection-missing": Issue(
        "Page can be framed by other sites", "low",
        "Another site can load yours in an invisible frame and trick visitors into clicking it (clickjacking). It matters most on pages with logged-in actions.",
        "Send Content-Security-Policy: frame-ancestors 'none' (or X-Frame-Options: DENY)."),
    "nosniff-missing": Issue(
        "No X-Content-Type-Options", "low",
        "Browsers may guess a file's type, so a file served as text could be treated as a script.",
        "Send X-Content-Type-Options: nosniff."),
    "hsts-missing": Issue(
        "No Strict-Transport-Security (HSTS)", "low",
        "A visitor's first request may use plain http, which someone on the same network can intercept. HSTS makes the browser use https from then on.",
        "Send Strict-Transport-Security: max-age=31536000. Add includeSubDomains only if every subdomain supports https."),
    "hsts-short": Issue(
        "HSTS lasts less than 180 days", "info",
        "Browsers forget the https-only rule soon after a visit.",
        "Raise max-age to 31536000 (one year) once https works reliably."),
    "referrer-policy-missing": Issue(
        "No Referrer-Policy", "info",
        "Modern browsers already default to a safe setting. Older ones may send full page addresses to other sites.",
        "Send Referrer-Policy: strict-origin-when-cross-origin."),
    "permissions-policy-missing": Issue(
        "No Permissions-Policy", "info",
        "Optional hardening: it switches off browser features such as the camera for your page and anything embedded in it.",
        "Send Permissions-Policy: camera=(), microphone=(), geolocation=()."),
    "version-disclosed": Issue(
        "Server reveals its software version", "info",
        "An exact version helps an attacker look up known bugs. Hiding it doesn't fix those bugs; updating does.",
        "Remove the version from the header, and keep the software updated."),
    "no-https-redirect": Issue(
        "http does not redirect to https", "medium",
        "Visitors using the http address get an unencrypted page that others on the network can read or change.",
        "Redirect every http request to https with a 301."),
    "cookie-no-secure": Issue(
        "Cookie without Secure", "low",
        "The browser may send the cookie over plain http, where it can be read.",
        "Add the Secure attribute."),
    "cookie-no-httponly": Issue(
        "Cookie without HttpOnly", "low",
        "JavaScript can read the cookie, so an XSS bug could steal it. This is serious for login cookies and harmless for, say, a theme choice.",
        "Add HttpOnly unless your own JavaScript needs the cookie."),
    "cookie-no-samesite": Issue(
        "Cookie without SameSite", "info",
        "SameSite limits when other sites can cause the cookie to be sent (CSRF). Browsers differ in what they do when it's missing.",
        "Add SameSite=Lax, or Strict for sensitive cookies."),
    "tls-cert-invalid": Issue(
        "TLS certificate is not trusted", "high",
        "Browsers can't confirm they're talking to your server, so visitors see a warning and could be intercepted.",
        "Install a valid certificate that covers this hostname."),
    "tls-cert-expiring": Issue(
        "TLS certificate expires within 14 days", "medium",
        "When it expires, visitors see a full-page warning.",
        "Renew it, and check why automatic renewal hasn't run."),
    "tls-old-version": Issue(
        "Server accepts TLS 1.0 or 1.1", "low",
        "These versions were retired in 2021 (RFC 8996) because of weak cryptography. Modern browsers don't use them.",
        "Set the minimum TLS version to 1.2."),
    "spf-missing": Issue(
        "No SPF record", "low",
        "SPF lists who may send email for your domain. Without it, forged mail from your domain is harder to reject, even if you never send any.",
        "If the domain sends no mail, add the TXT record: v=spf1 -all"),
    "dmarc-missing": Issue(
        "No DMARC record", "low",
        "DMARC tells mail servers what to do with messages that fail SPF and DKIM. Without it, forged mail may be delivered.",
        "If the domain sends no mail, add at _dmarc: v=DMARC1; p=reject. Otherwise start with p=none and monitor."),
    "caa-missing": Issue(
        "No CAA record", "info",
        "CAA limits which companies may issue certificates for your domain. It's optional hardening.",
        "Add CAA records for the authorities you use. Check your host's list first, or renewals can fail."),
    "dnssec-missing": Issue(
        "DNSSEC is not enabled", "info",
        "DNSSEC signs DNS answers so forged ones can be detected. Many sites go without it.",
        "Turn it on at your DNS provider, then add the DS record at your registrar."),
}
