"""Each test states one promise the tool makes. No test uses the internet."""
from __future__ import annotations

from pathlib import Path

import dns.exception
import httpx
import pytest
from pydantic import ValidationError

from sitesec import report, scan as scan_module
from sitesec.checks import dns as dns_check, web
from sitesec.http import GuardedClient, Hop
from sitesec.models import Evidence, known, merge
from sitesec.scanners import docker, nuclei, zap
from sitesec.scope import OutOfScope, Target, load_targets
from sitesec.store import Scan, Store, ToolRun, compare, open_findings

SITE = Target(name="t", url="https://example.test/", also_allow=["www.example.test"],
              max_rps=50, exclude_paths=["/cdn-cgi/"])
LAB = Target(name="lab", url="http://127.0.0.1:8471/", max_rps=50)


def finding(issue="csp-missing", tool="headers", param="", detail="x"):
    return known(issue, "example.test", Evidence(tool=tool, rule="r", url="https://example.test/", detail=detail), param)


def hop(headers=None, url="https://example.test/"):
    return Hop(url, 200, httpx.Headers(headers or {}), "")


def issues(findings):
    return {f.issue for f in findings}


# --- scope -----------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "https://example.test/", "http://example.test/a?b=c", "https://www.example.test/", "https://EXAMPLE.test/"])
def test_allows_listed_hosts(url):
    assert SITE.check(url) == url


@pytest.mark.parametrize("url", [
    "https://evil.test/",
    "https://evil-example.test/",             # ends with our name
    "https://example.test.evil.test/",        # starts with our name
    "https://example.test@evil.test/",        # looks like ours, goes to evil.test
    "https://example.test\\@evil.test/",
    "https://sub.example.test/",              # subdomains must be listed
    "https://example.test:8443/",
    "https://example.test:notaport/",
    "file:///etc/passwd", "//evil.test/", "",
    "https://example.test/cdn-cgi/trace",
])
def test_refuses_everything_else(url):
    with pytest.raises(OutOfScope):
        SITE.check(url)


def test_active_mode_is_only_for_this_computer():
    Target(name="lab", url="http://127.0.0.1:1/", mode="active")
    with pytest.raises(ValidationError):
        Target(name="x", url="https://example.test/", mode="active")
    with pytest.raises(ValidationError):
        Target(name="x", url="http://127.0.0.1:1/", also_allow=["example.test"], mode="active")


def test_config_typos_are_errors():
    with pytest.raises(ValidationError):
        Target(name="x", url="https://example.test/", exclude_path=["/a"])


def test_the_real_targets_file_is_valid_and_passive():
    targets = load_targets(Path(__file__).parent.parent / "targets.yaml")
    assert all(t.mode == "passive" for t in targets.values())


# --- redirects -------------------------------------------------------------

def visit(routes, start="https://example.test/"):
    asked = []

    def handler(request):
        asked.append(str(request.url))
        return httpx.Response(302, headers={"location": routes[str(request.url)]}) \
            if str(request.url) in routes else httpx.Response(200)
    with GuardedClient(SITE, httpx.MockTransport(handler)) as c:
        return c.visit(start), asked


def test_redirect_out_of_scope_is_never_requested():
    result, asked = visit({"https://example.test/": "https://evil.test/"})
    assert result.blocked and asked == ["https://example.test/"]


def test_redirect_in_scope_is_followed():
    result, _ = visit({"http://example.test/": "https://example.test/"}, "http://example.test/")
    assert result.blocked is None and result.final.url == "https://example.test/"


def test_redirect_loop_ends():
    result, asked = visit({"https://example.test/": "/"})
    assert result.blocked == "too many redirects" and len(asked) == 6


# --- our own checks --------------------------------------------------------

GOOD = {
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'", "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer", "permissions-policy": "camera=()",
    "strict-transport-security": "max-age=31536000", "server": "cloudflare"}


def test_bare_page_and_hardened_page():
    assert issues(web.check_headers(hop())) == {
        "csp-missing", "frame-protection-missing", "nosniff-missing", "referrer-policy-missing",
        "permissions-policy-missing", "hsts-missing"}
    assert web.check_headers(hop(GOOD)) == []


@pytest.mark.parametrize("change, expected", [
    ({"content-security-policy": "script-src 'unsafe-inline'; frame-ancestors 'none'"}, {"csp-unsafe-inline"}),
    ({"content-security-policy": "script-src 'unsafe-inline' 'nonce-abc'; frame-ancestors 'none'"}, set()),
    ({"content-security-policy": "default-src 'self'"}, {"frame-protection-missing"}),
    ({"content-security-policy": "default-src 'self'", "x-frame-options": "DENY"}, set()),
    ({"strict-transport-security": "max-age=0"}, {"hsts-missing"}),
    ({"strict-transport-security": "max-age=3600"}, {"hsts-short"}),
    ({"server": "nginx/1.18.0"}, {"version-disclosed"}),
])
def test_header_details(change, expected):
    assert issues(web.check_headers(hop(GOOD | change))) == expected


def test_hsts_is_not_expected_over_http():
    assert "hsts-missing" not in issues(web.check_headers(hop(url="http://127.0.0.1:8471/")))


def test_cookie_values_never_reach_the_report():
    out = web.check_cookies(hop({"set-cookie": "session=TOPSECRET; HttpOnly"}))
    assert issues(out) == {"cookie-no-secure", "cookie-no-samesite"}
    assert "TOPSECRET" not in "".join(f.model_dump_json() for f in out)


def test_dns_missing_is_different_from_no_answer():
    assert issues(dns_check.run(SITE, lambda name, kind: [])) == {
        "spf-missing", "dmarc-missing", "caa-missing", "dnssec-missing"}
    good = {"TXT": ["v=spf1 -all", "v=DMARC1; p=reject"], "CAA": ["x"], "DS": ["x"]}
    assert dns_check.run(SITE, lambda name, kind: good[kind]) == []

    def timeout(name, kind):
        raise dns.exception.Timeout
    with pytest.raises(dns.exception.Timeout):
        dns_check.run(SITE, timeout)


# --- scanners --------------------------------------------------------------

def test_zap_plan_has_no_active_scan_and_stays_in_scope():
    import re
    plan = zap.build_plan(SITE)
    assert {j["type"] for j in plan["jobs"]} == {"passiveScan-config", "spider", "passiveScan-wait", "report"}
    ctx = plan["env"]["contexts"][0]

    def included(url):
        return any(re.fullmatch(r, url) for r in ctx["includePaths"]) and \
            not any(re.fullmatch(r, url) for r in ctx["excludePaths"])
    assert included("https://example.test/a") and included("https://www.example.test")
    assert not included("https://evil.test/") and not included("https://example.test.evil.test/")
    assert not included("https://example.test/cdn-cgi/trace")


def test_zap_results_map_to_our_names_and_hide_cookie_values():
    alert = {"pluginid": "10010", "alertRef": "10010", "alert": "Cookie No HttpOnly Flag", "riskcode": "1",
             "instances": [{"uri": "http://host.docker.internal:8471/", "param": "session",
                            "evidence": "Set-Cookie: session=TOPSECRET"},
                           {"uri": "http://evil.test/", "param": "session"}]}
    out = zap.parse({"site": [{"alerts": [alert]}]}, LAB)
    assert [(f.issue, f.param, f.host) for f in out] == [("cookie-no-httponly", "session", "127.0.0.1")]
    assert "TOPSECRET" not in out[0].model_dump_json()


def test_nuclei_results_map_to_our_names():
    def line(matcher):
        return ('{"template-id":"http-missing-security-headers","matcher-name":"%s","info":{"name":"n","severity":"info"},'
                '"matched-at":"http://host.docker.internal:8471/"}' % matcher)
    text = "\n".join(["noise", line("content-security-policy"), line("strict-transport-security"), line("x-frame-options")])
    assert issues(nuclei.parse(text, LAB)) == {"csp-missing"}


def test_only_loopback_addresses_are_rewritten_for_containers():
    assert docker.to_container("http://127.0.0.1:8471/a") == "http://host.docker.internal:8471/a"
    assert docker.to_container("https://example.test/a") == "https://example.test/a"


# --- merging and history ---------------------------------------------------

def test_same_problem_from_two_tools_becomes_one_finding():
    (one,) = merge([finding(tool="headers"), finding(tool="zap"), finding(tool="zap")])
    assert one.tools == ["headers", "zap"] and len(one.evidence) == 2


def done(*findings, ok=("headers",), failed=()):
    return Scan("t", runs=[ToolRun(t, "ok") for t in ok] + [ToolRun(t, "failed") for t in failed],
                findings=list(findings))


def test_gone_is_only_fixed_if_the_tool_ran_again():
    old = done(finding(tool="zap"), ok=["zap"])
    assert compare(old, done(ok=["zap"])).fixed
    broken = compare(old, done(failed=["zap"]))
    assert broken.unknown and not broken.fixed


def test_a_skipped_tool_does_not_make_old_findings_new():
    f = finding(tool="zap")
    past = [done(f, ok=["zap"]), done(ok=["headers"])]
    assert not compare(open_findings(past), done(f, ok=["zap"])).new


def test_scan_survives_saving():
    store = Store(":memory:")
    store.save(done(finding()))
    (back,) = store.history("t")
    assert back.findings == [finding()] and back.ok_tools == {"headers"}
    store.close()


def test_failed_first_check_is_not_a_clean_scan(monkeypatch):
    def down(target, client):
        raise RuntimeError("down")
    monkeypatch.setattr(scan_module.web, "run", down)
    result = scan_module.run_scan(LAB, say=lambda _: None)
    assert {r.tool: r.status for r in result.runs} == {
        "headers": "failed", "tls": "skipped", "dns": "skipped", "zap": "skipped", "nuclei": "skipped"}


def test_report_escapes_hostile_evidence():
    s = done(finding(detail="<script>alert(1)</script>"))
    s.id = 1
    page = report.render(SITE, s, None)
    assert "<script>" not in page and "&lt;script&gt;" in page


def test_zap_evidence_that_is_an_html_tag_is_kept():
    alert = {"pluginid": "90003", "alertRef": "90003", "alert": "SRI Missing", "riskcode": "2", "desc": "<p>d</p>",
             "instances": [{"uri": "http://host.docker.internal:8471/", "evidence": '<script src="https://x.test/a.js">'}]}
    (f,) = zap.parse({"site": [{"alerts": [alert]}]}, LAB)
    assert f.evidence[0].detail == '<script src="https://x.test/a.js">' and f.why == "d"
