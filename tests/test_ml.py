"""Promises made by the scoring code and the fine-tuned model wrapper. No GPU needed."""
from sitesec import evaluate
from sitesec.ftmodel import parse
from sitesec.lab import APPS, target

REAL, NOISE = {"verdict": "real", "severity": "high"}, {"verdict": "false_positive", "severity": "info"}


def rows(*pairs):
    return list(pairs)


def test_always_saying_real_scores_half():
    data = rows((REAL, REAL), (REAL, REAL), (NOISE, REAL), (NOISE, REAL))
    assert evaluate.recall_real(data) == 1 and evaluate.noise_removed(data) == 0 and evaluate.balanced(data) == 0.5


def test_needs_review_never_counts_as_dismissed():
    unsure = {"verdict": "needs_review", "severity": "info"}
    data = rows((REAL, unsure), (NOISE, unsure))
    assert evaluate.recall_real(data) == 1 and evaluate.noise_removed(data) == 0


def test_unreadable_answer_is_not_a_dismissal():
    assert evaluate.recall_real(rows((REAL, {"verdict": "invalid"}))) == 1


def test_severity_is_scored_on_real_findings_only():
    data = rows((REAL, {"verdict": "real", "severity": "high"}), (NOISE, {"verdict": "real", "severity": "high"}))
    assert evaluate.severity_f1(data) == 1


def test_interval_contains_the_score_and_paired_difference_of_same_system_is_zero():
    data = rows(*[(REAL, REAL)] * 10, *[(NOISE, NOISE)] * 6, *[(NOISE, REAL)] * 4)
    low, high = evaluate.interval(data, evaluate.balanced, n=300)
    assert low <= evaluate.balanced(data) <= high
    assert evaluate.paired_difference(data, data, evaluate.balanced, n=100) == (0, 0, 0)


def test_model_reply_parsing():
    assert parse('{"verdict": "real", "severity": "low", "reason": "x"}')["verdict"] == "real"
    assert parse('Sure! {"verdict": "false_positive", "severity": "info"} done')["reason"] == ""
    assert parse('{"verdict": "maybe", "severity": "low"}') is None
    assert parse("no json here") is None and parse('{"verdict": "real"') is None


def test_lab_apps_are_local_and_split_by_app():
    assert {a.split for a in APPS.values()} == {"train", "test"}
    for name in APPS:
        t = target(name)
        assert t.host == "127.0.0.1" and t.mode == "active"


# --- the labelling rules ------------------------------------------------------

from sitesec import rulebook


def row(issue, facts="status 200, content type text/html, forms: 0, forms that send data (POST): 0, password fields: 0",
        detail="x", param="", severity="low", url="http://127.0.0.1:8480/", extra=""):
    return {"issue": issue, "param": param, "scanner_severity": severity, "title": issue,
            "facts": [f"- page_facts: {facts}"] + ([extra] if extra else []),
            "evidence": [{"url": url, "detail": detail}]}


def test_rules_depend_on_measured_facts_not_just_the_issue_name():
    html = "status 200, content type text/html, forms: 1, forms that send data (POST): 1, password fields: 0"
    json_api = "status 200, content type application/json, forms: 0, forms that send data (POST): 0, password fields: 0"
    assert rulebook.label(row("csp-missing", html))[0] == "real"
    assert rulebook.label(row("csp-missing", json_api))[0] == "false_positive"
    assert rulebook.label(row("zap-10202", html))[:2] == ("real", "medium")
    assert rulebook.label(row("zap-10202"))[0] == "false_positive"          # a form that only reads


def test_cookie_rules_follow_what_the_cookie_is_for():
    assert rulebook.label(row("cookie-no-httponly", param="PHPSESSID"))[0] == "real"
    assert rulebook.label(row("cookie-no-httponly", param="theme"))[0] == "false_positive"
    token = "- cookie_shape: cookie value length: 32, looks like: random token (typical of a login session)"
    assert rulebook.label(row("cookie-no-httponly", param="x", extra=token))[0] == "real"
    assert rulebook.label(row("cookie-no-secure", param="PHPSESSID"))[0] == "false_positive"   # no https at all
    assert rulebook.label(row("cookie-no-secure", param="PHPSESSID", url="https://a.test/"))[0] == "real"


def test_numbered_variants_and_unknown_issues():
    assert rulebook.label(row("zap-20020-3"))[:2] == ("real", "medium")
    assert rulebook.label(row("zap-99999", severity="info"))[0] == "false_positive"
    assert rulebook.label(row("zap-99999", severity="high"))[:2] == ("real", "high")
