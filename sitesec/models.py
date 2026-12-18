"""One shared format for every tool's results. Lesson 3."""
from __future__ import annotations

import hashlib
from typing import Literal

from pydantic import BaseModel

from .knowledge import ISSUES

Severity = Literal["high", "medium", "low", "info"]
SEVERITY_ORDER: dict[str, int] = {"high": 0, "medium": 1, "low": 2, "info": 3}


class Evidence(BaseModel):
    """What a tool actually saw, and where."""
    tool: str
    rule: str  # the tool's own name for this check
    url: str
    detail: str


class Finding(BaseModel):
    issue: str        # our name for the problem, e.g. "csp-missing"
    host: str
    param: str = ""   # what it applies to, e.g. a cookie name
    title: str
    severity: Severity
    why: str
    fix: str
    evidence: list[Evidence]

    @property
    def id(self) -> str:
        """Same problem on the same host -> same id in every scan."""
        key = "|".join((self.issue, self.host, self.param))
        return hashlib.sha256(key.encode()).hexdigest()[:10]

    @property
    def tools(self) -> list[str]:
        return sorted({e.tool for e in self.evidence})


def known(issue: str, host: str, evidence: Evidence, param: str = "") -> Finding:
    """Build a finding for an issue described in knowledge.py."""
    k = ISSUES[issue]
    return Finding(issue=issue, host=host, param=param, title=k.title, severity=k.severity,
                   why=k.why, fix=k.fix, evidence=[evidence])


def merge(findings: list[Finding]) -> list[Finding]:
    """Combine reports of the same problem, keeping all the evidence."""
    merged: dict[str, Finding] = {}
    for f in findings:
        if f.id not in merged:
            merged[f.id] = f.model_copy(deep=True)
            continue
        kept = merged[f.id]
        kept.evidence += [e for e in f.evidence if e not in kept.evidence]
        kept.severity = min(kept.severity, f.severity, key=SEVERITY_ORDER.__getitem__)
    return sorted(merged.values(), key=lambda f: (SEVERITY_ORDER[f.severity], f.issue, f.param))


class Verdict(BaseModel):
    """The triage decision for one finding. Lesson 6."""
    finding_id: str
    verdict: Literal["real", "false_positive", "needs_review"]
    severity: Severity
    reason: str
    evidence_ids: list[str] = []
    checks_used: list[str] = []   # follow-up checks the model asked for
    system: str = ""              # which triage system decided
    note: str = ""                # set when our code overrode the model
