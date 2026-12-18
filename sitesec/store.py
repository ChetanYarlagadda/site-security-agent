"""Scan history in SQLite, and the comparison between two scans. Lesson 4."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding, Verdict

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, target TEXT, started TEXT);
CREATE TABLE IF NOT EXISTS tool_runs(scan_id INTEGER, tool TEXT, status TEXT, detail TEXT, seconds REAL);
CREATE TABLE IF NOT EXISTS findings(scan_id INTEGER, finding_id TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS verdicts(scan_id INTEGER, finding_id TEXT, data TEXT);
"""


@dataclass
class ToolRun:
    tool: str
    status: str  # "ok", "failed" or "skipped"
    detail: str = ""
    seconds: float = 0.0


@dataclass
class Scan:
    target: str
    started: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    runs: list[ToolRun] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    id: int | None = None
    verdicts: dict[str, Verdict] = field(default_factory=dict)
    raw: list[Finding] = field(default_factory=list, repr=False)  # not saved

    @property
    def ok_tools(self) -> set[str]:
        return {r.tool for r in self.runs if r.status == "ok"}


@dataclass
class Diff:
    new: list[Finding]
    still: list[Finding]
    fixed: list[Finding]
    unknown: list[Finding]  # gone, but a tool that saw it didn't run this time


def compare(old: Scan, now: Scan) -> Diff:
    before, after = {f.id: f for f in old.findings}, {f.id: f for f in now.findings}
    gone = [f for i, f in before.items() if i not in after]
    return Diff(
        new=[f for i, f in after.items() if i not in before],
        still=[f for i, f in after.items() if i in before],
        fixed=[f for f in gone if set(f.tools) <= now.ok_tools],
        unknown=[f for f in gone if not set(f.tools) <= now.ok_tools],
    )


def open_findings(history: list[Scan]) -> Scan:
    """Replay past scans to find what was still open after the last one.

    Comparing with only the latest scan would lose findings whose tool was
    skipped that time, then report them as "new" later.
    """
    state = Scan(history[0].target)
    for scan in history:
        diff = compare(state, scan)
        state = Scan(scan.target, scan.started, findings=scan.findings + diff.unknown)
    return state


class Store:
    def __init__(self, path: Path | str):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def save(self, scan: Scan) -> int:
        with self.db:  # all or nothing
            scan.id = self.db.execute(
                "INSERT INTO scans(target, started) VALUES(?, ?)", (scan.target, scan.started)).lastrowid
            self.db.executemany("INSERT INTO tool_runs VALUES(?,?,?,?,?)", [
                (scan.id, r.tool, r.status, r.detail, r.seconds) for r in scan.runs])
            self.db.executemany("INSERT INTO findings VALUES(?,?,?)", [
                (scan.id, f.id, f.model_dump_json()) for f in scan.findings])
        self.save_verdicts(scan)
        return scan.id or 0

    def save_verdicts(self, scan: Scan) -> None:
        with self.db:
            self.db.execute("DELETE FROM verdicts WHERE scan_id=?", (scan.id,))
            self.db.executemany("INSERT INTO verdicts VALUES(?,?,?)", [
                (scan.id, v.finding_id, v.model_dump_json()) for v in scan.verdicts.values()])

    def load(self, scan_id: int) -> Scan:
        target, started = self.db.execute("SELECT target, started FROM scans WHERE id=?", (scan_id,)).fetchone()
        runs = [ToolRun(*r) for r in self.db.execute(
            "SELECT tool, status, detail, seconds FROM tool_runs WHERE scan_id=?", (scan_id,))]
        found = [Finding.model_validate_json(d) for (d,) in self.db.execute(
            "SELECT data FROM findings WHERE scan_id=?", (scan_id,))]
        verdicts = [Verdict.model_validate_json(d) for (d,) in self.db.execute(
            "SELECT data FROM verdicts WHERE scan_id=?", (scan_id,))]
        return Scan(target, started, runs, found, scan_id, {v.finding_id: v for v in verdicts})

    def target_of(self, scan_id: int) -> str | None:
        row = self.db.execute("SELECT target FROM scans WHERE id=?", (scan_id,)).fetchone()
        return row[0] if row else None

    def history(self, target: str) -> list[Scan]:
        rows = self.db.execute("SELECT id FROM scans WHERE target=? ORDER BY id", (target,)).fetchall()
        return [self.load(i) for (i,) in rows]
