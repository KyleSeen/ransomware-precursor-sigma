"""Every rule must fire on all of its attack fixtures and on none of the benign ones.

Rules are compiled with pySigma's SQLite backend and run against the fixtures loaded
into an in-memory table, so the test exercises the real Sigma semantics (modifiers,
case-insensitivity, conditions) rather than a hand-written matcher.
"""
import json
import pathlib
import sqlite3

import pytest
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
RULES = sorted((ROOT / "rules").rglob("*.yml"))


def load(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def matching_events(rule_path, events):
    query = sqliteBackend().convert(SigmaCollection.from_yaml(rule_path.read_text(encoding="utf-8")))[0]
    cols = sorted({k for e in events for k in e})
    db = sqlite3.connect(":memory:")
    db.execute(f"CREATE TABLE logs ({', '.join(f'[{c}] COLLATE NOCASE' for c in cols)})")
    db.executemany(
        f"INSERT INTO logs VALUES ({', '.join('?' * len(cols))})",
        [[e.get(c) for c in cols] for e in events],
    )
    sql = query.replace("<TABLE_NAME>", "logs").replace("SELECT *", "SELECT rowid", 1)
    return [events[rowid - 1] for (rowid,) in db.execute(sql)]


@pytest.mark.parametrize("rule", RULES, ids=lambda p: p.stem)
def test_fires_on_every_attack_fixture(rule):
    positives = load(FIXTURES / rule.parent.name / "positive" / f"{rule.stem}.jsonl")
    assert positives, "each rule needs at least one attack fixture"
    hits = matching_events(rule, positives)
    missed = [e.get("CommandLine") or e.get("TargetFilename") for e in positives if e not in hits]
    assert not missed, f"rule missed: {missed}"


@pytest.mark.parametrize("rule", RULES, ids=lambda p: p.stem)
def test_silent_on_benign_activity(rule):
    hits = matching_events(rule, load(FIXTURES / rule.parent.name / "benign.jsonl"))
    assert not hits, f"false positives: {[h.get('CommandLine') or h.get('TargetFilename') for h in hits]}"


@pytest.mark.parametrize("fixture", sorted(FIXTURES.rglob("*.jsonl")), ids=lambda p: p.relative_to(FIXTURES).as_posix())
def test_every_fixture_says_why(fixture):
    empty = [e.get("CommandLine") or e.get("TargetFilename") for e in load(fixture) if not e.get("_why")]
    assert not empty, f"fixtures without a _why note: {empty}"
