import json
import sqlite3

import pytest
from fixture_runs import make_run

from solomon.checks.model import CollectorOutput, Status
from solomon.store.db import MIGRATIONS, HistoryStore


@pytest.fixture
def store(tmp_path):
    s = HistoryStore(tmp_path / "sub" / "solomon.db")
    yield s
    s.close()


def test_migrations_create_schema_once(tmp_path):
    path = tmp_path / "h.db"
    HistoryStore(path).close()
    again = HistoryStore(path)
    assert again.schema_version == len(MIGRATIONS)
    again.close()


def test_newer_database_is_refused(tmp_path):
    path = tmp_path / "h.db"
    HistoryStore(path).close()
    with sqlite3.connect(path) as db:
        db.execute(f"PRAGMA user_version = {len(MIGRATIONS) + 1}")
    with pytest.raises(RuntimeError, match="mais nova"):
        HistoryStore(path)


def test_save_and_load_roundtrip(store):
    run = make_run("FAIL")
    run_id = store.save_run(run)
    stored = store.get_run()
    assert stored is not None and stored.id == run_id == store.latest_run_id()
    assert stored.score == run.score.value
    assert (stored.verified, stored.applicable) == (run.score.verified, run.score.applicable)
    assert len(stored.results) == 22
    blk = next(r for r in stored.results if r.check_id == "WIN-BLK-001")
    assert blk.status is Status.FAIL
    assert blk.evidence is not None and blk.evidence_intact is True
    assert len(blk.evidence["sha256"]) == 64


def test_tampered_evidence_is_detected(store, tmp_path):
    store.save_run(make_run("FAIL"))
    store.close()
    with sqlite3.connect(tmp_path / "sub" / "solomon.db") as db:
        raw = db.execute("SELECT evidence FROM results WHERE check_id = 'WIN-BLK-001'").fetchone()
        evidence = json.loads(raw[0])
        evidence["raw_data"]["ProtectionCode"] = 1
        db.execute(
            "UPDATE results SET evidence = ? WHERE check_id = 'WIN-BLK-001'",
            (json.dumps(evidence),),
        )
    reopened = HistoryStore(tmp_path / "sub" / "solomon.db")
    blk = next(r for r in reopened.get_run().results if r.check_id == "WIN-BLK-001")
    assert blk.evidence_intact is False
    reopened.close()


def test_results_without_evidence(store):
    run = make_run("OK", {"WIN-FW-001": CollectorOutput(False, error="boom")})
    store.save_run(run)
    fw = next(r for r in store.get_run().results if r.check_id == "WIN-FW-001")
    assert fw.status is Status.ERROR and fw.evidence is None and fw.evidence_intact is None


def test_retention_keeps_only_the_newest_runs(tmp_path):
    s = HistoryStore(tmp_path / "h.db", keep_runs=3)
    ids = [s.save_run(make_run("OK")) for _ in range(5)]
    assert [h[0] for h in s.score_history()] == ids[-3:]
    assert s.get_run(ids[0]) is None
    s.close()


def test_histories_and_events(store):
    store.save_run(make_run("OK"))
    store.save_run(make_run("FAIL"))
    history = store.check_history("WIN-BLK-001")
    assert [status for _, _, status in history] == [Status.OK, Status.FAIL]
    assert len(store.score_history()) == 2
    events = store.events()
    assert events[0].kind in ("run", "change")
    changes = [e for e in events if e.kind == "change" and e.check_id == "WIN-BLK-001"]
    assert changes and changes[0].before is Status.OK and changes[0].after is Status.FAIL
    assert sum(1 for e in events if e.kind == "run") == 2


def test_empty_store(store):
    assert store.get_run() is None
    assert store.latest_run_id() is None
    assert store.events() == []
    assert store.score_history() == []
