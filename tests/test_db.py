"""Workspaces, the job queue, schedules and loot storage against a real database."""

from __future__ import annotations

import json
import runpy
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import kitelon_db
import kitelon_storage as storage
import pytest


def _workspace(db, alias="demo"):
    return kitelon_db.create_workspace(db.loot_root, alias)[0]


def _scan(conn, ws, target="t", **kwargs):
    return kitelon_db.enqueue_job(conn, "scan", ws, target=target, mode="normal", **kwargs)


# --- connection and configuration ---


def test_migrate_is_repeatable(db):
    kitelon_db.migrate()
    with db.connect() as conn:
        assert kitelon_db.pending_migrations(conn) == []


def test_connection_errors_say_what_to_do(db, monkeypatch, capsys):
    kitelon_db.test_connection()
    assert "Connected as" in capsys.readouterr().out
    monkeypatch.setenv("DB_NAME", "kitelon_test_missing")
    with pytest.raises(kitelon_db.DatabaseError, match="CREATE DATABASE"), db.connect():
        pass
    monkeypatch.setenv("DB_PASSWORD", "wrong-password")
    with pytest.raises(kitelon_db.DatabaseError, match="Wrong password"), db.connect():
        pass
    monkeypatch.setenv("DB_PASSWORD", "")
    with pytest.raises(kitelon_db.DatabaseError, match="password not set"), db.connect():
        pass
    with pytest.raises(kitelon_db.DatabaseError, match="DB_PASSWORD not set"):
        kitelon_db.test_connection()


def test_config_files_are_read_in_order(db, monkeypatch):
    for key in ("DB_HOST", "DB_USER"):
        monkeypatch.delenv(key)
    kitelon_db.INSTALL_CONFIG.write_text("# comment\nDB_HOST=one\nDB_USER=first\nnot a setting\n", encoding="utf-8")
    kitelon_db.SECRETS_FILE.write_text("export DB_USER='second'\n", encoding="utf-8")
    cfg = kitelon_db.db_config()
    assert (cfg["host"], cfg["user"]) == ("one", "second")


def test_failed_transaction_is_rolled_back(db):
    with pytest.raises(RuntimeError), db.connect() as conn:
        kitelon_db.ensure_workspace(conn, "gone", loot_root=db.loot_root)
        raise RuntimeError("stop")
    with db.connect() as conn:
        assert kitelon_db.get_workspace_by_alias(conn, "gone") is None


def test_cron():
    assert kitelon_db.normalize_cron(" daily ") == "0 0 * * *"
    base = datetime(2026, 1, 1, 12, 0)
    assert kitelon_db.cron_next_run("0 2 * * *", base) == datetime(2026, 1, 2, 2, 0, tzinfo=timezone.utc)
    for bad in ("nope", "99 * * * *"):
        with pytest.raises(ValueError, match="invalid cron"):
            kitelon_db.validate_cron(bad)


# --- job queue ---


def test_claim_order_and_ownership(db):
    ws = _workspace(db)
    with db.connect() as conn:
        low = _scan(conn, ws, priority=200)
        high = _scan(conn, ws, priority=1)
        _scan(conn, ws, scheduled_at=datetime.now(timezone.utc) + timedelta(hours=1), priority=0)
        report = kitelon_db.enqueue_job(conn, "report", ws)
        for bad in ({"job_type": "scan"}, {"job_type": "scan", "workspace_id": ws}, {"job_type": "report"}):
            with pytest.raises(ValueError, match="required"):
                kitelon_db.enqueue_job(conn, **bad)
    with db.connect() as conn:
        job = kitelon_db.claim_next_job(conn, "scan")
        assert (job["id"], job["attempts"], job["workspace_alias"]) == (high, 1, "demo")
    with db.connect() as conn:
        # One scan per workspace at a time; reports still run.
        assert kitelon_db.claim_next_job(conn, "scan") is None
        assert kitelon_db.get_running_scan_workspace_ids(conn) == {ws}
        assert kitelon_db.claim_next_job(conn, exclude_workspace_ids={ws}) is None
        assert kitelon_db.claim_next_job(conn, "post")["id"] == report
        assert kitelon_db.claim_next_job(conn, skip_scan_types=True) is None

        claim, stale = job["started_at"], job["started_at"] - timedelta(minutes=1)
        assert kitelon_db.touch_job_heartbeat(conn, high, claim)
        assert kitelon_db.touch_job_heartbeat(conn, high)
        assert not kitelon_db.set_job_pid(conn, high, 1, claim=stale)
        assert kitelon_db.set_job_pid(conn, high, 1, claim=claim)
        assert not kitelon_db.complete_job(conn, high, claim=stale)
        assert [j["id"] for j in kitelon_db.list_running_jobs(conn)] == [high, report]
        assert kitelon_db.complete_job(conn, high, 1, "boom", claim=claim)
        assert kitelon_db.job_status(conn, high) == "failed"
        retry = kitelon_db.get_job(conn, kitelon_db.retry_job(conn, high))
        assert retry["created_by"] == f"retry:from-{high}"
        assert kitelon_db.job_status(conn, low) == "pending"


def test_paused_queue_holds_jobs(db):
    ws = _workspace(db)
    with db.connect() as conn:
        first = _scan(conn, ws)
        assert kitelon_db.set_queue_paused(conn, True) == 1
        second = _scan(conn, ws)
        assert {kitelon_db.job_status(conn, j) for j in (first, second)} == {"held"}
        assert kitelon_db.claim_next_job(conn) is None
        assert kitelon_db.set_queue_paused(conn, False) == 2
        assert kitelon_db.set_queue_paused(conn, True, hold_pending=False) == 0
        assert kitelon_db.job_status(conn, first) == "pending"


def test_recover_requeues_then_gives_up(db):
    ws = _workspace(db)
    with db.connect() as conn:
        job = _scan(conn, ws)
    for attempt in (1, 2, 3):
        with db.connect() as conn:
            conn.execute("UPDATE jobs SET scheduled_at = NOW()")
            assert kitelon_db.claim_next_job(conn)["attempts"] == attempt
            assert kitelon_db.recover_stuck_jobs(conn) == 0  # still heartbeating
            conn.execute("UPDATE jobs SET heartbeat_at = NOW() - interval '1 hour'")
            assert kitelon_db.recover_stuck_jobs(conn) == 1
            row = kitelon_db.get_job(conn, job)
            assert row["status"] == ("failed" if attempt == 3 else "pending")
            assert row["args_json"].get("resume_interrupted") is True
    assert "gave up after 3" in row["error_message"]


def test_update_and_delete_job_checks(db):
    ws = _workspace(db)
    with db.connect() as conn:
        job = _scan(conn, ws)
        row = kitelon_db.update_job(conn, job, scheduled_at="2030-01-01T00:00:00Z", mode="web", args={"a": 1})
        assert (row["scheduled_at"].year, row["mode"], row["args_json"]) == (2030, "web", {"a": 1})
        for fields, message in (
            ({"job_type": "nope"}, "invalid job_type"),
            ({"workspace": "missing"}, "workspace not found"),
            ({"workspace": None}, "cannot be cleared"),
            ({}, "no fields"),
        ):
            with pytest.raises(ValueError, match=message):
                kitelon_db.update_job(conn, job, **fields)
        kitelon_db.complete_job(conn, job)
        with pytest.raises(ValueError, match="only update pending"):
            kitelon_db.update_job(conn, job, priority=1)


def test_due_schedules_become_jobs(db):
    ws = _workspace(db)
    with db.connect() as conn:
        sched = kitelon_db.create_schedule(conn, ws, "0 2 * * *", "t", args={"extra_args": ["-re"]})
        assert kitelon_db.promote_schedules(conn) == 0
        kitelon_db.update_schedule(conn, sched, next_run_at="2020-01-01T00:00:00Z", target="t2", mode="web", workspace="demo", args={"extra_args": []})
        assert kitelon_db.promote_schedules(conn) == 1
        job = kitelon_db.list_jobs(conn)[0]
        assert (job["target"], job["mode"]) == ("t2", "web")
        assert kitelon_db.get_schedule(conn, sched)["next_run_at"] > datetime.now(timezone.utc)
        with pytest.raises(ValueError, match="workspace not found"):
            kitelon_db.update_schedule(conn, sched, workspace="missing")
        kitelon_db.touch_heartbeat(conn, job["id"], "busy")
        assert kitelon_db.get_heartbeat(conn)["message"] == "busy"


# --- workspaces on disk ---


def test_loot_layout_is_repaired(db):
    old = db.loot_root / "workspaces"
    (old / "legacy" / "scans").mkdir(parents=True)
    (old / "legacy" / "domains").mkdir()
    (old / "workspace" / "nested" / "artifacts").mkdir(parents=True)
    (old / "notes").mkdir()
    (db.loot_root / "workspace" / "workspaces" / "inner" / "artifacts").mkdir(parents=True)
    result = kitelon_db.fix_loot_workspace_layout(db.loot_root)
    assert sorted(result["moved"]) == ["inner", "legacy", "nested"]
    assert old.is_symlink()
    assert kitelon_db.fix_loot_workspace_layout(db.loot_root)["moved"] == []
    old.unlink()
    old.symlink_to(db.install)
    kitelon_db.fix_loot_workspace_layout(db.loot_root)
    assert old.resolve() == (db.loot_root / "workspace").resolve()


def test_prune_keeps_workspaces_with_data(db):
    root = db.loot_root
    empty, busy, full = (_workspace(db, a) for a in ("empty", "busy", "full"))
    with db.connect() as conn:
        _scan(conn, busy)
        kitelon_db.upsert_host(conn, full, "h")
        conn.execute("INSERT INTO workspaces(alias, loot_path) VALUES ('reports', '/x'), ('moved', '/old/moved')")
        (root / "workspace" / "moved" / "artifacts").mkdir(parents=True)
        for alias in ("empty", "busy", "full"):
            (root / "workspace" / alias).rename(root / f"gone-{alias}")
        assert kitelon_db.prune_invalid_workspaces(conn, root) == 2  # empty, reports
        rows = {w["alias"]: w["loot_path"] for w in kitelon_db.list_workspaces(conn)}
        assert set(rows) == {"busy", "full", "moved"}
        assert rows["moved"] == str(root / "workspace" / "moved")
        assert (root / "workspace" / "busy" / "artifacts").is_dir()
        assert kitelon_db.prune_invalid_workspaces(conn, root, force=True) == 1
    assert empty


def test_delete_never_leaves_the_loot_directory(db):
    outside = db.install / "precious"
    outside.mkdir()
    _workspace(db)
    with db.connect() as conn:
        conn.execute("UPDATE workspaces SET loot_path = %s", (str(outside),))
        kitelon_db.delete_workspace(conn, "demo", delete_loot=True)
    assert outside.is_dir()
    with pytest.raises(ValueError, match="invalid workspace path"):
        kitelon_db.assert_confined_loot_path(outside, "demo")


def _legacy_sqlite(loot_root: Path) -> None:
    directory = loot_root / "workspace" / "oldws"
    directory.mkdir(parents=True)
    conn = sqlite3.connect(directory / "kitelon.db")
    conn.executescript(
        """
        CREATE TABLE hosts(hostname, ip, mac, os_guess, is_live, risk_score, open_ports, web_title);
        CREATE TABLE domains(fqdn, is_target);
        CREATE TABLE vulnerabilities(hostname, severity, name, url, evidence, source_file);
        CREATE TABLE notifications(message);
        CREATE TABLE workspace_stats(key, value);
        INSERT INTO hosts VALUES('h', '10.0.0.1', NULL, 'Linux', 1, 5, '80/tcp', 'Hi');
        INSERT INTO domains VALUES('h', 1);
        INSERT INTO vulnerabilities VALUES('h', 'HIGH', 'v', 'http://h', 'e', 'f');
        INSERT INTO notifications VALUES('n');
        INSERT INTO workspace_stats VALUES('hosts_total', 1);
        """
    )
    conn.commit()
    conn.close()


def _run_cli(monkeypatch, *argv):
    """Run kitelon_db.py as a script, with the test's settings in its fresh namespace."""
    monkeypatch.setattr(sys, "argv", ["kitelon_db.py", *map(str, argv)])
    runpy.run_path(kitelon_db.__file__, run_name="__main__")


def test_command_line(db, monkeypatch, capsys):
    root = db.loot_root
    # The script reads the settings files in /root, which only root may look at.
    real = Path.is_file
    monkeypatch.setattr(Path, "is_file", lambda self: not str(self).startswith("/root/") and real(self))
    (db.install / "sql").symlink_to(kitelon_db.MIGRATIONS_DIR.parent)
    _legacy_sqlite(root)
    for args in (
        ["migrate"],
        ["test"],
        ["migrate-loot", "--loot-root", root],
        ["fix-loot-layout", "--loot-root", root],
        ["migrate-artifacts", "--loot-root", root],
        ["schedule", "--workspace", "oldws", "--cron", "daily", "--target", "t", "--loot-root", root],
        ["prune-workspaces", "--loot-root", root],
    ):
        _run_cli(monkeypatch, *args)
    out = capsys.readouterr().out
    for expected in ("Connected as", "migrated 1 workspace(s)", "archived", "removed 0 invalid"):
        assert expected in out
    with db.connect() as conn:
        ws = kitelon_db.get_workspace_by_alias(conn, "oldws")
        assert kitelon_db.list_vulns(conn, ws["id"])[0]["name"] == "v"
        assert len(kitelon_db.list_schedules(conn)) == 1


# --- artifacts ---


def test_artifact_storage(db, monkeypatch):
    ws = _workspace(db)
    loot = db.loot_root / "workspace" / "demo"
    with db.connect() as conn:
        storage.store_artifact(conn, ws, loot, "reports/a.txt", "one")
        storage.store_artifact(conn, ws, loot, "reports/a.txt", b"two", mirror=False)
        assert storage.get_artifact_bytes(conn, ws, "reports/a.txt") == b"two"
        assert (loot / "reports" / "a.txt").read_text() == "one"
        assert len(storage.list_artifacts(conn, ws)) == 1
        assert storage.delete_artifact(conn, ws, "reports/a.txt")
        assert storage.get_artifact_bytes(conn, ws, "reports/a.txt") is None
        with pytest.raises(ValueError, match="invalid artifact path"):
            storage.put_artifact(conn, ws, "../../etc/passwd", b"x")

        big = loot / "reports" / "big.bin"
        big.write_bytes(b"12345")
        assert storage.store_file_from_disk(conn, ws, loot, loot / "nope") is None
        assert storage.store_file_from_disk(conn, ws, loot, Path(__file__)) is None
        monkeypatch.setattr(storage, "MAX_ARTIFACT_BYTES", 4)
        assert storage.store_file_from_disk(conn, ws, loot, big) is None
        with pytest.raises(ValueError, match="too large"):
            storage.put_artifact(conn, ws, "x", b"12345")
        monkeypatch.setattr(storage, "MAX_ARTIFACT_BYTES", 100)
        monkeypatch.setenv("LOOT_FS_MIRROR", "0")
        monkeypatch.setenv("LOOT_FS_PRUNE", "1")
        storage.store_file_from_disk(conn, ws, loot, big)
        assert not big.exists()
        assert storage.get_artifact_bytes(conn, ws, "reports/big.bin") == b"12345"


@pytest.mark.parametrize(
    ("name", "expected"),
    [("a.html", "application/octet-stream"), ("a.svg", "application/octet-stream"), ("a.nessus", "application/xml"), ("a.png", "image/png"), ("a.zzz", "application/octet-stream")],
)
def test_content_types(name, expected):
    assert storage.guess_content_type(name) == expected


def test_artifacts_need_the_database(monkeypatch):
    monkeypatch.setenv("DB_ENABLED", "0")
    assert not storage.artifacts_enabled()


def test_json_default():
    import kitelon_workspace_pack as pack

    assert json.dumps({"a": datetime(2026, 1, 1)}, default=pack._json_default) == '{"a": "2026-01-01T00:00:00"}'
    with pytest.raises(TypeError):
        pack._json_default(object())
