"""kitelon-cli (the console) and the workspace/job commands behind `kitelon`."""

from __future__ import annotations

import io
import json
import sys

import kitelon_crud
import kitelon_db
import pytest

pytest.importorskip("cmd2")

import kitelon_cli
from kitelon_engine.cli import completers, help_text, services, shell


@pytest.fixture
def console(db, monkeypatch, no_pdf, tmp_path):
    """Run console lines; returns their output. ``console.shell`` is the shell itself."""
    monkeypatch.setenv("KITELON_CLI_HISTORY", str(tmp_path / "history"))
    monkeypatch.setattr(services, "LOOT_ROOT", db.loot_root)
    monkeypatch.setattr(shell, "LOOT_ROOT", db.loot_root)
    monkeypatch.setattr(services.time, "sleep", lambda _s: None)
    app = shell.KitelonShell(show_intro=False)

    def run(line, *, ok=True):
        app.stdout = io.StringIO()
        app.onecmd_plus_hooks(line)
        out = app.stdout.getvalue()
        assert (app.last_result is not False) is ok, f"{line}: {out}"
        return out

    run.shell = app
    return run


@pytest.fixture
def crud(db, monkeypatch, capsys):
    monkeypatch.setattr(kitelon_crud, "LOOT_ROOT", db.loot_root)

    def run(*argv):
        monkeypatch.setattr(sys, "argv", ["kitelon_crud.py", *map(str, argv)])
        kitelon_crud.main()
        return capsys.readouterr().out

    return run


# --- console ---


def test_console_workspaces(console, db):
    console("workspace create demo && use demo")
    assert console.shell.prompt == "kitelon[demo]> "
    assert "workspace: demo" in console("context")
    assert json.loads(console("workspace list --json"))[0]["alias"] == "demo"
    assert console("workspace list").startswith("demo")
    assert "hosts_total" in console("workspace show demo") or "alias: demo" in console("workspace show demo")
    console("workspace update demo --rename prod")
    assert console.shell.prompt == "kitelon[prod]> "
    console("workspace update nope --rename x", ok=False)
    console("workspace rename-host nope a b", ok=False)
    console("workspace rename-host prod a b", ok=False)
    console("workspace show nope", ok=False)
    console("use", ok=False)
    console("use nope", ok=False)
    assert "loot removed" in console("workspace delete prod --delete-loot")
    assert console.shell.prompt == "kitelon> "
    console("scan -t a.example.com", ok=False)


def test_console_shows_scan_data(console, imported):
    for kind, expected in (
        ("services", "port=443"),
        ("tech", "name=nginx"),
        ("urls", "/admin"),
        ("scan-runs", "scan_id=abc123"),
    ):
        assert expected in console(f"workspace show demo {kind}")
        assert json.loads(console(f"workspace show demo {kind} --json"))
    assert "No tech data" in console("workspace show demo tech other.example.com")
    console("workspace rename-host demo www.example.com shop.example.com")

    assert json.loads(console("workspace show demo --json"))["alias"] == "demo"
    listing = console("workspace show demo ssl")
    assert "www.example.com" in listing
    assert json.loads(console("workspace show demo ssl --json"))[0]["grade"] == "B"
    detail = console("workspace show demo ssl www.example.com")
    assert "Grade:  B" in detail
    assert "RC4" in detail
    assert json.loads(console("workspace show demo ssl www.example.com --json"))["score"] == "84"
    console("workspace show demo ssl nope", ok=False)
    console("workspace show demo nonsense", ok=False)
    console("use demo")
    assert "www.example.com" in console("workspace show ssl www.example.com")
    assert "port=443" in console("workspace show services shop.example.com")
    assert "port=443" in console("workspace show services")
    assert "Wrote report bundle" in console("workspace reports demo")
    console("workspace reports missing", ok=False)


def test_console_without_ssl_scans(console):
    console("workspace create demo")
    assert "No SSL/TLS scans" in console("workspace show demo ssl")


def test_console_jobs(console, db):
    console("workspace create demo ; use demo")
    console("scan -t a.example.com -m web -re -p 443")
    job = console.shell.session.last_job_id
    assert "a.example.com" in console("jobs list -w demo")
    assert "a.example.com" in console(f"jobs show {job}")
    console(f"jobs update {job} --priority 1 -t b.example.com -m normal --type scan -w demo --scheduled-at 2020-01-01T00:00:00 --args '{{}}'")
    assert "b.example.com" in console("jobs list --status pending")
    console(f"jobs retry {job}", ok=False)
    with db.connect() as conn:
        kitelon_db.complete_job(conn, job, 1, "boom")
    assert "error: boom" in console("jobs list")
    console("jobs wait --last", ok=False)
    console(f"jobs retry {job}")
    retry = console.shell.session.last_job_id
    with db.connect() as conn:
        kitelon_db.complete_job(conn, retry)
    assert "completed" in console(f"jobs wait {retry}")
    assert "Deleted" in console(f"jobs delete {retry}")
    console("jobs create --type report")
    console("jobs create -t c.example.com")
    for bad in ("jobs show 999", "jobs wait 999", "jobs wait", "jobs create", "jobs delete 999", "scan -t x -m nope"):
        console(bad, ok=False)
    console.shell.session.workspace = None
    console("jobs create -t x", ok=False)
    console("jobs create --type report", ok=False)


def test_console_waits_for_a_scan(console, db, monkeypatch):
    console("workspace create demo ; use demo")
    outcome = {"status": "completed"}
    monkeypatch.setattr(shell, "wait_for_job", lambda job_id: outcome)
    assert "completed" in console("scan -t x --wait")
    outcome.update(status="failed", error_message="boom")
    console("scan -t x --wait", ok=False)
    with pytest.raises(services.CliError, match="timed out"):
        services.wait_for_job(1, timeout=-1)


def test_console_sync_scan(console, db, monkeypatch):
    monkeypatch.setenv("KITELON_SCAN_MARKER_DIR", str(db.install / "markers"))
    console("workspace create demo ; use demo")
    seen = {}

    def fake_scan(**kwargs):
        seen.update(kwargs)
        return 0

    monkeypatch.setattr(services, "run_scan", fake_scan)
    assert "Scan completed" in console("scan -t x --sync -ts -pr web")
    assert seen["options"] == {"enable_testssl": True, "preset": "web"}
    monkeypatch.setattr(services, "run_scan", lambda **_: 3)
    console("scan -t x --sync", ok=False)
    console("scan -t x --sync -m nope", ok=False)


def test_console_schedules(console):
    console("workspace create demo ; use demo")
    console('schedule create --cron "0 2 * * *" -t x -re')
    assert "0 2 * * *" in console("schedule list -w demo")
    assert "'demo'" in console("schedule show 1")
    console("schedule delete 1")
    for bad in ("schedule show 1", "schedule delete 1", "schedule create --cron nope -t x", "schedule create --cron daily -t x -m nope"):
        console(bad, ok=False)


def test_console_database_commands(console, imported):
    assert "migrations applied" in console("db migrate")
    console("db test")
    assert "removed 0" in console("db prune-workspaces")
    assert "symlink" in console("db fix-loot-layout")
    console("db import", ok=False)
    for action in ("all", "import", "report"):
        assert "demo" in console(f"db import demo --action {action}")
    console("db import missing", ok=False)
    with pytest.raises(services.CliError):
        services.run_db_command("nope")


def test_console_upgrade_pause(console):
    console("upgrade pause")
    assert "paused" in console("upgrade status").lower()
    console("workspace create demo ; scan -t x -w demo")
    assert "held" in console("jobs list")
    console("upgrade resume")
    assert "pending" in console("jobs list")
    with pytest.raises(services.CliError):
        services.run_upgrade_command("nope")


def test_console_guide(console, monkeypatch):
    assert "website" in console("guide")
    assert "Nothing" not in console("guide website -t example.com -w demo")
    console("guide next", ok=False)
    console("guide website -t 10.0.0.0/24", ok=False)
    assert "nmap" in console("explain")
    assert console("explain nmap")

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "n")
    assert "Nothing queued" in console("guide website -t example.com -w demo -l quick")
    monkeypatch.setattr("builtins.input", lambda _prompt="": "y")
    assert "Enqueued job" in console("guide website -t example.com -w demo -l quick")

    def closed(_prompt=""):
        raise EOFError

    monkeypatch.setattr("builtins.input", closed)
    assert "Nothing queued" in console("guide website -t example.com -w demo -l quick")


def test_console_chaining(console):
    console("use nope && workspace create skipped", ok=False)
    console("use nope ; workspace create made")
    assert console("workspace list").split()[0] == "made"
    assert shell.tokenize_chain("a 'x;y' && b;c") == ["a 'x;y'", "&&", "b", ";", "c"]


@pytest.mark.parametrize("command", sorted(help_text.CONTEXT_HELP_COMMANDS))
def test_context_help(console, command):
    assert console(f"{command} help").strip()
    for sub in ("list", "show", "create", "update", "delete", "retry", "wait", "rename-host", "reports", "import", "migrate", "nonsense"):
        assert console(f"{command} {sub} help").strip(), sub
    if command == "workspace":
        for topic in ("ssl", "services", "tech", "urls", "scan-runs"):
            assert console(f"workspace show {topic} help").strip()
            assert console(f"workspace show demo {topic} help").strip()


def test_console_completion(console, imported):
    app = console.shell
    console("workspace create other ; scan -t x -w demo")
    console('schedule create --cron "0 2 * * *" -t x -w demo')

    def complete(line):
        command = line.split()[0]
        text = "" if line.endswith(" ") else line.split()[-1]
        found = getattr(app, f"complete_{command}")(text, line, len(line) - len(text), len(line))
        return {str(getattr(item, "value", item)).strip() for item in found}

    assert complete("use d") == {"demo"}
    assert "show" in complete("workspace s")
    assert complete("workspace show d") == {"demo"}
    assert "ssl" in complete("workspace show demo s")
    assert complete("workspace delete o") == {"other"}
    assert complete("workspace show demo ssl w") == {"www.example.com"}
    assert complete("workspace show nope ssl w") == set()
    assert complete("workspace list x") == set()
    console("use demo")
    assert complete("workspace show ssl w") == {"www.example.com"}
    assert "wait" in complete("jobs w")
    assert complete("jobs show 1") == {"1"}
    assert complete("jobs list pend") == {"pending"}
    assert complete("jobs create x") == set()
    assert "create" in complete("schedule c")
    assert complete("schedule show 1") == {"1"}
    assert complete("schedule create --cron ")
    assert complete("schedule list x") == set()
    assert "migrate" in complete("db m")
    assert complete("db import d") == {"demo"}
    assert complete("db test x") == set()
    for provider in (completers.workspace_choices_provider, completers.target_choices_provider, completers.job_status_choices_provider):
        assert provider(app)


def test_cli_entry_point(console, monkeypatch, capsys):
    monkeypatch.setattr(kitelon_cli.os, "geteuid", lambda: 0)
    for line, code in (("workspace list", 0), ("use nope", 1)):
        monkeypatch.setattr(sys, "argv", ["kitelon-cli", "--no-intro", "-c", line])
        assert kitelon_cli.main() == code
    monkeypatch.setattr(shell.KitelonShell, "cmdloop", lambda self: None)
    monkeypatch.setattr(sys, "argv", ["kitelon-cli"])
    assert kitelon_cli.main() == 0
    monkeypatch.setattr(kitelon_cli.os, "geteuid", lambda: 1000)
    with pytest.raises(SystemExit):
        kitelon_cli.main()


# --- `kitelon` workspace and job commands ---


def test_crud_workspaces(crud, imported, tmp_path):
    assert "demo" in crud("workspaces", "list")
    assert json.loads(crud("workspaces", "list", "--json"))[0]["alias"] == "demo"
    assert "stats:" in crud("workspaces", "show", "demo")
    assert json.loads(crud("workspaces", "show", "demo", "--json"))["stats"]
    assert "Created" in crud("workspaces", "create", "new")
    assert json.loads(crud("workspaces", "create", "new", "--json"))["created"] is False
    assert "Renamed" in crud("workspaces", "rename-host", "demo", "www.example.com", "w2")
    assert json.loads(crud("workspaces", "rename-host", "demo", "w2", "w3", "--json"))["hostname"] == "w3"
    out = tmp_path / "x.zip"
    assert str(out) in crud("workspaces", "export", "demo", "-o", out)
    assert json.loads(crud("workspaces", "export", "demo", "-o", out, "--json"))["path"] == str(out)
    assert "Imported copy" in crud("workspaces", "import", out, "--alias", "copy")
    assert json.loads(crud("workspaces", "import", out, "--alias", "copy", "--replace", "--json"))["created"] is False
    assert "loot removed" in crud("workspaces", "delete", "copy", "--delete-loot")
    assert json.loads(crud("workspaces", "delete", "new", "--json"))["deleted"] == "new"
    for argv in (("show", "nope"), ("rename-host", "nope", "a", "b")):
        with pytest.raises(SystemExit, match="not found"):
            crud("workspaces", *argv)


def test_crud_workspace_rename(crud, db):
    crud("workspaces", "create", "one")
    assert "Updated workspace two" in crud("workspaces", "update", "one", "--rename", "two")
    assert (db.loot_root / "workspace" / "two").is_dir()


def test_crud_jobs(crud, db):
    for argv, message in (
        ((), "target required"),
        (("--target", "t"), "workspace required"),
        (("--type", "report"), "workspace required"),
        (("--target", "t", "--workspace", "w", "--args", "[]"), "JSON object"),
    ):
        with pytest.raises(SystemExit, match=message):
            crud("jobs", "create", *argv)
    assert "Enqueued job #1" in crud("jobs", "create", "--target", "t", "--workspace", "w", "--args", '{"extra_args": ["-re"]}')
    assert json.loads(crud("jobs", "create", "--type", "report", "--workspace", "w", "--json"))["id"] == 2
    assert "t" in crud("jobs", "list", "--workspace", "w")
    assert len(json.loads(crud("jobs", "list", "--json"))) == 2
    assert "extra_args" in crud("jobs", "show", 1, "--json")
    assert "pending" in crud("jobs", "show", 1)
    crud("jobs", "update", 1, "--priority", 2, "--target", "t2", "--mode", "web", "--type", "scan", "--workspace", "w", "--scheduled-at", "2020-01-01", "--args", "{}")
    assert json.loads(crud("jobs", "update", 1, "--priority", 3, "--json"))["target"] == "t2"
    with db.connect() as conn:
        kitelon_db.complete_job(conn, 1, 1, "boom")
    assert "error: boom" in crud("jobs", "list")
    assert "new job #3" in crud("jobs", "retry", 1)
    assert json.loads(crud("jobs", "retry", 1, "--json"))["retried_from"] == 1
    assert "Deleted" in crud("jobs", "delete", 3)
    assert json.loads(crud("jobs", "delete", 4, "--json"))["deleted"] == 4
    for argv in (("list", "--workspace", "nope"), ("show", 99)):
        with pytest.raises(SystemExit, match="not found"):
            crud("jobs", *argv)
