"""How real tools behave that the stand-ins in test_engine.py don't show."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from kitelon_engine.context import ScanContext
from kitelon_engine.tools import base, gowitness, metasploit, nuclei, testssl, webtech


@pytest.mark.parametrize(
    ("code", "report", "ok"),
    [(0, "[]", True), (1, "[]", True), (1, "[{", False), (1, None, False), (246, "[]", False), (-15, "[]", False)],
)
def test_testssl_exit_codes(tmp_path, monkeypatch, code, report, ok):
    out = tmp_path / "ssl.json"

    def run(args, **_kwargs):
        if report is not None:
            out.write_text(report, encoding="utf-8")
        return subprocess.CompletedProcess(args, code, "done", "")

    monkeypatch.setattr(testssl, "find_testssl_binary", lambda _dir: tmp_path / "testssl.sh")
    monkeypatch.setattr(base, "run_cmd", run)
    assert testssl.run_testssl(ScanContext(tmp_path, "h", "web", "demo"), "h", 443, out) is ok


def test_webtech_uses_its_bundled_database_when_the_download_fails(tmp_path, monkeypatch):
    package = tmp_path / "site" / "webtech"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "apps.json").write_text('{"apps": {"x": "' + "y" * 2000 + '"}}', encoding="utf-8")
    (package / "webtech.json").write_text("{}", encoding="utf-8")
    monkeypatch.syspath_prepend(str(package.parent))
    monkeypatch.delitem(sys.modules, "webtech", raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    data = tmp_path / "data" / "webtech"
    runs = []

    def run(args, **_kwargs):
        runs.append(args)
        if not (data / "webtech.json").is_file():  # offline: an empty database, then a crash
            data.mkdir(exist_ok=True)
            (data / "apps.json").write_text('{"apps": {}}', encoding="utf-8")
            return subprocess.CompletedProcess(args, 1, "", "FileNotFoundError: webtech.json")
        return subprocess.CompletedProcess(args, 0, '{"http://h": {"tech": []}}', "")

    monkeypatch.setattr(webtech, "run_cmd", run)
    monkeypatch.setattr(webtech, "which", lambda _name: "webtech")
    ctx = ScanContext(tmp_path, "h", "web", "demo")
    assert webtech.run_webtech(ctx, "http://h", tmp_path / "w.json")
    assert (data / "apps.json").stat().st_size > 1000
    assert webtech.run_webtech(ctx, "http://h", tmp_path / "w.json")
    assert len(runs) == 3  # the second scan needs no repair


@pytest.mark.parametrize(
    ("stderr", "ok"),
    [("[INF] Scan completed", True), ("[INF] Skipped h:443 from target list as found unresponsive 30 times", False)],
)
def test_nuclei_giving_up_is_not_a_clean_result(tmp_path, monkeypatch, stderr, ok):
    monkeypatch.setattr(nuclei, "tool_path", lambda *_a: "nuclei")
    monkeypatch.setattr(nuclei, "run_cmd", lambda args, **_kw: subprocess.CompletedProcess(args, 0, "", stderr))
    assert nuclei.run_nuclei(ScanContext(tmp_path, "h", "web", "demo"), "https://h", tmp_path / "n.txt") is ok


def test_metasploit_files_belong_to_the_user_it_runs_as(monkeypatch):
    owners = {}
    monkeypatch.setattr(metasploit, "_msf_run_as_user", lambda: "kitelon")
    monkeypatch.setattr(metasploit.shutil, "chown", lambda path, user: owners.update({str(path): user}))
    script = metasploit._write_resource_script("h", 6379, "auxiliary/scanner/redis/redis_server")
    try:
        assert owners == {str(script): "kitelon"}
        assert script.stat().st_mode & 0o077 == 0
    finally:
        script.unlink()


@pytest.mark.parametrize("code", [0, 1])
def test_metasploit_open_redis_and_crashes(tmp_path, monkeypatch, code):
    xml = tmp_path / "h.xml"
    xml.write_text(
        '<nmaprun><host><ports><port protocol="tcp" portid="6379"><state state="open"/>'
        '<service name="redis"/></port></ports></host></nmaprun>',
        encoding="utf-8",
    )
    text = "" if code else "[+] 192.0.2.1:6379     - Found redis with INFO command\nServer\n"
    monkeypatch.setattr(metasploit, "which", lambda name: name)
    monkeypatch.setattr(metasploit, "run_cmd", lambda args, **_kw: subprocess.CompletedProcess(args, code, text, ""))
    ctx = ScanContext(tmp_path, "h", "normal", "demo")
    assert metasploit.run_host_scanners(ctx, "h", xml, tmp_path / "msf") is (code == 0)
    findings = tmp_path / "loot/workspace/demo/findings.jsonl"
    found = findings.read_text(encoding="utf-8") if findings.is_file() else ""
    assert ("without a password" in found and '"high"' in found) is (code == 0)


def test_screenshot_without_a_browser_says_so(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(gowitness, "which", lambda name: name if name == "gowitness" else None)
    assert not gowitness.capture_screenshot(ScanContext(tmp_path, "h", "web", "demo"), "http://h", tmp_path / "s/h.png")
    out = capsys.readouterr()
    assert "no Chrome or Chromium" in out.out + out.err


def test_screenshots_run_as_the_unprivileged_user(tmp_path, monkeypatch):
    calls, owners = [], []

    def run(args, *, cwd, **_kwargs):
        calls.append(args)
        (Path(cwd) / "h.png").write_bytes(b"png")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setenv("KITELON_MSFDB_USER", "kitelon")
    monkeypatch.setattr(gowitness.os, "geteuid", lambda: 0)
    monkeypatch.setattr(gowitness.shutil, "chown", lambda _path, user: owners.append(user))
    monkeypatch.setattr(gowitness, "which", lambda name: name)
    monkeypatch.setattr(gowitness, "run_cmd", run)
    output = tmp_path / "s/h.png"
    assert gowitness.capture_screenshot(ScanContext(tmp_path, "h", "web", "demo"), "http://h", output)
    assert output.read_bytes() == b"png"
    assert calls[0][:4] == ["runuser", "-u", "kitelon", "--"] and owners == ["kitelon"]
