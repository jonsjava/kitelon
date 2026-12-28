"""How real tools behave that the stand-ins in test_engine.py don't show."""

from __future__ import annotations

import subprocess
import sys

import pytest
from kitelon_engine.context import ScanContext
from kitelon_engine.tools import base, testssl, webtech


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
