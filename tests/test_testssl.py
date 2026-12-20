"""Tests for the testssl.sh wrapper."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

from kitelon_engine.tools import base, testssl


def _ctx(tmp_path: Path) -> MagicMock:
    ctx = MagicMock()
    ctx.install_dir = tmp_path
    return ctx


def test_run_testssl_logs_exit_code_and_stderr_tail(tmp_path: Path):
    ctx = _ctx(tmp_path)
    output_json = tmp_path / "loot" / "ssl" / "host-443.json"
    proc = subprocess.CompletedProcess(
        args=[],
        returncode=244,
        stdout="",
        stderr="\nFatal error: You need to install hexdump for this program to work\n",
    )

    def fake_run(args, timeout):
        # The output directory must exist before testssl runs.
        assert output_json.parent.is_dir()
        return proc

    with patch.object(testssl, "find_testssl_binary", return_value=tmp_path / "testssl.sh"), \
            patch.object(base, "run_cmd", side_effect=fake_run):
        assert testssl.run_testssl(ctx, "host.example", 443, output_json) is False

    messages = [call.args[0] for call in ctx.log.call_args_list]
    failure = messages[-1]
    assert "host.example:443" in failure
    assert "exit 244" in failure
    assert "no JSON written" in failure
    assert "You need to install hexdump" in failure


def test_run_testssl_succeeds_without_failure_log(tmp_path: Path):
    ctx = _ctx(tmp_path)
    output_json = tmp_path / "ssl" / "host-443.json"

    def fake_run(args, timeout):
        output_json.write_text("[]", encoding="utf-8")
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    with patch.object(testssl, "find_testssl_binary", return_value=tmp_path / "testssl.sh"), \
            patch.object(base, "run_cmd", side_effect=fake_run):
        assert testssl.run_testssl(ctx, "host.example", 443, output_json) is True

    assert not any("failed" in call.args[0] for call in ctx.log.call_args_list)
