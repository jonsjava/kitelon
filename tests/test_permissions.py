"""Tests for bin/permissions.sh, which install.sh runs last."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

PERMISSIONS = Path(__file__).resolve().parents[1] / "bin" / "permissions.sh"


def test_secure_install_keeps_linked_plugins_executable(tmp_path):
    runnable = [
        "kitelon",
        "bin/kitelon_cli.py",
        "plugins/dirsearch/dirsearch.py",
        "plugins/venvs/theHarvester/bin/theHarvester",
    ]
    plain = ["conf/kitelon.conf", "plugins/dirsearch/lib.py"]
    for rel in runnable + plain:
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x", encoding="utf-8")
        path.chmod(0o777)

    script = f'source "{PERMISSIONS}"; kitelon_secure_install "{tmp_path}"; true'
    subprocess.run(["bash", "-c", script], check=True, timeout=30)

    assert [rel for rel in runnable if not os.access(tmp_path / rel, os.X_OK)] == []
    assert [rel for rel in plain if (tmp_path / rel).stat().st_mode & 0o777 != 0o644] == []
