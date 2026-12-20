import json
import os
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

from kitelon_engine.context import ScanContext


def _kitelon_gobin() -> Path:
    gobin = os.environ.get("KITELON_GOBIN")
    if gobin:
        return Path(gobin)
    return Path(os.environ.get("KITELON_GOPATH", "/usr/local/share/kitelon-go")) / "bin"


def which(name: str) -> str | None:
    """Find ``name``, preferring the Go tools install.sh builds into Kitelon's GOBIN.

    Other packages can shadow those tools on PATH. pip's ``httpx`` client, for
    example, installs an ``httpx`` script in /usr/local/bin over the
    ProjectDiscovery symlink.
    """
    candidate = _kitelon_gobin() / name
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    return shutil.which(name)


def run_cmd(
    args: Sequence[str],
    *,
    timeout: int = 3600,
    cwd: str | None = None,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=cwd,
        check=check,
    )


def tool_path(ctx: ScanContext, name: str, skip_log: str) -> str | None:
    path = which(name)
    if not path:
        ctx.log(skip_log)
    return path


def hostname_from_url(value: str, fallback: str = "") -> str:
    host = value.split("://")[-1].split("/")[0].split(":")[0]
    return host or fallback


def iter_json_lines(path: Path):
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            continue
