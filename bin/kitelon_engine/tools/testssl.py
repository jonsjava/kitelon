import json
import subprocess
import sys
from pathlib import Path

from kitelon_engine.context import ScanContext

# From 242 up testssl couldn't do its job (no connection, bad arguments, killed, ...).
# Below that, a non-zero code only counts oddities met during a test that finished.
_FIRST_FATAL_EXIT = 242


def _log(msg: str) -> None:
    print(f"[kitelon-db] {msg}", file=sys.stderr)


def _is_valid_testssl_script(path: Path) -> bool:
    try:
        line_count = sum(1 for _ in path.open(encoding="utf-8", errors="replace"))
    except OSError:
        return False
    # Real testssl.sh is a large script; the PATH wrapper is ~2 lines.
    return line_count >= 100


def restore_testssl_script(install_dir: Path) -> bool:
    """Restore plugins/testssl.sh/testssl.sh if overwritten by the wrapper."""
    install_dir = Path(install_dir)
    repo_script = install_dir / "plugins/testssl.sh/testssl.sh"
    repo_dir = repo_script.parent

    if _is_valid_testssl_script(repo_script):
        return True
    if not (repo_dir / ".git").is_dir():
        return False

    _log("testssl.sh script corrupted, restoring from git...")
    try:
        subprocess.run(
            ["git", "-C", str(repo_dir), "checkout", "--", "testssl.sh"],
            check=False,
            capture_output=True,
            timeout=180,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if _is_valid_testssl_script(repo_script):
        repo_script.chmod(0o755)
        _log(f"restored testssl.sh from git ({repo_script})")
        return True
    return False


def find_testssl_binary(install_dir: Path | None = None) -> Path | None:
    install_dir = Path(install_dir or "/usr/share/kitelon")
    repo_script = install_dir / "plugins/testssl.sh/testssl.sh"
    if repo_script.is_file() and _is_valid_testssl_script(repo_script):
        return repo_script
    if restore_testssl_script(install_dir) and _is_valid_testssl_script(repo_script):
        return repo_script
    if repo_script.is_file():
        _log(
            "testssl.sh is corrupted (wrapper loop); run: "
            "sudo bash install.sh force"
        )
    return None


def run_testssl(ctx: ScanContext, host: str, port: int, output_json: Path) -> bool:
    from kitelon_engine.tools.base import run_cmd

    testssl_bin = find_testssl_binary(ctx.install_dir)
    if not testssl_bin:
        ctx.log("testssl.sh not installed; run: sudo bash install.sh force")
        return False

    log_out = output_json.with_suffix(".log")
    output_json.parent.mkdir(parents=True, exist_ok=True)
    args = [
        "bash",
        str(testssl_bin),
        "--quiet",
        "--color",
        "0",
        "--warnings",
        "off",
        "--jsonfile-pretty",
        str(output_json),
        "--logfile",
        str(log_out),
        f"{host}:{port}",
    ]
    ctx.log(f"running testssl on {host}:{port}")
    proc = run_cmd(args, timeout=3600)
    if 0 <= proc.returncode < _FIRST_FATAL_EXIT and _is_json(output_json):
        return True
    tail = _tail(proc.stderr) or _tail(proc.stdout)
    missing = "" if output_json.is_file() else ", no JSON written"
    msg = f"testssl failed on {host}:{port} (exit {proc.returncode}{missing})"
    ctx.log(f"{msg}: {tail}" if tail else msg)
    return False


def _is_json(path: Path) -> bool:
    """False too for a report cut short, which testssl leaves when it is stopped."""
    try:
        json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return False
    return True


def _tail(text: str | None, lines: int = 5) -> str:
    kept = [line.strip() for line in (text or "").splitlines() if line.strip()]
    return " | ".join(kept[-lines:])
