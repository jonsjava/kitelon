import os
import shutil
import tempfile
from pathlib import Path

from kitelon_engine.context import ScanContext
from kitelon_engine.tools.base import run_cmd, which

_BROWSERS = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser")


def _run_as_user() -> str | None:
    """The unprivileged user the Docker image has: the browser opens untrusted pages."""
    user = os.environ.get("KITELON_MSFDB_USER", "").strip()
    return user if user and os.geteuid() == 0 and which("runuser") else None


def capture_screenshot(ctx: ScanContext, url: str, output: Path) -> bool:
    gowitness = which("gowitness")
    if not gowitness:
        ctx.log("gowitness not found, skip screenshot")
        return False
    browser = next((path for path in map(which, _BROWSERS) if path), None)
    if not browser:
        ctx.log("no Chrome or Chromium on this machine, so gowitness can't take screenshots")
        return False

    output.parent.mkdir(parents=True, exist_ok=True)
    run_as = _run_as_user()
    with tempfile.TemporaryDirectory(prefix="kitelon-shot-", ignore_cleanup_errors=True) as tmp:
        args = [
            gowitness,
            "scan",
            "single",
            "--url",
            url,
            "--screenshot-path",
            tmp,
            "--screenshot-format",
            "png",
            "--chrome-path",
            browser,
            "--write-none",
            "--timeout",
            "45",
        ]
        if run_as:
            shutil.chown(tmp, user=run_as)
            args = ["runuser", "-u", run_as, "--", "env", f"HOME={tmp}", *args]
        ctx.log(f"capturing screenshot for {url}")
        proc = run_cmd(args, timeout=120, cwd=tmp)
        shots = sorted(Path(tmp).glob("*.png"))
        if shots:
            shutil.copyfile(shots[0], output)
            return True
    detail = (proc.stderr or proc.stdout or "").strip().splitlines()
    ctx.log(f"gowitness took no screenshot of {url} (exit {proc.returncode})" + (f": {detail[-1].strip()[:200]}" if detail else ""))
    return False
