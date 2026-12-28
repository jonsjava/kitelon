"""Dispatch a scan mode to its pipeline and return an exit code."""

import signal
import threading

from kitelon_engine.config import load_config, load_preset, matches_scope_pattern
from kitelon_engine.context import OutOfScopeError, ScanContext, default_install_dir
from kitelon_engine.pipelines.registry import get_pipeline
from kitelon_engine.runs import finish_run, resolve_scan_id, start_run


def run_scan(
    *,
    target: str,
    mode: str = "normal",
    workspace: str,
    install_dir=None,
    options: dict | None = None,
    job_id: int | None = None,
) -> int:
    if not workspace or not str(workspace).strip():
        raise ValueError("workspace required")
    install = install_dir or default_install_dir()
    opts = dict(options or {})
    preset = opts.pop("preset", None)
    config = load_config(install)
    if preset:
        config = {**config, **load_preset(install, str(preset))}
    merged_options = {**config, **opts}
    # A job's options can add to OUT_OF_SCOPE but never replace it.
    merged_options["out_of_scope"] = [
        *(config.get("out_of_scope") or []),
        *(opts.get("out_of_scope") or []),
    ]

    ctx = ScanContext(
        install_dir=install,
        target=target,
        mode=(mode or "normal").lower().strip(),
        workspace=workspace,
        options=merged_options,
        job_id=job_id,
    )
    # Ranges are filtered per address by discover, and target files per line by batch.
    filtered_later = "/" in ctx.target or (ctx.mode.startswith("batch-") and opts.get("target_file"))
    if not filtered_later and matches_scope_pattern(
        ctx.target, merged_options["out_of_scope"]
    ):
        raise OutOfScopeError(f"{ctx.target} is out of scope (OUT_OF_SCOPE); nothing was scanned")
    ctx.scan_id = resolve_scan_id(ctx)
    ctx.ensure_dirs()
    if ctx.findings_path.is_file() and not ctx.resume:
        ctx.findings_path.write_text("", encoding="utf-8")

    pipeline = get_pipeline(ctx.mode)
    start_run(ctx)
    status = "failed"
    previous_term = _install_term_handler()
    try:
        code = pipeline(ctx)
        status = "completed" if code == 0 else "failed"
        return code
    except (KeyboardInterrupt, _Terminated):
        status = "interrupted"
        raise
    finally:
        finish_run(ctx, status)
        _restore_term_handler(previous_term)


class _Terminated(SystemExit):
    """SIGTERM during a scan (worker shutdown, upgrade drain, kitelon --stop)."""


def _raise_terminated(signum, _frame):
    raise _Terminated(128 + signum)


def _install_term_handler():
    """Turn SIGTERM into an exception so the run is recorded as interrupted.

    Only when SIGTERM still has its default action in the main thread; anything
    that installed its own handler keeps it.
    """
    if threading.current_thread() is not threading.main_thread():
        return None
    if signal.getsignal(signal.SIGTERM) is not signal.SIG_DFL:
        return None
    signal.signal(signal.SIGTERM, _raise_terminated)
    return signal.SIG_DFL


def _restore_term_handler(previous) -> None:
    if previous is not None:
        signal.signal(signal.SIGTERM, previous)
