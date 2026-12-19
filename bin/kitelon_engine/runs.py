"""Per-run scan records: run.json, findings.jsonl and coverage.jsonl.

Each scan run gets its own directory, ``loot/workspace/<alias>/runs/<scan_id>/``:

- ``run.json``: scan id, target, mode, job id, start/finish times, status.
- ``findings.jsonl``: only the findings this run emitted (each stamped with
  ``scan_id``). The workspace-level ``findings.jsonl`` is still written for
  existing readers.
- ``coverage.jsonl``: one line per tool step this run attempted, with the
  host, port, finding ``source`` and whether the tool actually ran. A later
  run that covered a host + source without reproducing a finding is what lets
  the lifecycle mark it fixed; a tool that was missing or failed must never
  count as coverage.

A resumed scan (``-rr``, including worker requeues) continues the run it
resumes instead of starting a new one, so a run's coverage and findings stay
complete across interruptions.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from kitelon_engine.context import ScanContext

RUNS_DIRNAME = "runs"
LATEST_POINTER = "latest.json"
RUN_FILE = "run.json"
RUN_FINDINGS = "findings.jsonl"
RUN_COVERAGE = "coverage.jsonl"

# Coverage status values.
COVERED_OK = "ok"  # tool ran to completion
COVERED_FAILED = "failed"  # tool missing or exited with an error
COVERED_SKIPPED = "skipped"  # step skipped on resume (output from an earlier run)
COVERED_UNKNOWN = "unknown"  # ran, but its result can't tell success apart

# Options worth keeping on the run record (others are config noise or secrets).
_RECORDED_OPTIONS = (
    "resume",
    "osint",
    "recon",
    "fullportscan",
    "port",
    "preset",
    "target_file",
    "max_hosts",
    "threads",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def runs_dir(loot_root: Path) -> Path:
    return loot_root / RUNS_DIRNAME


def run_dir(loot_root: Path, scan_id: str) -> Path:
    return runs_dir(loot_root) / scan_id


def status_from_result(result: Any, output: Path | None = None) -> str:
    """Map a tool wrapper's return value to a coverage status.

    Wrappers return ``True``/``False`` (ran / missing or failed), or a list or
    string of results. ``None`` and empty collections can't tell "nothing
    found" from "didn't run", so they fall back to whether output was written.
    """
    if result is True:
        return COVERED_OK
    if result is False:
        return COVERED_FAILED
    if isinstance(result, (list, tuple, set, dict, str)) and result:
        return COVERED_OK
    if output is not None and output.is_file() and output.stat().st_size > 0:
        return COVERED_OK
    return COVERED_UNKNOWN


def resolve_scan_id(ctx: ScanContext) -> str:
    """On resume, continue the run being resumed instead of starting a new one.

    A queue job resumes the latest run recorded for the same job id; a manual
    ``-rr`` resumes the workspace's latest run if it has the same target and mode.
    """
    if not ctx.resume:
        return ctx.scan_id
    if ctx.job_id is not None:
        for run_path, record in reversed(iter_runs(ctx.loot_root)):
            if record.get("job_id") == ctx.job_id and record.get("target") == ctx.target:
                return run_path.name
    pointer = _read_json(runs_dir(ctx.loot_root) / LATEST_POINTER)
    if not pointer:
        return ctx.scan_id
    scan_id = str(pointer.get("scan_id") or "")
    if (
        scan_id
        and pointer.get("target") == ctx.target
        and pointer.get("mode") == ctx.mode
        and (run_dir(ctx.loot_root, scan_id) / RUN_FILE).is_file()
    ):
        return scan_id
    return ctx.scan_id


def start_run(ctx: ScanContext) -> dict[str, Any]:
    """Create (or reopen, on resume) this run's directory and run.json."""
    path = ctx.run_dir / RUN_FILE
    record = _read_json(path)
    now = _now()
    if record is None:
        record = {
            "scan_id": ctx.scan_id,
            "workspace": ctx.workspace,
            "target": ctx.target,
            "mode": ctx.mode,
            "job_id": ctx.job_id,
            "options": {
                k: ctx.options[k] for k in _RECORDED_OPTIONS if ctx.options.get(k) not in (None, "")
            },
            "started_at": now,
            "finished_at": None,
            "status": "running",
            "resumes": 0,
        }
    else:
        record["status"] = "running"
        record["finished_at"] = None
        record["resumes"] = int(record.get("resumes") or 0) + 1
        record["resumed_at"] = now
        if ctx.job_id is not None:
            record["job_id"] = ctx.job_id
    _write_json(path, record)
    (ctx.run_dir / RUN_FINDINGS).touch()
    (ctx.run_dir / RUN_COVERAGE).touch()
    _write_json(
        runs_dir(ctx.loot_root) / LATEST_POINTER,
        {"scan_id": ctx.scan_id, "target": ctx.target, "mode": ctx.mode},
    )
    return record


def finish_run(ctx: ScanContext, status: str) -> None:
    path = ctx.run_dir / RUN_FILE
    record = _read_json(path) or {"scan_id": ctx.scan_id}
    record["status"] = status
    record["finished_at"] = _now()
    _write_json(path, record)


def record_coverage(
    ctx: ScanContext,
    *,
    host: str,
    source: str,
    status: str,
    port: int | None = None,
    step: str | None = None,
) -> None:
    """Append one coverage line for this run. No-op before start_run."""
    run = ctx.run_dir
    if not (run / RUN_FILE).is_file():
        return
    entry: dict[str, Any] = {"host": host, "source": source, "status": status, "at": _now()}
    if port is not None:
        entry["port"] = int(port)
    if step:
        entry["step"] = step
    with (run / RUN_COVERAGE).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


def load_coverage(run_path: Path) -> list[dict[str, Any]]:
    """Coverage lines for a run, the latest status per (host, port, source) winning."""
    path = run_path / RUN_COVERAGE
    if not path.is_file():
        return []
    latest: dict[tuple[str, Any, str], dict[str, Any]] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict) or not row.get("host") or not row.get("source"):
            continue
        key = (str(row["host"]), row.get("port"), str(row["source"]))
        prev = latest.get(key)
        # A skipped/unknown retry on resume must not hide an earlier "ok".
        if prev and prev.get("status") == COVERED_OK and row.get("status") != COVERED_OK:
            continue
        latest[key] = row
    return list(latest.values())


def load_run(run_path: Path) -> dict[str, Any] | None:
    record = _read_json(run_path / RUN_FILE)
    if record is None:
        return None
    record.setdefault("scan_id", run_path.name)
    return record


def iter_runs(loot_root: Path) -> list[tuple[Path, dict[str, Any]]]:
    """All runs in a workspace, oldest first."""
    base = runs_dir(loot_root)
    if not base.is_dir():
        return []
    runs: list[tuple[Path, dict[str, Any]]] = []
    for child in base.iterdir():
        if not child.is_dir():
            continue
        record = load_run(child)
        if record is not None:
            runs.append((child, record))
    runs.sort(key=lambda item: (str(item[1].get("started_at") or ""), item[0].name))
    return runs
