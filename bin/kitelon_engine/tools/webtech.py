

import importlib.util
import json
import os
import shutil
from pathlib import Path
from typing import Any

from kitelon_engine.context import ScanContext
from kitelon_engine.tools.base import run_cmd, which


def _data_home() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or "~/.local/share").expanduser()


def _restore_database() -> bool:
    """Put webtech's bundled database back if its download failed.

    webtech then leaves an empty database, which it keeps for 30 days: it crashes,
    or quietly recognises next to nothing.
    """
    data_dir = _data_home() / "webtech"
    apps = data_dir / "apps.json"
    if apps.is_file() and apps.stat().st_size > 1000 and (data_dir / "webtech.json").is_file():
        return False
    spec = importlib.util.find_spec("webtech")
    bundled = [Path(p) / name for p in (spec.submodule_search_locations or []) for name in ("apps.json", "webtech.json")] if spec else []
    if not bundled or not all(path.is_file() for path in bundled):
        return False
    data_dir.mkdir(parents=True, exist_ok=True)
    for path in bundled:
        shutil.copyfile(path, data_dir / path.name)
    return True


def _extract_json(stdout: str) -> dict[str, Any] | None:
    """The report from webtech's stdout, which also carries database-update messages."""
    for line in reversed(stdout.splitlines()):
        if not line.lstrip().startswith("{"):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            return data
    return None


def run_webtech(ctx: ScanContext, url: str, output: Path) -> bool:
    webtech = which("webtech")
    if not webtech:
        ctx.log("webtech not found, skip tech fingerprint")
        return False

    # webtech crashes on import when the parent of its data directory is missing.
    _data_home().mkdir(parents=True, exist_ok=True)
    args = [webtech, "-u", url, "--json"]
    ctx.log(f"running webtech on {url}")
    proc = run_cmd(args, timeout=180)
    if _restore_database():
        ctx.log("webtech could not download its database; using the bundled one")
        proc = run_cmd(args, timeout=180)
    data = _extract_json(proc.stdout or "")
    if data is None:
        lines = (proc.stderr or proc.stdout or "").strip().splitlines()
        detail = f": {lines[-1][:200]}" if lines else ""
        ctx.log(f"webtech failed on {url} (exit {proc.returncode}){detail}")
        return False
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(data), encoding="utf-8")
    return True


def _versions(value: Any) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v]
    return [str(value)] if value else []


def parse_webtech_text(text: str) -> list[dict[str, Any]]:
    """Technologies in webtech JSON: ``{url: {"tech": [{"name", "version"}]}}``.

    Also accepts the flat ``{"tech": {name: {"version": [...]}}}`` form.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    reports = [data] if "tech" in data else [v for v in data.values() if isinstance(v, dict)]
    techs: list[dict[str, Any]] = []
    for report in reports:
        found = report.get("tech") or []
        if isinstance(found, dict):
            for name, info in found.items():
                version = info.get("version") if isinstance(info, dict) else None
                techs.append({"name": name, "versions": _versions(version)})
        elif isinstance(found, list):
            techs.extend(
                {"name": str(item["name"]), "versions": _versions(item.get("version"))}
                for item in found
                if isinstance(item, dict) and item.get("name")
            )
    return techs


def parse_webtech_json(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return parse_webtech_text(path.read_text(encoding="utf-8", errors="replace"))
