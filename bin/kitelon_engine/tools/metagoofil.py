import json
import subprocess
from pathlib import Path

from kitelon_engine.context import ScanContext
from kitelon_engine.tools.base import run_cmd

URLS_FILE = "urls.txt"
SUMMARY_FILE = "summary.json"


def metagoofil_script(install_dir: Path) -> Path | None:
    for candidate in (
        install_dir / "plugins" / "metagoofil" / "metagoofil.py",
        Path("/usr/share/kitelon/plugins/metagoofil/metagoofil.py"),
    ):
        if candidate.is_file():
            return candidate
    return None


def metagoofil_python(script: Path) -> str:
    """The virtualenv install.sh builds for metagoofil, else the system python3."""
    venv = script.parent.parent / "venvs" / "metagoofil" / "bin" / "python"
    return str(venv) if venv.is_file() else "python3"


def build_metagoofil_args(
    script: Path, domain: str, *, types: str, limit: int, out_dir: Path
) -> list[str]:
    return [
        metagoofil_python(script),
        str(script),
        "-d",
        domain,
        "-t",
        types,
        "-l",
        str(limit),
        "-n",
        str(limit),
        "-f",
        str(out_dir / URLS_FILE),
        "-w",
        "-o",
        str(out_dir),
    ]


def run_metagoofil(ctx: ScanContext, domain: str, out_dir: Path) -> bool:
    script = metagoofil_script(ctx.install_dir)
    if not script:
        ctx.log("metagoofil not found, skip")
        return False

    limit = int(ctx.options.get("metagoofil_limit", 25))
    types = str(ctx.options.get("metagoofil_types", "pdf,doc,xls")).strip() or "pdf,doc,xls"
    timeout = int(ctx.options.get("metagoofil_timeout", 600))
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dir = out_dir.resolve()  # metagoofil runs from its own directory
    urls_file = out_dir / URLS_FILE
    urls_file.unlink(missing_ok=True)  # metagoofil appends
    args = build_metagoofil_args(script, domain, types=types, limit=limit, out_dir=out_dir)
    ctx.log(f"running metagoofil on {domain}")
    try:
        returncode = run_cmd(args, timeout=timeout, cwd=str(script.parent)).returncode
    except subprocess.TimeoutExpired:
        ctx.log(f"metagoofil timed out on {domain}")
        returncode = 124
    urls = urls_file.read_text(encoding="utf-8", errors="replace").split() if urls_file.is_file() else []
    summary = {
        "domain": domain,
        "limit": limit,
        "types": types,
        "returncode": returncode,
        "urls": urls,
        "files": sorted(
            p.name for p in out_dir.iterdir() if p.is_file() and p.name not in (URLS_FILE, SUMMARY_FILE)
        ),
    }
    (out_dir / SUMMARY_FILE).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if returncode != 0:
        ctx.log(f"metagoofil exited {returncode}")
    elif not urls:
        # Google serves scrapers an empty page, which metagoofil can't tell from no hits.
        ctx.log(f"metagoofil found no files on {domain} (Google often blocks its searches)")
    return returncode == 0 or bool(summary["files"])
