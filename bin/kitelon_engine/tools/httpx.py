import re
from pathlib import Path

from kitelon_engine.context import ScanContext
from kitelon_engine.tools.base import iter_json_lines, run_cmd, tool_path

_BRACKETS = re.compile(r"\[([^\]]*)\]")


def probe_url(ctx: ScanContext, url: str, output: Path) -> bool:
    httpx = tool_path(ctx, "httpx", "httpx not found, skip HTTP probe")
    if not httpx:
        return False

    args = [
        httpx,
        "-silent",
        "-status-code",
        "-title",
        "-tech-detect",
        "-follow-redirects",
        "-no-color",
        "-u",
        url,
        "-o",
        str(output),
    ]
    ctx.log(f"probing {url}")
    proc = run_cmd(args, timeout=120)
    output.parent.mkdir(parents=True, exist_ok=True)
    if proc.stdout.strip():
        output.write_text(proc.stdout, encoding="utf-8")
    return proc.returncode == 0


def build_probe_ports_args(httpx: str, host: str, ports: list[int], output: Path) -> list[str]:
    """httpx sweep of open ports: tries https then http on each and reports what answers."""
    return [
        httpx,
        "-silent",
        "-json",
        "-no-color",
        "-u",
        host,
        "-ports",
        ",".join(str(p) for p in sorted(set(ports))),
        "-o",
        str(output),
    ]


def probe_ports(ctx: ScanContext, host: str, ports: list[int], output: Path) -> bool:
    """Find which open ports speak HTTP(S); results are JSON lines in ``output``."""
    httpx = tool_path(ctx, "httpx", "httpx not found, skip HTTP port sweep")
    if not httpx or not ports:
        return False
    output.parent.mkdir(parents=True, exist_ok=True)
    ctx.log(f"probing {len(ports)} open port(s) on {host} for HTTP(S)")
    proc = run_cmd(build_probe_ports_args(httpx, host, ports, output), timeout=600)
    if not output.is_file():
        output.write_text(proc.stdout or "", encoding="utf-8")
    return proc.returncode == 0


def parse_probe_ports(path: Path) -> dict[int, str]:
    """Map port -> scheme from an httpx ``-json`` sweep (https wins if both answer)."""
    found: dict[int, str] = {}
    for row in iter_json_lines(path):
        url = str(row.get("url") or "")
        scheme = str(row.get("scheme") or url.split("://", 1)[0]).lower()
        if scheme not in ("http", "https"):
            continue
        port = row.get("port")
        if port in (None, ""):
            hostport = url.split("://", 1)[-1].split("/", 1)[0]
            port = hostport.rsplit(":", 1)[1] if ":" in hostport else (443 if scheme == "https" else 80)
        try:
            number = int(port)
        except (TypeError, ValueError):
            continue
        if found.get(number) != "https":
            found[number] = scheme
    return found


def parse_tech_text(path: Path) -> list[str]:
    """Bracketed fields (status, title, tech) from ``probe_url`` text output, lowercased."""
    if not path.is_file():
        return []
    tokens: list[str] = []
    for group in _BRACKETS.findall(path.read_text(encoding="utf-8", errors="replace")):
        tokens.extend(part.strip().lower() for part in group.split(",") if part.strip())
    return tokens
