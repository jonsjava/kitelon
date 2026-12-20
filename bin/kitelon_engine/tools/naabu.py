from pathlib import Path

from kitelon_engine.context import ScanContext
from kitelon_engine.tools.base import iter_json_lines, run_cmd, tool_path

QUICK_TOP_PORTS = 1000


def build_naabu_args(naabu: str, host: str, json_out: Path, *, all_ports: bool) -> list[str]:
    """naabu arguments: every TCP port, or the top 1000 when ``all_ports`` is false."""
    args = [naabu, "-host", host]
    if all_ports:
        args.extend(["-p", "-"])
    else:
        args.extend(["-top-ports", str(QUICK_TOP_PORTS)])
    args.extend(["-json", "-o", str(json_out), "-silent"])
    return args


def parse_naabu_json(path: Path) -> list[int]:
    ports: list[int] = []
    for row in iter_json_lines(path):
        port = row.get("port")
        if isinstance(port, dict):  # newer naabu: {"port": {"Port": 80, ...}}
            port = port.get("Port") or port.get("port")
        try:
            value = int(port)
        except (TypeError, ValueError):
            continue
        if 0 < value < 65536:
            ports.append(value)
    return sorted(set(ports))


def run_naabu(ctx: ScanContext, host: str, output: Path, *, all_ports: bool = True) -> list[int]:
    naabu = tool_path(ctx, "naabu", "naabu not found, skip fast port discovery")
    if not naabu:
        return []

    json_out = output.with_suffix(".json")
    json_out.parent.mkdir(parents=True, exist_ok=True)
    args = build_naabu_args(naabu, host, json_out, all_ports=all_ports)
    scope = "all ports" if all_ports else f"top {QUICK_TOP_PORTS} ports"
    ctx.log(f"running naabu on {host} ({scope})")
    run_cmd(args, timeout=3600 if all_ports else 1800)
    if json_out != output and json_out.is_file():
        output.write_text(json_out.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
    return parse_naabu_json(json_out)
