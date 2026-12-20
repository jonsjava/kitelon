from pathlib import Path

from kitelon_engine.context import ScanContext
from kitelon_engine.tools.base import run_cmd, which

DEFAULT_PORTS = "1-10000"
UDP_TOP_PORTS = 50


def vulners_available() -> bool:
    for path in (
        Path("/usr/share/nmap/scripts/vulners.nse"),
        Path("/usr/local/share/nmap/scripts/vulners.nse"),
    ):
        if path.is_file():
            return True
    return False


def format_ports(ports: list[int]) -> str:
    """Comma-separated port list for ``nmap -p``."""
    return ",".join(str(p) for p in sorted(set(ports)))


def build_port_scan_args(
    nmap: str,
    host: str,
    output_xml: Path,
    *,
    ports: str | None = None,
    fast: bool = False,
    os_detect: bool = False,
    vulners: bool = False,
    have_vulners: bool = False,
) -> list[str]:
    """Arguments for a TCP service scan.

    ``ports`` is an nmap port spec; without it a fast scan uses ``-F`` and a
    normal scan uses ``1-10000``. nmap refuses ``-F`` together with ``-p``, so
    ``-F`` is only added when no explicit ports are given.
    """
    args = [nmap, "-Pn", "-sV", "-sC", "-oX", str(output_xml)]
    args.append("-T4" if fast else "-T3")
    if fast and not ports:
        args.append("-F")
    if os_detect and not fast:
        args.extend(["-O", "--osscan-guess"])
    if vulners and not fast and have_vulners:
        args.extend(["--script", "vulners"])
    if ports or not fast:
        args.extend(["-p", ports or DEFAULT_PORTS])
    args.append(host)
    return args


def build_udp_scan_args(
    nmap: str, host: str, output_xml: Path, *, top_ports: int = UDP_TOP_PORTS
) -> list[str]:
    return [
        nmap,
        "-Pn",
        "-sU",
        "-sV",
        "--version-light",
        "--top-ports",
        str(top_ports),
        "-T4",
        "-oX",
        str(output_xml),
        host,
    ]


def _run_nmap(ctx: ScanContext, args: list[str], output_xml: Path, timeout: int) -> bool:
    output_xml.parent.mkdir(parents=True, exist_ok=True)
    proc = run_cmd(args, timeout=timeout)
    if proc.returncode != 0:
        ctx.log(f"nmap failed: {proc.stderr[:200]}")
    if not output_xml.is_file() or output_xml.stat().st_size == 0:
        output_xml.write_text(proc.stdout, encoding="utf-8")
    return proc.returncode == 0


def port_scan(
    ctx: ScanContext,
    host: str,
    output_xml: Path,
    *,
    ports: str | None = None,
    fast: bool = False,
    os_detect: bool = False,
    vulners: bool = False,
) -> bool:
    nmap = which("nmap")
    if not nmap:
        ctx.log("nmap not found, skip port scan")
        return False

    have_vulners = vulners and not fast and vulners_available()
    if vulners and not fast and not have_vulners:
        ctx.log("vulners.nse not found, skip CVE script")
    args = build_port_scan_args(
        nmap,
        host,
        output_xml,
        ports=ports,
        fast=fast,
        os_detect=os_detect,
        vulners=vulners,
        have_vulners=have_vulners,
    )

    scripts = []
    if os_detect and not fast:
        scripts.append("OS")
    if have_vulners:
        scripts.append("vulners")
    script_note = f" scripts={','.join(scripts)}" if scripts else ""
    shown = ports or ("fast" if fast else DEFAULT_PORTS)
    ctx.log(f"running nmap on {host} ports={shown}{script_note}")
    return _run_nmap(ctx, args, output_xml, 7200)


def udp_scan(ctx: ScanContext, host: str, output_xml: Path, *, top_ports: int = UDP_TOP_PORTS) -> bool:
    nmap = which("nmap")
    if not nmap:
        ctx.log("nmap not found, skip UDP scan")
        return False
    ctx.log(f"running nmap UDP scan on {host} (top {top_ports} ports)")
    return _run_nmap(ctx, build_udp_scan_args(nmap, host, output_xml, top_ports=top_ports), output_xml, 3600)


def full_port_scan(ctx: ScanContext, host: str, output_xml: Path) -> bool:
    os_detect = bool(ctx.options.get("enable_os_detect", True))
    vulners = bool(ctx.options.get("enable_vulners", True))
    return port_scan(
        ctx,
        host,
        output_xml,
        ports="-",
        fast=False,
        os_detect=os_detect,
        vulners=vulners,
    )
