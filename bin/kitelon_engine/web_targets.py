"""Pick web ports and their scheme from nmap service detection and an httpx sweep."""

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import TYPE_CHECKING

from kitelon_engine.tools import httpx

if TYPE_CHECKING:
    from kitelon_engine.artifacts import Manifest
    from kitelon_engine.context import ScanContext

# nmap service names that start with "http" but are not web servers.
_NOT_WEB = frozenset({"http-rpc-epmap"})
# Ports where an unlabelled web service is most likely TLS.
_TLS_PORTS = frozenset({443, 4443, 8443, 9443, 10443})
# httpx sweeps at most this many open ports per host.
MAX_SWEEP_PORTS = 1000


def default_scheme(port: int) -> str:
    return "https" if port in _TLS_PORTS else "http"


def base_url(scheme: str, host: str, port: int) -> str:
    """URL for host:port, leaving out the port when it is the scheme's default."""
    if (scheme, port) in (("http", 80), ("https", 443)):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def scheme_for_service(name: str, tunnel: str = "") -> str | None:
    """Scheme for an nmap service, or None when it is not a web service.

    Handles XML (``name="http" tunnel="ssl"``) and the text form
    (``ssl/http``), plus https, http-proxy, http-alt, https-alt, http-mgmt...
    """
    service = (name or "").strip().lower()
    tls = (tunnel or "").strip().lower() == "ssl"
    if service.startswith("ssl/"):
        service = service[4:]
        tls = True
    if not service.startswith("http") or service in _NOT_WEB:
        return None
    if service.startswith("https"):
        tls = True
    return "https" if tls else "http"


def parse_nmap_web_services(xml_path: Path) -> dict[int, str]:
    """Open TCP ports nmap identified as web services -> scheme."""
    if not xml_path.is_file():
        return {}
    try:
        root = ET.parse(xml_path).getroot()
    except ET.ParseError:
        return {}
    found: dict[int, str] = {}
    for port_el in root.findall(".//port"):
        if (port_el.get("protocol") or "tcp") != "tcp":
            continue
        state = port_el.find("state")
        port_id = port_el.get("portid") or ""
        if state is None or state.get("state") != "open" or not port_id.isdigit():
            continue
        svc = port_el.find("service")
        if svc is None:
            continue
        scheme = scheme_for_service(svc.get("name") or "", svc.get("tunnel") or "")
        if scheme:
            found[int(port_id)] = scheme
    return found


def select_web_targets(
    nmap_web: dict[int, str], httpx_web: dict[int, str]
) -> list[tuple[int, str]]:
    """Merge both sources into sorted (port, scheme) pairs.

    httpx actually spoke HTTP to the port, so its scheme wins over nmap's guess.
    """
    merged = dict(nmap_web)
    merged.update(httpx_web)
    return sorted(merged.items())


def discover_web_targets(
    ctx: "ScanContext", manifest: "Manifest", host: str, ports: list[int]
) -> list[tuple[int, str]]:
    """Web (port, scheme) pairs for a host after ``port_discovery``.

    Reads the host's nmap XML and sweeps the open ports with httpx (a resumable
    step, ``httpx-ports-<host>``) so web servers on unusual ports are found.
    """
    nmap_web = parse_nmap_web_services(manifest.artifact_path("nmap", f"{host}.xml"))
    httpx_web: dict[int, str] = {}
    enabled = ctx.options.get("enable_httpx", True)
    if ports and (enabled is None or bool(enabled)):
        sweep_out = manifest.artifact_path("web", host, "httpx-ports.json")
        step = f"httpx-ports-{host}"
        if not manifest.should_skip(step, sweep_out):
            httpx.probe_ports(ctx, host, sorted(set(ports))[:MAX_SWEEP_PORTS], sweep_out)
            if sweep_out.is_file():
                manifest.step_done(step, str(sweep_out.relative_to(ctx.loot_root)))
        httpx_web = httpx.parse_probe_ports(sweep_out)
    targets = select_web_targets(nmap_web, httpx_web)
    if targets:
        ctx.log(f"web services on {host}: " + ", ".join(f"{s}:{p}" for p, s in targets))
    return targets
