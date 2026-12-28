"""Metasploit auxiliary modules via msfconsole."""

import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from kitelon_engine.context import ScanContext
from kitelon_engine.findings import Finding
from kitelon_engine.pack_loader import PackError, load_pack
from kitelon_engine.tools.base import run_cmd, which
from kitelon_engine.tools.nmap_parse import parse_nmap_services

MSF_LINE = re.compile(r"^\[\+\]\s*(.+)$", re.MULTILINE)
MSF_VULN = re.compile(r"(VULNERABLE|CVE-\d{4}-\d+)", re.IGNORECASE)

# Fallback when pack file is missing (matches conf/packs/metasploit/scanners.json).
_DEFAULT_PORT_MODULES: dict[int, list[str]] = {
    21: ["auxiliary/scanner/ftp/ftp_version"],
    25: ["auxiliary/scanner/smtp/smtp_version"],
    53: ["auxiliary/scanner/dns/dns_amp"],
    110: ["auxiliary/scanner/pop3/pop3_version"],
    143: ["auxiliary/scanner/imap/imap_version"],
    445: [
        "auxiliary/scanner/smb/smb_version",
        "auxiliary/scanner/smb/smb_ms17_010",
    ],
    3306: ["auxiliary/scanner/mysql/mysql_version"],
    5432: ["auxiliary/scanner/postgres/postgres_version"],
    6379: ["auxiliary/scanner/redis/redis_server"],
    27017: ["auxiliary/scanner/mongodb/mongodb_login"],
    3389: ["auxiliary/scanner/rdp/rdp_scanner"],
    5985: ["auxiliary/scanner/winrm/winrm_auth_methods"],
}
_DEFAULT_HTTP_PORTS = frozenset({80, 443, 8000, 8080, 8443, 8888})
_DEFAULT_HTTP_SERVICES = frozenset(
    {"http", "https", "ssl/http", "http-proxy", "http-alt", "ssl/http-proxy"}
)
_DEFAULT_HTTP_MODULES = [
    "auxiliary/scanner/http/http_version",
    "auxiliary/scanner/http/robots_txt",
]


def _scanner_pack(ctx: ScanContext) -> dict:
    install_dir = str(ctx.install_dir)
    try:
        return load_pack(install_dir, "metasploit", "scanners")
    except PackError:
        return {
            "port_modules": {str(k): v for k, v in _DEFAULT_PORT_MODULES.items()},
            "http_ports": sorted(_DEFAULT_HTTP_PORTS),
            "http_services": sorted(_DEFAULT_HTTP_SERVICES),
            "http_modules": list(_DEFAULT_HTTP_MODULES),
        }


def _port_modules_from_pack(pack: dict) -> dict[int, list[str]]:
    raw = pack.get("port_modules") or {}
    out: dict[int, list[str]] = {}
    for key, modules in raw.items():
        try:
            port = int(key)
        except (TypeError, ValueError):
            continue
        if isinstance(modules, list):
            out[port] = [str(m) for m in modules]
    return out or _DEFAULT_PORT_MODULES


def modules_for_service(ctx: ScanContext | None, port: int, service: str) -> list[str]:
    """Return Metasploit auxiliary modules for a port/service.

    When ``ctx`` is None, built-in defaults are used (for unit tests).
    Production scan paths always pass a ScanContext so pack JSON is loaded.
    """
    if ctx is not None:
        pack = _scanner_pack(ctx)
        port_modules = _port_modules_from_pack(pack)
        http_ports = frozenset(int(p) for p in (pack.get("http_ports") or _DEFAULT_HTTP_PORTS))
        http_services = frozenset(str(s).lower() for s in (pack.get("http_services") or _DEFAULT_HTTP_SERVICES))
        http_modules = [str(m) for m in (pack.get("http_modules") or _DEFAULT_HTTP_MODULES)]
    else:
        port_modules = _DEFAULT_PORT_MODULES
        http_ports = _DEFAULT_HTTP_PORTS
        http_services = _DEFAULT_HTTP_SERVICES
        http_modules = list(_DEFAULT_HTTP_MODULES)

    modules: list[str] = list(port_modules.get(port, []))
    svc = (service or "").lower()

    if port in http_ports or svc in http_services or "http" in svc:
        modules.extend(http_modules)

    seen: set[str] = set()
    ordered: list[str] = []
    for module in modules:
        if module not in seen:
            seen.add(module)
            ordered.append(module)
    return ordered


def _module_slug(module: str) -> str:
    return module.replace("/", "_").replace("auxiliary_scanner_", "")


def _temp_for_msf(text: str, suffix: str) -> Path:
    """A private temporary file that the user msfconsole runs as can read."""
    with tempfile.NamedTemporaryFile(
        mode="w", prefix="kitelon-msf-", suffix=suffix, delete=False, encoding="utf-8"
    ) as handle:
        handle.write(text)
    run_as = _msf_run_as_user()
    if run_as:
        shutil.chown(handle.name, user=run_as)
    return Path(handle.name)


def _write_resource_script(host: str, port: int, module: str) -> Path:
    lines = [
        f"use {module}",
        f"set RHOSTS {host}",
        f"set RPORT {port}",
        "set THREADS 5",
        "run",
        "exit",
    ]
    return _temp_for_msf("\n".join(lines) + "\n", ".rc")


def _msf_run_as_user() -> str | None:
    user = os.environ.get("KITELON_MSFDB_USER", "").strip()
    if user and os.geteuid() == 0:
        return user
    return None


def _run_msfconsole(ctx: ScanContext, script: Path, *, timeout: int) -> tuple[int, str]:
    msf = which("msfconsole")
    if not msf:
        return 127, "msfconsole not found"
    run_as = _msf_run_as_user()
    if run_as and which("runuser"):
        args = ["runuser", "-u", run_as, "--", msf, "-q", "-r", str(script)]
    else:
        args = [msf, "-q", "-r", str(script)]
    proc = run_cmd(args, timeout=timeout)
    return proc.returncode, proc.stdout + proc.stderr


def _import_nmap(ctx: ScanContext, host: str, nmap_xml: Path, out_dir: Path) -> None:
    msf = which("msfconsole")
    if not msf or not nmap_xml.is_file():
        return
    timeout = int(ctx.options.get("msf_module_timeout", 300))
    # A copy, because the loot directory is closed to other users.
    xml = _temp_for_msf(nmap_xml.read_text(encoding="utf-8", errors="replace"), ".xml")
    script = _temp_for_msf(f"db_import {xml}\nhosts\nservices\nexit\n", ".rc")
    try:
        rc, text = _run_msfconsole(ctx, script, timeout=timeout)
    finally:
        script.unlink(missing_ok=True)
        xml.unlink(missing_ok=True)
    (out_dir / "db_import.txt").write_text(text, encoding="utf-8", errors="replace")
    if rc != 0:
        ctx.log(f"metasploit db_import exited {rc} for {host}")


def _import_module_output(
    ctx: ScanContext,
    host: str,
    port: int,
    module: str,
    output: Path,
) -> None:
    if not output.is_file():
        return
    text = output.read_text(encoding="utf-8", errors="replace")
    writer = ctx.finding_writer()
    for match in MSF_LINE.finditer(text):
        line = match.group(1).strip()
        if len(line) < 4:
            continue
        severity = "medium" if MSF_VULN.search(line) else "info"
        name = f"metasploit {module.split('/')[-1]}: {line[:160]}"
        if module.endswith("/redis_server") and "Found redis" in line:
            # The module only prints this when Redis answered without a password.
            severity, name = "high", "Redis accepts connections without a password"
        writer.emit(
            Finding(
                severity=severity,
                name=name,
                hostname=host,
                url=f"{host}:{port}",
                evidence=line,
                source="metasploit",
                source_file=output.name,
                metadata={"module": module, "port": port},
            )
        )


def run_host_scanners(
    ctx: ScanContext,
    host: str,
    nmap_xml: Path,
    out_dir: Path,
) -> bool:
    msf = which("msfconsole")
    if not msf:
        ctx.log("msfconsole missing, skip Metasploit pass")
        return False

    out_dir.mkdir(parents=True, exist_ok=True)
    services = parse_nmap_services(nmap_xml)
    if not services:
        ctx.log(f"metasploit: no open services in {nmap_xml.name}")
        return False

    _import_nmap(ctx, host, nmap_xml, out_dir)

    timeout = int(ctx.options.get("msf_module_timeout", 420))
    max_modules = int(ctx.options.get("msf_max_modules", 12))
    ran: list[dict[str, str | int]] = []

    for svc in services:
        for module in modules_for_service(ctx, svc.port, svc.service):
            if len(ran) >= max_modules:
                ctx.log(f"metasploit: module cap ({max_modules}) reached for {host}")
                break
            slug = _module_slug(module)
            output = out_dir / f"{svc.port}-{slug}.txt"
            ctx.log(f"metasploit {module} on {host}:{svc.port}")
            script = _write_resource_script(host, svc.port, module)
            try:
                rc, text = _run_msfconsole(ctx, script, timeout=timeout)
            finally:
                script.unlink(missing_ok=True)
            output.write_text(text, encoding="utf-8", errors="replace")
            _import_module_output(ctx, host, svc.port, module, output)
            ran.append({"port": svc.port, "module": module, "exit_code": rc})
            if rc != 0:
                ctx.log(f"metasploit {module} failed on {host}:{svc.port} (exit {rc}); see {output.name}")
        if len(ran) >= max_modules:
            break

    summary_path = out_dir / "summary.json"
    summary_path.write_text(
        json.dumps({"host": host, "modules": ran}, indent=2),
        encoding="utf-8",
    )
    ctx.log(f"metasploit finished {len(ran)} module(s) on {host}")
    return bool(ran) and all(row["exit_code"] == 0 for row in ran)
