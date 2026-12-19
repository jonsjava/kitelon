"""Shared pipeline steps."""

import json
from collections.abc import Callable
from functools import partial
from pathlib import Path

from kitelon_engine.artifacts import Manifest
from kitelon_engine.checks.headers import check_headers
from kitelon_engine.context import ScanContext
from kitelon_engine.depth import resolve_wordlist, scan_depth, wordlist_dir
from kitelon_engine.runs import COVERED_OK, COVERED_SKIPPED, record_coverage, status_from_result
from kitelon_engine.tools import (
    ffuf,
    gobuster,
    gowitness,
    httpx,
    katana,
    metasploit,
    naabu,
    nikto,
    nmap,
    nuclei,
    smb,
    testssl,
    tlsx,
    wafw00f,
    webtech,
)
from kitelon_engine.tools.base import which
from kitelon_engine.tools.nmap_parse import import_nmap_enrichment, parse_open_ports
from kitelon_engine.web_targets import base_url, default_scheme

# ffuf timeout and recursion per SCAN_DEPTH.
_FFUF_TIMEOUT = {"quick": 1800, "standard": 3600, "deep": 10800}


def _opt(ctx: ScanContext, key: str, default: bool = True) -> bool:
    value = ctx.options.get(key, default)
    if value is None:
        return default
    return bool(value)


def _url_live(httpx_out: Path) -> bool:
    if not httpx_out.is_file():
        return False
    text = httpx_out.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return False
    first = text.splitlines()[0]
    return any(code in first for code in ("200", "301", "302", "401", "403"))


def _run_step(
    manifest: Manifest,
    step: str,
    out: Path,
    work: Callable[[], object],
    *,
    host: str | None = None,
    source: str | None = None,
    port: int | None = None,
) -> None:
    """Run one step unless resume says it's done; record run coverage if host/source given."""
    ctx = manifest.ctx
    if manifest.should_skip(step, out):
        if host and source:
            record_coverage(ctx, host=host, source=source, port=port, step=step, status=COVERED_SKIPPED)
        return
    result = work()
    if host and source:
        record_coverage(
            ctx, host=host, source=source, port=port, step=step, status=status_from_result(result, out)
        )
    manifest.step_done(step, str(out.relative_to(ctx.loot_root)))


def write_ports_json(
    manifest: Manifest, host: str, ports: list[int], udp_ports: list[int] | None = None
) -> Path:
    out = manifest.artifact_path("ports", f"{host}.json")
    data: dict[str, object] = {"host": host, "ports": ports}
    if udp_ports is not None:
        data["udp_ports"] = udp_ports
    out.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return out


def _stack_techs(webtech_out: Path, httpx_out: Path) -> list[str]:
    names = [t["name"] for t in webtech.parse_webtech_json(webtech_out)]
    return names + httpx.parse_tech_text(httpx_out)


def web_stack(
    ctx: ScanContext,
    manifest: Manifest,
    host: str,
    ports: list[int] | None = None,
    schemes: dict[int, str] | None = None,
) -> None:
    """Web checks per port; ``schemes`` maps port -> http/https (default by port number)."""
    ports = ports or [80, 443]
    schemes = schemes or {}
    depth = scan_depth(ctx.options)
    wordlist, preferred = resolve_wordlist(wordlist_dir(ctx.options, ctx.install_dir), depth)
    if not preferred:
        ctx.log(f"SCAN_DEPTH={depth} wordlist not installed, using {wordlist.name}")
    use_ffuf = _opt(ctx, "enable_ffuf") and bool(which("ffuf"))

    for port in ports:
        scheme = schemes.get(port) or default_scheme(port)
        url = base_url(scheme, host, port)
        httpx_out = manifest.artifact_path("web", host, f"httpx-{port}.txt")

        def run(
            enabled: bool,
            name: str,
            out: Path,
            work: Callable[[], object],
            source: str,
            _port: int = port,
        ) -> None:
            if enabled:
                _run_step(manifest, name, out, work, host=host, source=source, port=_port)

        run(_opt(ctx, "enable_httpx"), f"httpx-{host}-{port}", httpx_out, partial(httpx.probe_url, ctx, url, httpx_out), "httpx")

        webtech_out = manifest.artifact_path("web", host, f"webtech-{port}.json")
        run(_opt(ctx, "enable_webtech"), f"webtech-{host}-{port}", webtech_out, partial(webtech.run_webtech, ctx, url, webtech_out), "webtech")

        shot = manifest.artifact_path("screenshots", f"{host}-{port}.png")
        run(_opt(ctx, "enable_gowitness") and _url_live(httpx_out), f"gowitness-{host}-{port}", shot, partial(gowitness.capture_screenshot, ctx, url, shot), "gowitness")

        waf_out = manifest.artifact_path("web", host, f"waf-{port}.txt")
        run(_opt(ctx, "enable_wafw00f"), f"waf-{host}-{port}", waf_out, partial(wafw00f.detect_waf, ctx, url, waf_out), "wafw00f")

        title_out = manifest.artifact_path("web", host, "title.txt")
        if httpx_out.is_file() and not title_out.is_file():
            title_out.write_text(httpx_out.read_text(errors="replace")[:500], encoding="utf-8")

        headers_step = f"headers-{host}-{port}"
        if not manifest.is_step_done(headers_step):
            header_findings = check_headers(ctx, url, host)
            record_coverage(
                ctx,
                host=host,
                source="header_check",
                port=port,
                step=headers_step,
                status=COVERED_OK if header_findings is not None else "failed",
            )
            manifest.step_done(headers_step)

        nuclei_out = manifest.artifact_path("tools", "nuclei", f"{host}-{port}.txt")
        run(_opt(ctx, "enable_nuclei"), f"nuclei-{host}-{port}", nuclei_out, partial(nuclei.run_nuclei, ctx, url, nuclei_out), "nuclei")

        katana_out = manifest.artifact_path("tools", "katana", f"{host}-{port}.json")
        run(_opt(ctx, "enable_katana"), f"katana-{host}-{port}", katana_out, partial(katana.crawl_urls, ctx, url, katana_out, depth=2 if depth == "quick" else 3), "katana")

        ssl_out = manifest.artifact_path("ssl", f"{host}-{port}.json")
        run(scheme == "https" and _opt(ctx, "enable_testssl"), f"testssl-{host}-{port}", ssl_out, partial(testssl.run_testssl, ctx, host, port, ssl_out), "testssl")

        tlsx_out = manifest.artifact_path("ssl", f"{host}-{port}-tlsx.json")
        run(scheme == "https" and _opt(ctx, "enable_tlsx"), f"tlsx-{host}-{port}", tlsx_out, partial(tlsx.probe_tls, ctx, host, port, tlsx_out), "tlsx")

        nikto_out = manifest.artifact_path("tools", "nikto", f"{host}-{port}.json")
        run(_opt(ctx, "enable_nikto") and _url_live(httpx_out), f"nikto-{host}-{port}", nikto_out, partial(nikto.run_nikto, ctx, url, nikto_out), "nikto")

        # One brute-force pass per port: ffuf when available, else dirsearch/gobuster.
        if use_ffuf:
            ffuf_out = manifest.artifact_path("tools", "ffuf", f"{host}-{port}.json")
            live = _url_live(httpx_out) or not _opt(ctx, "enable_httpx")
            ffuf_work = partial(
                ffuf.run_ffuf,
                ctx,
                url,
                wordlist,
                ffuf_out,
                extensions=ffuf.extensions_for_stack(_stack_techs(webtech_out, httpx_out)),
                recursion_depth=1 if depth == "deep" else 0,
                timeout=_FFUF_TIMEOUT[depth],
            )
            if not live:
                ctx.log(f"skipping ffuf on {url}: httpx did not report it live")
            run(live, f"ffuf-{host}-{port}", ffuf_out, ffuf_work, "ffuf")
        else:
            brute_out = manifest.artifact_path("tools", "gobuster", f"{host}-{port}.txt")
            run(_opt(ctx, "enable_dirsearch") or _opt(ctx, "enable_gobuster"), f"brute-{host}-{port}", brute_out, partial(gobuster.run_dirsearch, ctx, url, wordlist, brute_out), "dirbrute")


def ssl_stack(ctx: ScanContext, manifest: Manifest, host: str, port: int = 443) -> None:
    """Run SSL/TLS checks (testssl + tlsx) for a single host:port.

    Mirrors the TLS steps inside ``web_stack`` so modes that do not run the
    full web stack on every host (e.g. full-audit across recon-discovered
    hosts) can still cover SSL/TLS. Step ids match ``web_stack`` so results
    dedupe and the loot lands in the same ``ssl/`` artifact layout.
    """
    ssl_out = manifest.artifact_path("ssl", f"{host}-{port}.json")
    if _opt(ctx, "enable_testssl"):
        _run_step(
            manifest,
            f"testssl-{host}-{port}",
            ssl_out,
            partial(testssl.run_testssl, ctx, host, port, ssl_out),
            host=host,
            source="testssl",
            port=port,
        )

    tlsx_out = manifest.artifact_path("ssl", f"{host}-{port}-tlsx.json")
    if _opt(ctx, "enable_tlsx"):
        _run_step(
            manifest,
            f"tlsx-{host}-{port}",
            tlsx_out,
            partial(tlsx.probe_tls, ctx, host, port, tlsx_out),
            host=host,
            source="tlsx",
            port=port,
        )


def service_stack(ctx: ScanContext, manifest: Manifest, host: str, ports: list[int]) -> None:
    if 445 in ports and (_opt(ctx, "enable_enum4linux") or _opt(ctx, "enable_smbmap")):
        enum_out = manifest.artifact_path("tools", "smb", f"{host}-enum4linux.json")
        if _opt(ctx, "enable_enum4linux"):
            _run_step(manifest, f"enum4linux-{host}", enum_out, partial(smb.run_enum4linux, ctx, host, enum_out), host=host, source="enum4linux-ng", port=445)
        smbmap_out = manifest.artifact_path("tools", "smb", f"{host}-smbmap.txt")
        if _opt(ctx, "enable_smbmap"):
            _run_step(manifest, f"smbmap-{host}", smbmap_out, partial(smb.run_smbmap, ctx, host, smbmap_out), host=host, source="smbmap", port=445)

    if 22 in ports and _opt(ctx, "enable_ssh_audit"):
        ssh_out = manifest.artifact_path("tools", "ssh", f"{host}-22.txt")
        _run_step(manifest, f"ssh-audit-{host}", ssh_out, partial(smb.run_ssh_audit, ctx, host, 22, ssh_out), host=host, source="ssh-audit", port=22)


def _udp_pass(ctx: ScanContext, manifest: Manifest, host: str) -> list[int] | None:
    """Top-50 UDP scan in deep mode (resumable); None when not run."""
    if scan_depth(ctx.options) != "deep" or ctx.mode == "stealth":
        return None
    udp_xml = manifest.artifact_path("nmap", f"{host}-udp.xml")
    _run_step(manifest, f"nmap-udp-{host}", udp_xml, partial(nmap.udp_scan, ctx, host, udp_xml), host=host, source="nmap-udp")
    return parse_open_ports(udp_xml)


def port_discovery(ctx: ScanContext, manifest: Manifest, host: str, *, full: bool = False) -> list[int]:
    """naabu finds open TCP ports, then nmap -sV -sC scans only those.

    naabu covers every port (top 1000 for SCAN_DEPTH=quick or stealth mode;
    ``full`` always means every port). Without naabu, or when it finds
    nothing, nmap scans its own range as before. Deep adds top-50 UDP.
    """
    xml_out = manifest.artifact_path("nmap", f"{host}.xml")
    step = f"nmap-{'full' if full else 'default'}-{host}"
    if manifest.should_skip(step, xml_out):
        record_coverage(ctx, host=host, source="nmap", step=step, status=COVERED_SKIPPED)
        _udp_pass(ctx, manifest, host)
        return parse_open_ports(xml_out)

    fast = ctx.mode == "stealth"
    depth = scan_depth(ctx.options)
    naabu_ports: list[int] = []
    if _opt(ctx, "enable_naabu"):
        naabu_out = manifest.artifact_path("tools", "naabu", f"{host}.json")
        naabu_step = f"naabu-{host}"
        if manifest.should_skip(naabu_step, naabu_out):
            naabu_ports = naabu.parse_naabu_json(naabu_out)
        else:
            all_ports = full or (depth != "quick" and not fast)
            naabu_ports = naabu.run_naabu(ctx, host, naabu_out, all_ports=all_ports)
            record_coverage(
                ctx, host=host, source="naabu", step=naabu_step,
                status=status_from_result(naabu_ports, naabu_out),
            )
            if naabu_out.is_file():
                manifest.step_done(naabu_step, str(naabu_out.relative_to(ctx.loot_root)))
            if not naabu_ports:
                ctx.log(f"naabu found no open ports on {host}, nmap scans its default range")

    os_detect = bool(ctx.options.get("enable_os_detect", True)) and not fast
    vulners = bool(ctx.options.get("enable_vulners", True)) and not fast

    if naabu_ports:
        nmap_ok = nmap.port_scan(
            ctx,
            host,
            xml_out,
            ports=nmap.format_ports(naabu_ports),
            fast=fast,
            os_detect=os_detect,
            vulners=vulners,
        )
    elif full:
        nmap_ok = nmap.full_port_scan(ctx, host, xml_out)
    else:
        nmap_ok = nmap.port_scan(
            ctx,
            host,
            xml_out,
            fast=fast,
            os_detect=os_detect,
            vulners=vulners,
        )
    nmap_status = status_from_result(nmap_ok, xml_out)
    record_coverage(ctx, host=host, source="nmap", step=step, status=nmap_status)
    if vulners and nmap.vulners_available():
        # CVE findings come from the vulners NSE script inside this nmap pass.
        record_coverage(ctx, host=host, source="nmap-vulners", step=step, status=nmap_status)
    manifest.step_done(step, str(xml_out.relative_to(ctx.loot_root)))

    os_out = manifest.artifact_path("nmap", f"osfingerprint-{host}.txt")
    import_nmap_enrichment(ctx, host, xml_out, os_artifact=os_out)

    ports = parse_open_ports(xml_out)
    if naabu_ports:
        ports = sorted(set(ports) | set(naabu_ports))
    write_ports_json(manifest, host, ports, _udp_pass(ctx, manifest, host))
    service_stack(ctx, manifest, host, ports)

    if _opt(ctx, "enable_metasploit") and ctx.mode != "stealth":
        msf_dir = manifest.artifact_path("tools", "metasploit", host)
        msf_summary = msf_dir / "summary.json"
        msf_step = f"metasploit-{host}"
        if not manifest.should_skip(msf_step, msf_summary):
            msf_ok = metasploit.run_host_scanners(ctx, host, xml_out, msf_dir)
            record_coverage(
                ctx, host=host, source="metasploit", step=msf_step,
                status=status_from_result(msf_ok, msf_summary),
            )
            if msf_ok:
                manifest.step_done(msf_step, str(msf_summary.relative_to(ctx.loot_root)))

    return ports


def recon_pass(ctx: ScanContext, manifest: Manifest) -> list[str]:
    from kitelon_engine.pipeline_hooks import recon as recon_hooks
    from kitelon_engine.plugin_registry import get_registry

    registry = get_registry(str(ctx.install_dir))
    hosts = recon_hooks.run_recon_pipeline(ctx, manifest, registry)

    domains_json = manifest.artifact_path("recon", "domains.json")
    domains_json.write_text(json.dumps({"domain": ctx.target, "hosts": hosts}, indent=2), encoding="utf-8")
    return hosts
