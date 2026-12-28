"""Mode runners that share the same Manifest / loot / complete sequence."""

from kitelon_engine.artifacts import Manifest
from kitelon_engine.context import ScanContext
from kitelon_engine.pipelines.steps import port_discovery, recon_pass, web_stack
from kitelon_engine.runs import record_coverage, status_from_result
from kitelon_engine.tools import httpx, nmap, nuclei
from kitelon_engine.web_targets import discover_web_targets


def _begin(ctx: ScanContext, message: str) -> Manifest:
    manifest = Manifest(ctx)
    ctx.ensure_dirs()
    ctx.log(message)
    return manifest


def _complete(manifest: Manifest) -> int:
    manifest.data["status"] = "completed"
    manifest.save()
    return 0


def _web_on_discovered(
    ctx: ScanContext,
    manifest: Manifest,
    ports: list[int],
    *,
    fallback: list[tuple[int, str]] | None = None,
    limit: int | None = None,
) -> None:
    """Run the web stack on every HTTP(S) service port_discovery found.

    Ports and schemes come from nmap service names plus an httpx sweep, so web
    servers on 8080, 8443, 3000, ... are covered with the right scheme.
    """
    targets = discover_web_targets(ctx, manifest, ctx.target, ports) or list(fallback or [])
    if limit is not None:
        # Prefer TLS when only some ports are scanned (stealth).
        targets = sorted(targets, key=lambda t: (t[1] != "https", t[0]))[:limit]
    if targets:
        web_stack(ctx, manifest, ctx.target, [p for p, _ in targets], dict(targets))


def normal(ctx: ScanContext) -> int:
    manifest = _begin(ctx, f"starting normal scan for {ctx.target}")
    if ctx.options.get("recon"):
        recon_pass(ctx, manifest)
    if ctx.options.get("osint"):
        from kitelon_engine.pipelines import osint as osint_pipeline

        osint_pipeline.run(ctx)
    ports = port_discovery(ctx, manifest, ctx.target, full=bool(ctx.options.get("fullportscan")))
    _web_on_discovered(ctx, manifest, ports, fallback=[(80, "http")])
    return _complete(manifest)


def stealth(ctx: ScanContext) -> int:
    manifest = _begin(ctx, f"starting stealth scan for {ctx.target}")
    ctx.options.setdefault("threads", 5)
    ports = port_discovery(ctx, manifest, ctx.target, full=False)
    _web_on_discovered(ctx, manifest, ports, fallback=[(443, "https")], limit=1)
    return _complete(manifest)


def web(ctx: ScanContext) -> int:
    manifest = _begin(ctx, f"starting web scan for {ctx.target}")
    web_stack(ctx, manifest, ctx.target, [80, 443])
    return _complete(manifest)


def web_http(ctx: ScanContext) -> int:
    port = ctx.port or 80
    manifest = _begin(ctx, f"starting web HTTP port scan for {ctx.target}:{port}")
    web_stack(ctx, manifest, ctx.target, [port], {port: "http"})
    return _complete(manifest)


def web_https(ctx: ScanContext) -> int:
    port = ctx.port or 443
    manifest = _begin(ctx, f"starting web HTTPS port scan for {ctx.target}:{port}")
    web_stack(ctx, manifest, ctx.target, [port], {port: "https"})
    return _complete(manifest)


def allports(ctx: ScanContext) -> int:
    manifest = _begin(ctx, f"starting full port scan for {ctx.target}")
    ports = port_discovery(ctx, manifest, ctx.target, full=True)
    _web_on_discovered(ctx, manifest, ports)
    return _complete(manifest)


def ports_only(ctx: ScanContext) -> int:
    manifest = _begin(ctx, f"starting ports-only scan for {ctx.target}")
    port_discovery(ctx, manifest, ctx.target, full=True)
    return _complete(manifest)


def ports_quick(ctx: ScanContext) -> int:
    manifest = _begin(ctx, f"starting ports-quick scan for {ctx.target}")
    ctx.options["scan_depth"] = "quick"  # naabu top 1000 ports, no UDP
    port_discovery(ctx, manifest, ctx.target, full=False)
    return _complete(manifest)


def port(ctx: ScanContext) -> int:
    scan_port = ctx.port or 80
    manifest = _begin(ctx, f"scanning port {scan_port} on {ctx.target}")
    xml_out = manifest.artifact_path("nmap", f"{ctx.target}.xml")
    step = f"port-{ctx.target}-{scan_port}"
    if not manifest.should_skip(step, xml_out):
        ok = nmap.port_scan(ctx, ctx.target, xml_out, ports=str(scan_port))
        record_coverage(
            ctx, host=ctx.target, source="nmap", port=scan_port, step=step,
            status=status_from_result(ok, xml_out),
        )
        manifest.step_done(step, str(xml_out.relative_to(ctx.loot_root)))
    return _complete(manifest)


def recon(ctx: ScanContext) -> int:
    manifest = _begin(ctx, f"starting recon for {ctx.target}")
    hosts = recon_pass(ctx, manifest)
    cap = int(ctx.options.get("max_hosts", 50))
    for host in hosts[:cap]:
        port_discovery(ctx, manifest, host, full=False)
    return _complete(manifest)


def vuln(ctx: ScanContext) -> int:
    manifest = _begin(ctx, f"starting vuln scan for {ctx.target}")
    for scheme, port in (("https", 443), ("http", 80)):
        url = f"{scheme}://{ctx.target}"
        httpx.probe_url(ctx, url, manifest.artifact_path("web", ctx.target, f"httpx-{port}.txt"))
        nuclei_out = manifest.artifact_path("tools", "nuclei", f"{ctx.target}-{port}.txt")
        ok = nuclei.run_nuclei(ctx, url, nuclei_out)
        record_coverage(
            ctx, host=ctx.target, source="nuclei", port=port, step=f"vuln-nuclei-{ctx.target}-{port}",
            status=status_from_result(ok, nuclei_out),
        )
    return _complete(manifest)
