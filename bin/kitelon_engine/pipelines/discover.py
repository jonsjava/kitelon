"""CIDR discovery pipeline."""

import ipaddress
import json

from kitelon_engine.artifacts import Manifest
from kitelon_engine.config import matches_scope_pattern
from kitelon_engine.context import ScanContext
from kitelon_engine.pipelines import simple
from kitelon_engine.tools import nmap

# Ranges up to this size (/16) are checked against OUT_OF_SCOPE before any packet is sent.
_MAX_EXCLUDE_CHECK = 65536


def run(ctx: ScanContext) -> int:
    manifest = Manifest(ctx)
    ctx.ensure_dirs()
    ctx.log(f"starting discover on {ctx.target}")

    try:
        network = ipaddress.ip_network(ctx.target, strict=False)
    except ValueError:
        ctx.log("invalid CIDR, falling back to normal scan")
        return simple.normal(ctx)

    # nmap -sn: the port scans use -Pn, which treats every address as up.
    sweep_xml = manifest.artifact_path("recon", "host-sweep.xml")
    patterns = list(ctx.options.get("out_of_scope") or [])
    exclude = None
    if patterns and network.num_addresses <= _MAX_EXCLUDE_CHECK:
        skipped = [str(ip) for ip in network if matches_scope_pattern(str(ip), patterns)]
        if skipped:
            ctx.log(f"OUT_OF_SCOPE: leaving out {len(skipped)} addresses in {network}")
            exclude = manifest.artifact_path("recon", "out-of-scope.txt")
            exclude.write_text("\n".join(skipped) + "\n", encoding="utf-8")
    live_hosts = [
        host
        for host in nmap.host_sweep(ctx, str(network), sweep_xml, ipv6=network.version == 6, exclude=exclude)
        if not matches_scope_pattern(host, patterns)
    ]
    ctx.log(f"{len(live_hosts)} live hosts in {network}")
    max_hosts = int(ctx.options.get("max_hosts", 256))
    if len(live_hosts) > max_hosts:
        ctx.log(f"MAX_HOSTS={max_hosts}: scanning the first {max_hosts} of {len(live_hosts)} live hosts")
        live_hosts = live_hosts[:max_hosts]

    hosts_file = manifest.artifact_path("recon", "live_hosts.json")
    hosts_file.write_text(json.dumps(live_hosts, indent=2), encoding="utf-8")

    for host in live_hosts:
        sub_ctx = ScanContext(
            install_dir=ctx.install_dir,
            target=host,
            mode="normal",
            workspace=ctx.workspace,
            job_id=ctx.job_id,
            scan_id=ctx.scan_id,
            options={**ctx.options, "fullportscan": False},
        )
        simple.normal(sub_ctx)

    manifest.data["status"] = "completed"
    manifest.save()
    return 0
