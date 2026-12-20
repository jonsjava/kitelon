

from pathlib import Path

from kitelon_engine.context import ScanContext
from kitelon_engine.tools.base import iter_json_lines, run_cmd, tool_path


def build_katana_args(katana: str, url: str, json_out: Path, *, depth: int = 3) -> list[str]:
    """Crawl ``url`` to ``depth``, parsing JavaScript and known files, scoped to the host."""
    return [
        katana,
        "-u",
        url,
        "-jsonl",
        "-o",
        str(json_out),
        "-silent",
        "-d",
        str(depth),
        "-jc",
        "-kf",
        "all",
        "-fs",
        "fqdn",
    ]


def crawl_urls(ctx: ScanContext, url: str, output: Path, *, depth: int = 3) -> list[str]:
    katana = tool_path(ctx, "katana", "katana not found, skip crawl")
    if not katana:
        return []

    json_out = output.with_suffix(".json")
    json_out.parent.mkdir(parents=True, exist_ok=True)
    args = build_katana_args(katana, url, json_out, depth=depth)
    ctx.log(f"running katana on {url} depth={depth}")
    result = run_cmd(args, timeout=1800)
    if result.returncode != 0:
        ctx.log(f"katana exited {result.returncode} on {url}: {(result.stderr or '').strip()[:200]}")
    output.parent.mkdir(parents=True, exist_ok=True)
    urls: list[str] = []
    if json_out.is_file():
        if json_out != output:
            output.write_text(json_out.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
        for row in iter_json_lines(json_out):
            endpoint = row.get("url") or row.get("request", {}).get("endpoint")
            if endpoint:
                urls.append(str(endpoint))
    return sorted(set(urls))
