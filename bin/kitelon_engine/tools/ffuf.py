"""ffuf directory brute-force wrapper."""


import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from kitelon_engine.context import ScanContext
from kitelon_engine.tools.base import run_cmd, which

# Technology names (webtech / httpx -tech-detect), matched as whole lowercase words.
_STACK_EXTENSIONS: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (("php", "wordpress", "drupal", "joomla", "laravel", "magento", "symfony", "codeigniter"), (".php",)),
    (("asp.net", "aspnet", "microsoft-iis", "sharepoint"), (".aspx", ".asp", ".ashx")),
    (("java", "jsp", "tomcat", "jboss", "wildfly", "jetty", "spring", "struts", "weblogic", "websphere"), (".jsp", ".do", ".action")),
    (("coldfusion",), (".cfm",)),
    (("perl", "mod_perl", "cgi"), (".pl", ".cgi")),
)
_TOKEN_SPLIT = re.compile(r"[\s:/,()\[\]]+")


def extensions_for_stack(techs: list[str]) -> list[str]:
    """ffuf ``-e`` extensions for the detected technologies (empty when nothing matches)."""
    words = {w for t in techs if t for w in _TOKEN_SPLIT.split(t.lower()) if w}
    found: list[str] = []
    for names, exts in _STACK_EXTENSIONS:
        if words.intersection(names):
            found.extend(e for e in exts if e not in found)
    return found


def build_ffuf_args(
    ffuf_bin: str,
    url: str,
    wordlist: Path,
    output: Path,
    *,
    threads: int,
    extensions: list[str] | None = None,
    recursion_depth: int = 0,
) -> list[str]:
    args = [
        ffuf_bin,
        "-u",
        f"{url.rstrip('/')}/FUZZ",
        "-w",
        str(wordlist),
        "-of",
        "json",
        "-o",
        str(output),
        "-t",
        str(min(threads, 40)),
        "-mc",
        "200,204,301,302,307,401,403",
        "-ac",
        "-noninteractive",
    ]
    if extensions:
        args.extend(["-e", ",".join(extensions)])
    if recursion_depth > 0:
        args.extend(["-recursion", "-recursion-depth", str(recursion_depth)])
    if url.startswith("https"):
        args.append("-k")
    return args


def run_ffuf(
    ctx: ScanContext,
    url: str,
    wordlist: Path,
    output: Path,
    *,
    extensions: list[str] | None = None,
    recursion_depth: int = 0,
    timeout: int = 3600,
) -> bool:
    ffuf_bin = which("ffuf")
    if not ffuf_bin or not wordlist.is_file():
        ctx.log("ffuf or wordlist unavailable, skip ffuf")
        return False

    output.parent.mkdir(parents=True, exist_ok=True)
    args = build_ffuf_args(
        ffuf_bin,
        url,
        wordlist,
        output,
        threads=ctx.threads,
        extensions=extensions,
        recursion_depth=recursion_depth,
    )
    ext_note = f" ext={','.join(extensions)}" if extensions else ""
    rec_note = f" recursion={recursion_depth}" if recursion_depth else ""
    ctx.log(f"running ffuf on {url} wordlist={wordlist.name}{ext_note}{rec_note}")
    run_cmd(args, timeout=timeout)
    if not output.is_file():
        return False
    dropped = drop_soft_404(output)
    if dropped:
        ctx.log(f"ffuf on {url}: dropped {dropped} soft-404 hit(s) that -ac missed")
    return True


# A response shape (status, words, lines) seen on this many paths is a catch-all
# page (soft 404, bot challenge), not content. Redirects are kept: a directory
# redirect has the same shape for every real directory.
SOFT404_MIN_HITS = 50
_REDIRECTS = {301, 302, 303, 307, 308}


def drop_soft_404(path: Path, min_hits: int = SOFT404_MIN_HITS) -> int:
    """Remove catch-all hits from an ffuf ``-of json`` file; return how many.

    ``-ac`` calibrates on exact sizes, so a challenge page whose size shifts by a
    byte (e.g. Anubis) can come back as thousands of 200s with identical word and
    line counts.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return 0
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        return 0
    results = data["results"]
    shapes = Counter(_shape(r) for r in results if isinstance(r, dict) and r.get("status") not in _REDIRECTS)
    catch_all = {shape for shape, count in shapes.items() if count >= min_hits}
    if not catch_all:
        return 0
    kept = [r for r in results if not (isinstance(r, dict) and r.get("status") not in _REDIRECTS and _shape(r) in catch_all)]
    data["results"] = kept
    data["kitelon_soft404"] = [
        {"status": s, "words": w, "lines": n, "dropped": shapes[(s, w, n)]} for s, w, n in sorted(catch_all, key=str)
    ]
    path.write_text(json.dumps(data), encoding="utf-8")
    return len(results) - len(kept)


def _shape(row: dict[str, Any]) -> tuple[Any, Any, Any]:
    return (row.get("status"), row.get("words"), row.get("lines"))


def parse_ffuf_json(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return []
    hits: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
        if isinstance(data, list):
            hits = data
        elif isinstance(data, dict):
            if "results" in data:
                hits = data.get("results", [])
            elif data.get("url"):
                hits = [data]
            else:
                hits = []
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                hits.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    rows: list[dict[str, Any]] = []
    for item in hits:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or item.get("input", {}).get("FUZZ", ""))
        status = item.get("status") or item.get("statuscode")
        rows.append({"url": url, "status": status, "length": item.get("length")})
    return rows
