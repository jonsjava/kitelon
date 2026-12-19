"""SCAN_DEPTH, wordlist tiers, web port/scheme selection and tool argument building."""

from __future__ import annotations

from pathlib import Path

import pytest
from kitelon_engine import depth as depth_mod
from kitelon_engine.artifacts import Manifest
from kitelon_engine.config import _config_from_merged, load_preset
from kitelon_engine.context import ScanContext
from kitelon_engine.pipelines import simple, steps
from kitelon_engine.tools import ffuf, httpx, katana, naabu, nmap
from kitelon_engine.web_targets import (
    base_url,
    default_scheme,
    parse_nmap_web_services,
    scheme_for_service,
    select_web_targets,
)

REPO = Path(__file__).resolve().parents[1]


def _ctx(install_dir: Path, mode: str = "normal", **options) -> ScanContext:
    return ScanContext(
        install_dir=install_dir,
        target="example.com",
        mode=mode,
        workspace="demo",
        options=options,
    )


# --- SCAN_DEPTH and wordlist tiers -------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("quick", "quick"), ("DEEP", "deep"), (" standard ", "standard"), ("", "standard"), ("huge", "standard"), (None, "standard")],
)
def test_normalize_depth(raw, expected):
    assert depth_mod.normalize_depth(raw) == expected


def test_config_reads_scan_depth(tmp_path):
    assert _config_from_merged({}, tmp_path)["scan_depth"] == "standard"
    assert _config_from_merged({"SCAN_DEPTH": "deep"}, tmp_path)["scan_depth"] == "deep"
    assert _config_from_merged({"SCAN_DEPTH": "bogus"}, tmp_path)["scan_depth"] == "standard"


def test_presets_set_scan_depth():
    assert load_preset(REPO, "stealth")["scan_depth"] == "quick"
    assert load_preset(REPO, "normal")["scan_depth"] == "standard"
    assert load_preset(REPO, "web")["scan_depth"] == "deep"


def _touch(directory: Path, *names: str) -> None:
    for name in names:
        (directory / name).write_text("admin\n", encoding="utf-8")


@pytest.mark.parametrize(
    ("depth", "expected"),
    [
        ("quick", "web-brute-common.txt"),
        ("standard", "web-brute-medium.txt"),
        ("deep", "web-brute-deep.txt"),
    ],
)
def test_resolve_wordlist_full_install(tmp_path, depth, expected):
    _touch(tmp_path, "web-brute-common.txt", "web-brute-medium.txt", "web-brute-large.txt", "web-api-endpoints.txt", "web-brute-deep.txt")
    path, preferred = depth_mod.resolve_wordlist(tmp_path, depth)
    assert path == tmp_path / expected
    assert preferred


def test_resolve_wordlist_falls_back(tmp_path):
    _touch(tmp_path, "web-brute-common.txt", "web-brute-large.txt")
    assert depth_mod.resolve_wordlist(tmp_path, "deep") == (tmp_path / "web-brute-large.txt", False)
    assert depth_mod.resolve_wordlist(tmp_path, "standard") == (tmp_path / "web-brute-common.txt", False)


def test_resolve_wordlist_nothing_installed(tmp_path):
    assert depth_mod.resolve_wordlist(tmp_path, "standard") == (tmp_path / "web-brute-common.txt", False)


def test_repo_ships_real_common_wordlist():
    lines = (REPO / "wordlists" / "web-brute-common.txt").read_text().splitlines()
    assert len(lines) > 4000
    assert "admin" in lines and ".git/HEAD" in lines


def test_install_pins_seclists_with_checksums():
    text = (REPO / "install.sh").read_text()
    assert 'KITELON_SECLISTS_COMMIT="5f007371eecc99c4a2c335b806f78cf5fc03cf57"' in text
    for name in ("web-brute-common.txt", "web-brute-medium.txt", "web-brute-large.txt", "web-api-endpoints.txt"):
        assert f"|{name}|" in text
    assert "/master/" not in text.split("install_wordlists()")[1].split("\n}\n")[0]


# --- web ports and schemes ---------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "tunnel", "expected"),
    [
        ("http", "", "http"),
        ("http", "ssl", "https"),
        ("https", "", "https"),
        ("ssl/http", "", "https"),
        ("http-proxy", "", "http"),
        ("http-alt", "", "http"),
        ("https-alt", "", "https"),
        ("http-mgmt", "ssl", "https"),
        ("http-rpc-epmap", "", None),
        ("ssh", "", None),
        ("ssl", "", None),
        ("", "", None),
    ],
)
def test_scheme_for_service(name, tunnel, expected):
    assert scheme_for_service(name, tunnel) == expected


NMAP_XML = """<?xml version="1.0"?>
<nmaprun><host><ports>
  <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
  <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
  <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
  <port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>
  <port protocol="tcp" portid="8443"><state state="open"/><service name="http" tunnel="ssl"/></port>
  <port protocol="tcp" portid="9000"><state state="closed"/><service name="http"/></port>
  <port protocol="tcp" portid="593"><state state="open"/><service name="http-rpc-epmap"/></port>
  <port protocol="udp" portid="161"><state state="open"/><service name="snmp"/></port>
</ports></host></nmaprun>
"""


def test_parse_nmap_web_services(tmp_path):
    xml = tmp_path / "host.xml"
    xml.write_text(NMAP_XML, encoding="utf-8")
    assert parse_nmap_web_services(xml) == {80: "http", 443: "https", 8080: "http", 8443: "https"}
    assert parse_nmap_web_services(tmp_path / "missing.xml") == {}


def test_parse_httpx_port_sweep(tmp_path):
    out = tmp_path / "httpx-ports.json"
    out.write_text(
        '{"url":"http://example.com:3000","scheme":"http","port":"3000"}\n'
        '{"url":"https://example.com:8443","scheme":"https","port":"8443"}\n'
        '{"url":"http://example.com:8443","scheme":"http","port":"8443"}\n'
        '{"url":"https://example.com"}\n'
        "not json\n",
        encoding="utf-8",
    )
    assert httpx.parse_probe_ports(out) == {3000: "http", 8443: "https", 443: "https"}


def test_select_web_targets_httpx_wins():
    nmap_web = {80: "http", 8443: "http"}
    httpx_web = {8443: "https", 3000: "http"}
    assert select_web_targets(nmap_web, httpx_web) == [(80, "http"), (3000, "http"), (8443, "https")]


def test_default_scheme_and_base_url():
    assert default_scheme(443) == "https"
    assert default_scheme(8443) == "https"
    assert default_scheme(8080) == "http"
    assert base_url("http", "h", 80) == "http://h"
    assert base_url("https", "h", 443) == "https://h"
    assert base_url("https", "h", 8443) == "https://h:8443"
    assert base_url("http", "h", 443) == "http://h:443"


# --- tool arguments ----------------------------------------------------------------


def test_naabu_args_all_ports_and_quick():
    full = naabu.build_naabu_args("naabu", "h", Path("o.json"), all_ports=True)
    assert full[full.index("-p") + 1] == "-"
    assert "-top-ports" not in full
    quick = naabu.build_naabu_args("naabu", "h", Path("o.json"), all_ports=False)
    assert quick[quick.index("-top-ports") + 1] == "1000"
    assert "-p" not in quick


def test_parse_naabu_json(tmp_path):
    out = tmp_path / "n.json"
    out.write_text('{"host":"h","port":443}\n{"port":{"Port":8080}}\n{"port":"22"}\n{"port":0}\nbad\n')
    assert naabu.parse_naabu_json(out) == [22, 443, 8080]


def test_nmap_args_explicit_ports_never_with_fast_flag():
    args = nmap.build_port_scan_args("nmap", "h", Path("o.xml"), ports="22,80", fast=True)
    assert "-F" not in args
    assert args[args.index("-p") + 1] == "22,80"
    assert args[-1] == "h"
    assert {"-sV", "-sC"} <= set(args)


def test_nmap_args_defaults():
    fast = nmap.build_port_scan_args("nmap", "h", Path("o.xml"), fast=True)
    assert "-F" in fast and "-p" not in fast
    normal = nmap.build_port_scan_args(
        "nmap", "h", Path("o.xml"), os_detect=True, vulners=True, have_vulners=True
    )
    assert normal[normal.index("-p") + 1] == "1-10000"
    assert "-O" in normal and "vulners" in normal


def test_nmap_udp_args():
    args = nmap.build_udp_scan_args("nmap", "h", Path("u.xml"))
    assert "-sU" in args
    assert args[args.index("--top-ports") + 1] == "50"
    assert nmap.format_ports([443, 22, 80, 22]) == "22,80,443"


def test_ffuf_args():
    args = ffuf.build_ffuf_args(
        "ffuf", "https://h:8443/", Path("w.txt"), Path("o.json"), threads=100,
        extensions=[".php"], recursion_depth=1,
    )
    assert args[args.index("-u") + 1] == "https://h:8443/FUZZ"
    assert "-ac" in args
    assert args[args.index("-e") + 1] == ".php"
    assert args[args.index("-recursion-depth") + 1] == "1" and "-recursion" in args
    assert args[args.index("-t") + 1] == "40"
    assert "-k" in args
    plain = ffuf.build_ffuf_args("ffuf", "http://h", Path("w.txt"), Path("o.json"), threads=5)
    assert "-e" not in plain and "-recursion" not in plain and "-k" not in plain


@pytest.mark.parametrize(
    ("techs", "expected"),
    [
        (["Nginx", "PHP:8.1"], [".php"]),
        (["WordPress"], [".php"]),
        (["Microsoft-IIS:10.0", "Microsoft ASP.NET"], [".aspx", ".asp", ".ashx"]),
        (["Apache Tomcat"], [".jsp", ".do", ".action"]),
        (["JavaScript", "jQuery"], []),
        ([], []),
    ],
)
def test_ffuf_extensions_for_stack(techs, expected):
    assert ffuf.extensions_for_stack(techs) == expected


def test_katana_args():
    args = katana.build_katana_args("katana", "https://h", Path("k.json"), depth=2)
    assert args[args.index("-d") + 1] == "2"
    assert "-jc" in args
    assert args[args.index("-kf") + 1] == "all"
    assert args[args.index("-fs") + 1] == "fqdn"


# --- pipeline wiring ---------------------------------------------------------------


def _quiet_web_tools(monkeypatch, calls: dict[str, list]):
    def record(name):
        def fn(*args, **kwargs):
            calls.setdefault(name, []).append((args, kwargs))
            return True
        return fn

    for module, attr in (
        (steps.httpx, "probe_url"),
        (steps.webtech, "run_webtech"),
        (steps.gowitness, "capture_screenshot"),
        (steps.wafw00f, "detect_waf"),
        (steps.nuclei, "run_nuclei"),
        (steps.katana, "crawl_urls"),
        (steps.testssl, "run_testssl"),
        (steps.tlsx, "probe_tls"),
        (steps.nikto, "run_nikto"),
        (steps.gobuster, "run_dirsearch"),
        (steps.ffuf, "run_ffuf"),
    ):
        monkeypatch.setattr(module, attr, record(f"{module.__name__.rsplit('.', 1)[-1]}.{attr}"))
    monkeypatch.setattr(steps, "check_headers", lambda *a, **k: None)


def test_web_stack_uses_scheme_ffuf_and_depth(tmp_path, monkeypatch):
    calls: dict[str, list] = {}
    _quiet_web_tools(monkeypatch, calls)
    monkeypatch.setattr(steps, "which", lambda name: f"/usr/bin/{name}")
    wl = tmp_path / "wl"
    wl.mkdir()
    _touch(wl, "web-brute-common.txt", "web-brute-deep.txt")
    ctx = _ctx(tmp_path, scan_depth="deep", wordlist_dir=str(wl), enable_ffuf=True,
               enable_katana=True, enable_httpx=False, enable_tlsx=False)
    manifest = Manifest(ctx)
    steps.web_stack(ctx, manifest, "example.com", [8443, 8080], {8443: "https", 8080: "http"})

    assert "gobuster.run_dirsearch" not in calls
    ffuf_calls = calls["ffuf.run_ffuf"]
    assert [c[0][1] for c in ffuf_calls] == ["https://example.com:8443", "http://example.com:8080"]
    assert ffuf_calls[0][0][2] == wl / "web-brute-deep.txt"
    assert ffuf_calls[0][1]["recursion_depth"] == 1
    assert [c[0][1:3] for c in calls["testssl.run_testssl"]] == [("example.com", 8443)]
    assert calls["katana.crawl_urls"][0][1]["depth"] == 3


def test_web_stack_falls_back_to_dirsearch_without_ffuf(tmp_path, monkeypatch):
    calls: dict[str, list] = {}
    _quiet_web_tools(monkeypatch, calls)
    monkeypatch.setattr(steps, "which", lambda name: None)
    ctx = _ctx(tmp_path, scan_depth="quick", enable_ffuf=True, enable_katana=True, enable_testssl=False)
    steps.web_stack(ctx, Manifest(ctx), "example.com", [80])
    assert "ffuf.run_ffuf" not in calls
    assert len(calls["gobuster.run_dirsearch"]) == 1
    assert calls["katana.crawl_urls"][0][1]["depth"] == 2


def _fake_nmap(calls: list, open_ports: list[int]):
    def port_scan(ctx, host, xml_out, **kwargs):
        calls.append(kwargs)
        rows = "".join(
            f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="http"/></port>'
            for p in open_ports
        )
        xml_out.write_text(f"<nmaprun><host><ports>{rows}</ports></host></nmaprun>")
        return True

    return port_scan


def _quiet_port_tools(monkeypatch):
    monkeypatch.setattr(steps, "import_nmap_enrichment", lambda *a, **k: (None, 0))
    monkeypatch.setattr(steps, "service_stack", lambda *a, **k: None)


def test_port_discovery_nmap_scans_naabu_ports(tmp_path, monkeypatch):
    _quiet_port_tools(monkeypatch)
    nmap_calls: list = []
    naabu_calls: list = []
    monkeypatch.setattr(steps.nmap, "port_scan", _fake_nmap(nmap_calls, [80, 8443]))

    def fake_naabu(ctx, host, out, *, all_ports):
        naabu_calls.append(all_ports)
        out.write_text('{"port":80}\n{"port":8443}\n')
        return [80, 8443]

    monkeypatch.setattr(steps.naabu, "run_naabu", fake_naabu)
    ctx = _ctx(tmp_path, scan_depth="standard", enable_naabu=True, enable_metasploit=False)
    ports = steps.port_discovery(ctx, Manifest(ctx), "example.com")
    assert ports == [80, 8443]
    assert naabu_calls == [True]
    assert nmap_calls[0]["ports"] == "80,8443"


def test_port_discovery_quick_uses_top_ports_and_no_udp(tmp_path, monkeypatch):
    _quiet_port_tools(monkeypatch)
    naabu_calls: list = []
    monkeypatch.setattr(steps.nmap, "port_scan", _fake_nmap([], [22]))
    monkeypatch.setattr(steps.nmap, "udp_scan", lambda *a, **k: pytest.fail("no UDP in quick"))

    def fake_naabu(ctx, host, out, *, all_ports):
        naabu_calls.append(all_ports)
        return []

    monkeypatch.setattr(steps.naabu, "run_naabu", fake_naabu)
    ctx = _ctx(tmp_path, scan_depth="quick", enable_naabu=True, enable_metasploit=False)
    steps.port_discovery(ctx, Manifest(ctx), "example.com")
    assert naabu_calls == [False]


def test_port_discovery_deep_adds_udp_and_resume_skips(tmp_path, monkeypatch):
    _quiet_port_tools(monkeypatch)
    nmap_calls: list = []
    udp_calls: list = []
    monkeypatch.setattr(steps.nmap, "port_scan", _fake_nmap(nmap_calls, [443]))

    def fake_udp(ctx, host, xml_out, **kwargs):
        udp_calls.append(host)
        xml_out.write_text(
            '<nmaprun><host><ports><port protocol="udp" portid="161"><state state="open"/>'
            "</port></ports></host></nmaprun>"
        )
        return True

    monkeypatch.setattr(steps.nmap, "udp_scan", fake_udp)
    monkeypatch.setattr(steps.naabu, "run_naabu", lambda *a, **k: [])
    ctx = _ctx(tmp_path, scan_depth="deep", enable_naabu=True, enable_metasploit=False)
    assert steps.port_discovery(ctx, Manifest(ctx), "example.com") == [443]
    ports_json = (ctx.artifacts_dir / "ports" / "example.com.json").read_text()
    assert '"udp_ports": [\n    161\n  ]' in ports_json
    assert nmap_calls[0].get("ports") is None  # naabu found nothing: nmap default range

    resumed = _ctx(tmp_path, scan_depth="deep", enable_naabu=True, enable_metasploit=False, resume=True)
    monkeypatch.setattr(steps.naabu, "run_naabu", lambda *a, **k: pytest.fail("resume reran naabu"))
    assert steps.port_discovery(resumed, Manifest(resumed), "example.com") == [443]
    assert len(nmap_calls) == 1 and len(udp_calls) == 1


def test_resume_reuses_naabu_ports_when_nmap_unfinished(tmp_path, monkeypatch):
    _quiet_port_tools(monkeypatch)
    nmap_calls: list = []
    monkeypatch.setattr(steps.nmap, "port_scan", _fake_nmap(nmap_calls, [8080]))
    monkeypatch.setattr(steps.naabu, "run_naabu", lambda *a, **k: pytest.fail("naabu rerun"))
    ctx = _ctx(tmp_path, enable_naabu=True, enable_metasploit=False, resume=True)
    naabu_out = ctx.artifacts_dir / "tools" / "naabu" / "example.com.json"
    naabu_out.parent.mkdir(parents=True)
    naabu_out.write_text('{"port":8080}\n')
    steps.port_discovery(ctx, Manifest(ctx), "example.com")
    assert nmap_calls[0]["ports"] == "8080"


def test_normal_mode_runs_web_on_discovered_ports(tmp_path, monkeypatch):
    seen: dict = {}
    monkeypatch.setattr(simple, "port_discovery", lambda ctx, manifest, host, full=False: [22, 80, 8443, 3000])

    def fake_sweep(ctx, host, ports, out):
        seen["swept"] = ports
        out.write_text('{"url":"https://example.com:8443","scheme":"https","port":"8443"}\n'
                       '{"url":"http://example.com:3000","scheme":"http","port":"3000"}\n')
        return True

    monkeypatch.setattr(httpx, "probe_ports", fake_sweep)
    monkeypatch.setattr(simple, "web_stack", lambda ctx, m, host, ports, schemes: seen.update(ports=ports, schemes=schemes))
    ctx = _ctx(tmp_path, enable_httpx=True)
    xml = ctx.artifacts_dir / "nmap" / "example.com.xml"
    xml.parent.mkdir(parents=True)
    xml.write_text(
        '<nmaprun><host><ports><port protocol="tcp" portid="80"><state state="open"/>'
        '<service name="http"/></port><port protocol="tcp" portid="8443"><state state="open"/>'
        '<service name="http"/></port></ports></host></nmaprun>'
    )
    simple.normal(ctx)
    assert seen["swept"] == [22, 80, 3000, 8443]
    assert seen["ports"] == [80, 3000, 8443]
    assert seen["schemes"] == {80: "http", 3000: "http", 8443: "https"}


def test_ports_quick_forces_quick_depth(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(
        simple, "port_discovery",
        lambda ctx, manifest, host, full=False: seen.setdefault("depth", ctx.options["scan_depth"]),
    )
    simple.ports_quick(_ctx(tmp_path, scan_depth="deep"))
    assert seen["depth"] == "quick"


# --- tool lookup prefers Kitelon's GOBIN over PATH -------------------------


def test_which_prefers_kitelon_gobin(tmp_path, monkeypatch):
    from kitelon_engine.tools import base

    gobin = tmp_path / "gobin"
    pathdir = tmp_path / "path"
    gobin.mkdir()
    pathdir.mkdir()
    for directory in (gobin, pathdir):
        tool = directory / "httpx"
        tool.write_text("#!/bin/sh\n", encoding="utf-8")
        tool.chmod(0o755)
    monkeypatch.setenv("PATH", str(pathdir))
    monkeypatch.setenv("KITELON_GOBIN", str(gobin))
    assert base.which("httpx") == str(gobin / "httpx")

    monkeypatch.setenv("KITELON_GOBIN", str(tmp_path / "missing"))
    assert base.which("httpx") == str(pathdir / "httpx")


def test_katana_uses_jsonl_flag(tmp_path):
    from kitelon_engine.tools.katana import build_katana_args

    args = build_katana_args("katana", "https://x", tmp_path / "k.json")
    assert "-jsonl" in args
    assert "-json" not in args


def test_install_relinks_go_tools_after_pip():
    text = (REPO / "install.sh").read_text(encoding="utf-8")
    main = text[text.index("\nmain() {"):]
    assert main.index("install_python_tools") < main.index("kitelon_relink_go_tools")


def test_drop_soft_404_removes_catch_all_page(tmp_path):
    import json as _json

    from kitelon_engine.tools.ffuf import drop_soft_404, parse_ffuf_json

    challenge = [
        {"url": f"https://x/p{i}", "status": 200, "length": 7058 + i % 3, "words": 874, "lines": 81}
        for i in range(60)
    ]
    redirects = [
        {"url": f"https://x/d{i}", "status": 301, "length": 230, "words": 14, "lines": 8} for i in range(60)
    ]
    real = [{"url": "https://x/server-status", "status": 403, "length": 332, "words": 21, "lines": 10}]
    path = tmp_path / "ffuf.json"
    path.write_text(_json.dumps({"commandline": "ffuf", "results": challenge + redirects + real}), encoding="utf-8")

    assert drop_soft_404(path) == 60
    urls = {row["url"] for row in parse_ffuf_json(path)}
    assert "https://x/server-status" in urls
    assert "https://x/d0" in urls  # directory redirects are kept
    assert not any(u.startswith("https://x/p") for u in urls)
    assert _json.loads(path.read_text())["kitelon_soft404"][0]["dropped"] == 60


def test_drop_soft_404_keeps_small_groups(tmp_path):
    import json as _json

    from kitelon_engine.tools.ffuf import drop_soft_404

    rows = [{"url": f"https://x/{i}", "status": 200, "length": 10, "words": 2, "lines": 1} for i in range(10)]
    path = tmp_path / "ffuf.json"
    path.write_text(_json.dumps({"results": rows}), encoding="utf-8")
    assert drop_soft_404(path) == 0
    assert len(_json.loads(path.read_text())["results"]) == 10
