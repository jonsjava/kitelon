"""Whole scan modes, with stand-ins for the external tools.

The stand-ins replace subprocess.run and write what the real tools write, so the
pipelines, tool wrappers and result parsing all run for real. Nothing touches the network.
"""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.error
from email.message import Message
from pathlib import Path
from types import ModuleType, SimpleNamespace

import kitelon_scan
import pytest
from conftest import FIXTURES
from kitelon_engine import pipeline
from kitelon_engine.checks import headers
from kitelon_engine.context import OutOfScopeError, ScanContext
from kitelon_engine.pipelines.registry import PIPELINES, get_pipeline
from kitelon_engine.runs import iter_runs, load_coverage
from kitelon_engine.tools import (
    base,
    censys,
    ffuf,
    gobuster,
    gowitness,
    metasploit,
    nikto,
    nmap_parse,
    osint,
    shodan,
    smb,
    zap,
)
from kitelon_engine.tools import nmap as nmap_tool
from kitelon_engine.tools import testssl as testssl_tool

NMAP_XML = (FIXTURES / "nmap" / "full.xml").read_text(encoding="utf-8")
SWEEP_XML = '<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/></host></nmaprun>'
TOOLS = (
    "nmap", "naabu", "httpx", "webtech", "gowitness", "wafw00f", "nuclei", "katana", "tlsx", "nikto",
    "ffuf", "dirsearch", "gobuster", "enum4linux-ng", "smbmap", "ssh-audit", "msfconsole", "subfinder",
    "dnsx", "dnsrecon", "gau", "whois", "theHarvester",
)


class FakeTools:
    """Answers subprocess.run. ``calls`` lists (tool, args); ``broken`` tools write nothing."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, list[str]]] = []
        self.broken: set[str] = set()

    def names(self) -> list[str]:
        return [name for name, _ in self.calls]

    def run(self, args, **_kwargs):
        args = [str(a) for a in args]
        name = Path(args[0]).name
        if name.startswith(("python", "bash")):
            name = Path(args[1]).name
        self.calls.append((name, args))
        if name in self.broken:
            return subprocess.CompletedProcess(args, 1, "", f"{name}: broken")
        handler = getattr(self, "do_" + name.replace("-", "_").replace(".", "_"), None)
        return subprocess.CompletedProcess(args, 0, (handler(args) if handler else "") or "", "")

    @staticmethod
    def write(args, flag, text):
        path = Path(args[args.index(flag) + 1])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def do_nmap(self, args):
        self.write(args, "-oX", SWEEP_XML if "-sn" in args else NMAP_XML)

    def do_naabu(self, args):
        self.write(args, "-o", '{"port": 443}\n{"port": {"Port": 22}}\n{"port": "x"}\n')

    def do_httpx(self, args):
        if "-ports" in args:
            self.write(args, "-o", '{"url": "https://h:8443", "port": "8443"}\n{"url": "http://h"}\n{"scheme": "ftp"}\n')
            return ""
        return f"{args[args.index('-u') + 1]} [200] [Home] [PHP,Nginx]\n"

    def do_webtech(self, _args):
        return 'updating database\n{"https://h": {"tech": [{"name": "PHP", "version": "8.2"}]}}\n'

    def do_gowitness(self, args):
        (Path(args[args.index("--screenshot-path") + 1]) / "https---h.png").write_bytes(b"png")

    def do_wafw00f(self, args):
        return f"[+] The site {args[1]} is behind Cloudflare (Cloudflare Inc.) WAF.\n"

    def do_nuclei(self, _args):
        return "[cve-2024-1] [http] [critical] https://h/x\n\n[tech] [http] [info] https://h\n"

    def do_katana(self, args):
        self.write(args, "-o", '{"request": {"endpoint": "https://h/a"}}\n')

    def do_testssl_sh(self, args):
        self.write(args, "--jsonfile-pretty", "[]")

    def do_tlsx(self, _args):
        return '{"host": "h", "tls_version": "tls13"}'

    def do_nikto(self, args):
        if "-Format" in args:
            self.write(args, "-output", '{"vulnerabilities": [{"msg": "Old server"}, {"msg": ""}, 3]}')

    def do_ffuf(self, args):
        self.write(args, "-o", '{"results": [{"url": "https://h/admin", "status": 200, "words": 1, "lines": 1}]}')

    def do_enum4linux_ng(self, args):
        self.write(args, "-oJ", '{"shares": [{"name": "public"}], "users": ["bob"], "groups": "none"}')

    def do_smbmap(self, _args):
        return "public  READ, WRITE\n"

    def do_ssh_audit(self, _args):
        return "(kex) diffie-hellman-group1-sha1 -- [fail] broken\n(enc) aes -- [info] ok\n"

    def do_msfconsole(self, _args):
        return "[+] 192.0.2.10:443 - Server is VULNERABLE to CVE-2024-1\n[+] ok\n[*] done\n"

    def do_subfinder(self, args):
        self.write(args, "-o", "api.example.com\n")

    def do_dnsx(self, args):
        hosts = Path(args[args.index("-l") + 1]).read_text(encoding="utf-8").split()
        self.write(args, "-o", "\n".join(json.dumps({"host": h}) for h in hosts))

    def do_dnsrecon(self, args):
        self.write(args, "-j", "[]")

    def do_gau(self, _args):
        return "https://example.com/1\n\nhttps://example.com/2\n"

    def do_whois(self, _args):
        return "Domain Name: EXAMPLE.COM\n"

    def do_zap_scan_py(self, args):
        alerts = [{"alert": "XSS", "risk": "High", "url": "https://h/q"}, "skip"]
        Path(args[-1]).write_text(json.dumps({"site": [{"alerts": alerts}]}), encoding="utf-8")


@pytest.fixture
def engine(install, monkeypatch, tmp_path):
    """An install directory with every tool present, and no network."""
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    for name in TOOLS:
        path = tools_dir / name
        path.write_text("", encoding="utf-8")
        path.chmod(0o755)
    monkeypatch.setenv("KITELON_GOBIN", str(tools_dir))
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("KITELON_SCAN_MARKER_DIR", str(tmp_path / "markers"))
    monkeypatch.setenv("DB_ENABLED", "0")
    real = Path.is_file  # settings in /root are only readable by root
    monkeypatch.setattr(Path, "is_file", lambda self: not str(self).startswith("/root/") and real(self))

    (install / "wordlists").mkdir()
    (install / "wordlists" / "web-brute-common.txt").write_text("admin\n", encoding="utf-8")
    (install / "bin").mkdir()
    (install / "bin" / "zap-scan.py").write_text("", encoding="utf-8")
    (install / "plugins").mkdir()
    fake = FakeTools()
    testssl = install / "plugins" / "testssl.sh"
    testssl.write_text("", encoding="utf-8")
    monkeypatch.setattr(testssl_tool, "find_testssl_binary", lambda _dir=None: testssl)
    monkeypatch.setattr(subprocess, "run", fake.run)
    monkeypatch.setattr(nmap_tool, "vulners_available", lambda: True)
    monkeypatch.setattr(headers, "_fetch_headers", lambda url: {"server": "nginx"})
    return SimpleNamespace(install=install, fake=fake, tools=tools_dir, loot=install / "loot" / "workspace" / "demo")


def _scan(engine, mode, target="example.com", **options):
    code = pipeline.run_scan(target=target, mode=mode, workspace="demo", install_dir=engine.install, options=options)
    assert code == 0
    run, record = iter_runs(engine.loot)[-1]
    assert record["status"] == "completed"
    return {(c["host"], c["source"], c.get("port")): c["status"] for c in load_coverage(run)}


def _findings(engine):
    path = engine.loot / "findings.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.is_file() else []


def _ctx(engine, **options):
    ctx = ScanContext(engine.install, "example.com", "normal", "demo", options=options)
    ctx.ensure_dirs()
    return ctx


ALL_ON = {f"enable_{t}": True for t in ("nikto", "katana", "tlsx", "metagoofil")}
# What each mode must run, and one thing it must not.
MODES = {
    "normal": ({"naabu", "nmap", "httpx", "nuclei", "ffuf", "testssl.sh", "msfconsole", "smbmap", "ssh-audit", "nikto", "katana"}, "subfinder"),
    "stealth": ({"naabu", "nmap", "nuclei"}, "msfconsole"),
    "web": ({"httpx", "webtech", "wafw00f", "gowitness", "nuclei", "tlsx"}, "nmap"),
    "web-http": ({"httpx", "nuclei"}, "testssl.sh"),
    "web-https": ({"testssl.sh", "tlsx"}, "nmap"),
    "allports": ({"naabu", "nmap", "httpx"}, "subfinder"),
    "ports-only": ({"naabu", "nmap"}, "httpx"),
    "ports-quick": ({"naabu", "nmap"}, "httpx"),
    "port": ({"nmap"}, "naabu"),
    "recon": ({"subfinder", "dnsx", "dnsrecon", "gau", "nmap"}, "nuclei"),
    "osint": ({"whois", "theHarvester"}, "nmap"),
    "vuln": ({"httpx", "nuclei"}, "nmap"),
    "web-deep": ({"zap-scan.py", "nuclei"}, "nmap"),
    "full-audit": ({"whois", "subfinder", "nmap", "zap-scan.py", "testssl.sh"}, None),
}


@pytest.mark.parametrize("mode", sorted(MODES))
def test_mode_runs_its_tools(engine, mode):
    expected, never = MODES[mode]
    _scan(engine, mode, **ALL_ON)
    names = set(engine.fake.names())
    assert expected <= names
    assert never not in names


def test_every_mode_is_covered():
    batch = {m for m in PIPELINES if m.startswith("batch-")}
    assert set(MODES) | batch | {"discover"} == set(PIPELINES)
    with pytest.raises(ValueError, match="unknown scan mode"):
        get_pipeline("nope")


@pytest.mark.parametrize("mode", ["batch-ports", "batch-web", "batch-webdeep", "batch-vuln", "batch-ports-fast"])
def test_batch_scans_every_target(engine, mode, tmp_path):
    targets = tmp_path / "targets.txt"
    targets.write_text("a.example.com\n\nb.example.com\n", encoding="utf-8")
    covered = _scan(engine, mode, target_file=str(targets))
    assert {host for host, _, _ in covered} == {"a.example.com", "b.example.com"}


def test_discover_scans_hosts_that_answer(engine):
    covered = _scan(engine, "discover", target="192.0.2.0/28")
    assert {host for host, _, _ in covered} == {"192.0.2.10"}


def test_discover_with_a_single_host_is_a_normal_scan(engine):
    covered = _scan(engine, "discover", target="not-a-range.example.com")
    assert ("not-a-range.example.com", "nmap", None) in covered


def test_findings_from_a_normal_scan(engine):
    covered = _scan(engine, "normal", osint=True, recon=True, **ALL_ON)
    # 443 is https by nmap, 8443 only answers httpx.
    assert covered["example.com", "testssl", 443] == "ok"
    assert covered["example.com", "nuclei", 8443] == "ok"
    by_source = {}
    for row in _findings(engine):
        by_source.setdefault(row["source"], []).append(row)
    assert set(by_source) == {
        "nmap-vulners", "nuclei", "wafw00f", "header_check", "nikto", "enum4linux-ng", "smbmap", "ssh-audit", "metasploit",
    }
    cves = {r["name"].split()[-1]: r["severity"] for r in by_source["nmap-vulners"]}
    assert cves == {"CVE-2024-0001": "critical", "CVE-2024-0002": "info", "CVE-2024-0003": "medium", "CVE-2024-0004": "info"}
    assert {r["severity"] for r in by_source["nuclei"]} == {"critical", "info"}
    assert "medium" in {r["severity"] for r in by_source["metasploit"]}
    assert (engine.loot / "artifacts" / "nmap" / "osfingerprint-example.com.txt").read_text().startswith("Linux 5.X")
    assert (engine.loot / "artifacts" / "screenshots" / "example.com-443.png").is_file()


def test_resume_skips_finished_steps(engine):
    _scan(engine, "normal", recon=True, osint=True)
    engine.fake.calls.clear()
    covered = _scan(engine, "normal", recon=True, osint=True, resume=True)
    assert set(engine.fake.names()) <= {"theHarvester"}
    assert covered["example.com", "nmap", None] == "ok"  # still counts from the first pass


def test_deep_scan_adds_udp(engine):
    covered = _scan(engine, "normal", scan_depth="deep")
    assert covered["example.com", "nmap-udp", None] == "ok"


def test_missing_tools_are_reported_not_fatal(engine):
    for path in engine.tools.iterdir():
        path.unlink()
    covered = _scan(engine, "full-audit", **ALL_ON)
    assert covered["example.com", "nuclei", 443] == "failed"
    log = (engine.loot / "scan.log").read_text(encoding="utf-8")
    for tool in ("nmap", "nuclei", "httpx", "theHarvester", "msfconsole"):
        assert tool in log


def test_broken_tools_are_reported_as_failed(engine):
    engine.fake.broken = {*TOOLS, "testssl.sh", "zap-scan.py"}
    covered = _scan(engine, "full-audit", **ALL_ON)
    for source in ("nuclei", "testssl", "zap", "webtech"):
        assert covered["example.com", source, 443] == "failed"
    assert not [f for f in _findings(engine) if f["source"] != "header_check"]


def test_failed_scan_is_recorded(engine, monkeypatch):
    def crash(_ctx):
        raise RuntimeError("boom")

    monkeypatch.setattr(pipeline, "get_pipeline", lambda _mode: crash)
    with pytest.raises(RuntimeError):
        pipeline.run_scan(target="x", workspace="demo", install_dir=engine.install)
    assert iter_runs(engine.loot)[-1][1]["status"] == "failed"
    with pytest.raises(ValueError, match="workspace required"):
        pipeline.run_scan(target="x", workspace=" ")


def test_scan_command(engine, monkeypatch, capsys):
    argv = ["kitelon_scan.py", "-t", "example.com", "-w", "demo", "-m", "port", "-p", "8443", "-pr", "stealth"]
    monkeypatch.setattr(sys, "argv", argv)
    assert kitelon_scan.main() == 0
    monkeypatch.setattr(sys, "argv", [*argv, "--job-id", "7"])
    assert kitelon_scan.main() == 0
    assert iter_runs(engine.loot)[-1][1]["job_id"] == 7
    assert all(args[args.index("-p") + 1] == "8443" for name, args in engine.fake.calls if name == "nmap")

    import kitelon_upgrade

    def blocked(_description):
        raise kitelon_upgrade.ScanBlocked("queue is paused")

    monkeypatch.setattr(kitelon_upgrade, "local_scan_guard", blocked)
    monkeypatch.setattr(sys, "argv", argv)
    assert kitelon_scan.main() == 1
    assert "paused" in capsys.readouterr().err


# --- single tools ---


def test_nikto_falls_back_to_text(engine, monkeypatch):
    def text_only(args):
        if "-Format" not in args:
            engine.fake.write(args, "-output", "+ Server: old nginx\n+ x\nnoise\n")

    monkeypatch.setattr(engine.fake, "do_nikto", text_only, raising=False)
    ctx = _ctx(engine)
    assert nikto.run_nikto(ctx, "https://h", ctx.artifacts_dir / "n.json")
    assert [f["name"] for f in _findings(engine)] == ["nikto: Server: old nginx"]


def test_directory_brute_force_fallbacks(engine):
    ctx = _ctx(engine)
    words = engine.install / "wordlists" / "web-brute-common.txt"
    out = ctx.artifacts_dir / "b.txt"
    gobuster.run_dirsearch(ctx, "https://h", words, out)
    (engine.tools / "dirsearch").unlink()
    gobuster.run_dirsearch(ctx, "https://h", words, out)
    assert engine.fake.names() == ["dirsearch", "gobuster"]
    assert not gobuster.run_dirsearch(ctx, "https://h", engine.install / "nope", out)
    assert not ffuf.run_ffuf(ctx, "https://h", engine.install / "nope", out)


def test_soft_404_pages_are_dropped(tmp_path):
    path = tmp_path / "f.json"
    same = [{"url": f"/{i}", "status": 200, "words": 5, "lines": 2} for i in range(60)]
    path.write_text(json.dumps({"results": [*same, {"url": "/real", "status": 200, "words": 9, "lines": 9}]}), encoding="utf-8")
    assert ffuf.drop_soft_404(path) == 60
    assert [r["url"] for r in ffuf.parse_ffuf_json(path)] == ["/real"]
    path.write_text("{", encoding="utf-8")
    assert ffuf.drop_soft_404(path) == 0
    assert ffuf.drop_soft_404(tmp_path / "nope") == 0


def test_screenshot_missing(engine, monkeypatch):
    monkeypatch.setattr(engine.fake, "do_gowitness", lambda _args: "", raising=False)
    ctx = _ctx(engine)
    assert not gowitness.capture_screenshot(ctx, "https://h", ctx.artifacts_dir / "shots" / "h-443.png")


def test_metasploit_limits_and_defaults(engine, monkeypatch):
    ctx = _ctx(engine, msf_max_modules=2)
    out = ctx.artifacts_dir / "msf"
    xml = ctx.artifacts_dir / "h.xml"
    xml.write_text(NMAP_XML, encoding="utf-8")
    assert metasploit.run_host_scanners(ctx, "h", xml, out)
    assert len(json.loads((out / "summary.json").read_text())["modules"]) == 2
    xml.write_text("<nmaprun/>", encoding="utf-8")
    assert not metasploit.run_host_scanners(ctx, "h", xml, out)
    assert "auxiliary/scanner/http/http_version" in metasploit.modules_for_service(None, 8080, "http-proxy")
    assert metasploit._port_modules_from_pack({"port_modules": {"x": []}}) == metasploit._DEFAULT_PORT_MODULES

    monkeypatch.setenv("KITELON_MSFDB_USER", "kitelon")
    monkeypatch.setattr(metasploit.os, "geteuid", lambda: 0)
    runuser = engine.tools / "runuser"
    runuser.write_text("", encoding="utf-8")
    runuser.chmod(0o755)
    metasploit._run_msfconsole(ctx, Path("x.rc"), timeout=1)
    assert engine.fake.calls[-1][1][:3] == ["runuser", "-u", "kitelon"]


def test_bad_tool_output_is_ignored(engine):
    ctx = _ctx(engine)
    bad = ctx.artifacts_dir / "bad.json"
    bad.write_text("{", encoding="utf-8")
    nikto._import_nikto_json(ctx, "https://h", bad)
    smb._import_enum4linux(ctx, "h", bad)
    assert zap.import_zap_json(ctx, bad) == 0
    assert zap.import_zap_json(ctx, bad.with_name("nope")) == 0
    assert nmap_parse.parse_vulners_findings(bad, "h") == []
    assert nmap_parse.parse_open_ports(bad) == []
    assert nmap_parse.parse_nmap_services(bad) == []
    assert nmap_parse.parse_os_guess(bad) is None
    assert _findings(engine) == []


def test_zap_flat_report(engine):
    ctx = _ctx(engine)
    path = ctx.artifacts_dir / "z.json"
    path.write_text('{"alerts": [{"name": "CSP", "riskdesc": "Low (High)", "host": "h"}]}', encoding="utf-8")
    assert zap.import_zap_json(ctx, path) == 1


def test_whois_and_harvester_problems(engine, monkeypatch):
    ctx = _ctx(engine)

    def timeout(args, **_kwargs):
        raise subprocess.TimeoutExpired(args, 1)

    monkeypatch.setattr(subprocess, "run", timeout)
    assert not osint.run_theharvester(ctx, "example.com", ctx.artifacts_dir / "h")
    (engine.tools / "whois").unlink()
    assert not osint.run_whois(ctx, "example.com", ctx.artifacts_dir / "w")


@pytest.mark.parametrize(
    ("score", "severity"), [(9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"), (0, "info")]
)
def test_cvss_severity(score, severity):
    assert nmap_parse.cvss_to_severity(score) == severity


def test_run_cmd_and_json_lines(tmp_path):
    assert base.run_cmd([sys.executable, "-c", "print('hi')"]).stdout == "hi\n"
    assert list(base.iter_json_lines(tmp_path / "nope")) == []


# --- web header check ---


def _response(**fields):
    message = Message()
    for key, value in fields.items():
        message[key.replace("_", "-")] = value
    return message


def test_header_findings(engine, monkeypatch):
    ctx = _ctx(engine)
    leaky = {"set-cookie": "sid=1", "access-control-allow-origin": "*", "x-powered-by": "PHP"}
    monkeypatch.setattr(headers, "_fetch_headers", lambda _url: leaky)
    names = {f.name for f in headers.check_headers(ctx, "https://h", "h")}
    assert names == {
        "Missing Strict-Transport-Security", "Missing Content-Security-Policy", "Missing X-Frame-Options",
        "Cookie missing HttpOnly flag", "Secure cookie not set on HTTPS", "CORS Allow-Origin wildcard",
        "Server technology disclosure",
    }
    good = {
        "strict-transport-security": "max-age=1", "content-security-policy": "x", "x-frame-options": "DENY",
        "set-cookie": "a=b; HttpOnly; Secure",
    }
    monkeypatch.setattr(headers, "_fetch_headers", lambda _url: good)
    assert headers.check_headers(ctx, "https://h", "h") == []
    monkeypatch.setattr(headers, "_fetch_headers", lambda _url: {})
    assert headers.check_headers(ctx, "https://h", "h") is None


def test_fetch_headers_retries_with_get(monkeypatch):
    tried = []

    def urlopen(request, timeout):
        tried.append(request.method)
        if request.method == "HEAD":
            raise urllib.error.HTTPError(request.full_url, 405, "no HEAD", Message(), None)
        raise urllib.error.HTTPError(request.full_url, 403, "no", _response(Server="nginx"), None)

    monkeypatch.setattr(headers.urllib.request, "urlopen", urlopen)
    assert headers._fetch_headers("http://h") == {"server": "nginx"}
    assert tried == ["HEAD", "GET"]

    def down(request, timeout):
        raise urllib.error.URLError("down")

    monkeypatch.setattr(headers.urllib.request, "urlopen", down)
    assert headers._fetch_headers("http://h") == {}


# --- Shodan and Censys ---


def test_shodan(engine, monkeypatch):
    out = engine.install / "s.json"
    host = {"ip_str": "192.0.2.1", "port": 80}

    class Api:
        data = (host, host)

        def __init__(self, key):
            assert key == "k"

        def domain_info(self, _domain):
            if self.data is None:
                raise RuntimeError("no plan")
            return {"subdomains": ["a", "b"], "data": self.data}

        def search(self, _query, limit):
            return {"matches": [host][:limit]}

    module = ModuleType("shodan")
    module.Shodan = Api
    monkeypatch.setitem(sys.modules, "shodan", module)
    assert not shodan.run_shodan(_ctx(engine), "example.com", out)
    assert not shodan.run_shodan(_ctx(engine, enable_shodan=False), "example.com", out)
    ctx = _ctx(engine, shodan_api_key="k", shodan_max_results=1)
    assert shodan.run_shodan(ctx, "example.com", out)
    data = json.loads(out.read_text())
    assert (len(data["hosts"]), data["subdomains"]) == (1, ["a"])
    Api.data = None
    assert shodan.run_shodan(ctx, "example.com", out)
    assert json.loads(out.read_text())["errors"] == ["no plan"]
    monkeypatch.setitem(sys.modules, "shodan", None)
    assert not shodan.run_shodan(ctx, "example.com", out)


def test_censys(engine, monkeypatch):
    out = engine.install / "c.json"

    class Hosts:
        def __init__(self, *_credentials):
            pass

        def search(self, _query, per_page, pages):
            return [[{"ip": "1"}, {"ip": "2"}]]

    class Certs(Hosts):
        def search(self, _query, per_page, pages):
            raise RuntimeError("quota")

    search = ModuleType("censys.search")
    search.CensysHosts, search.CensysCerts = Hosts, Certs
    monkeypatch.setitem(sys.modules, "censys", ModuleType("censys"))
    monkeypatch.setitem(sys.modules, "censys.search", search)
    keys = {"censys_app_id": "a", "censys_api_secret": "b"}
    assert not censys.run_censys(_ctx(engine), "example.com", out)
    assert not censys.run_censys(_ctx(engine, enable_censys=False), "example.com", out)
    assert censys.run_censys(_ctx(engine, censys_mode="both", censys_max_results=1, **keys), "example.com", out)
    data = json.loads(out.read_text())
    assert (data["hosts"], data["errors"]) == ([{"ip": "1"}], ["quota"])
    assert not censys.run_censys(_ctx(engine, censys_mode="certs", **keys), "example.com", out)
    monkeypatch.setitem(sys.modules, "censys.search", None)
    assert not censys.run_censys(_ctx(engine, **keys), "example.com", out)


# --- OUT_OF_SCOPE ---


@pytest.fixture
def scope(engine):
    def set_patterns(*patterns):
        quoted = " ".join(f"'{p}'" for p in patterns)
        (engine.install / "kitelon.conf").write_text(f"OUT_OF_SCOPE=({quoted})\n", encoding="utf-8")

    return set_patterns


def _touched(engine):
    return " ".join(" ".join(args) for _, args in engine.fake.calls)


@pytest.mark.parametrize("mode", sorted(set(PIPELINES) - {"discover"}))
def test_out_of_scope_target_is_never_scanned(engine, scope, mode):
    scope(r"^secret\.")
    with pytest.raises(OutOfScopeError, match="secret.example.com is out of scope"):
        # A job can't lift the restriction with its own options.
        pipeline.run_scan(
            target="https://SECRET.example.com/x", mode=mode, workspace="demo",
            install_dir=engine.install, options={"out_of_scope": []},
        )
    if not mode.startswith("batch-"):  # only batch modes read the target file
        with pytest.raises(OutOfScopeError):
            pipeline.run_scan(
                target="secret.example.com", mode=mode, workspace="demo",
                install_dir=engine.install, options={"target_file": "targets.txt"},
            )
    assert engine.fake.calls == []


@pytest.mark.parametrize("mode", ["recon", "full-audit", "normal"])
def test_recon_drops_out_of_scope_hosts(engine, scope, mode):
    scope("^API")
    covered = _scan(engine, mode, recon=True)
    assert {host for host, _, _ in covered} == {"example.com"}
    assert "api.example.com" not in _touched(engine)
    assert "skipping api.example.com" in (engine.loot / "scan.log").read_text(encoding="utf-8")


def test_batch_skips_out_of_scope_targets(engine, scope, tmp_path):
    scope(r"^b\.")
    targets = tmp_path / "targets.txt"
    targets.write_text("a.example.com\nhttps://B.example.com/\n", encoding="utf-8")
    # The job's own target is only a label when there is a target file.
    covered = _scan(engine, "batch-ports", target="b.example.com", target_file=str(targets))
    assert {host for host, _, _ in covered} == {"a.example.com"}
    assert "b.example.com" not in _touched(engine).lower()


def test_discover_range_is_filtered_per_address(engine, scope):
    scope(r"^192\.0\.2\.0$")
    assert ("192.0.2.10", "nmap", None) in _scan(engine, "discover", target="192.0.2.0/28")
    scope(r"^192\.0\.2\.10$")
    engine.fake.calls.clear()
    assert _scan(engine, "discover", target="192.0.2.0/28") == {}
    assert engine.fake.names() == ["nmap"]  # the sweep, told to leave it out


def test_scan_command_reports_out_of_scope(engine, scope, monkeypatch, capsys):
    scope("example")
    monkeypatch.setattr(sys, "argv", ["kitelon_scan.py", "-t", "example.com", "-w", "demo", "--job-id", "3"])
    assert kitelon_scan.main() == 1
    assert "example.com is out of scope" in capsys.readouterr().err
    assert engine.fake.calls == []
