"""Goals, plans and tool descriptions (kitelon guide / explain)."""

import json
import re
from pathlib import Path

import kitelon_guide as guide
import pytest
from kitelon_engine.artifacts import Manifest
from kitelon_engine.config import list_presets, load_preset
from kitelon_engine.context import ScanContext
from kitelon_engine.pipelines import discover
from kitelon_engine.pipelines.registry import PIPELINES
from kitelon_engine.runs import finish_run, record_coverage, start_run
from kitelon_engine.tools import nmap
from kitelon_engine.tools.nmap_parse import parse_live_hosts
from kitelon_guide_data import GOALS, INTENSITY, MODE_TOOLS, TOOLS
from kitelon_scan_config import VALID_MODE_IDS, merge_job_scan_args

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _config(monkeypatch, tmp_path):
    """Repo presets, no /root settings."""
    monkeypatch.setenv("KITELON_INSTALL_DIR", str(REPO))
    monkeypatch.setattr(
        "kitelon_engine.config.load_config",
        lambda install: guide_config(),
    )


def guide_config(**extra):
    from kitelon_engine.config import _config_from_merged

    return {**_config_from_merged({}, REPO), **extra}


# --- data matches the engine ---


def test_goals_use_real_modes_presets_and_intensities():
    presets = list_presets(REPO)
    for goal in GOALS:
        assert goal["target"] in ("cidr", "host", "domain")
        for level in goal["levels"]:
            assert level["mode"] in VALID_MODE_IDS
            assert level["mode"] in MODE_TOOLS
            assert level["intensity"] in INTENSITY
            preset = level["options"].get("preset")
            assert preset is None or preset in presets


def test_every_example_builds_a_plan():
    for goal in GOALS:
        for level in goal["levels"]:
            plan = guide.build_plan(goal["id"], goal["example"], level=level["id"])
            assert plan["tools"], (goal["id"], level["id"])


def test_every_single_target_mode_lists_its_tools():
    assert set(MODE_TOOLS) == {m for m in PIPELINES if not m.startswith("batch-")}
    for tools in MODE_TOOLS.values():
        assert set(tools) <= set(TOOLS)


def test_tool_settings_exist():
    from kitelon_engine.config import _PRESET_KEYS

    config = guide_config()
    keys = {*_PRESET_KEYS, "ZAP_ADDRESS", "ZAP_API_KEY", "SHODAN_API_KEY", "CENSYS_APP_ID", "CENSYS_API_SECRET"}
    for tool_id, tool in TOOLS.items():
        assert set(tool["settings"]) <= keys, tool_id
        assert tool.get("option", "threads") in config, tool_id
        assert set(tool.get("keys", ())) <= set(config), tool_id


def test_zap_status_follows_its_setting():
    assert "needs a running ZAP" in guide._is_on(TOOLS["zap"], {})
    assert guide._is_on(TOOLS["zap"], {"zap_address": "http://127.0.0.1:8090"}) == "always on"


def test_guide_doc_is_up_to_date():
    text = (REPO / "docs" / "GUIDE.md").read_text(encoding="utf-8")
    assert text == guide.render_markdown(), "run: python3 bin/kitelon_guide.py markdown > docs/GUIDE.md"


def test_presets_do_what_the_goals_say():
    inventory = load_preset(REPO, "inventory")
    for off in ("nuclei", "testssl", "ffuf", "dirsearch", "gobuster", "nikto", "metasploit", "vulners"):
        assert inventory[f"enable_{off}"] is False
    tls = load_preset(REPO, "tls")
    assert tls["enable_testssl"] and tls["enable_tlsx"] and not tls["enable_nuclei"]
    gentle = load_preset(REPO, "gentle")
    assert gentle["scan_depth"] == "quick" and not gentle["enable_nuclei"] and not gentle["enable_ffuf"]


# --- targets ---


@pytest.mark.parametrize(
    ("text", "kind", "expected"),
    [
        ("Example.com", "host", ("example.com", None, None)),
        (" https://shop.example.com:8443/cart?x=1 ", "host", ("shop.example.com", 8443, "https")),
        ("10.0.0.5:8080", "host", ("10.0.0.5", 8080, None)),
        ("localhost", "host", ("localhost", None, None)),
        ("www.example.com", "domain", ("example.com", None, None)),
        ("192.168.1.7/24", "cidr", ("192.168.1.0/24", None, None)),
    ],
)
def test_parse_target(text, kind, expected):
    assert guide.parse_target(text, kind) == expected


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("", "host"),
        ("-oX/tmp/x", "host"),
        ("a b.com", "host"),
        ("example.com; rm -rf /", "host"),
        ("$(id).example.com", "host"),
        ("999.1.1.1", "host"),
        ("10.0.0.0/24", "host"),
        ("::1", "host"),
        ("[::1]:80", "host"),
        ("http://[bad", "host"),
        ("example.com:99999", "host"),
        ("ftp://example.com", "host"),
        ("10.0.0.1", "domain"),
        ("localhost", "domain"),
        ("10.0.0.1", "cidr"),
        ("example.com", "cidr"),
    ],
)
def test_parse_target_rejects(text, kind):
    with pytest.raises(guide.GuideError):
        guide.parse_target(text, kind)


# --- plans ---


def test_plan_command_matches_what_the_queue_runs():
    plan = guide.build_plan("tls", "example.com", port=8443, workspace="demo")
    assert plan["command"] == "sudo kitelon -w demo -t example.com -m web-https --preset tls -p 8443"
    assert plan["console_command"] == "scan -w demo -t example.com -m web-https -pr tls -p 8443"
    queued = merge_job_scan_args({"options": plan["options"]})
    assert queued["extra_args"] == ["-pr", "tls", "-p", "8443"]


@pytest.mark.parametrize(
    ("target", "mode"),
    [
        ("example.com", "web"),
        ("example.com:8443", "web-https"),
        ("example.com:8080", "web-http"),
        ("https://example.com:3000", "web-https"),
    ],
)
def test_website_port_picks_the_scheme(target, mode):
    assert guide.build_plan("website", target)["mode"] == mode


def test_plan_errors():
    for args, kwargs in [
        (("nope", "example.com"), {}),
        (("website", "example.com"), {"level": "nope"}),
        (("website", "example.com"), {"port": 0}),
        (("website", "example.com"), {"level": "quick", "port": 8080}),
        (("website", "example.com"), {"workspace": "../etc"}),
    ]:
        with pytest.raises(guide.GuideError):
            guide.build_plan(*args, **kwargs)


def test_planned_tools_follow_settings(monkeypatch):
    monkeypatch.setattr("kitelon_engine.tools.base.which", lambda name: "/bin/" + name)
    tools, _ = guide.planned_tools("web", guide_config())
    assert "ffuf" in tools and "dirsearch" not in tools and "nikto" not in tools
    tools, _ = guide.planned_tools("web", guide_config(enable_ffuf=False, enable_nuclei=False))
    assert "dirsearch" in tools and "ffuf" not in tools and "nuclei" not in tools
    tools, need_key = guide.planned_tools("osint", guide_config(shodan_api_key="k"))
    assert "shodan" in tools and need_key == ["censys"]


def test_full_audit_ignores_switches_it_forces():
    config, _ = guide.load_settings("full-audit", "inventory")
    assert config["enable_nuclei"] and config["enable_testssl"]


def test_settings_without_root(monkeypatch):
    def denied(_install):
        raise PermissionError

    monkeypatch.setattr("kitelon_engine.config.load_config", denied)
    plan = guide.build_plan("tls", "example.com")
    assert any("Run with sudo" in note for note in plan["notes"])


# --- interactive ---


def _answers(*values):
    it = iter(values)
    return lambda _prompt: next(it)


def test_wizard_asks_until_it_has_a_plan():
    out = []
    plan = guide.wizard(_answers("99", "3", "10.0.0.0/24", "example.com", "1"), out.append)
    assert (plan["goal"], plan["level"], plan["mode"]) == ("website", "quick", "vuln")
    assert any("address range" in line for line in out)


def test_wizard_default_level_and_given_answers():
    plan = guide.wizard(_answers(""), lambda _s: None, goal="website", target="example.com")
    assert plan["level"] == "standard"


def _main(monkeypatch, argv, *, tty, answer="n"):
    monkeypatch.setattr("sys.stdin.isatty", lambda: tty, raising=False)
    monkeypatch.setattr("builtins.input", lambda _p: answer)
    return guide.main(argv)


def test_main_starts_nothing_without_a_yes(monkeypatch, capsys):
    monkeypatch.setattr(guide, "start_scan", lambda _plan: pytest.fail("started"))
    assert _main(monkeypatch, ["guide", "tls", "-t", "example.com"], tty=True) == 0
    assert "Nothing started." in capsys.readouterr().out
    assert _main(monkeypatch, ["guide", "tls", "-t", "example.com"], tty=False) == 0
    assert "sudo kitelon -w example.com" in capsys.readouterr().out
    assert _main(monkeypatch, ["guide"], tty=False) == 0
    assert "What do you want to find out?" in capsys.readouterr().out


def test_main_starts_the_planned_command(monkeypatch):
    ran = []
    monkeypatch.setattr("os.execvp", lambda file, args: ran.append(args))
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    _main(monkeypatch, ["guide", "tls", "-t", "example.com"], tty=True, answer="y")
    assert ran == [["sudo", str(REPO / "kitelon"), "-w", "example.com", "-t", "example.com",
                    "-m", "web-https", "--preset", "tls"]]


def test_main_errors_and_explain(monkeypatch, capsys):
    assert _main(monkeypatch, ["guide", "tls", "-t", "bad host"], tty=False) == 1
    assert _main(monkeypatch, ["guide", "next"], tty=False) == 1
    assert _main(monkeypatch, ["explain", "nope"], tty=False) == 1
    capsys.readouterr()
    assert guide.main(["explain"]) == 0
    assert "nuclei" in capsys.readouterr().out
    for name in (*TOOLS, "header_check", "testssl.sh", "gobuster"):
        assert guide.main(["explain", name]) == 0
    assert "needs an API key" in capsys.readouterr().out


def test_goals_payload():
    goals = {g["id"]: g for g in guide.goals_payload()}
    assert goals["website"]["default_level"] == "standard"
    assert [lv["port"] for lv in goals["website"]["levels"]] == [False, True, True]


# --- after a scan ---


def test_format_next(tmp_path):
    ctx = ScanContext(install_dir=tmp_path, target="example.com", mode="web", workspace="demo")
    ctx.ensure_dirs()
    loot = tmp_path / "loot"
    with pytest.raises(guide.GuideError):
        guide.format_next(loot, "demo")
    start_run(ctx)
    writer = ctx.finding_writer()
    writer.emit_kv(severity="info", name="Banner", hostname="example.com")
    for i in range(6):
        writer.emit_kv(severity="high", name=f"Bug {i}", hostname="example.com")
    record_coverage(ctx, host="example.com", source="httpx", status="ok", port=443)
    record_coverage(ctx, host="example.com", source="nuclei", status="failed", port=443)
    finish_run(ctx, "completed")
    text = guide.format_next(loot, "demo")
    assert "6 high, 1 info" in text
    assert "[high] Bug 0 on example.com" in text and "and 1 more" in text
    assert "no result isn't good news: nuclei" in text
    assert "guide website -t example.com -w demo" in text
    assert "guide tls -t example.com -w demo" in text


# --- discover only scans hosts that answered ---

SWEEP = """<nmaprun>
<host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><address addr="AA:BB" addrtype="mac"/></host>
<host><status state="down"/><address addr="10.0.0.2" addrtype="ipv4"/></host>
<host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/></host>
</nmaprun>"""


def test_parse_live_hosts(tmp_path):
    xml = tmp_path / "s.xml"
    assert parse_live_hosts(xml) == []
    xml.write_text("<broken")
    assert parse_live_hosts(xml) == []
    xml.write_text(SWEEP)
    assert parse_live_hosts(xml) == ["10.0.0.1", "10.0.0.9"]


@pytest.mark.parametrize(("cap", "expected"), [(256, ["10.0.0.1", "10.0.0.9"]), (1, ["10.0.0.1"])])
def test_discover_scans_live_hosts_only(tmp_path, monkeypatch, cap, expected):
    monkeypatch.setattr(nmap, "which", lambda name: "/usr/bin/" + name)
    calls = []

    def fake_run(args, **_kwargs):
        calls.append(args)
        Path(args[args.index("-oX") + 1]).write_text(SWEEP)
        return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(nmap, "run_cmd", fake_run)
    scanned = []
    monkeypatch.setattr(discover.simple, "normal", lambda ctx: scanned.append(ctx.target) or 0)
    ctx = ScanContext(
        install_dir=tmp_path, target="10.0.0.0/24", mode="discover", workspace="demo",
        options={"max_hosts": cap},
    )
    assert discover.run(ctx) == 0
    assert scanned == expected
    assert len(calls) == 1
    assert "-sn" in calls[0] and "-Pn" not in calls[0] and calls[0][-1] == "10.0.0.0/24"
    live = Manifest(ctx).artifact_path("recon", "live_hosts.json")
    assert json.loads(live.read_text()) == expected


def test_discover_leaves_out_of_scope_hosts_alone(tmp_path, monkeypatch):
    swept = {}

    def sweep(_ctx, network, _xml, *, ipv6, exclude):
        swept.update(network=network, exclude=exclude.read_text().split())
        return ["10.0.0.1", "10.0.0.2"]

    monkeypatch.setattr(nmap, "host_sweep", sweep)
    scanned = []
    monkeypatch.setattr(discover.simple, "normal", lambda ctx: scanned.append(ctx.target) or 0)
    ctx = ScanContext(
        install_dir=tmp_path, target="10.0.0.0/29", mode="discover", workspace="demo",
        options={"out_of_scope": [r"^10\.0\.0\.[25]$"]},
    )
    discover.run(ctx)
    assert swept["exclude"] == ["10.0.0.2", "10.0.0.5"]
    assert scanned == ["10.0.0.1"]
    args = nmap.build_host_sweep_args("nmap", "fd00::/120", tmp_path / "x", ipv6=True, exclude=tmp_path / "e")
    assert "-6" in args and "--excludefile" in args


def test_out_of_scope_setting(tmp_path):
    from kitelon_engine.config import _out_of_scope, matches_scope_pattern

    first, second = tmp_path / "a.conf", tmp_path / "b.conf"
    first.write_text('OUT_OF_SCOPE=("one")\n')
    second.write_text('X=1\nOUT_OF_SCOPE=(\n  "10.0.0.5" # printer\n  \'db.*\'\n)\n')
    assert _out_of_scope((first, tmp_path / "missing", second)) == ["one", "10.0.0.5", "db.*"]
    second.write_text("OUT_OF_SCOPE=()\n")  # an empty default doesn't cancel the other file
    assert _out_of_scope((first, second)) == ["one"]
    assert matches_scope_pattern("db1.example.com", ["db.*"])
    assert matches_scope_pattern("a[b", ["[b"])
    assert not matches_scope_pattern("example.com", [])


def test_only_discover_keeps_a_range(tmp_path):
    def target(mode, text):
        return ScanContext(install_dir=tmp_path, target=text, mode=mode, workspace="demo").target

    assert target("discover", "10.0.0.0/24") == "10.0.0.0/24"
    assert target("normal", "10.0.0.0/24") == "10.0.0.0"
    assert target("web", "https://example.com/a/b") == "example.com"


def test_changelog_has_this_version():
    version = (REPO / "VERSION").read_text().strip()
    assert re.search(rf"^## \[{re.escape(version)}\] - \d{{4}}-\d\d-\d\d$",
                     (REPO / "CHANGELOG.md").read_text(), re.MULTILINE)
