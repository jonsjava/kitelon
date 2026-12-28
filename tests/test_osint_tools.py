"""OSINT / recon tool helpers (0.3.5)."""

import json
import subprocess
from pathlib import Path

from kitelon_engine.config import _config_from_merged, load_preset
from kitelon_engine.context import ScanContext
from kitelon_engine.tools import dnsrecon, gau, metagoofil, osint, shodan, webtech


def test_config_conservative_defaults(tmp_path: Path):
    merged = {
        "INSTALL_DIR": str(tmp_path),
        "PLUGINS_DIR": str(tmp_path / "plugins"),
        "WORDLIST_DIR": str(tmp_path / "wordlists"),
    }
    cfg = _config_from_merged(merged, tmp_path)
    assert cfg["enable_metagoofil"] is False
    assert cfg["enable_dnsrecon"] is True
    assert cfg["shodan_max_results"] == 25
    assert cfg["gau_max_urls"] == 500
    assert cfg["dnsrecon_axfr"] is False
    assert cfg["censys_mode"] == "hosts"


def test_osint_deep_preset(tmp_path: Path):
    conf_dir = tmp_path / "conf" / "presets"
    conf_dir.mkdir(parents=True)
    (tmp_path / "kitelon.conf").write_text(
        f'INSTALL_DIR="{tmp_path}"\nPLUGINS_DIR="{tmp_path}/plugins"\nWORDLIST_DIR="{tmp_path}/wordlists"\n',
        encoding="utf-8",
    )
    (conf_dir / "osint-deep.conf").write_text(
        "\n".join(
            [
                f'source {tmp_path / "kitelon.conf"}',
                'ENABLE_METAGOOFILE="1"',
                'GAU_MAX_URLS="5000"',
                'DNSRECON_AXFR="1"',
            ]
        ),
        encoding="utf-8",
    )
    overrides = load_preset(tmp_path, "osint-deep")
    assert overrides["enable_metagoofil"] is True
    assert overrides["gau_max_urls"] == 5000
    assert overrides["dnsrecon_axfr"] is True


def test_dnsrecon_types():
    assert "axfr" not in dnsrecon.dnsrecon_types(False)
    assert "axfr" in dnsrecon.dnsrecon_types(True)
    assert "std" in dnsrecon.dnsrecon_types(False)


def test_dnsrecon_args():
    args = dnsrecon.build_dnsrecon_args("/usr/bin/dnsrecon", "example.com", Path("/tmp/out.json"), axfr=True)
    assert args[0] == "/usr/bin/dnsrecon"
    assert "-t" in args
    assert "axfr" in args[args.index("-t") + 1]


def test_gau_args():
    args = gau.build_gau_args("/usr/local/bin/gau", "example.com", providers="wayback", include_subs=True)
    assert args[:2] == ["/usr/local/bin/gau", "--providers"]
    assert "wayback" in args
    assert "--subs" in args
    assert args[-1] == "example.com"


def test_gau_max_urls_cap(tmp_path: Path):
    out = tmp_path / "urls.txt"
    text = "\n".join(f"http://example.com/{i}" for i in range(20))
    count = gau._write_capped_lines(text, out, 5)
    assert count == 5
    assert len(out.read_text(encoding="utf-8").strip().splitlines()) == 5


def test_shodan_skips_without_key(tmp_path: Path):
    ctx = ScanContext(
        install_dir=tmp_path,
        target="example.com",
        mode="osint",
        workspace="lab",
        options={"enable_shodan": True, "shodan_api_key": ""},
    )
    out = tmp_path / "shodan.json"
    assert shodan.run_shodan(ctx, "example.com", out) is False
    assert not out.exists()


def _ctx(tmp_path: Path) -> ScanContext:
    return ScanContext(install_dir=tmp_path, target="example.com", mode="osint", workspace="lab")


def _timeout(*_args, **_kwargs):
    raise subprocess.TimeoutExpired("tool", 1)


def test_webtech_creates_data_home_and_keeps_only_json(tmp_path: Path, monkeypatch):
    data_home = tmp_path / "home" / "share"
    monkeypatch.setenv("XDG_DATA_HOME", str(data_home))
    monkeypatch.setattr(webtech, "which", lambda _name: "/bin/webtech")
    report = '{"http://h": {"tech": [{"name": "PHP", "version": "8.2"}], "headers": []}}'

    def fake(args, **_kw):
        assert data_home.is_dir()
        return subprocess.CompletedProcess(args, 0, f"Downloading database: x\n{report}\n", "")

    monkeypatch.setattr(webtech, "run_cmd", fake)
    out = tmp_path / "webtech-80.json"
    assert webtech.run_webtech(_ctx(tmp_path), "http://h", out) is True
    assert webtech.parse_webtech_json(out) == [{"name": "PHP", "versions": ["8.2"]}]


def test_webtech_crash_is_a_failure(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setattr(webtech, "which", lambda _name: "/bin/webtech")
    monkeypatch.setattr(
        webtech, "run_cmd", lambda args, **kw: subprocess.CompletedProcess(args, 1, "", "Traceback\nboom")
    )
    out = tmp_path / "webtech-80.json"
    assert webtech.run_webtech(_ctx(tmp_path), "http://h", out) is False
    assert not out.exists()


def test_metagoofil_uses_its_venv_and_records_results(tmp_path: Path, monkeypatch):
    script = tmp_path / "plugins" / "metagoofil" / "metagoofil.py"
    venv_python = tmp_path / "plugins" / "venvs" / "metagoofil" / "bin" / "python"
    for path in (script, venv_python):
        path.parent.mkdir(parents=True)
        path.touch()
    out = tmp_path / "out"

    def fake(args, **_kw):
        assert args[:2] == [str(venv_python), str(script)]
        assert "-w" in args
        (out / "urls.txt").write_text("https://example.com/a.pdf\n", encoding="utf-8")
        (out / "a.pdf").write_bytes(b"%PDF")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(metagoofil, "run_cmd", fake)
    assert metagoofil.run_metagoofil(_ctx(tmp_path), "example.com", out) is True
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["urls"] == ["https://example.com/a.pdf"]
    assert summary["files"] == ["a.pdf"]


def test_osint_tool_timeouts_do_not_raise(tmp_path: Path, monkeypatch):
    script = tmp_path / "plugins" / "metagoofil" / "metagoofil.py"
    script.parent.mkdir(parents=True)
    script.touch()
    monkeypatch.setattr(metagoofil, "run_cmd", _timeout)
    assert metagoofil.run_metagoofil(_ctx(tmp_path), "example.com", tmp_path / "out") is False
    monkeypatch.setattr(osint, "which", lambda _name: "/bin/theHarvester")
    monkeypatch.setattr(osint, "run_cmd", _timeout)
    assert osint.run_theharvester(_ctx(tmp_path), "example.com", tmp_path / "h") is False
