"""OWASP ZAP, against a small stand-in that answers its API over real HTTP."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

import pytest
from kitelon_engine.context import ScanContext
from kitelon_engine.pipelines import webscan
from kitelon_engine.runs import load_coverage, start_run
from kitelon_engine.tools import zap

ALERTS = [
    {"alert": "SQL Injection", "risk": "High", "url": "http://shop.test/a?id=1", "description": "bad", "param": "id"},
    {"alert": "SQL Injection", "risk": "High", "url": "http://shop.test/a?id=1", "param": "q"},
    {"alert": "Old library", "risk": "Informational", "url": "http://shop.test/lib.js"},
    {"alert": "Noise", "risk": "High", "confidence": "False Positive", "url": "http://shop.test/"},
]


@pytest.fixture
def daemon(monkeypatch):
    monkeypatch.setattr(zap, "POLL_SECONDS", 0)
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")  # must not be used for ZAP
    state = {"calls": [], "replies": {}, "progress": {"spider": ["40", "100"], "ascan": ["0", "100"]}, "queue": ["3", "0"]}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            url = urlsplit(self.path)
            name = url.path.removeprefix("/JSON/").strip("/")
            state["calls"].append((name, dict(parse_qsl(url.query))))
            component = name.split("/")[0]
            if self.headers["X-ZAP-API-Key"] != "k":
                return self.reply(401, {"code": "bad_api_key"})
            if name in state["replies"]:
                return self.reply(*state["replies"][name])
            if name.endswith("view/status"):
                left = state["progress"][component]
                return self.reply(200, {"status": left.pop(0) if len(left) > 1 else left[0]})
            if name == "pscan/view/recordsToScan":
                left = state["queue"]
                return self.reply(200, {"recordsToScan": left.pop(0) if len(left) > 1 else left[0]})
            return self.reply(200, {"version": "2.17.1", "scan": "0", "alerts": ALERTS, "Result": "OK"})

        def reply(self, code, body):
            self.send_response(code)
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state["address"] = f"http://127.0.0.1:{server.server_port}/"
    yield state
    server.shutdown()
    server.server_close()


def _ctx(tmp_path, **options):
    ctx = ScanContext(tmp_path, "shop.test", "web-deep", "demo", options=options)
    ctx.ensure_dirs()
    start_run(ctx)
    return ctx


def _run(ctx, monkeypatch):
    monkeypatch.setattr(webscan.simple, "web", lambda _ctx: 0)
    assert webscan.run(ctx) == 0
    path = ctx.findings_path
    findings = [json.loads(line) for line in path.read_text().splitlines()] if path.is_file() else []
    return findings, {c["port"]: c["status"] for c in load_coverage(ctx.run_dir) if c["source"] == "zap"}


def test_zap_alerts_become_findings(daemon, tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, zap_address=daemon["address"], zap_api_key="k")
    findings, coverage = _run(ctx, monkeypatch)
    assert coverage == {80: "ok", 443: "ok"}
    first = [(f["name"], f["severity"], f["hostname"]) for f in findings[:2]]
    assert first == [("SQL Injection", "high", "shop.test"), ("Old library", "info", "shop.test")]
    assert len(findings) == 4  # two per port: repeats and false positives are dropped

    names = [name for name, _ in daemon["calls"]]
    calls = dict(daemon["calls"][: names.index("context/action/removeContext") + 1])  # port 80
    assert calls["context/action/includeInContext"]["regex"] == r"http://shop\.test([/?#].*)?"
    assert calls["spider/action/scan"]["contextName"] == calls["context/action/newContext"]["contextName"]
    assert calls["ascan/action/scan"]["inScopeOnly"] == "true"
    # A resumed scan doesn't run ZAP again.
    daemon["calls"].clear()
    ctx.options["resume"] = True
    _run(ctx, monkeypatch)
    assert daemon["calls"] == []


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({}, "ZAP not configured"),
        ({"zap_address": "http://127.0.0.1:1"}, "ZAP failed"),
        ({"zap_address": "daemon", "zap_api_key": "wrong"}, "HTTP 401"),
    ],
)
def test_zap_that_cannot_run_is_reported(daemon, tmp_path, monkeypatch, options, message):
    if options.get("zap_address") == "daemon":
        options = {**options, "zap_address": daemon["address"]}
    ctx = _ctx(tmp_path, **options)
    findings, coverage = _run(ctx, monkeypatch)
    assert (findings, coverage) == ([], {80: "failed", 443: "failed"})
    assert message in ctx.scan_log_path.read_text()


def test_zap_errors_and_timeouts_clean_up(daemon, tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, zap_address=daemon["address"], zap_api_key="k")
    out = tmp_path / "z.json"
    daemon["replies"]["spider/action/scan"] = (400, {"code": "url_not_found"})
    assert not zap.run_zap(ctx, "http://shop.test", out)
    assert daemon["calls"][-1][0] == "context/action/removeContext"

    daemon["replies"].clear()
    monkeypatch.setattr(zap, "SCAN_TIMEOUT", -1)
    daemon["progress"]["spider"] = ["10"]
    assert not zap.run_zap(ctx, "http://shop.test", out)
    assert "spider/action/stop" in dict(daemon["calls"])
    daemon["progress"].update(spider=["100"], ascan=["100"])
    daemon["queue"] = ["5"]
    assert not zap.run_zap(ctx, "http://shop.test", out)
    assert not out.exists()
