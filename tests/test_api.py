"""The REST API against a real database."""

from __future__ import annotations

import io
import json
import zipfile

import kitelon_db
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

import kitelon_api
from conftest import ROOT
from fastapi.testclient import TestClient

KEY = "test-key"
WS = "/api/v1/workspaces"
NESSUS = b"""<?xml version="1.0"?><NessusClientData_v2><Report><ReportHost name="10.0.0.5">
<ReportItem port="443" svc_name="https" protocol="tcp" severity="4" pluginID="1" pluginName="Bad TLS">
<plugin_output>proof</plugin_output><cvss_base_score>9.8</cvss_base_score></ReportItem>
<ReportItem port="0" severity="High" pluginName="Old OS"/></ReportHost></Report></NessusClientData_v2>"""
BURP = b"""<?xml version="1.0"?><issues><issue><name>SQL injection</name><host ip="10.0.0.6">https://shop.example.com</host>
<path>/item</path><severity>High</severity><issueDetail>detail</issueDetail></issue></issues>"""


@pytest.fixture
def api(db, monkeypatch, no_pdf):
    monkeypatch.setattr(kitelon_api, "INSTALL_DIR", db.install)
    monkeypatch.setattr(kitelon_api, "LOOT_ROOT", db.loot_root)
    monkeypatch.setattr(kitelon_api, "WEB_ROOT", ROOT / "web")
    monkeypatch.setattr(kitelon_api, "KITELON_BIN", db.install / "missing")
    monkeypatch.setattr(kitelon_api, "API_KEY", KEY)
    with TestClient(kitelon_api.create_app(), headers={"X-API-Key": KEY}) as client:
        yield client


def ok(response, status=200):
    assert response.status_code == status, response.text
    return response


def test_every_data_route_needs_the_key(api):
    checked = 0
    for route in api.app.routes:
        path = getattr(route, "path", "")
        if not path.startswith("/api/v1/"):
            continue
        for param, value in (("{alias}", "demo"), ("{hostname}", "h"), ("{rel_path:path}", "x"), ("{job_id}", "1"), ("{schedule_id}", "1")):
            path = path.replace(param, value)
        for method in route.methods:
            response = api.request(method, path, headers={"X-API-Key": "wrong-key"})
            assert response.status_code == 401, (method, path)
            checked += 1
    assert checked > 30


def test_pages_and_status(api):
    for page in ("/", "/workspace.html", "/jobs.html", "/schedules.html", "/static/app.js"):
        ok(api.get(page))
    status = ok(api.get("/api/v1/status")).json()
    assert status["scan_running"] is False
    assert status["database"].startswith("kitelon_test_")
    assert ok(api.get("/api/v1/scan-config")).json()["goals"]


def test_generated_key_is_stored_and_reused(monkeypatch, tmp_path):
    key_file = tmp_path / "keys.conf"
    monkeypatch.setattr(kitelon_api, "API_KEYS_FILE", key_file)
    monkeypatch.setattr(kitelon_api, "API_KEY", "")
    monkeypatch.setenv("WEB_API_KEY", "")
    key = kitelon_api.ensure_api_key()
    assert len(key) == 32
    assert key_file.stat().st_mode & 0o777 == 0o600
    monkeypatch.setattr(kitelon_api, "API_KEY", "")
    kitelon_api.verify_api_startup()
    assert kitelon_api.API_KEY == key


def test_workspace_lifecycle(api, db):
    created = ok(api.post(WS, json={"alias": "acme"})).json()
    assert created["created"] is True
    ok(api.post(WS, json={}), 400)
    ok(api.post(WS, json={"alias": "../etc"}), 400)
    ok(api.post(WS, json={"alias": "other"}))
    assert [w["alias"] for w in ok(api.get(WS)).json()] == ["acme", "other"]

    ok(api.patch(f"{WS}/acme", json={"alias": "other"}), 400)
    ok(api.patch(f"{WS}/nope", json={"alias": "x"}), 404)
    assert ok(api.patch(f"{WS}/acme", json={"alias": "acme2"})).json()["alias"] == "acme2"
    assert (db.loot_root / "workspace" / "acme2").is_dir()
    ok(api.get(f"{WS}/acme"), 404)

    job = ok(api.post("/api/v1/jobs", json={"workspace": "acme2", "target": "a.example.com"})).json()
    with db.connect() as conn:
        assert kitelon_db.claim_next_job(conn)["id"] == job["id"]
    ok(api.delete(f"{WS}/acme2"), 409)  # its job is running
    with db.connect() as conn:
        kitelon_db.complete_job(conn, job["id"])
    ok(api.delete(f"{WS}/acme2?delete_loot=true"))
    assert not (db.loot_root / "workspace" / "acme2").exists()
    ok(api.delete(f"{WS}/acme2"), 404)


def test_imported_data(api, imported):
    base = f"{WS}/demo"
    assert ok(api.get(base)).json()["stats"]["hosts_total"] >= 1
    hosts = {h["hostname"]: h for h in ok(api.get(f"{base}/hosts")).json()}
    assert "www.example.com" in hosts

    rce = ok(api.get(f"{base}/vulns", params={"severity": "CRITICAL"})).json()
    assert [v["name"] for v in rce] == ["Remote code execution"]
    assert ok(api.get(f"{base}/vulns", params={"q": "missing csp", "hostname": "api.example.com"})).json()
    assert {d["fqdn"] for d in ok(api.get(f"{base}/domains")).json()} >= {"www.example.com", "api.example.com"}
    services = ok(api.get(f"{base}/services", params={"hostname": "www.example.com"})).json()
    assert {s["port"] for s in services} == {22, 80, 443, 445, 8080}
    assert {t["name"] for t in ok(api.get(f"{base}/technologies")).json()} == {"nginx", "PHP"}
    urls = {u["url"] for u in ok(api.get(f"{base}/urls", params={"source": "gobuster"})).json()}
    assert urls == {"https://www.example.com/admin", "https://www.example.com/login"}
    assert len(ok(api.get(f"{base}/scan-runs")).json()) == 1

    ok(api.patch(f"{base}/hosts/www.example.com", json={}), 400)
    ok(api.patch(f"{base}/hosts/nope", json={"hostname": "x"}), 404)
    ok(api.patch(f"{base}/hosts/www.example.com", json={"hostname": "api.example.com"}), 400)
    ok(api.patch(f"{base}/hosts/www.example.com", json={"hostname": "shop.example.com"}))
    assert ok(api.get(f"{base}/vulns", params={"hostname": "shop.example.com"})).json()


def test_artifacts_never_render_in_the_browser(api, imported):
    base = f"{WS}/demo/artifacts"
    names = {a["rel_path"] for a in ok(api.get(base, params={"prefix": "artifacts/nmap/"})).json()}
    assert "artifacts/nmap/www.example.com.xml" in names
    report = ok(api.get(f"{base}/kitelon-report.html"))
    assert report.headers["content-type"] == "application/octet-stream"
    assert report.headers["x-content-type-options"] == "nosniff"
    assert "attachment" in report.headers["content-disposition"]
    ok(api.get(f"{base}/missing.txt"), 404)
    ok(api.get(f"{base}/%2e%2e/%2e%2e/secret"), 400)


def test_reports(api, imported):
    base = f"{WS}/demo"
    pdf = ok(api.get(f"{base}/report.pdf"))
    assert pdf.content.startswith(b"%PDF")
    assert ok(api.get(f"{base}/report.pdf")).content == pdf.content  # cached
    ok(api.get(f"{base}/report.pdf", params={"force": True}))
    subset = ok(api.get(f"{base}/report.pdf", params={"hosts": "www.example.com"}))
    assert "www.example.com" in subset.headers["content-disposition"]

    ok(api.post(f"{base}/report", json={"hosts": []}), 400)
    ok(api.post(f"{base}/report", json={"hosts": [" "]}), 400)
    made = ok(api.post(f"{base}/report", json={"hosts": ["www.example.com"]})).json()
    assert made["pdf_path"].endswith(".pdf")
    assert "pdf_path" not in ok(api.post(f"{base}/report", json={"hosts": ["www.example.com"], "format": "html"})).json()

    page = ok(api.get(f"{base}/pentest-report.html")).text
    assert "Remote code execution" in page
    assert "<script>alert(1)</script>" not in page
    with zipfile.ZipFile(io.BytesIO(ok(api.get(f"{base}/reports.zip")).content)) as bundle:
        assert any(name.endswith(".pdf") for name in bundle.namelist())


def test_ssl_reports(api, imported):
    base = f"{WS}/demo"
    scan = ok(api.get(f"{base}/ssl-scans")).json()[0]
    assert (scan["hostname"], scan["grade"], scan["score"]) == ("www.example.com", "B", "84")
    assert "Grade capped to B" in ok(api.get(scan["report_url"])).text
    assert ok(api.get(scan["pdf_url"])).content.startswith(b"%PDF")
    assert "www.example.com" in ok(api.get(f"{base}/ssl-report.html")).text
    ok(api.get(f"{base}/ssl-report.pdf"))
    ok(api.get(f"{base}/ssl-report.pdf", params={"force": True}))
    ok(api.get(f"{base}/hosts/nope/ssl-report.html"), 404)
    ok(api.get(f"{base}/hosts/nope/ssl-report.pdf"), 404)


@pytest.mark.parametrize(("error", "status"), [("ReportToolError", 503), ("ReportNotFoundError", 404), ("ReportError", 500)])
def test_pdf_failures_have_their_own_status(api, imported, monkeypatch, error, status):
    import report

    def fail(**_):
        raise getattr(report, error)("no pdf")

    monkeypatch.setattr(report, "export_pdf_bytes", fail)
    base = f"{WS}/demo"
    ok(api.get(f"{base}/report.pdf", params={"force": True}), status)
    ok(api.get(f"{base}/ssl-report.pdf", params={"force": True}), status)
    ok(api.get(f"{base}/hosts/www.example.com/ssl-report.pdf", params={"force": True}), status)
    ok(api.post(f"{base}/report", json={"hosts": ["www.example.com"]}), 503)


def test_reports_before_any_scan(api):
    ok(api.post(WS, json={"alias": "empty"}))
    base = f"{WS}/empty"
    ok(api.get(f"{base}/report.pdf"), 409)  # queued instead
    assert ok(api.get("/api/v1/jobs", params={"workspace": "empty"})).json()[0]["job_type"] == "report"
    ok(api.get(f"{base}/ssl-report.html"), 404)
    ok(api.get(f"{base}/ssl-report.pdf"), 404)
    assert ok(api.get(f"{base}/ssl-scans")).json() == []


def test_export_and_import_zip(api, imported):
    packed = ok(api.get(f"{WS}/demo/export.zip")).content
    ok(api.get(f"{WS}/nope/export.zip"), 404)
    url = f"{WS}/import-zip"

    def send(content, **params):
        return api.post(url, params=params, files={"file": ("w.zip", content)})

    ok(send(packed), 409)
    ok(send(b""), 400)
    ok(send(b"not a zip"), 400)
    copy = ok(send(packed, alias="copy")).json()
    assert copy["created"] is True
    assert copy["vulnerabilities"] == len(ok(api.get(f"{WS}/demo/vulns")).json())
    ok(send(packed, replace=True))


def test_scanner_imports(api, monkeypatch):
    ok(api.post(WS, json={"alias": "scans"}))
    base = f"{WS}/scans/import"
    result = ok(api.post(f"{base}/nessus", files={"file": ("a.nessus", NESSUS)})).json()
    assert result["imported"] == 2
    ok(api.post(f"{base}/burp", files={"file": ("b.xml", BURP)}))
    burp_json = json.dumps([{"name": "XSS", "host": "h", "severity": "low", "path": "p"}]).encode()
    ok(api.post(f"{base}/burp", files={"file": ("b.json", burp_json)}))
    ok(api.post(f"{base}/burp", files={"file": ("b.json", b"{")}), 400)
    ok(api.post(f"{base}/burp", files={"file": ("b.json", b"[]")}), 400)
    ok(api.post(f"{base}/nessus", files={"file": ("a.nessus", b"")}), 400)
    severities = {v["name"]: v["severity"] for v in ok(api.get(f"{WS}/scans/vulns")).json()}
    assert severities == {"Bad TLS": "CRITICAL", "Old OS": "HIGH", "SQL injection": "HIGH", "XSS": "LOW"}

    monkeypatch.setattr(kitelon_api, "MAX_IMPORT_BYTES", 3)
    ok(api.post(f"{base}/burp", files={"file": ("b.xml", BURP)}), 413)


def test_import_from_disk(api, db):
    ok(api.post(f"{WS}/ghost/import"), 404)
    loot = db.loot_root / "workspace" / "found"
    (loot / "artifacts").mkdir(parents=True)
    assert ok(api.post(f"{WS}/found/import")).json()["job_type"] == "loot_process"
    assert ok(api.get(f"{WS}/found")).json()["alias"] == "found"


def test_jobs(api, db):
    url = "/api/v1/jobs"
    for payload in (
        {"job_type": "report"},
        {"workspace": "w"},
        {"target": "t"},
        {"workspace": "w", "target": "t", "mode": "nope"},
        {"workspace": "../w", "target": "t"},
    ):
        ok(api.post(url, json=payload), 400)
    job = ok(api.post(url, json={"workspace": "w", "target": "t", "mode": "web", "options": {"recon": True}})).json()["id"]
    one = f"{url}/{job}"
    assert ok(api.get(one)).json()["args_json"]["extra_args"] == ["-re"]
    changed = ok(api.patch(one, json={"priority": 5, "target": "t2", "options": {"osint": True}, "workspace": "w", "job_type": "scan"})).json()
    assert (changed["priority"], changed["target"]) == (5, "t2")
    ok(api.patch(one, json={}), 400)
    ok(api.patch(f"{url}/999", json={"priority": 1}), 404)
    ok(api.post(f"{one}/retry"), 400)
    ok(api.post(f"{url}/999/retry"), 404)
    ok(api.get(f"{url}/999"), 404)

    with db.connect() as conn:
        kitelon_db.claim_next_job(conn)
    ok(api.delete(one), 409)
    assert ok(api.delete(one, params={"kill": True})).json()["cancelled"] is True
    assert ok(api.get(url, params={"status": "cancelled"})).json()[0]["id"] == job
    again = ok(api.post(f"{one}/retry")).json()
    assert again["retried_from"] == job
    ok(api.delete(f"{url}/{again['id']}"))
    ok(api.delete(f"{url}/999"), 404)


def test_schedules(api):
    url = "/api/v1/schedules"
    good = {"workspace": "w", "cron": "0 2 * * *", "target": "t"}
    ok(api.post(url, json={"cron": "daily"}), 400)
    ok(api.post(url, json={**good, "mode": "nope"}), 400)
    ok(api.post(url, json={**good, "cron": "whenever"}), 400)
    ok(api.post(url, json={**good, "workspace": "../w"}), 400)
    sched = ok(api.post(url, json=good)).json()
    one = f"{url}/{sched['id']}"
    changed = ok(api.patch(one, json={"cron": "weekly", "enabled": False, "options": {"recon": True}})).json()
    assert (changed["cron"], changed["enabled"]) == ("0 0 * * 0", False)
    ok(api.patch(one, json={"mode": "nope"}), 400)
    ok(api.patch(one, json={}), 400)
    ok(api.patch(f"{url}/999", json={"enabled": True}), 404)
    assert len(ok(api.get(url, params={"workspace": "w"})).json()) == 1
    assert len(ok(api.get(url)).json()) == 1
    ok(api.get(one))
    ok(api.delete(one))
    ok(api.get(one), 404)
    ok(api.delete(one), 404)


def test_scan_plan(api):
    plan = ok(api.post("/api/v1/scan-plan", json={"goal": "website", "target": "https://example.com/x"})).json()
    assert plan["target"] == "example.com"
    ok(api.post("/api/v1/scan-plan", json={"goal": "nope", "target": "x"}), 400)


def test_running_check_reads_the_driver(monkeypatch, tmp_path):
    script = tmp_path / "kitelon"
    script.write_text("#!/bin/sh\necho true\n", encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setattr(kitelon_api, "KITELON_BIN", script)
    assert kitelon_api.kitelon_is_running() is True


