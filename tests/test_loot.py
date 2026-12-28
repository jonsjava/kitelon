"""Importing loot, building reports, and the per-host environment summary."""

from __future__ import annotations

import csv
import json
import subprocess
import sys
from types import SimpleNamespace

import kitelon_db
import kitelon_env as env
import kitelon_import as scanner_import
import kitelon_loot
import kitelon_report_bundle
import kitelon_testssl as tls
import kitelon_workspace_pack as pack
import pytest
import report


def _count(db, where="TRUE"):
    with db.connect() as conn:
        return conn.execute(f"SELECT COUNT(*) AS c FROM vulnerabilities WHERE {where}").fetchone()["c"]


def test_import_and_reports(imported, db):
    with db.connect() as conn:
        ws = kitelon_db.get_workspace_by_alias(conn, "demo")["id"]
        host = kitelon_db.get_host(conn, ws, "www.example.com")
        endpoints = conn.execute("SELECT * FROM web_endpoints ORDER BY port").fetchall()
    assert (host["ip"], host["mac"], host["web_title"]) == ("192.0.2.10", "00:11:22:33:44:55", "Example Shop")
    assert "443/tcp (http nginx 1.24.0)" in host["open_ports"]
    assert host["risk_score"] > 0
    assert endpoints[0]["screenshot_path"] == "artifacts/screenshots/www.example.com-443.png"

    page = (imported / "kitelon-report.html").read_text(encoding="utf-8")
    assert "Remote code execution" in page
    assert "Cloudflare" in page
    assert "<script>alert(1)</script>" not in page
    rows = list(csv.reader((imported / "reports" / "host-table-report.csv").open(encoding="utf-8")))
    assert any("www.example.com" in cell for row in rows for cell in row)


def test_reports_do_not_duplicate_tls_findings(imported, db):
    before = _count(db)
    tls_findings = _count(db, "source_file LIKE 'testssl-%%'")
    assert tls_findings == 2
    kitelon_loot.generate_reports(imported, "demo")
    assert _count(db) == before
    kitelon_loot.import_loot(imported, "demo")
    assert _count(db) == before


def test_legacy_layout(db, no_pdf, monkeypatch):
    kitelon_db.create_workspace(db.loot_root, "old")
    loot = db.loot_root / "workspace" / "old"
    (loot / "manifest.json").write_text('{"target": "Old.example.com", "steps": ["a", "b"]}', encoding="utf-8")
    files = {
        "nmap/nmap-old.example.com.xml": '<nmaprun><host><address addr="10.0.0.9" addrtype="ipv4"/></host></nmaprun>',
        "nmap/ports-old.example.com.txt": "22\n80/tcp\n",
        "nmap/macaddress-old.example.com.txt": "aa:bb:cc:dd:ee:ff",
        "nmap/osfingerprint-old.example.com.txt": "FreeBSD",
        "vulnerabilities/vulnerability-risk-old.example.com.txt": "7",
        "domains/targets.txt": "old.example.com\n",
        "domains/domains-all-sorted.txt": "b.example.com\n",
        "domains/domains_new-1.txt": "b.example.com\n",
        "web/title-http-old.example.com-port80.txt": "Old site",
        "web/waf-old.example.com-port80.txt": "No WAF detected by the generic detection",
        "web/sslscan-old.example.com.txt": "SSL/TLS Protocols: TLSv1.2\nPreferred TLSv1.2 Cipher AES\n",
        "web/dirsearch-new-1.txt": "/a\n",
        "scans/notifications.txt": "scan done\n",
        "scans/notifications_new.txt": "new host\n",
        "scans/tasks.txt": "one\n",
        "scans/tasks-running.txt": "1",
    }
    for rel, text in files.items():
        (loot / rel).parent.mkdir(parents=True, exist_ok=True)
        (loot / rel).write_text(text, encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["kitelon_loot.py", "--loot-dir", str(loot), "--workspace", "old"])
    kitelon_loot.main()
    with db.connect() as conn:
        ws = kitelon_db.get_workspace_by_alias(conn, "old")["id"]
        host = kitelon_db.get_host(conn, ws, "old.example.com")
        assert (host["open_ports"], host["os_guess"], host["web_title"]) == ("22/tcp, 80/tcp", "FreeBSD", "Old site")
        assert kitelon_db.workspace_stats(conn, ws)["notifications_total"] == 1
    assert "FreeBSD" in (loot / "kitelon-report.html").read_text(encoding="utf-8")


def test_import_edge_cases(workspace, db, monkeypatch):
    with pytest.raises(ValueError, match="loot directory not found"):
        kitelon_loot.import_loot(workspace / "nope", "demo")
    monkeypatch.setenv("DB_ENABLED", "0")
    kitelon_loot.import_loot(workspace, "demo")
    assert kitelon_loot.generate_reports(workspace, "demo") == workspace / "kitelon-report.html"
    monkeypatch.setenv("DB_ENABLED", "1")
    assert _count(db) == 0


def test_workspace_pack_command(imported, db, monkeypatch, capsys, tmp_path):
    out = tmp_path / "demo.zip"

    def run(*argv):
        monkeypatch.setattr(sys, "argv", ["pack", *map(str, argv), "--loot-root", str(db.loot_root)])
        pack.main()
        return capsys.readouterr().out

    assert str(out) in run("export", "demo", "-o", out)
    assert json.loads(run("import", out, "--alias", "copy", "--json"))["created"] is True
    assert "Imported workspace copy" in run("import", out, "--alias", "copy", "--replace")
    for argv, message in ((("import", out), "already exists"), (("export", "nope"), "not found"), (("import", tmp_path / "x"), "zip not found")):
        with pytest.raises(SystemExit, match=message):
            run(*argv)


def test_report_bundle_command(imported, db, monkeypatch, tmp_path):
    import zipfile

    out = tmp_path / "r.zip"
    argv = ["bundle", "--workspace", "demo", "--loot-dir", str(imported), "--output", str(out)]
    monkeypatch.setattr(sys, "argv", argv)
    kitelon_report_bundle.main()
    with zipfile.ZipFile(out) as bundle:
        names = bundle.namelist()
    assert any(n.endswith(".html") for n in names)
    assert any(n.endswith(".pdf") for n in names)


# --- PDF export ---


def test_pdf_export(tmp_path, monkeypatch, capsys):
    pdfkit = pytest.importorskip("pdfkit")
    (tmp_path / "kitelon-report.html").write_text("<p>hi</p>", encoding="utf-8")
    monkeypatch.setattr(pdfkit, "configuration", lambda **_: None)
    monkeypatch.setattr(pdfkit, "from_string", lambda html, *_a, **_k: b"string")
    monkeypatch.setattr(pdfkit, "from_url", lambda url, *_a, **_k: b"url")
    monkeypatch.setattr(report, "find_wkhtmltopdf", lambda: tmp_path)
    assert report.export_pdf_bytes(html_content="<p>") == b"string"
    pdf = report.export_workspace_pdf(tmp_path)
    assert pdf.read_bytes() == b"url"
    pdf.write_bytes(b"cached")
    assert report.export_workspace_pdf(tmp_path).read_bytes() == b"cached"
    monkeypatch.setattr(sys, "argv", ["report.py", "--loot-dir", str(tmp_path), "--output", str(tmp_path / "o.pdf")])
    report.main()
    assert "Wrote" in capsys.readouterr().out

    monkeypatch.setattr(pdfkit, "from_string", lambda *_a, **_k: b"")
    with pytest.raises(report.ReportError, match="no output"):
        report.export_pdf_bytes(html_content="<p>")

    def broken(*_a, **_k):
        raise OSError("exit 1")

    monkeypatch.setattr(pdfkit, "from_string", broken)
    with pytest.raises(report.ReportError, match="exit 1"):
        report.export_pdf_bytes(html_content="<p>")
    monkeypatch.setattr(report, "find_wkhtmltopdf", lambda: None)
    with pytest.raises(report.ReportToolError, match="Install with"):
        report.export_pdf_bytes(html_content="<p>")
    with pytest.raises(report.ReportNotFoundError):
        report.export_pdf_bytes(html_path=tmp_path / "nope")
    for argv in (["report.py"], ["report.py", "--loot-dir", str(tmp_path / "nope")]):
        monkeypatch.setattr(sys, "argv", argv)
        with pytest.raises(SystemExit):
            report.main()


# --- TLS ---


def test_testssl_command(db, no_pdf, monkeypatch):
    kitelon_db.create_workspace(db.loot_root, "demo")
    loot = db.loot_root / "workspace" / "demo"
    script = db.install / "testssl.sh"
    script.write_text("", encoding="utf-8")
    calls = []

    def fake_run(cmd, check):
        calls.append(cmd)
        out = cmd[cmd.index("--jsonfile-pretty") + 1]
        with open(out, "w", encoding="utf-8") as handle:
            json.dump([{"id": "RC4", "severity": "HIGH", "finding": "VULNERABLE"}], handle)
        with open(cmd[cmd.index("--logfile") + 1], "w", encoding="utf-8") as handle:
            handle.write(" Overall Grade                 A-\n")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(tls, "subprocess", SimpleNamespace(run=fake_run))
    monkeypatch.setattr(tls, "find_testssl_binary", lambda _dir=None: script)
    argv = ["x", "run", "-w", "demo", "-t", "https://h.example.com:8443/path", "--loot-dir", str(loot), "--reports"]
    for _ in range(2):  # the second run reuses the output
        monkeypatch.setattr(sys, "argv", argv)
        with pytest.raises(SystemExit) as done:
            tls.main()
        assert done.value.code == 0
    assert len(calls) == 1
    assert calls[0][-1] == "h.example.com:8443"
    assert _count(db) == 1
    assert tls.list_ssl_scan_summaries(loot)[0]["grade"] == "A-"

    monkeypatch.setattr(tls, "find_testssl_binary", lambda _dir=None: None)
    assert tls.run_workspace_testssl(loot, "demo", "other.example.com") == 1


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("NOT ok", "HIGH"), ("really not ok", "HIGH"), ("so critical", "CRITICAL"), ("highish", "HIGH"), ("mediumish", "MEDIUM"), ("warned", "LOW"), ("OK", "INFO"), ("?", "UNKNOWN")],
)
def test_testssl_severity(raw, expected):
    assert tls._map_testssl_severity(raw) == expected


def test_grade_colours():
    assert [tls._grade_css_class(g) for g in ("A+", "A-", "A", "B", "C", "F", "T", None, "?")] == [
        "grade-aplus", "grade-aminus", "grade-a", "grade-b", "grade-c", "grade-f", "grade-t", "grade-unknown", "grade-unknown",
    ]
    assert "ssl-grade-letter grade-unknown" in tls._render_grade_hero({"target": "h"})


# --- environment summary ---


def test_environment_parsers():
    assert env.parse_waf("The site seems to be behind a WAF\nReason: odd replies") == "Generic (heuristic detection): odd replies"
    assert env.parse_waf("nothing") is None
    assert env.parse_whatweb("Title[x], Country[US], PHP[8.2], PHP[8.2]") == ["PHP: 8.2"]
    assert env.parse_webtech("- nginx 1.2\n- nginx 1.2\n\n") == ["nginx 1.2"]
    assert env.parse_httpx("http://h [200] [Home] [Nginx,PHP]") == ("Home", ["Nginx", "PHP"])
    assert env.parse_sslscan("Supported SSL/TLS protocols: TLSv1.2") == "Protocols: TLSv1.2"
    assert env.grade_from_testssl_log("x\n Overall Grade   T\n") == "T"
    assert env.grade_from_testssl_log("Overall Grade ?") is None
    assert env.parse_testssl_json_text("{", "testssl-h-443.json") == {"target": "h", "port": "443", "findings": []}
    findings = [
        {"id": "hsts", "finding": "on"},
        {"finding": "TLS 1.2 offered"},
        {"finding": "heartbleed: vulnerable"},
        {"id": "cert_notafter", "finding": "2027-01-01"},
    ]
    assert env.summarize_testssl({"findings": findings}) == "HSTS; TLS 1.2; Heartbleed concern; 2027-01-01"
    assert env.summarize_testssl({"findings": [{"severity": "HIGH", "finding": "bad thing"}]}) == "bad thing"


def test_environment_section(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_ENABLED", "0")
    web = tmp_path / "artifacts" / "web" / "h"
    web.mkdir(parents=True)
    (web / "waf-443.txt").write_text("h is behind Acme WAF.", encoding="utf-8")
    (web / "testssl-h-443.json").write_text('[{"id":"x","finding":"TLS 1.3 offered"}]', encoding="utf-8")
    (web / "testssl-h-443.log").write_text("Overall Grade  A\n", encoding="utf-8")
    profiles = env.build_environments(["h", "other"], tmp_path, None, 0)
    assert [(p.hostname, p.waf, p.ssl_grade) for p in profiles] == [("h", "Acme", "A")]
    assert "SSL A" in env.render_environment_section(profiles, "demo")
    client = env.render_environment_section(profiles, "demo", for_client=True)
    assert "Grade <strong>A</strong>" in client
    assert "perimeter" in client
    assert "No WAF" in env.render_environment_section([], "demo")
    assert "No environment" in env.render_environment_section([], "demo", for_client=True)


# --- scanner exports ---


def test_scanner_export_formats():
    parse = scanner_import.parse_scanner_export
    burp = [{"host": {"ip": "1.2.3.4"}, "issueName": "A", "severity": "Weird", "path": "/x"}, "skip"]
    row = parse("a.json", json.dumps({"issues": burp}).encode())[0]
    assert (row["hostname"], row["severity"], row["url"]) == ("1.2.3.4", "UNKNOWN", "https://1.2.3.4/x")
    xml = b"<issues><issue><name>n</name><host>h</host><path>p</path></issue></issues>"
    assert parse("a.xml", xml)[0]["url"] == "https://h/p"
    nessus = b'<x><ReportHost name="h"><ReportItem severity="2" pluginName="p"/></ReportHost></x>'
    assert parse("a.xml", nessus, "burp")[0]["severity"] == "MEDIUM"
    with pytest.raises(ValueError, match="unsupported"):
        parse("a.bin", b"\x00")
