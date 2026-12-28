"""Shared fixtures: a throwaway PostgreSQL database, an install directory and sample loot.

Database tests need a PostgreSQL server they may create databases on:

    docker run -d --name kitelon-test-pg -e POSTGRES_PASSWORD=kitelon \
        -p 127.0.0.1:15432:5432 postgres:16-alpine
    export KITELON_TEST_DB_URL=postgresql://postgres:kitelon@127.0.0.1:15432/postgres

Without KITELON_TEST_DB_URL they are skipped, unless KITELON_REQUIRE_TEST_DB=1 (CI).
Each test session creates its own database and drops it at the end.
"""

from __future__ import annotations

import json
import os
import shutil
import uuid
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import kitelon_db
import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
DB_URL_VAR = "KITELON_TEST_DB_URL"


@pytest.fixture(scope="session")
def _test_database():
    """Connection settings for a new, migrated database that only this session uses."""
    url = os.environ.get(DB_URL_VAR)
    if not url:
        if os.environ.get("KITELON_REQUIRE_TEST_DB") == "1":
            pytest.fail(f"KITELON_REQUIRE_TEST_DB=1 but {DB_URL_VAR} is not set")
        pytest.skip(f"{DB_URL_VAR} not set")
    psycopg = pytest.importorskip("psycopg")
    parts = urlsplit(url)
    name = f"kitelon_test_{uuid.uuid4().hex[:12]}"
    settings = {
        "DB_HOST": parts.hostname or "127.0.0.1",
        "DB_PORT": str(parts.port or 5432),
        "DB_NAME": name,
        "DB_USER": parts.username or "postgres",
        "DB_PASSWORD": parts.password or "",
        "DB_ENABLED": "1",
    }
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    try:
        with pytest.MonkeyPatch.context() as mp:
            _use_database(mp, settings, Path("/nonexistent"))
            kitelon_db.migrate()
        yield settings
    finally:
        with psycopg.connect(url, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


def _use_database(mp: pytest.MonkeyPatch, settings: dict[str, str], config_dir: Path) -> None:
    for key, value in settings.items():
        mp.setenv(key, value)
    # Never read a real installation's settings.
    mp.setattr(kitelon_db, "SECRETS_FILE", config_dir / "db.conf")
    mp.setattr(kitelon_db, "ROOT_CONFIG", config_dir / "root.conf")
    mp.setattr(kitelon_db, "INSTALL_CONFIG", config_dir / "kitelon.conf")
    mp.setattr(kitelon_db, "MIGRATIONS_DIR", ROOT / "sql" / "migrations")
    mp.setattr(kitelon_db, "PAUSE_FILE", config_dir / "paused")


@pytest.fixture
def install(tmp_path, monkeypatch):
    """A temporary install directory that every module uses instead of /usr/share/kitelon."""
    root = tmp_path / "install"
    (root / "loot" / "workspace").mkdir(parents=True)
    shutil.copytree(ROOT / "conf", root / "conf")
    monkeypatch.setenv("KITELON_INSTALL_DIR", str(root))
    monkeypatch.setattr(kitelon_db, "INSTALL_DIR", root)
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    return root


@pytest.fixture
def db(_test_database, install, monkeypatch):
    """The test database, emptied, with the install directory in place."""
    _use_database(monkeypatch, _test_database, install)
    for key in ("LOOT_ARTIFACTS_DB", "LOOT_FS_MIRROR", "LOOT_FS_PRUNE"):
        monkeypatch.delenv(key, raising=False)
    with kitelon_db.get_connection() as conn:
        conn.execute(
            "TRUNCATE workspaces, jobs, job_schedules, kitelon_settings RESTART IDENTITY CASCADE"
        )
        conn.execute(
            "UPDATE worker_heartbeat SET last_job_id = NULL, message = NULL WHERE id = 1"
        )
    return SimpleNamespace(
        connect=kitelon_db.get_connection, install=install, loot_root=install / "loot"
    )


@pytest.fixture
def no_pdf(monkeypatch):
    """Stand in for wkhtmltopdf, which CI runners don't have."""
    import report

    rendered: list[str] = []

    def fake(*, html_path=None, html_content=None, force=False):
        rendered.append(html_content or Path(html_path).read_text(encoding="utf-8"))
        return b"%PDF-1.4 test"

    monkeypatch.setattr(report, "export_pdf_bytes", fake)
    return rendered


def write_loot(loot_dir: Path) -> Path:
    """Loot as a finished scan of two hosts leaves it."""

    def put(rel: str, content: str | bytes) -> None:
        path = loot_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")

    put("artifacts/nmap/www.example.com.xml", (FIXTURES / "nmap" / "full.xml").read_text())
    put("artifacts/nmap/broken.xml", "<nmaprun")
    put("artifacts/ports/www.example.com.json", json.dumps({"ports": [22, 80, 443, 8080]}))
    put("artifacts/recon/domains.json", json.dumps({"domain": "example.com", "hosts": ["www.example.com", "api.example.com"]}))
    put("artifacts/recon/whois.txt", "Domain Name: EXAMPLE.COM\n")
    web = "artifacts/web/www.example.com"
    put(f"{web}/httpx-443.txt", "https://www.example.com [200] [Example Shop] [Nginx,PHP]\n")
    put(f"{web}/httpx-8080.txt", "http://www.example.com:8080 [403] [Admin] [Tomcat]\n")
    put(f"{web}/title.txt", "Example Shop")
    put(f"{web}/waf-443.txt", "[+] The site https://www.example.com is behind Cloudflare (Cloudflare Inc.) WAF.\n")
    put(f"{web}/webtech-443.json", (FIXTURES / "webtech" / "sample.json").read_text())
    put(f"{web}/whatweb-443.txt", "https://www.example.com [200 OK] HTTPServer[nginx/1.24.0], Country[US], PHP[8.2]\n")
    put(
        "artifacts/ssl/www.example.com-443.json",
        json.dumps(
            {
                "targetHost": "www.example.com",
                "port": "443",
                "scanResult": [
                    {"id": "overall_grade", "severity": "OK", "finding": "B"},
                    {"id": "final_score", "severity": "INFO", "finding": "84"},
                    {"id": "grade_cap_reason_1", "severity": "INFO", "finding": "Grade capped to B. TLS 1.0 offered"},
                    {"id": "grade_cap_warning_1", "severity": "INFO", "finding": "Certificate expires soon"},
                    {"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"},
                    {"id": "TLS1_3", "severity": "OK", "finding": "TLS 1.3 offered with final"},
                    {"id": "RC4", "severity": "HIGH", "finding": "VULNERABLE, Detected ciphers: RC4", "cve": "CVE-2013-2566", "cwe": "CWE-310"},
                    {"id": "HSTS", "severity": "LOW", "finding": "not offered"},
                    {"id": "blank", "severity": "INFO", "finding": ""},
                ],
            }
        ),
    )
    put("artifacts/screenshots/www.example.com-443.png", b"\x89PNG\r\n")
    put("artifacts/tools/gobuster/www.example.com-443.txt", "# header\n/admin\nhttps://www.example.com/login\n\n")
    put("artifacts/tools/ffuf/www.example.com-443.json", (FIXTURES / "ffuf" / "sample.json").read_text())
    put(
        "artifacts/tools/katana/www.example.com-443.json",
        '{"request":{"endpoint":"https://www.example.com/app.js"}}\nnot json\n{"url":"https://www.example.com/a"}\n',
    )
    put("artifacts/tools/nuclei/www.example.com-443.txt", "[tls-version] [ssl] [info] www.example.com:443\n")
    findings = [
        {"severity": "critical", "name": "Remote code execution", "hostname": "www.example.com", "url": "https://www.example.com/x", "evidence": "uid=0(root)", "source": "nuclei"},
        {"severity": "medium", "name": "Missing HSTS", "hostname": "www.example.com", "url": "https://www.example.com", "evidence": "<script>alert(1)</script>", "source": "header_check"},
        {"severity": "low", "name": "Missing CSP", "hostname": "api.example.com", "url": "http://api.example.com", "source": "header_check"},
        {"severity": "info", "name": "Server disclosure", "hostname": "api.example.com", "source": "header_check"},
    ]
    put("findings.jsonl", "\n".join(json.dumps(f) for f in findings) + "\nnot json\n")
    put("manifest.json", (FIXTURES / "manifest" / "sample.json").read_text())
    put("scan.log", "[2026-01-01] starting\n")
    return loot_dir


@pytest.fixture
def workspace(db):
    """Workspace ``demo`` with sample loot on disk, not imported yet."""
    kitelon_db.create_workspace(db.loot_root, "demo")
    return write_loot(db.loot_root / "workspace" / "demo")


@pytest.fixture
def imported(workspace, db, no_pdf):
    """Workspace ``demo`` after import and report generation."""
    import kitelon_loot

    kitelon_loot.import_loot(workspace, "demo")
    kitelon_loot.generate_reports(workspace, "demo")
    return workspace
