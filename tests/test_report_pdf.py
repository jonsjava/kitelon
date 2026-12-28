"""PDF export."""

from __future__ import annotations

import pytest
import report

pytest.importorskip("pdfkit")


def test_html_cannot_set_pdf_options(tmp_path, monkeypatch):
    """CVE-2025-26240: pdfkit reads wkhtmltopdf options from <meta name="pdfkit-..."> tags."""
    fake = tmp_path / "wkhtmltopdf"
    fake.write_text('#!/bin/sh\ncat >/dev/null\necho "$@"\n', encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setattr(report, "find_wkhtmltopdf", lambda: fake)
    html = '<html><head><meta name="pdfkit-post-file" content="/etc/passwd"></head></html>'
    args = report.export_pdf_bytes(html_content=html).decode()
    assert "--page-size A4" in args
    assert "post-file" not in args
