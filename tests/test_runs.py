"""Per-run scan records: run.json, run findings.jsonl, coverage.jsonl."""

from __future__ import annotations

import json
import os
import signal
from pathlib import Path

import kitelon_engine.pipeline as pipeline_mod
import pytest
from kitelon_engine import runs
from kitelon_engine.artifacts import Manifest
from kitelon_engine.checks import headers
from kitelon_engine.context import ScanContext
from kitelon_engine.findings import Finding, FindingWriter, parse_findings_jsonl
from kitelon_engine.pipelines import batch
from kitelon_engine.pipelines.steps import _run_step


@pytest.fixture
def install(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "kitelon"
    (root / "loot" / "workspace").mkdir(parents=True)
    monkeypatch.setattr(pipeline_mod, "load_config", lambda _install: {})
    return root


def _use_pipeline(monkeypatch: pytest.MonkeyPatch, fn) -> list[ScanContext]:
    seen: list[ScanContext] = []

    def fake(ctx: ScanContext) -> int:
        seen.append(ctx)
        return fn(ctx)

    monkeypatch.setattr(pipeline_mod, "get_pipeline", lambda _mode: fake)
    return seen


def _scan(install: Path, **kw) -> int:
    return pipeline_mod.run_scan(
        target=kw.pop("target", "example.com"),
        mode=kw.pop("mode", "normal"),
        workspace=kw.pop("workspace", "demo"),
        install_dir=install,
        **kw,
    )


def _run_dirs(install: Path, workspace: str = "demo") -> list[Path]:
    base = install / "loot" / "workspace" / workspace / "runs"
    return sorted(p for p in base.iterdir() if p.is_dir())


def test_finding_writer_tees_and_stamps_scan_id(tmp_path: Path):
    main, extra = tmp_path / "a.jsonl", tmp_path / "run" / "b.jsonl"
    FindingWriter(main, extra_paths=[extra], scan_id="abc123").emit(
        Finding(severity="low", name="x", hostname="h")
    )
    for path in (main, extra):
        rows = parse_findings_jsonl(path)
        assert rows == [rows[0]] and rows[0]["scan_id"] == "abc123"


def test_finding_without_scan_id_omits_key(tmp_path: Path):
    path = tmp_path / "f.jsonl"
    FindingWriter(path).emit(Finding(severity="low", name="x", hostname="h"))
    assert "scan_id" not in parse_findings_jsonl(path)[0]


def test_run_scan_writes_run_record_findings_and_coverage(install, monkeypatch):
    def pipeline(ctx: ScanContext) -> int:
        ctx.finding_writer().emit_kv(severity="high", name="vuln", hostname=ctx.target, source="nuclei")
        manifest = Manifest(ctx)
        out = manifest.artifact_path("tools", "nuclei", "example.com-443.txt")
        _run_step(manifest, "nuclei-example.com-443", out, lambda: True,
                  host=ctx.target, source="nuclei", port=443)
        _run_step(manifest, "nikto-example.com-443", out, lambda: False,
                  host=ctx.target, source="nikto", port=443)
        return 0

    seen = _use_pipeline(monkeypatch, pipeline)
    assert _scan(install, job_id=7) == 0

    (run_path,) = _run_dirs(install)
    assert run_path.name == seen[0].scan_id
    record = runs.load_run(run_path)
    assert record["status"] == "completed"
    assert record["target"] == "example.com" and record["mode"] == "normal"
    assert record["job_id"] == 7 and record["finished_at"]

    run_findings = parse_findings_jsonl(run_path / "findings.jsonl")
    assert [f["name"] for f in run_findings] == ["vuln"]
    assert run_findings[0]["scan_id"] == run_path.name
    workspace_findings = parse_findings_jsonl(install / "loot/workspace/demo/findings.jsonl")
    assert [f["name"] for f in workspace_findings] == ["vuln"]

    coverage = {c["source"]: c for c in runs.load_coverage(run_path)}
    assert coverage["nuclei"]["status"] == "ok" and coverage["nuclei"]["port"] == 443
    assert coverage["nikto"]["status"] == "failed"


def test_each_scan_gets_its_own_run(install, monkeypatch):
    def pipeline(ctx: ScanContext) -> int:
        ctx.finding_writer().emit_kv(severity="low", name=f"f-{ctx.target}", hostname=ctx.target)
        return 0

    _use_pipeline(monkeypatch, pipeline)
    _scan(install, target="a.example.com")
    _scan(install, target="b.example.com")

    dirs = _run_dirs(install)
    assert len(dirs) == 2
    names = [
        [f["name"] for f in parse_findings_jsonl(d / "findings.jsonl")] for d in dirs
    ]
    assert sorted(names) == [["f-a.example.com"], ["f-b.example.com"]]


def test_resume_continues_latest_run_for_same_target_and_mode(install, monkeypatch):
    _use_pipeline(monkeypatch, lambda ctx: 0)
    _scan(install)
    (first,) = _run_dirs(install)

    _scan(install, options={"resume": True})
    assert _run_dirs(install) == [first]
    assert runs.load_run(first)["resumes"] == 1

    # Different mode: a resume can't continue a run of another mode.
    _scan(install, mode="web", options={"resume": True})
    assert len(_run_dirs(install)) == 2


def test_resume_of_queue_job_finds_its_own_run(install, monkeypatch):
    _use_pipeline(monkeypatch, lambda ctx: 0)
    _scan(install, job_id=1)
    (job_run,) = _run_dirs(install)
    _scan(install, job_id=2)  # latest.json now points at job 2's run

    seen = _use_pipeline(monkeypatch, lambda ctx: 0)
    _scan(install, job_id=1, options={"resume": True})
    assert seen[0].scan_id == job_run.name
    assert len(_run_dirs(install)) == 2


def test_failed_and_crashed_pipelines_record_status(install, monkeypatch):
    _use_pipeline(monkeypatch, lambda ctx: 3)
    assert _scan(install) == 3
    assert runs.load_run(_run_dirs(install)[0])["status"] == "failed"

    def boom(ctx):
        raise RuntimeError("tool exploded")

    _use_pipeline(monkeypatch, boom)
    with pytest.raises(RuntimeError):
        _scan(install, target="other.example.com")
    statuses = sorted(runs.load_run(d)["status"] for d in _run_dirs(install))
    assert statuses == ["failed", "failed"]


def test_sigterm_marks_run_interrupted(install, monkeypatch):
    def pipeline(ctx):
        os.kill(os.getpid(), signal.SIGTERM)
        return 0

    _use_pipeline(monkeypatch, pipeline)
    with pytest.raises(SystemExit) as exc:
        _scan(install)
    assert exc.value.code == 128 + signal.SIGTERM
    assert runs.load_run(_run_dirs(install)[0])["status"] == "interrupted"
    assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL


def test_batch_subscans_share_the_parent_run(tmp_path: Path):
    targets = tmp_path / "targets.txt"
    targets.write_text("a.example.com\nb.example.com\n", encoding="utf-8")
    install = tmp_path / "kitelon"
    ctx = ScanContext(
        install_dir=install, target="a.example.com", mode="batch-web",
        workspace="demo", options={"target_file": str(targets)}, job_id=5,
    )
    seen: list[ScanContext] = []
    batch._run_batch(ctx, lambda sub: seen.append(sub) or 0, "web")
    assert [s.target for s in seen] == ["a.example.com", "b.example.com"]
    assert {s.scan_id for s in seen} == {ctx.scan_id}
    assert {s.job_id for s in seen} == {5}


def test_skipped_step_on_resume_records_skipped(tmp_path: Path):
    ctx = ScanContext(install_dir=tmp_path, target="example.com", mode="normal",
                      workspace="demo", options={"resume": True})
    ctx.ensure_dirs()
    runs.start_run(ctx)
    manifest = Manifest(ctx)
    out = manifest.artifact_path("tools", "nikto", "example.com-80.json")
    out.write_text("{}", encoding="utf-8")  # output left by an earlier run
    called = []
    _run_step(manifest, "nikto-example.com-80", out, lambda: called.append(1),
              host="example.com", source="nikto", port=80)
    assert called == []
    (row,) = runs.load_coverage(ctx.run_dir)
    assert row["status"] == "skipped"


def test_load_coverage_keeps_ok_over_later_retry(tmp_path: Path):
    run = tmp_path / "run"
    run.mkdir()
    lines = [
        {"host": "h", "port": 443, "source": "nuclei", "status": "ok"},
        {"host": "h", "port": 443, "source": "nuclei", "status": "skipped"},
        {"host": "h", "port": 80, "source": "nuclei", "status": "failed"},
        {"host": "h", "port": 80, "source": "nuclei", "status": "ok"},
        "not json",
    ]
    (run / "coverage.jsonl").write_text(
        "\n".join(x if isinstance(x, str) else json.dumps(x) for x in lines), encoding="utf-8"
    )
    by_port = {c["port"]: c["status"] for c in runs.load_coverage(run)}
    assert by_port == {443: "ok", 80: "ok"}


@pytest.mark.parametrize(
    ("result", "output_bytes", "expected"),
    [
        (True, None, "ok"),
        (False, b"data", "failed"),
        ([80, 443], None, "ok"),
        ("Cloudflare", None, "ok"),
        (None, b"data", "ok"),
        (None, None, "unknown"),
        ([], b"", "unknown"),
    ],
)
def test_status_from_result(tmp_path: Path, result, output_bytes, expected):
    out = tmp_path / "out"
    if output_bytes is not None:
        out.write_bytes(output_bytes)
    assert runs.status_from_result(result, out) == expected


def test_check_headers_returns_none_when_unreachable(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(headers, "_fetch_headers", lambda url: {})
    ctx = ScanContext(install_dir=tmp_path, target="example.com", mode="normal", workspace="demo")
    assert headers.check_headers(ctx, "https://example.com", "example.com") is None


def test_record_coverage_is_noop_without_a_started_run(tmp_path: Path):
    ctx = ScanContext(install_dir=tmp_path, target="example.com", mode="normal", workspace="demo")
    runs.record_coverage(ctx, host="example.com", source="nuclei", status="ok")
    assert not ctx.run_dir.exists()


def test_parse_scan_runs_imports_each_run(tmp_path: Path, monkeypatch):
    import kitelon_loot_enrich

    loot = tmp_path / "loot" / "workspace" / "demo"
    for scan_id, started, status in (("r1", "2026-12-01T00:00:00+00:00", "completed"),
                                     ("r2", "2026-12-02T00:00:00+00:00", "interrupted")):
        run = loot / "runs" / scan_id
        run.mkdir(parents=True)
        (run / "run.json").write_text(json.dumps({
            "scan_id": scan_id, "target": "example.com", "mode": "normal",
            "job_id": 9, "started_at": started, "status": status,
        }), encoding="utf-8")
        (run / "findings.jsonl").write_text(
            json.dumps({"severity": "low", "name": "x", "hostname": "example.com"}) + "\n",
            encoding="utf-8",
        )
        (run / "coverage.jsonl").write_text(
            json.dumps({"host": "example.com", "source": "nuclei", "status": "ok"}) + "\n",
            encoding="utf-8",
        )

    inserted: list[dict] = []
    monkeypatch.setattr(kitelon_loot_enrich, "insert_scan_run",
                        lambda conn, ws_id, **kw: inserted.append(kw))
    assert kitelon_loot_enrich.parse_scan_runs(object(), 1, loot) == 2
    assert [r["scan_id"] for r in inserted] == ["r1", "r2"]
    assert [r["status"] for r in inserted] == ["completed", "interrupted"]
    assert all(r["findings_count"] == 1 and r["job_id"] == 9 for r in inserted)
    assert inserted[0]["coverage_json"][0]["source"] == "nuclei"


def test_parse_scan_runs_falls_back_to_manifest(tmp_path: Path, monkeypatch):
    import kitelon_loot_enrich

    loot = tmp_path / "demo"
    loot.mkdir()
    (loot / "manifest.json").write_text(json.dumps({"scan_id": "old", "mode": "web"}),
                                        encoding="utf-8")
    inserted: list[dict] = []
    monkeypatch.setattr(kitelon_loot_enrich, "insert_scan_run",
                        lambda conn, ws_id, **kw: inserted.append(kw))
    assert kitelon_loot_enrich.parse_scan_runs(object(), 1, loot) == 1
    assert inserted[0]["scan_id"] == "old"


def test_port_discovery_and_web_stack_record_coverage(tmp_path: Path, monkeypatch):
    from kitelon_engine.pipelines import steps

    ctx = ScanContext(
        install_dir=tmp_path, target="example.com", mode="normal", workspace="demo",
        options={
            "scan_depth": "deep", "enable_naabu": True, "enable_katana": True,
            "enable_testssl": True, "enable_tlsx": True, "enable_ffuf": True, "enable_httpx": False,
        },
    )
    ctx.ensure_dirs()
    runs.start_run(ctx)
    manifest = Manifest(ctx)

    monkeypatch.setattr(steps, "which", lambda _name: "/bin/true")
    monkeypatch.setattr(steps.naabu, "run_naabu", lambda *a, **kw: [8443])
    monkeypatch.setattr(steps.nmap, "port_scan", lambda *a, **kw: True)
    monkeypatch.setattr(steps.nmap, "udp_scan", lambda *a, **kw: False)
    monkeypatch.setattr(steps.nmap, "vulners_available", lambda: True)
    monkeypatch.setattr(steps, "check_headers", lambda *a, **kw: [])
    monkeypatch.setattr(steps.katana, "crawl_urls", lambda *a, **kw: ["https://example.com:8443/a"])
    monkeypatch.setattr(steps.testssl, "run_testssl", lambda *a, **kw: False)
    monkeypatch.setattr(steps.tlsx, "probe_tls", lambda *a, **kw: True)
    monkeypatch.setattr(steps.ffuf, "run_ffuf", lambda *a, **kw: True)

    steps.port_discovery(ctx, manifest, "example.com")
    steps.web_stack(ctx, manifest, "example.com", [8443], {8443: "https"})

    got = {(c["source"], c.get("port")): c["status"] for c in runs.load_coverage(ctx.run_dir)}
    expected = {
        ("naabu", None): "ok",
        ("nmap", None): "ok",
        ("nmap-vulners", None): "ok",
        ("nmap-udp", None): "failed",
        ("header_check", 8443): "ok",
        ("katana", 8443): "ok",
        ("testssl", 8443): "failed",
        ("tlsx", 8443): "ok",
        ("ffuf", 8443): "ok",
    }
    assert {k: got.get(k) for k in expected} == expected
