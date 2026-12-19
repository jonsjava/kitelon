"""Normalized finding records."""


import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SEVERITIES = {"critical", "high", "medium", "low", "info"}


@dataclass
class Finding:
    severity: str
    name: str
    hostname: str
    url: str = ""
    evidence: str = ""
    source: str = ""
    source_file: str = "findings.jsonl"
    cve: str = ""
    cwe: str = ""
    tags: list[str] | None = None
    metadata: dict[str, Any] | None = None
    scan_id: str = ""

    def __post_init__(self) -> None:
        self.severity = self.severity.lower()
        if self.severity not in SEVERITIES:
            self.severity = "info"
        if not self.url:
            self.url = self.hostname
        if self.tags is None:
            self.tags = []

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if not data.get("cve"):
            data.pop("cve", None)
        if not data.get("cwe"):
            data.pop("cwe", None)
        if not data.get("tags"):
            data.pop("tags", None)
        if not data.get("metadata"):
            data.pop("metadata", None)
        if not data.get("scan_id"):
            data.pop("scan_id", None)
        return data

    def to_jsonl(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)


class FindingWriter:
    """Append findings to ``path`` and to any ``extra_paths`` (e.g. a run's file).

    With ``scan_id`` set, findings that don't carry one are stamped with it.
    """

    def __init__(
        self,
        path: Path,
        *,
        extra_paths: list[Path] | tuple[Path, ...] = (),
        scan_id: str = "",
    ) -> None:
        self.path = path
        self.paths = [path, *extra_paths]
        self.scan_id = scan_id
        for target in self.paths:
            target.parent.mkdir(parents=True, exist_ok=True)

    def emit(self, finding: Finding) -> None:
        if self.scan_id and not finding.scan_id:
            finding.scan_id = self.scan_id
        line = finding.to_jsonl() + "\n"
        for target in self.paths:
            with target.open("a", encoding="utf-8") as handle:
                handle.write(line)

    def emit_kv(self, **fields: Any) -> None:
        self.emit(Finding(**fields))

    def emit_many(self, findings: list[Finding]) -> None:
        for item in findings:
            self.emit(item)


def parse_findings_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows
