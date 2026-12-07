from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


@dataclass
class Finding:
    tool: str
    category: str
    severity: str
    rule_id: str
    title: str
    description: str
    file: str = ""
    line: int = 0
    package: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    cwe: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    finding_id: str = ""

    def __post_init__(self) -> None:
        self.severity = self.severity.upper()
        if self.severity not in SEVERITY_ORDER:
            self.severity = "UNKNOWN"
        if not self.finding_id:
            identity = "|".join(
                [self.tool, self.rule_id, self.file, str(self.line), self.package, self.installed_version]
            )
            self.finding_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:20]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Coverage:
    tool: str
    required: bool
    status: str
    image: str
    exit_code: int | None = None
    findings: int = 0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def normalize_semgrep(data: dict[str, Any]) -> list[Finding]:
    findings = []
    severity_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "WARN": "MEDIUM", "INFO": "LOW"}
    for result in data.get("results", []):
        extra = result.get("extra", {})
        metadata = extra.get("metadata", {})
        cwe = metadata.get("cwe", [])
        if isinstance(cwe, str):
            cwe = [cwe]
        findings.append(
            Finding(
                tool="semgrep",
                category="sast",
                severity=severity_map.get(str(extra.get("severity", "")).upper(), "UNKNOWN"),
                rule_id=str(result.get("check_id", "unknown")),
                title=str(result.get("check_id", "Semgrep finding")),
                description=str(extra.get("message", "")),
                file=str(result.get("path", "")),
                line=int(result.get("start", {}).get("line", 0)),
                cwe=[str(item) for item in cwe],
                references=[str(item) for item in metadata.get("references", [])],
            )
        )
    return findings


def normalize_gitleaks(data: list[dict[str, Any]]) -> list[Finding]:
    return [
        Finding(
            tool="gitleaks",
            category="secret",
            severity="HIGH",
            rule_id=str(item.get("RuleID", "unknown")),
            title="Potential hard-coded secret",
            description=str(item.get("Description", "Rotate the exposed credential and remove it from Git history.")),
            file=str(item.get("File", "")),
            line=int(item.get("StartLine", 0)),
        )
        for item in data
    ]


def _cwe_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    if value:
        return [str(value)]
    return []


def normalize_trivy(data: dict[str, Any]) -> list[Finding]:
    findings = []
    for result in data.get("Results", []):
        target = str(result.get("Target", ""))
        for item in result.get("Vulnerabilities", []) or []:
            findings.append(
                Finding(
                    tool="trivy",
                    category="dependency",
                    severity=str(item.get("Severity", "UNKNOWN")),
                    rule_id=str(item.get("VulnerabilityID", "unknown")),
                    title=str(item.get("Title") or item.get("VulnerabilityID", "Dependency vulnerability")),
                    description=str(item.get("Description", "")),
                    file=target,
                    package=str(item.get("PkgName", "")),
                    installed_version=str(item.get("InstalledVersion", "")),
                    fixed_version=str(item.get("FixedVersion", "")),
                    cwe=_cwe_list(item.get("CweIDs")),
                    references=[str(ref) for ref in item.get("References", [])],
                )
            )
        for item in result.get("Misconfigurations", []) or []:
            findings.append(
                Finding(
                    tool="trivy",
                    category="misconfiguration",
                    severity=str(item.get("Severity", "UNKNOWN")),
                    rule_id=str(item.get("ID") or item.get("AVDID", "unknown")),
                    title=str(item.get("Title", "Infrastructure misconfiguration")),
                    description=" ".join(filter(None, [str(item.get("Description", "")), str(item.get("Resolution", ""))])).strip(),
                    file=target,
                    line=int(item.get("CauseMetadata", {}).get("StartLine", 0) or 0),
                    references=[str(item.get("PrimaryURL", ""))] if item.get("PrimaryURL") else [],
                )
            )
    return findings


def load_findings(output_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    parsers = {
        "semgrep": normalize_semgrep,
        "trivy": normalize_trivy,
    }
    for tool, parser in parsers.items():
        path = output_dir / "raw" / f"{tool}.json"
        if path.exists():
            findings.extend(parser(read_json(path)))
    gitleaks_path = output_dir / "raw" / "gitleaks.json"
    if gitleaks_path.exists():
        data = read_json(gitleaks_path)
        if isinstance(data, list):
            findings.extend(normalize_gitleaks(data))
    return sorted(findings, key=lambda item: (SEVERITY_ORDER[item.severity], item.tool, item.file, item.line))
