"""Core data models for apkguard findings, metadata, and scan reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from apkguard import __version__


class Severity(str, Enum):
    """Finding severity levels ordered from highest to lowest impact."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        """Numeric rank used for sorting and CI/CD threshold comparison."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class FailThreshold(str, Enum):
    """CLI `--fail-on` severity threshold options."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    def to_severity(self) -> Severity:
        """Convert CLI fail threshold option to `Severity`."""
        return Severity[self.value.upper()]


class ScanMode(str, Enum):
    """Scan emphasis mode: SOC malware triage or developer pre-release audit."""

    TRIAGE = "triage"
    RELEASE = "release"


class OutputFormat(str, Enum):
    """Supported report output formats."""

    TERMINAL = "terminal"
    JSON = "json"
    HTML = "html"
    PDF = "pdf"
    TXT = "txt"


@dataclass(slots=True)
class Finding:
    """Single security or triage finding discovered during an APK scan."""

    id: str
    title: str
    severity: Severity
    category: str
    masvs_tag: str
    description: str
    evidence: str
    fix_snippet: str
    emphasis: tuple[ScanMode, ...] = (ScanMode.TRIAGE, ScanMode.RELEASE)

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "masvs_tag": self.masvs_tag,
            "description": self.description,
            "evidence": self.evidence,
            "fix_snippet": self.fix_snippet,
            "emphasis": [mode.value for mode in self.emphasis],
        }


@dataclass(slots=True)
class ScanMetadata:
    """Static metadata extracted from the target APK archive."""

    file_path: str
    file_name: str
    file_size_bytes: int
    sha256: str
    package_name: str | None = None
    app_name: str | None = None
    version_name: str | None = None
    version_code: str | None = None
    min_sdk: str | None = None
    target_sdk: str | None = None
    signing_schemes: list[str] = field(default_factory=list)
    certificates: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize metadata into a JSON-friendly dictionary."""
        return {
            "file_path": self.file_path,
            "file_name": self.file_name,
            "file_size_bytes": self.file_size_bytes,
            "sha256": self.sha256,
            "package_name": self.package_name,
            "app_name": self.app_name,
            "version_name": self.version_name,
            "version_code": self.version_code,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "signing_schemes": self.signing_schemes,
            "certificates": self.certificates,
        }


@dataclass(slots=True)
class ScanReport:
    """Complete scan report produced by apkguard."""

    mode: ScanMode
    metadata: ScanMetadata
    risk_score: int
    risk_rating: str
    severity_counts: dict[str, int]
    findings: list[Finding]
    tool: str = "apkguard"
    version: str = __version__

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete scan report into structured JSON data."""
        return {
            "tool": self.tool,
            "version": self.version,
            "mode": self.mode.value,
            "metadata": self.metadata.to_dict(),
            "summary": {
                "risk_score": self.risk_score,
                "risk_rating": self.risk_rating,
                "total_findings": len(self.findings),
                "severity_counts": self.severity_counts,
            },
            "findings": [finding.to_dict() for finding in self.findings],
        }
