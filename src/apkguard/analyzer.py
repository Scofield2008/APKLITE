"""Top-level APK analysis orchestrator combining all static scanners."""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Callable

from apkguard.models import Finding, ScanMetadata, ScanMode, ScanReport
from apkguard.scanners.manifest import scan_manifest
from apkguard.scanners.obfuscation import scan_obfuscation
from apkguard.scanners.secrets import scan_apk_secrets
from apkguard.scanners.signature import scan_signature
from apkguard.scoring import (
    calculate_risk_score,
    count_by_severity,
    rating_from_score,
    sort_findings,
)


def _silence_androguard_logs() -> None:
    """Suppress verbose debug logging emitted by androguard/loguru."""
    try:
        from androguard.util import set_log

        set_log("ERROR")
    except Exception:
        pass


def _safe_meta(getter: Callable[[], object]) -> str | None:
    """Invoke an androguard metadata getter safely, returning stripped str or None."""
    try:
        value = getter()
    except Exception:
        return None
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def scan_apk(apk_path: Path, mode: ScanMode = ScanMode.RELEASE) -> ScanReport:
    """Run all static scanners on `apk_path` and produce a scored `ScanReport`."""
    resolved = apk_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"APK file not found: {apk_path}")

    _silence_androguard_logs()
    from androguard.core.apk import APK

    try:
        apk = APK(str(resolved))
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid APK/ZIP archive: {exc}") from exc

    archive_files = set(apk.get_files() or [])
    if "AndroidManifest.xml" not in archive_files:
        raise ValueError("Invalid APK archive: missing AndroidManifest.xml")

    findings: list[Finding] = []
    findings.extend(scan_manifest(apk))
    findings.extend(scan_apk_secrets(apk))
    sig_findings, sha256, signing_schemes, certificates = scan_signature(apk, resolved)
    findings.extend(sig_findings)
    findings.extend(scan_obfuscation(apk))

    sorted_findings = sort_findings(findings, mode)
    risk_score = calculate_risk_score(sorted_findings, mode)
    risk_rating = rating_from_score(risk_score)
    severity_counts = count_by_severity(sorted_findings)

    metadata = ScanMetadata(
        file_path=str(resolved),
        file_name=resolved.name,
        file_size_bytes=resolved.stat().st_size,
        sha256=sha256,
        package_name=_safe_meta(apk.get_package),
        app_name=_safe_meta(apk.get_app_name),
        version_name=_safe_meta(apk.get_androidversion_name),
        version_code=_safe_meta(apk.get_androidversion_code),
        min_sdk=_safe_meta(apk.get_min_sdk_version),
        target_sdk=_safe_meta(apk.get_effective_target_sdk_version),
        signing_schemes=signing_schemes,
        certificates=certificates,
    )

    return ScanReport(
        mode=mode,
        metadata=metadata,
        risk_score=risk_score,
        risk_rating=risk_rating,
        severity_counts=severity_counts,
        findings=sorted_findings,
    )
