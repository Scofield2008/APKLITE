"""APK hashing, signing scheme verification, and X.509 certificate inspection."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from apkguard.models import Finding, ScanMode, Severity

if TYPE_CHECKING:
    from androguard.core.apk import APK
    from asn1crypto import x509

_RELEASE_ONLY = (ScanMode.RELEASE,)
_BOTH_MODES = (ScanMode.TRIAGE, ScanMode.RELEASE)
_CHUNK_SIZE = 65536


def compute_sha256(file_path: Path) -> str:
    """Compute the hexadecimal SHA-256 digest of a file using streaming reads."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def _normalize_utc(dt: datetime) -> datetime:
    """Ensure a datetime is timezone-aware in UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_debug_certificate(subject: str, issuer: str) -> bool:
    """Detect standard Android SDK debug signing certificate attributes."""
    combined = f"{subject} | {issuer}".lower()
    return "android debug" in combined


def inspect_certificate(
    cert: x509.Certificate,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Extract normalized metadata and hygiene flags from an `asn1crypto` X.509 cert."""
    current_time = now or datetime.now(timezone.utc)
    subject = cert.subject.human_friendly
    issuer = cert.issuer.human_friendly
    not_before = _normalize_utc(cert.not_valid_before)
    not_after = _normalize_utc(cert.not_valid_after)
    algo = str(cert.signature_algo or "unknown")
    fingerprint = hashlib.sha256(cert.dump()).hexdigest()

    return {
        "subject": subject,
        "issuer": issuer,
        "serial_number": hex(cert.serial_number),
        "not_valid_before": not_before.isoformat(),
        "not_valid_after": not_after.isoformat(),
        "signature_algorithm": algo,
        "sha256_fingerprint": fingerprint,
        "is_debug_key": _is_debug_certificate(subject, issuer),
        "is_expired": not_after < current_time,
        "is_not_yet_valid": not_before > current_time,
    }


def evaluate_certificate_findings(
    signing_schemes: list[str],
    certificates: list[dict[str, Any]],
) -> list[Finding]:
    """Evaluate signing schemes and parsed certificates for security findings."""
    findings: list[Finding] = []

    if not signing_schemes:
        findings.append(
            Finding(
                id="SIG-001",
                title="APK is unsigned",
                severity=Severity.CRITICAL,
                category="Signing",
                masvs_tag="MASVS-RESILIENCE-1",
                description="The APK has no valid v1, v2, or v3 signature and cannot be trusted or installed safely.",
                evidence="No APK signature schemes detected (v1/v2/v3 absent).",
                fix_snippet=(
                    "# Sign the release APK using apksigner with v2/v3 enabled:\n"
                    "apksigner sign --ks release.jks --v2-signing-enabled true --v3-signing-enabled true app-release.apk"
                ),
                emphasis=_BOTH_MODES,
            )
        )
        return findings

    if signing_schemes == ["v1"]:
        findings.append(
            Finding(
                id="SIG-004",
                title="APK uses v1 (JAR) signing only",
                severity=Severity.HIGH,
                category="Signing",
                masvs_tag="MASVS-RESILIENCE-1",
                description=(
                    "APKs signed exclusively with v1 (JAR signing) lack full-archive integrity "
                    "protection and are susceptible to Janus-style (CVE-2017-13156) tampering."
                ),
                evidence="Detected signing schemes: v1 only (v2/v3 absent)",
                fix_snippet=(
                    "# Enable APK Signature Scheme v2 and v3 in build.gradle or apksigner:\n"
                    "signingConfigs {\n"
                    "    release {\n"
                    "        enableV2Signing = true\n"
                    "        enableV3Signing = true\n"
                    "    }\n"
                    "}"
                ),
                emphasis=_RELEASE_ONLY,
            )
        )

    for cert in certificates:
        subject = cert["subject"]
        issuer = cert["issuer"]

        if cert["is_debug_key"]:
            findings.append(
                Finding(
                    id="SIG-002",
                    title="APK signed with Android debug certificate",
                    severity=Severity.CRITICAL,
                    category="Signing",
                    masvs_tag="MASVS-CODE-1",
                    description=(
                        "The APK is signed with the default Android debug keystore, which uses "
                        "a publicly known password and must never be shipped in production."
                    ),
                    evidence=f"Subject: {subject} | Issuer: {issuer}",
                    fix_snippet=(
                        "# Generate a dedicated release keystore and configure release signing:\n"
                        "keytool -genkeypair -v -keystore release.jks -keyalg RSA -keysize 4096 -validity 10000 -alias release"
                    ),
                    emphasis=_RELEASE_ONLY,
                )
            )

        if cert["is_expired"] or cert["is_not_yet_valid"]:
            state = "expired" if cert["is_expired"] else "not yet valid"
            findings.append(
                Finding(
                    id="SIG-003",
                    title=f"Signing certificate is {state}",
                    severity=Severity.HIGH,
                    category="Signing",
                    masvs_tag="MASVS-CRYPTO-1",
                    description=f"The APK signing certificate validity window is invalid ({state}).",
                    evidence=(
                        f"Subject: {subject} | Valid: {cert['not_valid_before']} .. {cert['not_valid_after']}"
                    ),
                    fix_snippet="# Re-sign the APK with a currently valid release signing certificate.",
                    emphasis=_RELEASE_ONLY,
                )
            )

        algo = cert["signature_algorithm"].lower()
        if "sha1" in algo or "md5" in algo:
            findings.append(
                Finding(
                    id="SIG-005",
                    title=f"Weak certificate signature algorithm ({cert['signature_algorithm']})",
                    severity=Severity.MEDIUM,
                    category="Signing",
                    masvs_tag="MASVS-CRYPTO-1",
                    description="Certificate uses a deprecated digest algorithm (MD5/SHA-1) vulnerable to collision attacks.",
                    evidence=f"Subject: {subject} | Algorithm: {cert['signature_algorithm']}",
                    fix_snippet="# Regenerate signing key using SHA256withRSA or ECDSA with SHA-256.",
                    emphasis=_RELEASE_ONLY,
                )
            )

    return findings


def _collect_signing_schemes(apk: APK) -> list[str]:
    """Return sorted list of active APK signature scheme identifiers."""
    schemes: list[str] = []
    checks = (
        ("v1", getattr(apk, "is_signed_v1", None)),
        ("v2", getattr(apk, "is_signed_v2", None)),
        ("v3", getattr(apk, "is_signed_v3", None)),
        ("v3.1", getattr(apk, "is_signed_v31", None)),
    )
    for label, checker in checks:
        if callable(checker):
            try:
                if checker():
                    schemes.append(label)
            except Exception:
                continue
    return schemes


def _collect_certificates(apk: APK) -> list[dict[str, Any]]:
    """Extract unique X.509 certificates across v3, v2, and v1 signature blocks."""
    raw_certs = []
    for getter_name in ("get_certificates_v3", "get_certificates_v2", "get_certificates_v1"):
        getter = getattr(apk, getter_name, None)
        if not callable(getter):
            continue
        try:
            certs = getter() or []
            raw_certs.extend(c for c in certs if c is not None)
        except Exception:
            continue

    if not raw_certs:
        try:
            raw_certs.extend(c for c in (apk.get_certificates() or []) if c is not None)
        except Exception:
            pass

    seen_fps: set[str] = set()
    parsed: list[dict[str, Any]] = []
    for cert in raw_certs:
        try:
            info = inspect_certificate(cert)
        except Exception:
            continue
        fp = info["sha256_fingerprint"]
        if fp not in seen_fps:
            seen_fps.add(fp)
            parsed.append(info)
    return parsed


def scan_signature(
    apk: APK,
    file_path: Path,
) -> tuple[list[Finding], str, list[str], list[dict[str, Any]]]:
    """Hash the APK and inspect its signature schemes and certificates."""
    sha256 = compute_sha256(file_path)
    signing_schemes = _collect_signing_schemes(apk)
    certificates = _collect_certificates(apk)
    findings = evaluate_certificate_findings(signing_schemes, certificates)
    return findings, sha256, signing_schemes, certificates
