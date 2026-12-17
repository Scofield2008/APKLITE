"""Modular static security scanners for apkguard."""

from apkguard.scanners.manifest import analyze_manifest_xml, scan_manifest
from apkguard.scanners.obfuscation import scan_obfuscation
from apkguard.scanners.secrets import scan_apk_secrets, scan_text_for_secrets
from apkguard.scanners.signature import compute_sha256, scan_signature

__all__ = [
    "analyze_manifest_xml",
    "compute_sha256",
    "scan_apk_secrets",
    "scan_manifest",
    "scan_obfuscation",
    "scan_signature",
    "scan_text_for_secrets",
]
