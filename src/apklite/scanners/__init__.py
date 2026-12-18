"""Modular static security scanners for apklite."""

from apklite.scanners.manifest import analyze_manifest_xml, scan_manifest
from apklite.scanners.obfuscation import scan_obfuscation
from apklite.scanners.secrets import scan_apk_secrets, scan_text_for_secrets
from apklite.scanners.signature import compute_sha256, scan_signature

__all__ = [
    "analyze_manifest_xml",
    "compute_sha256",
    "scan_apk_secrets",
    "scan_manifest",
    "scan_obfuscation",
    "scan_signature",
    "scan_text_for_secrets",
]
