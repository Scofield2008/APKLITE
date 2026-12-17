"""Packer, dynamic payload, and obfuscation heuristic scanner for SOC triage."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import TYPE_CHECKING

from apkguard.models import Finding, ScanMode, Severity

if TYPE_CHECKING:
    from androguard.core.apk import APK

_TRIAGE_ONLY = (ScanMode.TRIAGE,)

_PACKER_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("libjiagu", "Qihoo 360 Jiagu packer"),
    ("libdexhelper", "Bangcle / SecNeo packer"),
    ("libsecexe", "Bangcle / SecNeo packer"),
    ("libsecmain", "Bangcle / SecNeo packer"),
    ("libshell", "Tencent Legu packer"),
    ("libtup.so", "Tencent Legu packer"),
    ("libprotectclass", "360 / Baidu protector"),
    ("libmobisec", "Alibaba / Mobisec packer"),
    ("libexec.so", "Baidu / Ijiami packer"),
    ("libpairipcore", "Google PairIP / Play Integrity protection"),
)

_DYNAMIC_PAYLOAD_EXTENSIONS = (".dex", ".apk", ".jar")


def scan_obfuscation(apk: APK) -> list[Finding]:
    """Inspect APK contents and DEX class names for packer or dynamic-loading hints."""
    findings: list[Finding] = []
    files = apk.get_files() or []

    detected_packers: list[tuple[str, str]] = []
    embedded_payloads: list[str] = []

    for entry in files:
        lower = entry.lower()
        for marker, packer_name in _PACKER_SIGNATURES:
            if marker in lower:
                detected_packers.append((packer_name, entry))
                break

        if lower.startswith(("assets/", "res/raw/")) and lower.endswith(
            _DYNAMIC_PAYLOAD_EXTENSIONS
        ):
            embedded_payloads.append(entry)

    if detected_packers:
        packer_labels = ", ".join(sorted({name for name, _ in detected_packers}))
        sample_paths = ", ".join(path for _, path in detected_packers[:4])
        findings.append(
            Finding(
                id="OBF-001",
                title=f"Packer / native protector artifact detected ({packer_labels})",
                severity=Severity.HIGH,
                category="Obfuscation/Packer",
                masvs_tag="MASVS-RESILIENCE-1",
                description=(
                    "Native stub libraries associated with commercial or malware packers were found; "
                    "DEX code may be encrypted or unpacked dynamically at runtime."
                ),
                evidence=f"Matched archive entries: {sample_paths}",
                fix_snippet=(
                    "# SOC Triage: Dump unpacked DEX from memory via Frida/dynamic sandbox\n"
                    "# or inspect native stub entrypoints before concluding static review."
                ),
                emphasis=_TRIAGE_ONLY,
            )
        )

    if embedded_payloads:
        findings.append(
            Finding(
                id="OBF-002",
                title="Embedded secondary DEX/APK/JAR payload in assets or raw resources",
                severity=Severity.HIGH,
                category="Obfuscation/Packer",
                masvs_tag="MASVS-CODE-2",
                description=(
                    "Secondary executable archives bundled inside assets/ or res/raw/ are commonly "
                    "used for DexClassLoader dynamic code loading or multi-stage malware droppers."
                ),
                evidence=f"Embedded payload files: {', '.join(embedded_payloads[:5])}",
                fix_snippet=(
                    "// Audit all DexClassLoader / InMemoryDexClassLoader call sites.\n"
                    "// Remove dynamically loaded payloads from assets/ unless cryptographically verified."
                ),
                emphasis=_TRIAGE_ONLY,
            )
        )

    short_class_hint = _check_short_class_obfuscation(apk)
    if short_class_hint is not None:
        findings.append(short_class_hint)

    return findings


def _check_short_class_obfuscation(apk: APK) -> Finding | None:
    """Measure ratio of short 1-2 character class names across DEX files."""
    from androguard.core.dex import DEX

    total_classes = 0
    short_classes = 0

    for dex_bytes in apk.get_all_dex() or []:
        try:
            dex = DEX(dex_bytes)
            for cls_name in dex.get_classes_names() or []:
                # Skip standard Android/Kotlin/Google support prefixes where relevant? No, count all cleanly.
                simple = PurePosixPath(cls_name.strip("L;")).name.split("$")[0]
                if not simple:
                    continue
                total_classes += 1
                if len(simple) <= 2:
                    short_classes += 1
        except Exception:
            continue

    if total_classes < 20:
        return None

    ratio = short_classes / total_classes
    if ratio < 0.35:
        return None

    return Finding(
        id="OBF-003",
        title="Heavy identifier obfuscation detected in DEX classes",
        severity=Severity.INFO,
        category="Obfuscation/Packer",
        masvs_tag="MASVS-RESILIENCE-1",
        description=(
            "A high proportion of DEX classes have 1-2 character names, indicating ProGuard/R8 "
            "or custom name obfuscation."
        ),
        evidence=f"{short_classes}/{total_classes} classes ({ratio:.0%}) have <=2-character names",
        fix_snippet="# Triage note: Use mapping.txt (if available) or behavioral hooks when reversing.",
        emphasis=_TRIAGE_ONLY,
    )
