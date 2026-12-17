"""AndroidManifest.xml static security and triage scanner."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from lxml import etree

from apkguard.models import Finding, ScanMode, Severity

if TYPE_CHECKING:
    from androguard.core.apk import APK

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
_BOTH_MODES = (ScanMode.TRIAGE, ScanMode.RELEASE)
_TRIAGE_ONLY = (ScanMode.TRIAGE,)
_RELEASE_ONLY = (ScanMode.RELEASE,)


@dataclass(frozen=True, slots=True)
class _PermissionRule:
    id: str
    permission: str
    title: str
    severity: Severity
    masvs_tag: str
    description: str


@dataclass(frozen=True, slots=True)
class _ComboRule:
    id: str
    required: frozenset[str]
    title: str
    severity: Severity
    masvs_tag: str
    description: str
    fix_snippet: str


_DANGEROUS_PERMISSIONS: tuple[_PermissionRule, ...] = (
    _PermissionRule(
        id="PERM-001",
        permission="android.permission.READ_SMS",
        title="Dangerous permission: READ_SMS",
        severity=Severity.HIGH,
        masvs_tag="MASVS-PRIVACY-1",
        description="Allows the app to read all stored SMS messages, including OTPs and private texts.",
    ),
    _PermissionRule(
        id="PERM-002",
        permission="android.permission.RECEIVE_SMS",
        title="Dangerous permission: RECEIVE_SMS",
        severity=Severity.HIGH,
        masvs_tag="MASVS-PRIVACY-1",
        description="Allows the app to intercept incoming SMS messages in real time.",
    ),
    _PermissionRule(
        id="PERM-003",
        permission="android.permission.SEND_SMS",
        title="Dangerous permission: SEND_SMS",
        severity=Severity.HIGH,
        masvs_tag="MASVS-PLATFORM-1",
        description="Allows the app to send SMS messages silently, risking premium-SMS fraud or C2 abuse.",
    ),
    _PermissionRule(
        id="PERM-004",
        permission="android.permission.BIND_ACCESSIBILITY_SERVICE",
        title="High-risk permission: BIND_ACCESSIBILITY_SERVICE",
        severity=Severity.HIGH,
        masvs_tag="MASVS-PLATFORM-1",
        description="Grants access to screen content and automated UI gestures; heavily abused by banking trojans.",
    ),
    _PermissionRule(
        id="PERM-005",
        permission="android.permission.SYSTEM_ALERT_WINDOW",
        title="High-risk permission: SYSTEM_ALERT_WINDOW",
        severity=Severity.MEDIUM,
        masvs_tag="MASVS-PLATFORM-1",
        description="Permits drawing overlays on top of other apps, enabling tapjacking or credential phishing overlays.",
    ),
    _PermissionRule(
        id="PERM-006",
        permission="android.permission.RECEIVE_BOOT_COMPLETED",
        title="Persistence permission: RECEIVE_BOOT_COMPLETED",
        severity=Severity.LOW,
        masvs_tag="MASVS-PLATFORM-1",
        description="Allows launching services or receivers automatically when the device boots.",
    ),
    _PermissionRule(
        id="PERM-007",
        permission="android.permission.REQUEST_INSTALL_PACKAGES",
        title="High-risk permission: REQUEST_INSTALL_PACKAGES",
        severity=Severity.MEDIUM,
        masvs_tag="MASVS-CODE-2",
        description="Enables prompting or sideloading secondary APK payloads outside the Play Store.",
    ),
    _PermissionRule(
        id="PERM-008",
        permission="android.permission.READ_CALL_LOG",
        title="Dangerous permission: READ_CALL_LOG",
        severity=Severity.MEDIUM,
        masvs_tag="MASVS-PRIVACY-1",
        description="Exposes incoming, outgoing, and missed call history.",
    ),
    _PermissionRule(
        id="PERM-009",
        permission="android.permission.RECORD_AUDIO",
        title="Dangerous permission: RECORD_AUDIO",
        severity=Severity.MEDIUM,
        masvs_tag="MASVS-PRIVACY-1",
        description="Allows recording device microphone audio.",
    ),
    _PermissionRule(
        id="PERM-010",
        permission="android.permission.ACCESS_FINE_LOCATION",
        title="Dangerous permission: ACCESS_FINE_LOCATION",
        severity=Severity.LOW,
        masvs_tag="MASVS-PRIVACY-1",
        description="Grants precise GPS/network location tracking.",
    ),
    _PermissionRule(
        id="PERM-011",
        permission="android.permission.READ_CONTACTS",
        title="Dangerous permission: READ_CONTACTS",
        severity=Severity.MEDIUM,
        masvs_tag="MASVS-PRIVACY-1",
        description="Allows harvesting the user's address book contacts.",
    ),
    _PermissionRule(
        id="PERM-012",
        permission="android.permission.MANAGE_EXTERNAL_STORAGE",
        title="High-risk permission: MANAGE_EXTERNAL_STORAGE",
        severity=Severity.MEDIUM,
        masvs_tag="MASVS-STORAGE-1",
        description="Grants broad read/write access across shared external storage.",
    ),
)

_PERMISSION_COMBOS: tuple[_ComboRule, ...] = (
    _ComboRule(
        id="COMBO-001",
        required=frozenset({"android.permission.READ_SMS", "android.permission.INTERNET"}),
        title="Suspicious permission combo: READ_SMS + INTERNET",
        severity=Severity.CRITICAL,
        masvs_tag="MASVS-PRIVACY-1",
        description="App can read stored SMS/OTP codes and exfiltrate them over the network.",
        fix_snippet=(
            "<!-- Use the SMS Retriever API instead of READ_SMS -->\n"
            "<!-- Remove <uses-permission android:name=\"android.permission.READ_SMS\" /> -->"
        ),
    ),
    _ComboRule(
        id="COMBO-002",
        required=frozenset({"android.permission.RECEIVE_SMS", "android.permission.INTERNET"}),
        title="Suspicious permission combo: RECEIVE_SMS + INTERNET",
        severity=Severity.CRITICAL,
        masvs_tag="MASVS-PRIVACY-1",
        description="App can intercept incoming SMS/2FA tokens in real time and transmit them externally.",
        fix_snippet=(
            "<!-- Migrate to Google Play SMS User Consent / SMS Retriever API -->\n"
            "<!-- Remove <uses-permission android:name=\"android.permission.RECEIVE_SMS\" /> -->"
        ),
    ),
    _ComboRule(
        id="COMBO-003",
        required=frozenset(
            {
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
            }
        ),
        title="Suspicious permission combo: Accessibility + Overlay",
        severity=Severity.CRITICAL,
        masvs_tag="MASVS-PLATFORM-1",
        description="Classic banking trojan/spyware combination enabling screen scraping, overlays, and automated clicks.",
        fix_snippet=(
            "<!-- Restrict AccessibilityService capabilities and remove SYSTEM_ALERT_WINDOW if unneeded -->"
        ),
    ),
    _ComboRule(
        id="COMBO-004",
        required=frozenset(
            {
                "android.permission.RECEIVE_BOOT_COMPLETED",
                "android.permission.INTERNET",
            }
        ),
        title="Suspicious permission combo: RECEIVE_BOOT_COMPLETED + INTERNET",
        severity=Severity.HIGH,
        masvs_tag="MASVS-PLATFORM-1",
        description="Enables persistent background C2 or telemetry network activity immediately after device boot.",
        fix_snippet=(
            "<!-- Prefer WorkManager deferred jobs over persistent boot receivers -->\n"
            "<!-- Remove <uses-permission android:name=\"android.permission.RECEIVE_BOOT_COMPLETED\" /> -->"
        ),
    ),
    _ComboRule(
        id="COMBO-005",
        required=frozenset(
            {
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.INTERNET",
            }
        ),
        title="Suspicious permission combo: REQUEST_INSTALL_PACKAGES + INTERNET",
        severity=Severity.HIGH,
        masvs_tag="MASVS-CODE-2",
        description="Dropper capability: app can fetch remote binaries and trigger installation of secondary APKs.",
        fix_snippet=(
            "<!-- Remove REQUEST_INSTALL_PACKAGES and distribute updates via trusted app stores -->"
        ),
    ),
    _ComboRule(
        id="COMBO-006",
        required=frozenset(
            {
                "android.permission.RECORD_AUDIO",
                "android.permission.RECEIVE_BOOT_COMPLETED",
                "android.permission.INTERNET",
            }
        ),
        title="Suspicious permission combo: RECORD_AUDIO + BOOT + INTERNET",
        severity=Severity.CRITICAL,
        masvs_tag="MASVS-PRIVACY-1",
        description="Potential covert audio surveillance pattern combining boot persistence, mic capture, and network access.",
        fix_snippet=(
            "<!-- Require explicit foreground service & user-initiated microphone access only -->"
        ),
    ),
)

_COMPONENT_TAGS: tuple[tuple[str, Severity], ...] = (
    ("provider", Severity.HIGH),
    ("service", Severity.HIGH),
    ("receiver", Severity.HIGH),
    ("activity", Severity.MEDIUM),
    ("activity-alias", Severity.MEDIUM),
)


def _android_attr(elem: etree._Element, name: str) -> str | None:
    """Read an `android:<name>` attribute from a parsed manifest element."""
    return elem.get(f"{ANDROID_NS}{name}")


def _is_launcher_component(elem: etree._Element) -> bool:
    """Return True if the element declares the standard MAIN/LAUNCHER intent-filter."""
    for intent_filter in elem.findall("intent-filter"):
        has_main = any(
            _android_attr(action, "name") == "android.intent.action.MAIN"
            for action in intent_filter.findall("action")
        )
        has_launcher = any(
            _android_attr(cat, "name") == "android.intent.category.LAUNCHER"
            for cat in intent_filter.findall("category")
        )
        if has_main and has_launcher:
            return True
    return False


def _is_component_exported(elem: etree._Element) -> tuple[bool, str]:
    """Determine whether an Android component is exported and explain why."""
    exported = _android_attr(elem, "exported")
    if exported is not None:
        if exported.lower() == "true":
            return True, 'android:exported="true"'
        return False, ""
    if elem.find("intent-filter") is not None:
        return True, "implicit export via <intent-filter> without android:exported"
    return False, ""


def _has_component_permission(elem: etree._Element, tag: str) -> bool:
    """Return True if a component enforces a permission check in the manifest."""
    if _android_attr(elem, "permission"):
        return True
    if tag == "provider" and (
        _android_attr(elem, "readPermission") or _android_attr(elem, "writePermission")
    ):
        return True
    return False


def _scan_permissions(permissions: set[str]) -> list[Finding]:
    """Evaluate single dangerous permissions and high-risk permission combinations."""
    findings: list[Finding] = []

    for rule in _DANGEROUS_PERMISSIONS:
        if rule.permission in permissions:
            short_name = rule.permission.rsplit(".", 1)[-1]
            findings.append(
                Finding(
                    id=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    category="Permissions",
                    masvs_tag=rule.masvs_tag,
                    description=rule.description,
                    evidence=f"Requested permission: {rule.permission}",
                    fix_snippet=(
                        f"<!-- Verify {short_name} is strictly required; otherwise remove: -->\n"
                        f'<uses-permission android:name="{rule.permission}" tools:node="remove" />'
                    ),
                    emphasis=_TRIAGE_ONLY,
                )
            )

    for combo in _PERMISSION_COMBOS:
        if combo.required.issubset(permissions):
            combo_list = ", ".join(sorted(p.rsplit(".", 1)[-1] for p in combo.required))
            findings.append(
                Finding(
                    id=combo.id,
                    title=combo.title,
                    severity=combo.severity,
                    category="Permission Combos",
                    masvs_tag=combo.masvs_tag,
                    description=combo.description,
                    evidence=f"Permissions present together: {combo_list}",
                    fix_snippet=combo.fix_snippet,
                    emphasis=_TRIAGE_ONLY,
                )
            )

    return findings


def _scan_application_flags(app_elem: etree._Element) -> list[Finding]:
    """Inspect `<application>` attributes for release and network misconfigurations."""
    findings: list[Finding] = []

    debuggable = _android_attr(app_elem, "debuggable")
    if debuggable and debuggable.lower() == "true":
        findings.append(
            Finding(
                id="MAN-001",
                title="Application is debuggable (android:debuggable=\"true\")",
                severity=Severity.CRITICAL,
                category="Manifest",
                masvs_tag="MASVS-RESILIENCE-2",
                description=(
                    "Debuggable APKs allow attackers with ADB access to attach debuggers, "
                    "dump memory, and inspect private app data."
                ),
                evidence='<application ... android:debuggable="true">',
                fix_snippet=(
                    "<application\n"
                    '    android:debuggable="false"\n'
                    "    ... />"
                ),
                emphasis=_RELEASE_ONLY,
            )
        )

    allow_backup = _android_attr(app_elem, "allowBackup")
    if allow_backup is not None and allow_backup.lower() == "true":
        findings.append(
            Finding(
                id="MAN-002",
                title="Application backups enabled (android:allowBackup=\"true\")",
                severity=Severity.MEDIUM,
                category="Manifest",
                masvs_tag="MASVS-STORAGE-1",
                description=(
                    "ADB or cloud backups can extract private SharedPreferences, databases, "
                    "and session tokens unless explicitly disabled or restricted."
                ),
                evidence='<application ... android:allowBackup="true">',
                fix_snippet=(
                    "<application\n"
                    '    android:allowBackup="false"\n'
                    '    android:dataExtractionRules="@xml/data_extraction_rules"\n'
                    "    ... />"
                ),
                emphasis=_RELEASE_ONLY,
            )
        )

    cleartext = _android_attr(app_elem, "usesCleartextTraffic")
    if cleartext is not None and cleartext.lower() == "true":
        findings.append(
            Finding(
                id="MAN-003",
                title="Cleartext HTTP traffic allowed (usesCleartextTraffic=\"true\")",
                severity=Severity.HIGH,
                category="Network",
                masvs_tag="MASVS-NETWORK-1",
                description=(
                    "Permits unencrypted HTTP connections across the app, exposing credentials "
                    "and API traffic to on-path interception."
                ),
                evidence='<application ... android:usesCleartextTraffic="true">',
                fix_snippet=(
                    "<application\n"
                    '    android:usesCleartextTraffic="false"\n'
                    '    android:networkSecurityConfig="@xml/network_security_config"\n'
                    "    ... />"
                ),
                emphasis=_BOTH_MODES,
            )
        )

    test_only = _android_attr(app_elem, "testOnly")
    if test_only is not None and test_only.lower() == "true":
        findings.append(
            Finding(
                id="MAN-004",
                title="Application marked testOnly (android:testOnly=\"true\")",
                severity=Severity.MEDIUM,
                category="Manifest",
                masvs_tag="MASVS-CODE-1",
                description="Test-only APKs are intended solely for local QA and fail standard release distribution.",
                evidence='<application ... android:testOnly="true">',
                fix_snippet='<!-- Remove android:testOnly="true" from release builds -->',
                emphasis=_RELEASE_ONLY,
            )
        )

    return findings


def _scan_exported_components(
    app_elem: etree._Element,
    main_activities: set[str],
) -> list[Finding]:
    """Flag exported activities, services, receivers, and providers lacking permission guards."""
    findings: list[Finding] = []

    for tag, severity in _COMPONENT_TAGS:
        for elem in app_elem.findall(tag):
            name = _android_attr(elem, "name") or "<unnamed>"
            if tag in ("activity", "activity-alias") and (
                name in main_activities or _is_launcher_component(elem)
            ):
                continue

            is_exported, reason = _is_component_exported(elem)
            if not is_exported or _has_component_permission(elem, tag):
                continue

            findings.append(
                Finding(
                    id="MAN-005",
                    title=f"Unprotected exported {tag}: {name.rsplit('.', 1)[-1]}",
                    severity=severity,
                    category="Manifest",
                    masvs_tag="MASVS-PLATFORM-1",
                    description=(
                        f"The {tag} `{name}` is exported without an enforcing android:permission, "
                        "allowing arbitrary third-party apps on the device to invoke or bind to it."
                    ),
                    evidence=f"<{tag} android:name=\"{name}\"> ({reason}, no android:permission)",
                    fix_snippet=(
                        f'<{tag}\n'
                        f'    android:name="{name}"\n'
                        f'    android:exported="false" />'
                    ),
                    emphasis=_RELEASE_ONLY,
                )
            )

    return findings


def analyze_manifest_xml(
    manifest_xml: etree._Element | None,
    permissions: list[str] | set[str],
    main_activities: set[str] | None = None,
) -> list[Finding]:
    """Analyze parsed `AndroidManifest.xml` element and declared permissions."""
    findings = _scan_permissions(set(permissions))
    if manifest_xml is None:
        return findings

    app_elem = manifest_xml.find("application")
    if app_elem is not None:
        findings.extend(_scan_application_flags(app_elem))
        findings.extend(_scan_exported_components(app_elem, main_activities or set()))

    return findings


def scan_manifest(apk: APK) -> list[Finding]:
    """Parse `AndroidManifest.xml` from an androguard `APK` and return manifest findings."""
    manifest_xml = apk.get_android_manifest_xml()
    permissions = set(apk.get_permissions() or [])

    if manifest_xml is not None:
        for perm_elem in manifest_xml.findall("uses-permission"):
            name = _android_attr(perm_elem, "name")
            if name:
                permissions.add(name)

    main_activities: set[str] = set()
    if manifest_xml is not None:
        try:
            main_activities.update(apk.get_main_activities() or [])
        except Exception:
            pass
        try:
            main_activity = apk.get_main_activity()
            if main_activity:
                main_activities.add(main_activity)
        except Exception:
            pass

    return analyze_manifest_xml(manifest_xml, permissions, main_activities)
