"""Regex-based hardcoded secret, credential, and plaintext URL scanner."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from apkguard.models import Finding, ScanMode, Severity

if TYPE_CHECKING:
    from androguard.core.apk import APK

_BOTH_MODES = (ScanMode.TRIAGE, ScanMode.RELEASE)
_RELEASE_ONLY = (ScanMode.RELEASE,)

_NOISY_HTTP_HOSTS: frozenset[str] = frozenset(
    {
        "schemas.android.com",
        "schemas.xmlsoap.org",
        "www.w3.org",
        "w3.org",
        "xml.org",
        "www.xml.org",
        "ns.adobe.com",
        "purl.org",
        "apache.org",
        "www.apache.org",
        "java.sun.com",
        "xmlns.com",
        "xmlpull.org",
        "opensource.org",
        "creativecommons.org",
        "example.com",
        "example.org",
        "example.net",
        "localhost",
        "127.0.0.1",
        "10.0.2.2",
        "0.0.0.0",
    }
)

_HTTP_URL_PATTERN = re.compile(
    r"""http://[a-zA-Z0-9._-]+(?::\d{1,5})?(?:/[^\s"'<>`\\)]*)?"""
)
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_TEXT_RESOURCE_EXTENSIONS = (".json", ".xml", ".properties", ".cfg", ".conf", ".txt", ".js", ".yml", ".yaml")
_MAX_RESOURCE_FILE_BYTES = 512 * 1024
_MAX_HTTP_URL_FINDINGS = 15


@dataclass(frozen=True, slots=True)
class SecretRule:
    """Declarative regex rule for detecting hardcoded secrets or sensitive endpoints."""

    id: str
    title: str
    severity: Severity
    category: str
    masvs_tag: str
    pattern: re.Pattern[str]
    description: str
    fix_snippet: str
    emphasis: tuple[ScanMode, ...] = _RELEASE_ONLY
    redact_match: bool = True


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        id="SEC-001",
        title="Hardcoded AWS Access Key ID",
        severity=Severity.CRITICAL,
        category="Secrets",
        masvs_tag="MASVS-STORAGE-1",
        pattern=re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        description="Embedded AWS IAM access key IDs in client binaries can be extracted and abused.",
        fix_snippet=(
            "// Never ship AWS IAM keys in APKs. Use Cognito/STS short-lived tokens\n"
            "// issued by your backend API instead of BuildConfig or string literals."
        ),
        emphasis=_RELEASE_ONLY,
    ),
    SecretRule(
        id="SEC-002",
        title="Hardcoded AWS Secret Access Key",
        severity=Severity.CRITICAL,
        category="Secrets",
        masvs_tag="MASVS-STORAGE-1",
        pattern=re.compile(
            r"""(?i)aws.{0,20}(?:secret|access).{0,10}['":=\s]+([A-Za-z0-9/+=]{40})\b"""
        ),
        description="Potential AWS secret key embedded in app strings or configuration.",
        fix_snippet="// Rotate the exposed AWS secret immediately and move signing to a backend service.",
        emphasis=_RELEASE_ONLY,
    ),
    SecretRule(
        id="SEC-003",
        title="Hardcoded Google API Key",
        severity=Severity.HIGH,
        category="Secrets",
        masvs_tag="MASVS-STORAGE-1",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        description="Hardcoded Google API key found; unrestricted keys can incur quota abuse or data exposure.",
        fix_snippet=(
            "// Restrict this key in Google Cloud Console to your package name + SHA-1\n"
            "// signing certificate, and proxy sensitive APIs through a backend."
        ),
        emphasis=_RELEASE_ONLY,
    ),
    SecretRule(
        id="SEC-004",
        title="Firebase Realtime Database / Hosting URL",
        severity=Severity.MEDIUM,
        category="Secrets",
        masvs_tag="MASVS-STORAGE-1",
        pattern=re.compile(
            r"""(https://[a-z0-9-]+\.(?:firebaseio\.com|firebaseapp\.com)(?:/[^\s"'<>]*)?)"""
        ),
        description="Firebase project endpoint discovered; verify Firebase Security Rules do not permit public access.",
        fix_snippet=(
            "// Enforce strict Firebase Realtime Database / Firestore rules:\n"
            '{ "rules": { ".read": "auth != null", ".write": "auth != null" } }'
        ),
        emphasis=_BOTH_MODES,
        redact_match=False,
    ),
    SecretRule(
        id="SEC-005",
        title="Hardcoded Stripe Live Secret/Restricted Key",
        severity=Severity.CRITICAL,
        category="Secrets",
        masvs_tag="MASVS-STORAGE-1",
        pattern=re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{20,})\b"),
        description="Live Stripe secret/restricted API key embedded in client code allows direct payment account compromise.",
        fix_snippet=(
            "// Revoke the key in Stripe Dashboard immediately.\n"
            "// Only publishable keys (pk_*) belong in mobile apps; keep sk_live_* on your server."
        ),
        emphasis=_RELEASE_ONLY,
    ),
    SecretRule(
        id="SEC-006",
        title="Hardcoded Stripe Publishable Live Key",
        severity=Severity.LOW,
        category="Secrets",
        masvs_tag="MASVS-STORAGE-1",
        pattern=re.compile(r"\b(pk_live_[0-9a-zA-Z]{20,})\b"),
        description="Stripe live publishable key found; verify no accompanying secret keys are present.",
        fix_snippet="// Confirm only publishable keys are bundled and inject per-environment via CI.",
        emphasis=_RELEASE_ONLY,
    ),
    SecretRule(
        id="SEC-007",
        title="Hardcoded Slack API Token",
        severity=Severity.CRITICAL,
        category="Secrets",
        masvs_tag="MASVS-STORAGE-1",
        pattern=re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
        description="Embedded Slack bot/user/workspace token can leak internal workspace messages and channels.",
        fix_snippet="// Revoke the Slack token in Slack App settings and move notifications server-side.",
        emphasis=_BOTH_MODES,
    ),
    SecretRule(
        id="SEC-008",
        title="Hardcoded Slack Webhook URL",
        severity=Severity.HIGH,
        category="Secrets",
        masvs_tag="MASVS-STORAGE-1",
        pattern=re.compile(
            r"(https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+)"
        ),
        description="Slack incoming webhook URL hardcoded in the APK enables unauthorized channel posting.",
        fix_snippet="// Rotate the webhook URL and send alerts from your backend instead of the mobile client.",
        emphasis=_BOTH_MODES,
    ),
    SecretRule(
        id="SEC-009",
        title="Hardcoded GitHub Personal Access Token",
        severity=Severity.CRITICAL,
        category="Secrets",
        masvs_tag="MASVS-STORAGE-1",
        pattern=re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,})\b"),
        description="GitHub access token embedded in client binary can expose private repositories or CI pipelines.",
        fix_snippet="// Revoke the GitHub token immediately and rotate credentials.",
        emphasis=_RELEASE_ONLY,
    ),
    SecretRule(
        id="SEC-010",
        title="Hardcoded JSON Web Token (JWT)",
        severity=Severity.HIGH,
        category="Secrets",
        masvs_tag="MASVS-AUTH-1",
        pattern=re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        description="Static JWT bundled in the APK may grant persistent API authentication or leak claims.",
        fix_snippet=(
            "// Obtain short-lived JWTs dynamically after user authentication\n"
            "// and store them in EncryptedSharedPreferences / Android Keystore."
        ),
        emphasis=_BOTH_MODES,
    ),
    SecretRule(
        id="SEC-011",
        title="Embedded Private Key Material",
        severity=Severity.CRITICAL,
        category="Secrets",
        masvs_tag="MASVS-CRYPTO-1",
        pattern=re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----)"),
        description="PEM private key header embedded inside the APK allows anyone decompiling the app to extract the key.",
        fix_snippet=(
            "// Remove all private keys from assets/DEX.\n"
            "// Generate asymmetric keys on-device inside AndroidKeyStore."
        ),
        emphasis=_RELEASE_ONLY,
        redact_match=False,
    ),
)


def redact_secret(value: str) -> str:
    """Mask the middle of sensitive tokens while keeping prefix/suffix for triage."""
    if value.startswith(("http://", "https://")):
        parsed = urlparse(value)
        if parsed.scheme and parsed.netloc:
            tail = value[-4:] if len(value) > 4 else ""
            return f"{parsed.scheme}://{parsed.netloc}/...{tail}"
    if len(value) <= 10:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


def is_noisy_http_url(url: str) -> bool:
    """Filter out XML schema namespaces, loopback dev hosts, and malformed template URLs."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return True

    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return True
    if host in _NOISY_HTTP_HOSTS:
        return True
    if "%" in host or "{" in host or "$" in host:
        return True
    if "." not in host and not _IPV4_RE.match(host):
        return True
    return False


def scan_text_for_secrets(
    text: str,
    source: str = "strings",
    seen_keys: set[tuple[str, str]] | None = None,
) -> list[Finding]:
    """Scan an arbitrary text buffer for hardcoded secrets, tokens, and plaintext URLs."""
    findings: list[Finding] = []
    dedupe = seen_keys if seen_keys is not None else set()

    for rule in SECRET_RULES:
        for match in rule.pattern.finditer(text):
            raw_value = match.group(1) if match.lastindex else match.group(0)
            key = (rule.id, raw_value)
            if key in dedupe:
                continue
            dedupe.add(key)

            display_val = redact_secret(raw_value) if rule.redact_match else raw_value
            findings.append(
                Finding(
                    id=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    category=rule.category,
                    masvs_tag=rule.masvs_tag,
                    description=rule.description,
                    evidence=f"[{source}] {display_val}",
                    fix_snippet=rule.fix_snippet,
                    emphasis=rule.emphasis,
                )
            )

    for match in _HTTP_URL_PATTERN.finditer(text):
        url = match.group(0).rstrip(".,;:)")
        if is_noisy_http_url(url):
            continue
        key = ("NET-001", url)
        if key in dedupe:
            continue
        dedupe.add(key)

        findings.append(
            Finding(
                id="NET-001",
                title="Plaintext HTTP endpoint discovered",
                severity=Severity.MEDIUM,
                category="Network",
                masvs_tag="MASVS-NETWORK-1",
                description=(
                    "Cleartext http:// URL found in APK strings/resources; traffic to this host "
                    "is vulnerable to interception and tampering unless upgraded to HTTPS."
                ),
                evidence=f"[{source}] {url}",
                fix_snippet=(
                    "// Upgrade endpoint to HTTPS and disable cleartext traffic:\n"
                    f'// "{url.replace("http://", "https://", 1)}"'
                ),
                emphasis=_BOTH_MODES,
            )
        )

    return findings


def _iter_apk_text_sources(apk: APK):
    """Yield `(source_label, text_chunk)` tuples from DEX strings and text resources."""
    from androguard.core.dex import DEX

    dex_names = list(apk.get_dex_names() or [])
    for idx, dex_bytes in enumerate(apk.get_all_dex() or []):
        label = dex_names[idx] if idx < len(dex_names) else f"classes{idx or ''}.dex"
        try:
            dex = DEX(dex_bytes)
            strings = [s for s in dex.get_strings() if s and len(s) >= 8]
            if strings:
                yield label, "\n".join(strings)
        except Exception:
            continue

    try:
        arsc = apk.get_android_resources()
        if arsc is not None:
            for pkg_name in arsc.get_packages_names():
                strings_dict = arsc.get_strings_resources()
                if strings_dict:
                    yield "resources.arsc", str(strings_dict)
                    break
    except Exception:
        pass

    for filename in apk.get_files() or []:
        lower_name = filename.lower()
        if not (
            lower_name.startswith(("assets/", "res/raw/", "res/xml/"))
            and lower_name.endswith(_TEXT_RESOURCE_EXTENSIONS)
        ):
            continue
        try:
            raw = apk.get_file(filename)
        except Exception:
            continue
        if not raw or len(raw) > _MAX_RESOURCE_FILE_BYTES:
            continue
        text = raw.decode("utf-8", errors="ignore")
        if text:
            yield filename, text


def scan_apk_secrets(apk: APK) -> list[Finding]:
    """Scan DEX string pools, resources, and asset files inside an APK for secrets."""
    findings: list[Finding] = []
    seen_keys: set[tuple[str, str]] = set()
    http_count = 0

    for source, chunk in _iter_apk_text_sources(apk):
        for finding in scan_text_for_secrets(chunk, source=source, seen_keys=seen_keys):
            if finding.id == "NET-001":
                if http_count >= _MAX_HTTP_URL_FINDINGS:
                    continue
                http_count += 1
            findings.append(finding)

    return findings
