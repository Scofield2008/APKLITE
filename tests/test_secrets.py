"""Unit tests for regex secret detection and plaintext HTTP URL filtering."""

from apkguard.models import Severity
from apkguard.scanners.secrets import is_noisy_http_url, redact_secret, scan_text_for_secrets


def test_detects_aws_keys_and_redacts_evidence():
    sample = (
        "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
        'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
    )
    findings = scan_text_for_secrets(sample, source="classes.dex")
    ids = {f.id for f in findings}

    assert "SEC-001" in ids
    assert "SEC-002" in ids
    aws_key_finding = next(f for f in findings if f.id == "SEC-001")
    assert aws_key_finding.severity == Severity.CRITICAL
    assert "AKIAIOSFODNN7EXAMPLE" not in aws_key_finding.evidence
    assert "AKIA...MPLE" in aws_key_finding.evidence


def test_detects_google_firebase_stripe_slack_github_jwt_and_pem():
    fake_jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFwa0d1YXJkIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    sample = "\n".join(
        [
            "google_api=AIzaSyDummyKey1234567890abcdefghijklmno",
            "firebase=https://prod-mobile-app.firebaseio.com/users.json",
            "stripe_secret=sk_live_51H8abcdefGHIJKLMNO1234567890",
            "stripe_pub=pk_live_51H8abcdefGHIJKLMNO1234567890",
            "slack_tok=xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
            "slack_hook=https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
            "gh_pat=ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD",
            f"auth_header=Bearer {fake_jwt}",
            "-----BEGIN RSA PRIVATE KEY-----",
        ]
    )

    findings = scan_text_for_secrets(sample, source="res/values/strings.xml")
    found_ids = {f.id for f in findings}

    assert {
        "SEC-003",  # Google API Key
        "SEC-004",  # Firebase URL
        "SEC-005",  # Stripe live secret
        "SEC-006",  # Stripe publishable
        "SEC-007",  # Slack token
        "SEC-008",  # Slack webhook
        "SEC-009",  # GitHub PAT
        "SEC-010",  # JWT
        "SEC-011",  # PEM private key header
    }.issubset(found_ids)


def test_http_url_detection_filters_xml_schemas_and_local_hosts():
    sample = "\n".join(
        [
            "xmlns:android=http://schemas.android.com/apk/res/android",
            "xmlns:xsi=http://www.w3.org/2001/XMLSchema-instance",
            "dev=http://localhost:8080/api",
            "emulator=http://10.0.2.2:3000/debug",
            "real_api=http://api.insecure-mobile.org/v1/auth",
            "real_ip=http://198.51.100.42:8443/upload",
        ]
    )

    findings = scan_text_for_secrets(sample, source="classes.dex")
    http_findings = [f for f in findings if f.id == "NET-001"]
    evidences = [f.evidence for f in http_findings]

    assert len(http_findings) == 2
    assert any("http://api.insecure-mobile.org/v1/auth" in e for e in evidences)
    assert any("http://198.51.100.42:8443/upload" in e for e in evidences)
    assert is_noisy_http_url("http://schemas.android.com/apk/res/android") is True
    assert is_noisy_http_url("http://api.insecure-mobile.org/v1/auth") is False


def test_deduplicates_identical_secrets_across_chunks():
    shared_seen: set[tuple[str, str]] = set()
    text = "key=AIzaSyDummyKey1234567890abcdefghijklmno"
    first = scan_text_for_secrets(text, source="classes.dex", seen_keys=shared_seen)
    second = scan_text_for_secrets(text, source="classes2.dex", seen_keys=shared_seen)

    assert len(first) == 1
    assert len(second) == 0


def test_redact_secret_handles_short_and_long_values():
    assert redact_secret("short") == "*****"
    assert redact_secret("AKIAIOSFODNN7EXAMPLE") == "AKIA...MPLE"
