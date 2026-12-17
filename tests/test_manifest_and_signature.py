"""Unit tests for manifest analysis and certificate evaluation."""

from lxml import etree

from apkguard.models import Severity
from apkguard.scanners.manifest import analyze_manifest_xml
from apkguard.scanners.signature import evaluate_certificate_findings


def test_manifest_flags_misconfigurations_exported_components_and_combos():
    xml_bytes = b"""
    <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
        <uses-permission android:name="android.permission.READ_SMS" />
        <uses-permission android:name="android.permission.INTERNET" />
        <application
            android:debuggable="true"
            android:allowBackup="true"
            android:usesCleartextTraffic="true">
            <activity android:name=".MainActivity">
                <intent-filter>
                    <action android:name="android.intent.action.MAIN" />
                    <category android:name="android.intent.category.LAUNCHER" />
                </intent-filter>
            </activity>
            <service android:name=".BackgroundSyncService" android:exported="true" />
            <receiver
                android:name=".ProtectedReceiver"
                android:exported="true"
                android:permission="com.example.PERM" />
            <provider
                android:name=".DataProvider"
                android:exported="true" />
        </application>
    </manifest>
    """
    root = etree.fromstring(xml_bytes)
    perms = ["android.permission.READ_SMS", "android.permission.INTERNET"]
    findings = analyze_manifest_xml(root, perms, main_activities={".MainActivity"})
    ids = {f.id for f in findings}

    assert "MAN-001" in ids  # debuggable
    assert "MAN-002" in ids  # allowBackup
    assert "MAN-003" in ids  # usesCleartextTraffic
    assert "PERM-001" in ids  # READ_SMS
    assert "COMBO-001" in ids  # READ_SMS + INTERNET

    exported_titles = [f.title for f in findings if f.id == "MAN-005"]
    assert any("BackgroundSyncService" in t for t in exported_titles)
    assert any("DataProvider" in t for t in exported_titles)
    assert not any("MainActivity" in t for t in exported_titles)
    assert not any("ProtectedReceiver" in t for t in exported_titles)


def test_signature_evaluation_flags_unsigned_v1_only_debug_and_expired_certs():
    unsigned = evaluate_certificate_findings([], [])
    assert len(unsigned) == 1
    assert unsigned[0].id == "SIG-001"
    assert unsigned[0].severity == Severity.CRITICAL

    bad_cert = {
        "subject": "Common Name: Android Debug, Organization: Android",
        "issuer": "Common Name: Android Debug, Organization: Android",
        "not_valid_before": "2020-01-01T00:00:00+00:00",
        "not_valid_after": "2021-01-01T00:00:00+00:00",
        "signature_algorithm": "sha1_rsa",
        "is_debug_key": True,
        "is_expired": True,
        "is_not_yet_valid": False,
    }
    findings = evaluate_certificate_findings(["v1"], [bad_cert])
    found_ids = {f.id for f in findings}
    assert {"SIG-002", "SIG-003", "SIG-004", "SIG-005"} == found_ids
