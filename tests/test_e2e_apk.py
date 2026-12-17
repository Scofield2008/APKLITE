"""End-to-end tests scanning a real synthetic APK archive via androguard."""

from pathlib import Path

from typer.testing import CliRunner

from apkguard.analyzer import scan_apk
from apkguard.cli import app
from apkguard.models import ScanMode

runner = CliRunner()
DEMO_APK = Path(__file__).resolve().parents[1] / "examples" / "demo-vulnerable.apk"


def test_welcome_banner_prints_logo_and_options():
    result = runner.invoke(app, [])
    assert result.exit_code == 0
    assert "Static Android APK Security Scanner" in result.stdout
    assert "apkguard scan" in result.stdout
    assert "--fail-on" in result.stdout


def test_cli_verbose_shows_full_untruncated_findings():
    result = runner.invoke(app, ["scan", str(DEMO_APK), "--verbose"])
    assert result.exit_code == 0
    assert "MASVS-RESILIENCE-2" in result.stdout
    assert "Permissions present together: INTERNET, READ_SMS" in result.stdout


def test_end_to_end_scan_demo_apk_release_and_triage():
    assert DEMO_APK.is_file(), f"Missing demo APK at {DEMO_APK}"

    release_report = scan_apk(DEMO_APK, mode=ScanMode.RELEASE)
    assert release_report.metadata.package_name == "com.example.apkguarddemo"
    assert release_report.metadata.signing_schemes == ["v1"]
    assert release_report.risk_score == 100

    release_ids = [f.id for f in release_report.findings]
    assert {"MAN-001", "MAN-002", "MAN-003", "MAN-005", "SEC-001", "SEC-003", "SEC-005", "SIG-002", "SIG-004"}.issubset(
        release_ids
    )
    # Release mode prioritizes release-only findings over triage-only findings
    assert release_ids.index("MAN-001") < release_ids.index("COMBO-001")

    triage_report = scan_apk(DEMO_APK, mode=ScanMode.TRIAGE)
    triage_ids = [f.id for f in triage_report.findings]
    assert {"COMBO-001", "COMBO-004", "OBF-001", "OBF-002", "PERM-001"}.issubset(triage_ids)
    # Triage mode prioritizes triage-only findings ahead of release-only hygiene
    assert triage_ids.index("COMBO-001") < triage_ids.index("MAN-001")
