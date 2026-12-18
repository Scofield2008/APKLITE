"""CLI integration tests using Typer's CliRunner and mocked APK scans."""

import json
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from apklite.cli import app
from apklite.models import Finding, ScanMetadata, ScanMode, ScanReport, Severity

runner = CliRunner()


def _sample_report(mode: ScanMode = ScanMode.RELEASE) -> ScanReport:
    return ScanReport(
        mode=mode,
        metadata=ScanMetadata(
            file_path="/tmp/demo.apk",
            file_name="demo.apk",
            file_size_bytes=2048,
            sha256="a" * 64,
            package_name="com.example.demo",
            app_name="Demo",
            version_name="1.0.0",
            version_code="1",
            min_sdk="24",
            target_sdk="34",
            signing_schemes=["v2", "v3"],
        ),
        risk_score=15,
        risk_rating="LOW",
        severity_counts={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        findings=[
            Finding(
                id="MAN-003",
                title="Cleartext HTTP traffic allowed",
                severity=Severity.HIGH,
                category="Network",
                masvs_tag="MASVS-NETWORK-1",
                description="Cleartext allowed",
                evidence='usesCleartextTraffic="true"',
                fix_snippet='android:usesCleartextTraffic="false"',
            )
        ],
    )


def test_cli_json_output_and_fail_on_gating(tmp_path: Path):
    dummy_apk = tmp_path / "demo.apk"
    dummy_apk.write_bytes(b"PK\x03\x04dummy")
    out_json = tmp_path / "report.json"

    with patch("apklite.cli.scan_apk", return_value=_sample_report()):
        ok_result = runner.invoke(
            app,
            ["scan", str(dummy_apk), "--format", "json", "--fail-on", "critical"],
        )
        assert ok_result.exit_code == 0
        parsed = json.loads(ok_result.stdout)
        assert parsed["summary"]["risk_score"] == 15
        assert parsed["metadata"]["package_name"] == "com.example.demo"

        fail_result = runner.invoke(
            app,
            [
                "scan",
                str(dummy_apk),
                "--format",
                "json",
                "--fail-on",
                "high",
                "--output",
                str(out_json),
            ],
        )
        assert fail_result.exit_code == 1
        assert out_json.exists()
        assert json.loads(out_json.read_text(encoding="utf-8"))["findings"][0]["id"] == "MAN-003"


def test_cli_terminal_mode_output(tmp_path: Path):
    dummy_apk = tmp_path / "demo.apk"
    dummy_apk.write_bytes(b"PK\x03\x04dummy")

    with patch("apklite.cli.scan_apk", return_value=_sample_report(ScanMode.TRIAGE)):
        result = runner.invoke(app, ["scan", str(dummy_apk), "--mode", "triage"])
        assert result.exit_code == 0
        assert "apklite" in result.stdout
        assert "MAN-003" in result.stdout
        assert "--format html" in result.stdout or "-f html" in result.stdout


def test_render_terminal_cp1252_safe():
    import io
    from rich.console import Console
    from apklite.reporting import render_terminal

    buf = io.BytesIO()
    wrapper = io.TextIOWrapper(buf, encoding="cp1252", errors="strict")
    console = Console(file=wrapper, record=True, width=90)
    text = render_terminal(_sample_report(), console=console)
    wrapper.flush()
    assert "MAN-003" in text
    assert "Export" in text
    assert "-f html" in text


def test_cli_html_pdf_txt_exports(tmp_path: Path):
    dummy_apk = tmp_path / "demo.apk"
    dummy_apk.write_bytes(b"PK\x03\x04dummy")
    out_html = tmp_path / "report.html"
    out_pdf = tmp_path / "report.pdf"
    out_txt = tmp_path / "report.txt"

    with patch("apklite.cli.scan_apk", return_value=_sample_report()):
        r_html = runner.invoke(app, ["scan", str(dummy_apk), "-f", "html", "-o", str(out_html)])
        assert r_html.exit_code == 0
        html_body = out_html.read_text(encoding="utf-8")
        assert "<!DOCTYPE html>" in html_body
        assert "<title>apklite Report" in html_body
        assert "<svg" in html_body
        assert "#16a34a" in html_body
        assert "MAN-003" in html_body

        r_pdf = runner.invoke(app, ["scan", str(dummy_apk), "-f", "pdf", "-o", str(out_pdf)])
        assert r_pdf.exit_code == 0
        pdf_bytes = out_pdf.read_bytes()
        assert pdf_bytes.startswith(b"%PDF-1.4")
        assert b"%%EOF" in pdf_bytes

        r_txt = runner.invoke(app, ["scan", str(dummy_apk), "-f", "txt", "-o", str(out_txt)])
        assert r_txt.exit_code == 0
        txt_body = out_txt.read_text(encoding="utf-8")
        assert "MAN-003" in txt_body
        assert "com.example.demo" in txt_body


def test_cli_corrupt_and_empty_apk_return_clean_exit_2(tmp_path: Path):
    import zipfile

    bad_apk = tmp_path / "not-a-zip.apk"
    bad_apk.write_text("plain text", encoding="utf-8")
    r1 = runner.invoke(app, ["scan", str(bad_apk)])
    assert r1.exit_code == 2

    empty_zip = tmp_path / "empty.apk"
    with zipfile.ZipFile(empty_zip, "w"):
        pass
    r2 = runner.invoke(app, ["scan", str(empty_zip)])
    assert r2.exit_code == 2
