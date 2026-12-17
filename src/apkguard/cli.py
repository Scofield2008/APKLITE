"""Typer CLI entrypoint for apkguard."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from apkguard import __version__
from apkguard.analyzer import scan_apk
from apkguard.exporters import format_html, format_pdf, format_txt
from apkguard.models import FailThreshold, OutputFormat, ScanMode
from apkguard.reporting import format_json, render_banner, render_terminal
from apkguard.scoring import should_fail

app = typer.Typer(
    name="apkguard",
    help="Fast, zero-Docker static security scanner for Android APKs.",
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"apkguard {__version__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-v",
        callback=_version_callback,
        is_eager=True,
        help="Show apkguard version and exit.",
    ),
) -> None:
    """apkguard CLI root command."""
    if ctx.invoked_subcommand is None:
        render_banner(show_welcome=True)


def _write_text_output(content: str, output: Path | None, label: str, err_console: Console) -> None:
    """Write text report to `output` or stdout cleanly."""
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(content, encoding="utf-8")
        err_console.print(f"[green]{label} report written to[/green] {output}")
    else:
        typer.echo(content)


@app.command()
def scan(
    apk_path: Path = typer.Argument(
        ...,
        exists=True,
        dir_okay=False,
        readable=True,
        help="Path to the Android APK file to scan.",
    ),
    mode: ScanMode = typer.Option(
        ScanMode.RELEASE,
        "--mode",
        "-m",
        case_sensitive=False,
        help="Scan emphasis: 'triage' (SOC/malware) or 'release' (pre-release audit).",
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TERMINAL,
        "--format",
        "-f",
        case_sensitive=False,
        help="Report format: 'terminal', 'json', 'html', 'pdf', or 'txt'.",
    ),
    fail_on: Optional[FailThreshold] = typer.Option(
        None,
        "--fail-on",
        case_sensitive=False,
        help="Exit non-zero if any finding meets or exceeds this severity (critical, high, medium, low).",
    ),
    output: Optional[Path] = typer.Option(
        None,
        "--output",
        "-o",
        help="Write the scan report to a file.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-V",
        help="Show all findings and full remediation snippets in terminal output.",
    ),
) -> None:
    """Scan an Android APK statically for security issues and malware triage signals."""
    err_console = Console(stderr=True)

    try:
        report = scan_apk(apk_path, mode=mode)
    except Exception as exc:
        err_console.print(f"[bold red]Error:[/bold red] Failed to scan `{apk_path}`: {exc}")
        raise typer.Exit(code=2) from exc

    if output_format == OutputFormat.JSON:
        _write_text_output(format_json(report), output, "JSON", err_console)
    elif output_format == OutputFormat.HTML:
        _write_text_output(format_html(report), output, "HTML", err_console)
    elif output_format == OutputFormat.TXT:
        _write_text_output(format_txt(report), output, "TXT", err_console)
    elif output_format == OutputFormat.PDF:
        pdf_dest = output or Path(f"{apk_path.stem}-apkguard-report.pdf")
        pdf_dest.parent.mkdir(parents=True, exist_ok=True)
        pdf_dest.write_bytes(format_pdf(report))
        err_console.print(f"[green]PDF report written to[/green] {pdf_dest}")
    else:
        rendered_text = render_terminal(report, verbose=verbose)
        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered_text, encoding="utf-8")
            err_console.print(f"[green]Report written to[/green] {output}")

    if should_fail(report.findings, fail_on):
        assert fail_on is not None
        err_console.print(
            f"[bold red]Gate failed:[/bold red] Findings met or exceeded "
            f"--fail-on {fail_on.value.upper()}."
        )
        raise typer.Exit(code=1)
