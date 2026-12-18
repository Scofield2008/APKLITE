"""Neatly arranged, informative terminal and JSON report formatters for apklite."""

from __future__ import annotations

import json
from typing import Final

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from apklite import __version__
from apklite.exporters import format_size
from apklite.models import Finding, ScanReport, Severity

_SHIELD_LINES: Final[tuple[tuple[tuple[str, str], ...], ...]] = (
    (("     \\ | /", "bold bright_green"),),
    (("  .=========.", "bold green"),),
    (("  |", "bold green"), ("  \\ | /  ", "bold bright_green"), ("|", "bold green")),
    (("  |", "bold green"), (" --(*)-- ", "bold bright_green"), ("|", "bold green")),
    (("   \\", "bold green"), (" / | \\ ", "bold bright_green"), ("/", "bold green")),
    (("    '.   .'", "bold green"),),
    (("      '.'", "bold green"),),
)

# Brand color: green
# Semantic severities: CRITICAL/HIGH -> red, MEDIUM -> yellow, LOW/CLEAN -> green
_SEV_STYLES: Final[dict[str, str]] = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "INFO": "dim",
    "CLEAN": "bold green",
}

_RISK_BADGE_STYLES: Final[dict[str, str]] = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "bold green",
    "CLEAN": "bold green",
}

_SEV_SHORT: Final[dict[Severity, str]] = {
    Severity.CRITICAL: "CRIT",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MED",
    Severity.LOW: "LOW",
    Severity.INFO: "INFO",
}


def format_json(report: ScanReport) -> str:
    """Serialize a `ScanReport` into formatted, automation-ready JSON."""
    return json.dumps(report.to_dict(), indent=2)


def render_banner(console: Console | None = None, show_welcome: bool = False) -> None:
    """Print the green apklite shield-with-light logo and neatly aligned CLI options."""
    target = console or Console()

    right_text = [
        "",
        "",
        f"[bold green]apklite[/bold green] [dim]v{__version__}[/dim]",
        "[dim]Static Android APK Security Scanner[/dim]",
        "[dim]Zero-Docker  |  Pre-Release & Malware Triage[/dim]",
        "",
        "",
    ]

    target.print()
    for shield_segments, info_line in zip(_SHIELD_LINES, right_text):
        line = Text()
        raw_len = sum(len(part) for part, _ in shield_segments)
        for part, style in shield_segments:
            line.append(part, style=style)
        if raw_len < 15:
            line.append(" " * (15 - raw_len))
        line.append("  ")
        if info_line:
            target.print(line, end="")
            target.print(info_line)
        else:
            target.print(line)

    if not show_welcome:
        return

    target.rule(characters="-", style="green")

    options_table = Table(
        box=box.SIMPLE,
        show_header=True,
        header_style="bold green",
        padding=(0, 2, 0, 0),
        expand=False,
    )
    options_table.add_column("Command / Option", style="bold", no_wrap=True)
    options_table.add_column("Values", style="dim", no_wrap=True)
    options_table.add_column("Description", overflow="fold")

    options_table.add_row("apklite scan <apk>", "<file>", "Scan an APK statically")
    options_table.add_row("-m, --mode", "release | triage", "Pre-release audit or SOC triage")
    options_table.add_row("-f, --format", "terminal|json|html|pdf|txt", "Output format (default: terminal)")
    options_table.add_row("--fail-on", "critical|high|medium|low", "Exit 1 if threshold is met")
    options_table.add_row("-o, --output", "<path>", "Save report to file")
    options_table.add_row("-V, --verbose", "", "Show all findings & multi-line fixes")

    target.print(options_table)

    examples = Table.grid(padding=(0, 2))
    examples.add_column(style="bold green", no_wrap=True)
    examples.add_column()
    examples.add_row("Examples", "apklite scan app.apk")
    examples.add_row("", "apklite scan app.apk -m triage")
    examples.add_row("", "apklite scan app.apk -f html -o report.html")
    examples.add_row("", "apklite scan app.apk -f pdf  -o report.pdf")
    target.print(examples)
    target.print()


def _compact_fix_line(fix_snippet: str) -> str:
    """Return a clean single-line remediation summary without losing actionability."""
    lines = [line.strip() for line in fix_snippet.splitlines() if line.strip()]
    return " ".join(lines)


def _print_compact_header(console: Console, report: ScanReport) -> None:
    """Print the green shield brand bar, aligned metadata grid, and severity strip."""
    meta = report.metadata
    schemes = ", ".join(meta.signing_schemes) if meta.signing_schemes else "UNSIGNED"
    cert_note = " (Debug Key)" if meta.certificates and meta.certificates[0].get("is_debug_key") else ""
    risk_badge = Text(
        f" {report.risk_score}/100 ({report.risk_rating}) ",
        style=_RISK_BADGE_STYLES.get(report.risk_rating, "bold"),
    )

    console.print(f"[bold green]apklite[/bold green] [dim]v{report.version}[/dim]")
    console.rule(characters="-", style="green")

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="green", width=8, no_wrap=True)
    grid.add_column(width=34, overflow="fold")
    grid.add_column(style="green", width=8, no_wrap=True)
    grid.add_column(overflow="fold")

    grid.add_row(
        "Target",
        f"{meta.file_name} ({format_size(meta.file_size_bytes)})",
        "Mode",
        report.mode.value.upper(),
    )
    grid.add_row(
        "Package",
        meta.package_name or "unknown",
        "Version",
        f"{meta.version_name or '?'} ({meta.version_code or '?'}) | SDK {meta.min_sdk or '?'}..{meta.target_sdk or '?'}",
    )
    grid.add_row(
        "Signing",
        f"{schemes}{cert_note}",
        "Risk",
        risk_badge,
    )
    console.print(grid)
    console.print(f"[green]SHA-256 [/green]  {meta.sha256}")
    console.print()

    sev_bar = Text()
    for idx, sev in enumerate(Severity):
        if idx:
            sev_bar.append("  |  ", style="dim")
        count = report.severity_counts.get(sev.value, 0)
        style = _SEV_STYLES[sev.value] if count else "dim"
        sev_bar.append(f"{_SEV_SHORT[sev]} {count}", style=style)
    sev_bar.append(f"  |  Total {len(report.findings)}", style="bold")
    console.print(sev_bar)
    console.rule(characters="-", style="dim")


def _print_findings_list(
    console: Console,
    findings: list[Finding],
    verbose: bool,
) -> None:
    """Render findings neatly with clear problem explanations, evidence, and fixes."""
    for idx, finding in enumerate(findings, start=1):
        head = Text()
        head.append(f"{idx:>2}. ", style="green")
        head.append(f"[{_SEV_SHORT[finding.severity]}]", style=_SEV_STYLES[finding.severity.value])
        head.append(f" {finding.id}", style="bold green")
        head.append(f"  {finding.title}", style="bold")
        if verbose:
            head.append(f"  ({finding.category} | {finding.masvs_tag})", style="dim")
        else:
            head.append(f"  [{finding.masvs_tag}]", style="dim")
        console.print(head)

        detail_grid = Table.grid(padding=(0, 2))
        detail_grid.add_column(width=2)
        detail_grid.add_column(style="dim", width=9, no_wrap=True)
        detail_grid.add_column(overflow="fold")

        detail_grid.add_row("", "Problem", Text(finding.description))
        detail_grid.add_row("", "Evidence", Text(finding.evidence))
        if verbose:
            detail_grid.add_row("", "Fix", Text(finding.fix_snippet))
        else:
            detail_grid.add_row("", "Fix", Text(_compact_fix_line(finding.fix_snippet)))

        console.print(detail_grid)
        console.print()


def render_terminal(
    report: ScanReport,
    console: Console | None = None,
    max_findings: int = 8,
    verbose: bool = False,
) -> str:
    """Render a neat, informative report to the terminal."""
    target_console = console or Console(record=True)
    if not target_console.record:
        target_console = Console(
            file=target_console.file,
            record=True,
            force_terminal=target_console.is_terminal,
        )

    _print_compact_header(target_console, report)

    if not report.findings:
        target_console.print("[bold green]No security issues or suspicious indicators detected.[/bold green]")
    else:
        shown = report.findings if verbose else report.findings[:max_findings]
        _print_findings_list(target_console, shown, verbose=verbose)

        hidden = len(report.findings) - len(shown)
        if hidden > 0:
            target_console.print(
                f"[dim]... {hidden} additional finding(s) omitted. Pass --verbose (-V) to view all.[/dim]"
            )

    target_console.rule(characters="-", style="dim")
    apk_name = escape(report.metadata.file_name)
    export_grid = Table.grid(padding=(0, 2))
    export_grid.add_column(style="bold green", width=8, no_wrap=True)
    export_grid.add_column(style="dim")
    export_grid.add_row("Export", f"apklite scan {apk_name} -f html -o report.html")
    export_grid.add_row("", f"apklite scan {apk_name} -f pdf  -o report.pdf")
    export_grid.add_row("", f"apklite scan {apk_name} -f txt  -o report.txt")
    target_console.print(export_grid)

    return target_console.export_text()
