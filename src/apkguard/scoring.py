"""Risk scoring, severity aggregation, sorting, and CI/CD gating logic."""

from __future__ import annotations

from apkguard.models import FailThreshold, Finding, ScanMode, Severity

_BASE_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 15.0,
    Severity.MEDIUM: 8.0,
    Severity.LOW: 3.0,
    Severity.INFO: 0.0,
}

# Cap per-rule contribution so a single noisy rule (e.g., many HTTP URLs)
# cannot disproportionately max out the score on its own.
_MAX_POINTS_PER_RULE = 40.0


def _mode_multiplier(finding: Finding, mode: ScanMode) -> float:
    """Return scoring weight multiplier based on finding relevance to the active mode."""
    if mode in finding.emphasis:
        # Boost findings specifically tailored for the chosen mode.
        if len(finding.emphasis) == 1:
            return 1.25
        return 1.0
    return 0.5


def calculate_risk_score(
    findings: list[Finding],
    mode: ScanMode = ScanMode.RELEASE,
) -> int:
    """Compute a deterministic 0-100 risk score for a list of findings."""
    if not findings:
        return 0

    rule_totals: dict[str, float] = {}
    for finding in findings:
        base = _BASE_WEIGHTS[finding.severity]
        if base <= 0:
            continue
        weighted = base * _mode_multiplier(finding, mode)
        current = rule_totals.get(finding.id, 0.0)
        rule_totals[finding.id] = min(_MAX_POINTS_PER_RULE, current + weighted)

    raw_score = sum(rule_totals.values())
    return min(100, round(raw_score))


def rating_from_score(score: int) -> str:
    """Map a numeric 0-100 risk score to a human-readable risk rating."""
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "CLEAN"


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    """Return counts for every Severity level in canonical order."""
    counts: dict[str, int] = {sev.value: 0 for sev in Severity}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def sort_findings(findings: list[Finding], mode: ScanMode) -> list[Finding]:
    """Sort findings with mode-relevant and highest-severity items first."""
    return sorted(
        findings,
        key=lambda f: (
            0 if mode in f.emphasis else 1,
            -f.severity.rank,
            f.id,
        ),
    )


def should_fail(findings: list[Finding], fail_on: FailThreshold | None) -> bool:
    """Return True when any finding meets or exceeds the configured `--fail-on` threshold."""
    if fail_on is None:
        return False
    threshold_rank = fail_on.to_severity().rank
    return any(finding.severity.rank >= threshold_rank for finding in findings)
