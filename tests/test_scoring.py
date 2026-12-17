"""Unit tests for apkguard risk scoring, sorting, and CI/CD gating."""

from apkguard.models import FailThreshold, Finding, ScanMode, Severity
from apkguard.scoring import (
    calculate_risk_score,
    count_by_severity,
    rating_from_score,
    should_fail,
    sort_findings,
)


def _make_finding(
    finding_id: str,
    severity: Severity,
    emphasis: tuple[ScanMode, ...] = (ScanMode.TRIAGE, ScanMode.RELEASE),
) -> Finding:
    return Finding(
        id=finding_id,
        title=f"Finding {finding_id}",
        severity=severity,
        category="Test",
        masvs_tag="MASVS-TEST-1",
        description="Test finding",
        evidence="test evidence",
        fix_snippet="// fix",
        emphasis=emphasis,
    )


def test_empty_findings_score_and_counts():
    assert calculate_risk_score([], ScanMode.RELEASE) == 0
    assert rating_from_score(0) == "CLEAN"
    assert count_by_severity([]) == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
    }


def test_score_scales_with_severity_and_caps_at_100():
    low_only = [_make_finding("LOW-1", Severity.LOW)]
    med_only = [_make_finding("MED-1", Severity.MEDIUM)]
    high_only = [_make_finding("HIGH-1", Severity.HIGH)]
    crit_only = [_make_finding("CRIT-1", Severity.CRITICAL)]

    assert calculate_risk_score(low_only) < calculate_risk_score(med_only)
    assert calculate_risk_score(med_only) < calculate_risk_score(high_only)
    assert calculate_risk_score(high_only) < calculate_risk_score(crit_only)

    many_criticals = [_make_finding(f"CRIT-{i}", Severity.CRITICAL) for i in range(10)]
    assert calculate_risk_score(many_criticals) == 100
    assert rating_from_score(100) == "CRITICAL"


def test_per_rule_cap_prevents_single_noisy_rule_from_maxing_score():
    noisy_rule = [_make_finding("NET-001", Severity.MEDIUM) for _ in range(30)]
    assert calculate_risk_score(noisy_rule) == 40


def test_mode_emphasis_influences_score_and_sort_order():
    triage_finding = _make_finding("COMBO-001", Severity.HIGH, emphasis=(ScanMode.TRIAGE,))
    release_finding = _make_finding("MAN-001", Severity.HIGH, emphasis=(ScanMode.RELEASE,))

    assert calculate_risk_score([triage_finding], ScanMode.TRIAGE) > calculate_risk_score(
        [triage_finding], ScanMode.RELEASE
    )
    assert calculate_risk_score([release_finding], ScanMode.RELEASE) > calculate_risk_score(
        [release_finding], ScanMode.TRIAGE
    )

    triage_sorted = sort_findings([release_finding, triage_finding], ScanMode.TRIAGE)
    assert triage_sorted[0].id == "COMBO-001"

    release_sorted = sort_findings([triage_finding, release_finding], ScanMode.RELEASE)
    assert release_sorted[0].id == "MAN-001"


def test_should_fail_thresholds():
    findings = [
        _make_finding("M-1", Severity.MEDIUM),
        _make_finding("L-1", Severity.LOW),
    ]

    assert should_fail(findings, None) is False
    assert should_fail(findings, FailThreshold.CRITICAL) is False
    assert should_fail(findings, FailThreshold.HIGH) is False
    assert should_fail(findings, FailThreshold.MEDIUM) is True
    assert should_fail(findings, FailThreshold.LOW) is True
