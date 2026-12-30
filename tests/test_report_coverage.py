from dataclasses import replace
from datetime import UTC, datetime

import pytest

from leas import engine, quickstart
from leas.discovery import Snapshot
from leas.models import (
    AvailableMethod, Evidence, Finding, FindingSeverity, Observation, ReasonCode, Report, ReportedFinding,
    RequirementResult, ScannerCoverage, State, ToolId,
)
from leas.report import render_html


def _report(*, completed=(), pending=(), requirements=(), findings=()):
    return Report(
        application_version="a" * 64, policy_fingerprint="b" * 64, technologies=(),
        scanner_coverage=ScannerCoverage(completed=completed, pending=pending),
        requirements=requirements, findings=findings,
    )


def test_zero_coverage_is_visible_even_when_the_gate_allows_release():
    empty = render_html(_report())
    assert "Release gate: ALLOWED" in empty
    assert "Scanner coverage: none" in empty and "No applicable scanner requirements" in empty
    page = render_html(_report(pending=("LEAS-SEC-001",)), live="#refresh")
    assert "Read-only" in page and "Scanner coverage: incomplete" in page
    assert "0 of 1" in page and "LEAS-SEC-001" in page
    assert "Current open: 0" in page and "No current completed scanner evidence" in page


def test_partial_findings_keep_the_timeout_explanation_without_claiming_completion():
    rule, = engine.load_policy().select("LEAS-SAST-001")
    seen = datetime(2026, 1, 1, tzinfo=UTC)
    detail = "The scan time ran out: analyzed 2 of 3 files. Allow more time with --scan-timeout SECONDS."
    result = RequirementResult(
        requirement=rule, state=State.BLOCKED, reason_code=ReasonCode.MISSING_COVERAGE,
        reason=detail, verification_methods=(),
        evidence=Evidence(
            requirement_id=rule.id, application_version="a" * 64, policy_fingerprint="b" * 64,
            evaluator=rule.method, collected_at=seen, observation=Observation.INCOMPLETE, detail=detail,
        ),
    )
    finding = ReportedFinding(
        finding=Finding(
            fingerprint="c" * 64, requirement_id=rule.id, tool=ToolId.SEMGREP,
            rule_id="rule", severity=FindingSeverity.HIGH, title="Example",
        ),
        first_seen=seen, last_seen=seen, first_version="a" * 64, last_version="a" * 64,
        status="open", current_evidence=True,
    )
    report = _report(requirements=(result,), pending=(rule.id,), findings=(finding,))
    check, = quickstart.check_lines(report, {})
    assert check["kind"] == "partial" and "1 finding" in check["detail"] and detail in check["detail"]
    page = render_html(report)
    assert "Release gate: DENIED" in page and "0 of 1" in page
    assert "Current open: 1" in page and "Backed by completed evidence" not in page
    assert "Partial result" in page and detail in page and "no code scanner returned results" not in page


def test_historical_and_resolved_findings_do_not_inflate_current_severity_counts():
    seen = datetime(2026, 1, 1, tzinfo=UTC)

    def record(key, requirement, severity, *, current=False, status="open"):
        return ReportedFinding(
            finding=Finding(
                fingerprint=key * 64, requirement_id=requirement, tool=ToolId.SEMGREP,
                rule_id="rule", severity=severity, title=f"<{key}>",
            ),
            first_seen=seen, last_seen=seen, first_version="a" * 64, last_version="a" * 64,
            status=status, current_evidence=current,
        )

    page = render_html(_report(
        completed=("LEAS-A-001",), pending=("LEAS-B-001",),
        findings=(
            record("a", "LEAS-A-001", FindingSeverity.HIGH, current=True),
            record("b", "LEAS-B-001", FindingSeverity.CRITICAL),
            record("c", "LEAS-A-001", FindingSeverity.HIGH, status="resolved"),
        ),
    ))
    summary, rows = page.split('<h2 id="findings">')
    assert "1 of 2" in summary and "LEAS-B-001" in summary
    assert "Completed does not mean passed" in summary
    assert "Current open: 1" in summary and "Historical open: 1" in summary
    assert "1 high" in summary and "1 critical" not in summary
    assert "not confirmed vulnerabilities" in page
    current, historical, resolved = rows.split("<tbody>")[1].split("</tr>")[:3]
    assert "Current open" in current and "&lt;a&gt;" in current
    assert "Historical open" in historical and "&lt;b&gt;" in historical
    assert "resolved" in resolved and "Historical open" not in resolved
    assert 'href="#records-current-LEAS-A-001"' in summary
    assert 'href="#records-historical-LEAS-B-001"' in summary
    assert 'id="records-current-LEAS-A-001"' in current
    assert 'id="records-historical-LEAS-B-001"' in historical
    assert "Last seen 2026-01-01" in historical


@pytest.mark.parametrize("source_change,policy_change,explanation", [
    (False, True, "The verification policy changed. The source snapshot still matches."),
    (True, False, "The source snapshot changed since this check."),
    (True, True, "Both the source snapshot and the verification policy changed."),
])
def test_report_explains_stale_blocker_without_calling_it_a_failed_check(
    source_change, policy_change, explanation,
):
    baseline = engine.load_policy()
    policy = replace(baseline, requirements=baseline.select("LEAS-REL-001"))
    snapshot = Snapshot("a" * 64, {"CHANGELOG.md": 1}, (), {})
    evidence = engine.evaluate(policy, snapshot)
    if source_change:
        snapshot = replace(snapshot, version="b" * 64)
    if policy_change:
        policy = replace(policy, fingerprint="c" * 64)
    assessment = engine.assess(policy, snapshot, evidence)
    assert engine.gate(assessment).blockers == ("LEAS-REL-001",)
    assert assessment.requirements[0].reason_code == ReasonCode.STALE_EVIDENCE
    page = render_html(engine.build_report(assessment, []))
    assert "Required results are out of date" in page and explanation in page
    assert "One required check needs fresh evidence" in page
    assert 'href="#check-LEAS-REL-001"' in page and 'id="check-LEAS-REL-001"' in page
    assert policy.requirements[0].acceptance_criteria[0] in page
    assert policy.requirements[0].required_evidence[0] in page


def test_failed_check_and_incomplete_tool_are_different_from_stale_evidence():
    policy = engine.load_policy()
    failed = RequirementResult(
        requirement=policy.select("LEAS-REL-001")[0], state=State.FAILED,
        reason_code=ReasonCode.CHECK_FAILED, verification_methods=(),
    )
    blocked = RequirementResult(
        requirement=policy.select("LEAS-SBOM-001")[0], state=State.BLOCKED,
        reason_code=ReasonCode.MISSING_COVERAGE, verification_methods=(),
    )
    page = render_html(_report(requirements=(failed, blocked), pending=("LEAS-SBOM-001",)))
    assert "1 required check failed" in page and "Review 2 release blockers" in page
    assert "Coverage is incomplete" in page and "package entries inventoried" not in page
    assert "Required results are out of date" not in page


@pytest.mark.parametrize("requirement_id", ["LEAS-OPS-001", "LEAS-E2E-001", "LEAS-PERF-001"])
def test_next_step_does_not_suggest_an_invalid_or_active_command(requirement_id):
    requirement, = engine.load_policy().select(requirement_id)
    planned = requirement_id == "LEAS-OPS-001"
    result = RequirementResult(
        requirement=requirement, state=State.BLOCKED if planned else State.NOT_TESTED,
        reason_code=ReasonCode.MISSING_EVALUATOR if planned else ReasonCode.MISSING_EVIDENCE,
        verification_methods=(AvailableMethod(id=requirement.method, available=not planned),),
    )
    page = render_html(_report(requirements=(result,), pending=() if planned else (requirement_id,)))
    assert "leas verify" not in page
    if planned:
        assert "planned but unavailable" in page and "register the tool" not in page
    elif requirement_id == "LEAS-E2E-001":
        assert "--env" in page and "build source matched the snapshot at registration" in page
        assert "not independent proof of the running binary" in page
    else:
        assert "Active testing" in page
