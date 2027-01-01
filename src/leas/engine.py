import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from importlib.resources import files

import yaml
from pydantic import TypeAdapter, ValidationError

from . import authority
from .discovery import CONTAINER_FILES, NODE_LOCKFILES, Snapshot, unchecked_code
from .models import (
    SEVERITY_RANK,
    Assessment,
    Authorization,
    AvailableMethod,
    Environment,
    Evidence,
    FindingRecord,
    FindingSeverity,
    GateDecision,
    LeasError,
    Method,
    NextResult,
    Observation,
    ReasonCode,
    Report,
    ReportedFinding,
    Requirement,
    RequirementResult,
    ReviewDetails,
    RiskAcceptance,
    ScannerCoverage,
    Severity,
    State,
    ToolId,
    ToolRegistration,
)
from .scanners import registry
from .scanners.execute import environment_digest, findings_digest

CHECKS = {
    Method.RELEASE_NOTES: frozenset({"CHANGELOG.md"}),
    Method.NODE_LOCKFILE: NODE_LOCKFILES,
    Method.CONTAINER_DEFINITION: CONTAINER_FILES,
}
SCANNERS = registry.METHOD_TOOLS
NEXT_FINDINGS_LIMIT = 100
_REQUIREMENTS = TypeAdapter(tuple[Requirement, ...])
_SEVERITY_ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}
_RESOLVED = {State.PASSED, State.NOT_APPLICABLE, State.RISK_ACCEPTED}
_BUILT_IN_OBSERVATIONS = {Observation.PRESENT, Observation.MISSING, Observation.INCOMPLETE}


@dataclass(frozen=True)
class Policy:
    requirements: tuple[Requirement, ...]
    fingerprint: str

    def select(self, requirement_id: str | None) -> tuple[Requirement, ...]:
        if requirement_id is None:
            return self.requirements
        for requirement in self.requirements:
            if requirement.id == requirement_id:
                return (requirement,)
        raise LeasError("The requested requirement does not exist in the packaged policy.")


@dataclass(frozen=True)
class Context:
    """Trusted operator state that scanner decisions depend on."""

    tools: Mapping[ToolId, ToolRegistration] = field(default_factory=dict)
    environments: Mapping[str, Environment] = field(default_factory=dict)
    # Open findings from the latest completed scan, grouped by requirement.
    findings: Mapping[str, tuple[FindingRecord, ...]] = field(default_factory=dict)


def _retest_conditions(method: Method) -> set[str]:
    conditions = {"application_changed", "policy_changed"}
    if method in SCANNERS:
        conditions.add("tool_changed")
        if registry.authorization(method) != Authorization.LOCAL:
            conditions.add("environment_changed")
    return conditions


def parse_policy(raw: bytes) -> Policy:
    """Validate a policy document; production code loads only the packaged baseline."""
    try:
        requirements = _REQUIREMENTS.validate_python(yaml.safe_load(raw))
    except (yaml.YAMLError, ValidationError, RecursionError):
        raise LeasError("The packaged requirement policy could not be loaded.") from None
    if not requirements or len({item.id for item in requirements}) != len(requirements):
        raise LeasError("The packaged policy is empty or has duplicate requirement IDs.")
    for item in requirements:
        if (item.method in SCANNERS) != (item.finding_threshold is not None):
            raise LeasError("Scanner requirements, and only they, must define a finding threshold.")
        if set(item.retest_conditions) != _retest_conditions(item.method) or len(
            item.retest_conditions
        ) != len(set(item.retest_conditions)):
            raise LeasError("A requirement's retest conditions differ from what the engine enforces.")
    # Bump the evaluator revision when observations change meaning.
    fingerprint = hashlib.sha256(b"LEAS evaluators v13\0" + raw).hexdigest()
    return Policy(requirements, fingerprint)


def load_policy() -> Policy:
    try:
        raw = files("leas").joinpath("policy", "baseline.yaml").read_bytes()
    except OSError:
        raise LeasError("The packaged requirement policy could not be loaded.") from None
    return parse_policy(raw)


def applies(requirement: Requirement, snapshot: Snapshot) -> bool:
    return not requirement.applies_when or bool(
        set(requirement.applies_when).intersection(snapshot.technologies)
    )


def _observe(snapshot: Snapshot, check_files: frozenset[str]) -> Observation:
    return (
        Observation.PRESENT
        if any(snapshot.sizes.get(name, 0) > 0 for name in check_files)
        else Observation.MISSING
    )


def runnable(requirement: Requirement, context: Context, snapshot: Snapshot) -> bool:
    """Whether a method could run now; nothing is executed to decide this."""
    if requirement.method in CHECKS:
        return True
    tool = SCANNERS.get(requirement.method)
    if tool is None or tool not in context.tools:
        return False
    authorization = registry.authorization(requirement.method)
    if authorization == Authorization.LOCAL:
        return True
    return any(
        environment.application_version == snapshot.version
        and (authorization == Authorization.PASSIVE or environment.isolated)
        for environment in context.environments.values()
    )


def evaluate(
    policy: Policy, snapshot: Snapshot, requirement_id: str | None = None
) -> dict[str, str]:
    results = {}
    for requirement in policy.select(requirement_id):
        check_files = CHECKS.get(requirement.method)
        if check_files is not None and applies(requirement, snapshot):
            results[requirement.id] = Evidence(
                requirement_id=requirement.id,
                application_version=snapshot.version,
                policy_fingerprint=policy.fingerprint,
                evaluator=requirement.method,
                collected_at=datetime.now(UTC),
                observation=_observe(snapshot, check_files),
            ).model_dump_json()
    return results


def _gap(evidence: Evidence | None) -> str | None:
    """The digest of what an incomplete scan could not cover because of the scanner's own limits."""
    if evidence is None or evidence.observation != Observation.INCOMPLETE or evidence.tool_run is None:
        return None
    return evidence.tool_run.result_sha256


def acceptable_gap(result: RequirementResult) -> bool:
    """Whether a person may accept that this check stays incomplete; it never counts as passed."""
    return (
        result.state == State.BLOCKED
        and result.reason_code == ReasonCode.MISSING_COVERAGE
        and _gap(result.evidence) is not None
        and result.requirement.risk_acceptance_max_days is not None
    )


def _reviewable(result: RequirementResult) -> bool:
    if acceptable_gap(result):
        return True
    evidence = result.evidence
    scanner = result.requirement.method in SCANNERS
    return (
        result.state == State.FAILED
        and result.reason_code == ReasonCode.CHECK_FAILED
        and evidence is not None
        and evidence.observation == (Observation.SCAN_COMPLETED if scanner else Observation.MISSING)
        and (evidence.findings is not None) == scanner
        and result.requirement.risk_acceptance_max_days is not None
    )


def _reviewed_findings(evidence: Evidence) -> str | None:
    return _gap(evidence) if evidence.findings is None else evidence.findings.digest


def _apply_risk(result: RequirementResult, payload: str, now: datetime) -> RequirementResult:
    evidence = result.evidence
    ceiling = result.requirement.risk_acceptance_max_days
    if not _reviewable(result) or evidence is None or ceiling is None:
        return result
    try:
        acceptance = RiskAcceptance.model_validate_json(payload)
    except ValidationError:
        raise LeasError("A stored risk acceptance does not match the schema.") from None
    if acceptance.requirement_id != result.requirement.id:
        raise LeasError("A stored risk acceptance is bound to a different requirement.")
    valid = (
        acceptance.accepted_state == result.state
        and acceptance.application_version == evidence.application_version
        and acceptance.policy_fingerprint == evidence.policy_fingerprint
        # A scanner exception covers only the exact finding set that was reviewed.
        and acceptance.findings_digest == _reviewed_findings(evidence)
        and acceptance.environment_digest == (
            evidence.tool_run.environment_digest if evidence.tool_run else None
        )
        and acceptance.approved_at <= now < acceptance.expires_at
        and acceptance.expires_at - acceptance.approved_at <= timedelta(days=ceiling)
    )
    if not valid:
        return result.model_copy(update={
            "reason": f"{result.reason} The recorded risk acceptance no longer applies."
        })
    return result.model_copy(update={
        "state": State.RISK_ACCEPTED,
        "reason_code": ReasonCode.RISK_ACCEPTED,
        "risk_acceptance": acceptance,
        "reason": (
            f"Risk accepted over {'an incomplete' if result.state == State.BLOCKED else 'a failed'} result by "
            f"{acceptance.approver} until {acceptance.expires_at.isoformat()}."
            + (f" {evidence.detail}" if result.state == State.BLOCKED and evidence.detail else "")
        ),
    })


def _stale_reason(
    requirement: Requirement, policy: Policy, snapshot: Snapshot, evidence: Evidence,
    context: Context,
) -> str | None:
    if evidence.application_version != snapshot.version:
        if evidence.policy_fingerprint != policy.fingerprint:
            return "Both the source snapshot and the verification policy changed."
        return "The source snapshot changed since this check."
    if evidence.policy_fingerprint != policy.fingerprint:
        return "The verification policy changed. The source snapshot still matches."
    tool = SCANNERS.get(requirement.method)
    if tool is None:
        if evidence.tool is not None or evidence.tool_run is not None or evidence.findings is not None:
            raise LeasError("Stored evidence for a built-in check carries scanner data.")
        return None
    run = evidence.tool_run
    if evidence.tool != tool or run is None or run.tool != tool:
        raise LeasError("Stored scanner evidence lacks matching tool provenance.")
    registration = context.tools.get(tool)
    if registration is None or registry.registration_digest(registration) != run.registration_digest:
        return "The registered tool changed or was removed after the evidence was collected."
    local = registry.authorization(requirement.method) == Authorization.LOCAL
    if local != (run.environment is None):
        raise LeasError("Stored scanner evidence does not match the method's environment use.")
    if run.environment is not None:
        environment = context.environments.get(run.environment)
        if environment is None or environment_digest(environment) != run.environment_digest:
            return "The test environment changed or was removed after the evidence was collected."
        if environment.application_version != snapshot.version:
            return "The test environment has no matching build source binding."
        if registry.authorization(requirement.method) == Authorization.ACTIVE and not environment.isolated:
            raise LeasError("Stored active evidence requires an isolated environment.")
    return None


def _check_findings(requirement: Requirement, evidence: Evidence, context: Context) -> None:
    summary = evidence.findings
    if summary is None:
        raise LeasError("Completed scan evidence lacks its finding summary.")
    records = context.findings.get(requirement.id, ())
    counts = {severity: 0 for severity in FindingSeverity}
    for record in records:
        finding = record.finding
        if record.status != "open" or finding.requirement_id != requirement.id or (
            finding.tool != SCANNERS[requirement.method]
        ) or record.last_version != evidence.application_version or record.last_seen != evidence.collected_at:
            raise LeasError("Stored findings are inconsistent with the recorded scan evidence.")
        counts[finding.severity] += 1
    if (
        any(getattr(summary, severity.value) != count for severity, count in counts.items())
        or findings_digest([record.finding.fingerprint for record in records]) != summary.digest
    ):
        raise LeasError("Stored findings are inconsistent with the recorded scan evidence.")


def _scanner_state(
    requirement: Requirement, evidence: Evidence, context: Context
) -> tuple[State, str | None, ReasonCode | None]:
    detail = f" {evidence.detail}" if evidence.detail else ""
    observation = evidence.observation
    if observation == Observation.TOOL_UNAVAILABLE:
        return State.BLOCKED, f"The registered tool could not run.{detail}", ReasonCode.TOOL_UNAVAILABLE
    if observation == Observation.TOOL_FAILED:
        return State.BLOCKED, f"The tool did not complete.{detail}", ReasonCode.TOOL_FAILED
    if observation == Observation.INCOMPLETE:
        run = evidence.tool_run
        retained = run is not None and run.artifact_sha256 is not None
        save = f"type in the project folder: leas artifact {requirement.id} --output FILE"
        if retained and run is not None and run.artifact_media_type == "text/plain":
            # The HTML report shows this summary (see service.kept_summaries).
            note = f" The report shows why, under 'Why this check did not finish'. To save it as a file, {save}"
        elif retained and "leas artifact" not in detail:
            note = f" The data LEAS kept can be saved as a file; {save}"
        else:
            note = ""
        return (
            State.BLOCKED, f"The scan did not cover the required scope.{detail}{note}",
            ReasonCode.MISSING_COVERAGE,
        )
    if observation != Observation.SCAN_COMPLETED:
        raise LeasError("Stored scanner evidence has an observation of a built-in check.")
    _check_findings(requirement, evidence, context)
    threshold = requirement.finding_threshold
    summary = evidence.findings
    if threshold is None or summary is None:
        raise LeasError("The scanner requirement has no finding threshold.")
    failing = summary.at_or_above(threshold)
    if failing:
        return (
            State.FAILED,
            f"{failing} open finding(s) at or above {threshold.value} severity.{detail}",
            ReasonCode.CHECK_FAILED,
        )
    # A completed scan's detail is a note on what it could not reach, such as pages behind a login.
    return State.PASSED, evidence.detail, None


def _result(
    requirement: Requirement, policy: Policy, snapshot: Snapshot, payload: str | None,
    risk_payload: str | None, now: datetime, context: Context,
) -> RequirementResult:
    check_files = CHECKS.get(requirement.method)
    scanner = requirement.method in SCANNERS
    in_scope = applies(requirement, snapshot)
    available = in_scope and runnable(requirement, context, snapshot)
    evidence = None
    reason = None
    code = None
    if not in_scope:
        if payload is not None and requirement.release_blocking:
            state, reason = State.BLOCKED, "A previously verified technology signal disappeared."
            code = ReasonCode.SCOPE_LOST
        elif requirement.method == Method.SEMGREP and (unread := unchecked_code(snapshot.sizes, pages=False)):
            # Code exists and none of it can be read: that is missing coverage, never "not applicable".
            state, code = State.BLOCKED, ReasonCode.MISSING_COVERAGE
            reason = f"LEAS checks only JavaScript and TypeScript. It cannot check: {', '.join(unread)}."
        else:
            state, reason = State.NOT_APPLICABLE, "No matching technology signal."
            code = ReasonCode.NO_SIGNAL
    elif check_files is None and not scanner:
        state, reason = State.BLOCKED, "No evaluator is implemented for this method."
        code = ReasonCode.MISSING_EVALUATOR
    elif payload is None:
        state, reason = State.NOT_TESTED, "No recorded evidence."
        code = ReasonCode.MISSING_EVIDENCE
        if scanner and SCANNERS[requirement.method] not in context.tools:
            reason = "No recorded evidence; the required tool is not registered."
        elif scanner and not available:
            reason = "No recorded evidence; register a suitable environment with a matching --build-root."
    else:
        try:
            evidence = Evidence.model_validate_json(payload)
        except ValidationError:
            raise LeasError("Stored evidence does not match the evidence schema.") from None
        if evidence.requirement_id != requirement.id:
            raise LeasError("Stored evidence is bound to a different requirement.")
        stale = _stale_reason(requirement, policy, snapshot, evidence, context)
        if stale is not None:
            state, reason, code = State.STALE, stale, ReasonCode.STALE_EVIDENCE
            evidence = None
        elif evidence.evaluator != requirement.method:
            raise LeasError("Stored evidence is bound to a different evaluator.")
        elif scanner:
            state, reason, code = _scanner_state(requirement, evidence, context)
        elif evidence.observation not in _BUILT_IN_OBSERVATIONS:
            raise LeasError("Stored built-in evidence has a scanner observation.")
        elif evidence.observation == Observation.INCOMPLETE:
            state, reason = State.BLOCKED, "The verification did not cover the required scope."
            code = ReasonCode.MISSING_COVERAGE
        elif check_files is None or evidence.observation != _observe(snapshot, check_files):
            raise LeasError("Stored evidence is inconsistent with the current verification check.")
        elif evidence.observation == Observation.PRESENT:
            state = State.PASSED
        else:
            state, reason = State.FAILED, "The required nonempty input was not found."
            code = ReasonCode.CHECK_FAILED
    result = RequirementResult(
        requirement=requirement, state=state, evidence=evidence, reason=reason, reason_code=code,
        verification_methods=(AvailableMethod(id=requirement.method, available=available),),
    )
    return result if risk_payload is None else _apply_risk(result, risk_payload, now)


def assess(
    policy: Policy, snapshot: Snapshot, records: Mapping[str, str],
    risks: Mapping[str, str] | None = None, now: datetime | None = None,
    context: Context | None = None,
) -> Assessment:
    risks = risks or {}
    now = now or datetime.now(UTC)
    context = context or Context()
    results = tuple(
        _result(item, policy, snapshot, records.get(item.id), risks.get(item.id), now, context)
        for item in policy.requirements
    )
    completed, pending = [], []
    for result in results:
        if result.requirement.method not in SCANNERS or result.state == State.NOT_APPLICABLE:
            continue
        if result.evidence and result.evidence.observation == Observation.SCAN_COMPLETED:
            completed.append(result.requirement.id)
        else:
            pending.append(result.requirement.id)
    return Assessment(
        application_version=snapshot.version,
        policy_fingerprint=policy.fingerprint,
        technologies=snapshot.technologies,
        requirements=results,
        scanner_coverage=ScannerCoverage(completed=tuple(completed), pending=tuple(pending)),
        excluded=snapshot.excluded,
        not_checked=unchecked_code(snapshot.sizes),
        skipped_files=dict(sorted(snapshot.skipped_files.items())),
    )


def _reviewed(
    policy: Policy, assessment: Assessment, requirement_id: str, *,
    approver: str, justification: str, days: int,
) -> tuple[ReviewDetails, Evidence]:
    (requirement,) = policy.select(requirement_id)
    result = next((r for r in assessment.requirements if r.requirement == requirement), None)
    if result is None or policy.fingerprint != assessment.policy_fingerprint:
        raise LeasError("The reviewed requirement or release policy changed.")
    ceiling = requirement.risk_acceptance_max_days
    if ceiling is None:
        raise LeasError("The release policy prohibits risk acceptance for this requirement.")
    if type(days) is not int or not 1 <= days <= ceiling:
        raise LeasError(f"Risk acceptance for this requirement must be 1 to {ceiling} days.")
    if result.state == State.RISK_ACCEPTED:
        raise LeasError("A current risk acceptance already exists; revoke it first.")
    evidence = result.evidence
    if (
        not _reviewable(result) or evidence is None
        or evidence.application_version != assessment.application_version
        or evidence.policy_fingerprint != policy.fingerprint
        or evidence.requirement_id != requirement.id
        or evidence.evaluator != requirement.method
    ):
        raise LeasError(
            "Only a current failed check with complete evidence, or a code check that only Semgrep's own "
            "limits keep incomplete, is eligible; run verify first."
        )
    try:
        return ReviewDetails(approver=approver, justification=justification), evidence
    except ValidationError:
        raise LeasError(
            "The approver must be 1-100 characters and the justification 20-1000 characters."
        ) from None


def validate_review(
    policy: Policy, assessment: Assessment, requirement_id: str, *,
    approver: str, justification: str, days: int,
) -> ReviewDetails:
    return _reviewed(
        policy, assessment, requirement_id, approver=approver, justification=justification, days=days
    )[0]


def accept_risk(
    policy: Policy, assessment: Assessment, requirement_id: str, *,
    approver: str, justification: str, days: int, now: datetime | None = None,
) -> RiskAcceptance:
    authority.require_operator()
    details, evidence = _reviewed(
        policy, assessment, requirement_id, approver=approver, justification=justification, days=days
    )
    now = now or datetime.now(UTC)
    return RiskAcceptance(
        requirement_id=requirement_id, application_version=assessment.application_version,
        policy_fingerprint=policy.fingerprint,
        accepted_state=State.FAILED if _gap(evidence) is None else State.BLOCKED,
        findings_digest=_reviewed_findings(evidence),
        environment_digest=evidence.tool_run.environment_digest if evidence.tool_run else None,
        justification=details.justification, approver=details.approver,
        os_account=authority.principal(), approved_at=now, expires_at=now + timedelta(days=days),
    )


def _ordered(records: tuple[FindingRecord, ...]) -> list[FindingRecord]:
    return sorted(
        records, key=lambda r: (-SEVERITY_RANK[r.finding.severity], r.finding.fingerprint)
    )


def _actionable(result: RequirementResult) -> bool:
    return any(method.available for method in result.verification_methods)


def reported_finding(assessment: Assessment, record: FindingRecord) -> ReportedFinding:
    identifier = record.finding.requirement_id
    evidence = next((r.evidence for r in assessment.requirements if r.requirement.id == identifier), None)
    # An incomplete scan cannot pass, but what it did find in this snapshot is current.
    partial = (
        evidence is not None and evidence.observation == Observation.INCOMPLETE
        and record.last_seen == evidence.collected_at
    )
    current = (
        record.status == "open" and record.last_version == assessment.application_version
        and (partial or identifier in assessment.scanner_coverage.completed)
    )
    return ReportedFinding(**record.model_dump(), current_evidence=current)


def next_requirement(
    assessment: Assessment, findings: Mapping[str, tuple[FindingRecord, ...]] | None = None
) -> NextResult:
    # Work that can run now comes first; the rest waits for an operator to register a tool or
    # environment, and is still returned when nothing else remains.
    pending = sorted(
        (result for result in assessment.requirements if result.state not in _RESOLVED),
        key=lambda result: (
            not _actionable(result),
            not result.requirement.release_blocking,
            _SEVERITY_ORDER[result.requirement.severity],
            result.requirement.id,
        ),
    )
    unresolved = pending[0] if pending else None
    records = _ordered((findings or {}).get(unresolved.requirement.id, ())) if unresolved else []
    return NextResult(
        application_version=assessment.application_version,
        policy_fingerprint=assessment.policy_fingerprint,
        next=unresolved,
        findings=tuple(reported_finding(assessment, record) for record in records[:NEXT_FINDINGS_LIMIT]),
        findings_truncated=len(records) > NEXT_FINDINGS_LIMIT,
        actionable=unresolved is not None and _actionable(unresolved),
        awaiting_operator=tuple(
            result.requirement.id for result in pending if not _actionable(result)
        ),
    )


def build_report(assessment: Assessment, records: list[FindingRecord]) -> Report:
    ordered = sorted(records, key=lambda r: (
        r.status != "open", r.finding.requirement_id, -SEVERITY_RANK[r.finding.severity],
        r.finding.fingerprint,
    ))
    return Report(
        **assessment.model_dump(), findings=tuple(reported_finding(assessment, record) for record in ordered)
    )


def gate(assessment: Assessment) -> GateDecision:
    blockers = tuple(
        result.requirement.id
        for result in assessment.requirements
        if result.requirement.release_blocking and result.state not in _RESOLVED
    )
    return GateDecision(
        application_version=assessment.application_version,
        policy_fingerprint=assessment.policy_fingerprint,
        allowed=not blockers,
        blockers=blockers,
        accepted_risks=tuple(
            result.requirement.id
            for result in assessment.requirements
            if result.state == State.RISK_ACCEPTED
        ),
        excluded=assessment.excluded,
        not_checked=assessment.not_checked,
    )
