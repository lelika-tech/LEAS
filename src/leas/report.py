import base64
import hashlib
from collections import Counter
from collections.abc import Mapping
from datetime import UTC, datetime
from importlib.resources import files

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape
from markupsafe import Markup

from . import engine
from .guide import NOT_IN_GIT, GitMarks, build_plan
from .models import (
    SEVERITY_RANK, Authorization, Method, Observation, ReasonCode, Report, ReportedFinding, RequirementResult, State,
)
from .scanners import registry

STATE_LABELS = {
    State.FAILED: "Failed",
    State.BLOCKED: "Blocked",
    State.STALE: "Stale",
    State.NOT_TESTED: "Not tested",
    State.RISK_ACCEPTED: "Risk accepted",
    State.PASSED: "Passed",
    State.NOT_APPLICABLE: "Not applicable",
}
RESOLVED = frozenset({State.PASSED, State.NOT_APPLICABLE, State.RISK_ACCEPTED})
CHECK_NAMES = {
    Method.RELEASE_NOTES: "Release notes",
    Method.NODE_LOCKFILE: "Dependency lockfile",
    Method.CONTAINER_DEFINITION: "Container definition",
    Method.DEPLOYED_IDENTITY: "Deployed build identity",
    Method.GITLEAKS: "Possible exposed secrets",
    Method.SEMGREP: "Source code patterns",
    Method.OSV_SCANNER: "Dependency advisories",
    Method.SYFT: "Software inventory",
    Method.TRIVY_CONFIG: "Container configuration",
    Method.ZAP_BASELINE: "Web configuration",
    Method.ZAP_ACTIVE: "Active web testing",
    Method.PLAYWRIGHT: "Browser journeys",
    Method.AXE_CORE: "Accessibility",
    Method.K6: "Load and performance",
}


def _bucket(record: ReportedFinding) -> str:
    if record.status == "resolved":
        return "resolved"
    return "current" if record.current_evidence else "historical"


def no_code_scan_results(report: Report) -> bool:
    """A partial result is different from an unavailable or failed scanner."""
    local = [
        result for result in report.requirements
        if result.state != State.NOT_APPLICABLE
        and registry.METHOD_AUTHORIZATION.get(result.requirement.method) == Authorization.LOCAL
    ]
    return bool(local) and not any(
        result.evidence is not None
        and result.evidence.observation in (Observation.SCAN_COMPLETED, Observation.INCOMPLETE)
        for result in local
    )


def _plain_status(result: RequirementResult) -> tuple[str, str]:
    """A plain label and its badge color for the short list of checks."""
    if result.state == State.PASSED:
        return "Passed", "passed"
    if result.state == State.FAILED:
        return "Problems found", "failed"
    if result.state == State.RISK_ACCEPTED:
        partial = result.evidence is not None and result.evidence.observation == Observation.INCOMPLETE
        return ("Not finished, accepted" if partial else "Risk accepted"), "risk_accepted"
    if result.reason_code == ReasonCode.MISSING_EVALUATOR:
        return "Not built yet", "not_tested"
    if result.reason_code == ReasonCode.MISSING_COVERAGE:
        return ("Partly done" if result.evidence is not None else "Cannot be checked"), "blocked"
    if registry.METHOD_AUTHORIZATION.get(result.requirement.method) in (
        Authorization.PASSIVE, Authorization.ACTIVE,
    ) and result.evidence is None:
        return "Needs the running website", "not_tested"
    return "Did not finish", "blocked"


def _stylesheet() -> tuple[str, str]:
    css = files("leas").joinpath("templates", "report.css").read_text(encoding="utf-8")
    # One line: saving the report through tools that rewrite newlines keeps the hash valid.
    css = " ".join(css.split())
    digest = base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode("ascii")
    # Only this exact packaged stylesheet may apply; nothing in the report can run or load.
    policy = (
        f"default-src 'none'; style-src 'sha256-{digest}'; img-src 'none'; "
        "form-action 'none'; base-uri 'none'"
    )
    return css, policy


def content_security_policy() -> str:
    return _stylesheet()[1]


def render_html(
    report: Report, *, live: str | None = None, leas_version: str = "unknown", git: GitMarks | None = None,
    summaries: Mapping[str, str] | None = None, fresh: str = "",
) -> str:
    """Render the self-contained report; ``live`` is the dashboard's refresh link, ``git`` marks untracked files
    ``summaries`` says why incomplete checks did not finish (see service.kept_summaries) and ``fresh`` what is new."""
    environment = Environment(
        loader=PackageLoader("leas"),
        autoescape=select_autoescape(("html",)),
        undefined=StrictUndefined,
    )
    css, policy = _stylesheet()
    states = [result.state for result in report.requirements]
    decision = engine.gate(report)
    blockers = [r for r in report.requirements if r.requirement.id in decision.blockers]
    names = {r.requirement.id: CHECK_NAMES[r.requirement.method] for r in report.requirements}
    groups: dict[str, Counter[str]] = {key: Counter() for key in ("current", "historical", "resolved")}
    for record in report.findings:
        groups[_bucket(record)][record.finding.requirement_id] += 1
    current = Counter(r.finding.severity for r in report.findings if _bucket(r) == "current")
    inventory = next(
        (r.evidence for r in report.requirements if r.requirement.method == Method.SYFT
         and r.requirement.id in report.scanner_coverage.completed),
        None,
    )
    next_step = engine.next_requirement(report)
    return environment.get_template("report.html").render(
        report=report,
        no_code_results=no_code_scan_results(report),
        plan=build_plan(report),
        plain_checks=[
            (r, *_plain_status(r)) for r in report.requirements if r.state != State.NOT_APPLICABLE
        ],
        decision=decision,
        blockers=blockers,
        blocker_counts=Counter(r.state for r in blockers),
        names=names,
        groups=groups,
        bucket=_bucket,
        records=sorted(report.findings, key=_bucket),
        inventory=inventory,
        authorizations=registry.METHOD_AUTHORIZATION,
        next_step=next_step,
        state_labels=STATE_LABELS,
        resolved_states=RESOLVED,
        state_counts=[(state.value, label, states.count(state)) for state, label in STATE_LABELS.items()
                      if states.count(state)],
        current_findings=[
            (severity.value, current[severity])
            for severity in sorted(current, key=SEVERITY_RANK.__getitem__, reverse=True)
        ],
        current_count=current.total(),
        historical_count=groups["historical"].total(),
        resolved_count=groups["resolved"].total(),
        unresolved=sum(state not in RESOLVED for state in states),
        css=Markup(css),
        csp=policy,
        live=live,
        git=git,
        summaries=summaries or {},
        fresh=fresh,
        not_in_git=NOT_IN_GIT,
        leas_version=leas_version,
        generated_at=datetime.now(UTC).replace(microsecond=0).isoformat(),
    )
