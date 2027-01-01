from enum import StrEnum
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    NonNegativeInt,
    PositiveInt,
    StringConstraints,
)

RequirementId = Annotated[str, StringConstraints(pattern=r"^LEAS-[A-Z][A-Z0-9]*-[0-9]{3}$")]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Text = Annotated[str, StringConstraints(min_length=1)]
# Identifiers copied from untrusted tool output are restricted to an inert character set.
SafeId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/@+~-]{0,199}$")]
ShortText = Annotated[str, StringConstraints(min_length=1, max_length=300)]
ToolVersion = Annotated[str, StringConstraints(pattern=r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$")]
OsAccount = Annotated[str, StringConstraints(pattern=r"^(uid:\d+|sid:S-\d+(-\d+)+)$", max_length=256)]
EnvironmentName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{0,31}$")]
MediaType = Annotated[str, StringConstraints(pattern=r"^[a-z]+/[a-z0-9.+-]{1,100}$")]
# Each condition is enforced by the engine; the policy loader checks they are declared.
RetestCondition = Literal["application_changed", "policy_changed", "tool_changed", "environment_changed"]


def _relative_segments(value: str) -> str:
    if any(part in (".", "..") for part in value.split("/")):
        raise ValueError("relative paths must not contain dot segments")
    return value


RelativePath = Annotated[
    str,
    StringConstraints(pattern=r"^(?:[^/\x00-\x1f\x7f\\]+/)*[^/\x00-\x1f\x7f\\]+$", max_length=1024),
    AfterValidator(_relative_segments),
]
UrlPath = Annotated[str, StringConstraints(pattern=r"^/[^\s?#\x00-\x1f\x7f\\]{0,2047}$")]
# A path shown to the operator: already cleaned of control characters and cut to 200 characters.
DisplayPath = Annotated[str, StringConstraints(pattern=r"^[^\x00-\x1f\x7f]+$", max_length=200)]


class LeasError(Exception):
    """An operational error with a safe, user-facing message."""


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Technology(StrEnum):
    NEXT = "Next.js"
    REACT = "React"
    PAYLOAD = "Payload CMS"
    NODE = "Node.js"
    JAVASCRIPT = "JavaScript"
    MONGO = "MongoDB"
    POSTGRES = "PostgreSQL"
    LINUX = "Linux"
    DOCKER = "Docker"


class Severity(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Method(StrEnum):
    RELEASE_NOTES = "release-notes"
    NODE_LOCKFILE = "node-lockfile"
    CONTAINER_DEFINITION = "container-definition"
    DEPLOYED_IDENTITY = "deployed-identity"
    SEMGREP = "semgrep"
    GITLEAKS = "gitleaks"
    OSV_SCANNER = "osv-scanner"
    TRIVY_CONFIG = "trivy-config"
    SYFT = "syft"
    ZAP_BASELINE = "zap-baseline"
    ZAP_ACTIVE = "zap-active"
    K6 = "k6"
    PLAYWRIGHT = "playwright"
    AXE_CORE = "axe-core"


class ToolId(StrEnum):
    SEMGREP = "semgrep"
    GITLEAKS = "gitleaks"
    OSV_SCANNER = "osv-scanner"
    TRIVY = "trivy"
    SYFT = "syft"
    ZAP = "zap"
    K6 = "k6"
    PLAYWRIGHT = "playwright"


class Authorization(StrEnum):
    # Reads only the private staged copy of the snapshot.
    LOCAL = "local"
    # Sends ordinary requests to a registered environment.
    PASSIVE = "passive"
    # Sends attack payloads or load; needs an isolated environment and per-run confirmation.
    ACTIVE = "active"


class FindingSeverity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_RANK = {
    FindingSeverity.CRITICAL: 4,
    FindingSeverity.HIGH: 3,
    FindingSeverity.MEDIUM: 2,
    FindingSeverity.LOW: 1,
    FindingSeverity.INFO: 0,
}


class State(StrEnum):
    NOT_TESTED = "not_tested"
    PASSED = "passed"
    FAILED = "failed"
    BLOCKED = "blocked"
    NOT_APPLICABLE = "not_applicable"
    STALE = "stale"
    RISK_ACCEPTED = "risk_accepted"


class ReasonCode(StrEnum):
    NO_SIGNAL = "no_matching_signal"
    SCOPE_LOST = "scope_lost"
    MISSING_EVALUATOR = "missing_evaluator"
    MISSING_COVERAGE = "missing_coverage"
    MISSING_EVIDENCE = "missing_evidence"
    STALE_EVIDENCE = "stale_evidence"
    CHECK_FAILED = "check_failed"
    RISK_ACCEPTED = "risk_accepted"
    TOOL_UNAVAILABLE = "tool_unavailable"
    TOOL_FAILED = "tool_failed"


class Observation(StrEnum):
    PRESENT = "nonempty_input_present"
    MISSING = "nonempty_input_missing"
    INCOMPLETE = "incomplete_coverage"
    SCAN_COMPLETED = "scan_completed"
    TOOL_UNAVAILABLE = "tool_unavailable"
    TOOL_FAILED = "tool_failed"


class StandardReference(Contract):
    publisher: Text
    document: Text
    version: Text
    control: Text


class Requirement(Contract):
    id: RequirementId
    category: Text
    description: Text
    standard: StandardReference
    severity: Severity
    # Empty applies to all targets; otherwise any listed signal is sufficient.
    applies_when: tuple[Technology, ...]
    method: Method
    acceptance_criteria: tuple[Text, ...] = Field(min_length=1)
    required_evidence: tuple[Text, ...] = Field(min_length=1)
    release_blocking: bool = Field(strict=True)
    retest_conditions: tuple[RetestCondition, ...] = Field(min_length=1)
    # Policy-owned ceiling for a risk exception; null prohibits risk acceptance.
    risk_acceptance_max_days: Annotated[int, Field(strict=True, ge=1, le=365)] | None
    # Traceability to external standards by identifier only; no external text is copied.
    references: tuple[StandardReference, ...] = ()
    # Scanner methods fail on any finding at or above this severity.
    finding_threshold: FindingSeverity | None = None


class ToolRun(Contract):
    tool: ToolId
    version: ToolVersion
    # Digest over the executable and every registered component and setting.
    registration_digest: Digest
    environment: EnvironmentName | None = None
    environment_digest: Digest | None = None
    # On an incomplete scan, set only when the scanner's own limits are all that is missing.
    result_sha256: Digest | None = None
    # Retained deliverable, such as an SBOM; the bytes are stored separately in the state.
    artifact_sha256: Digest | None = None
    artifact_media_type: MediaType | None = None
    exit_code: int | None = None
    duration_ms: NonNegativeInt


class FindingSummary(Contract):
    critical: NonNegativeInt = 0
    high: NonNegativeInt = 0
    medium: NonNegativeInt = 0
    low: NonNegativeInt = 0
    info: NonNegativeInt = 0
    # SHA-256 over the sorted finding fingerprints; binds risk decisions to an exact finding set.
    digest: Digest
    # Scanned units: files, components, pages or requests, depending on the method.
    coverage: NonNegativeInt

    def at_or_above(self, threshold: FindingSeverity) -> int:
        rank = SEVERITY_RANK[threshold]
        return sum(
            getattr(self, severity.value)
            for severity, value in SEVERITY_RANK.items()
            if value >= rank
        )


class Evidence(Contract):
    requirement_id: RequirementId
    application_version: Digest
    policy_fingerprint: Digest
    evaluator: Method
    collected_at: AwareDatetime
    observation: Observation
    tool: ToolId | None = None
    tool_run: ToolRun | None = None
    findings: FindingSummary | None = None
    # A fixed, LEAS-authored explanation; never tool output.
    detail: ShortText | None = None
    skipped_files: dict[str, str] = Field(default_factory=dict)


class FindingLocation(Contract):
    path: RelativePath | None = None
    url_path: UrlPath | None = None
    line: PositiveInt | None = None
    column: PositiveInt | None = None


class RedactedSpan(Contract):
    end_line: PositiveInt
    end_column: PositiveInt
    text: Literal["[REDACTED]"] = "[REDACTED]"


InputOrigin = Literal["public", "authenticated", "admin", "operator", "dev"]


class FindingFlow(Contract):
    # LEAS-authored labels from a fixed vocabulary; never matched source text.
    source: SafeId
    sink: SafeId
    origin: InputOrigin


class PackageRef(Contract):
    ecosystem: SafeId
    name: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9@][A-Za-z0-9@._/+:~-]{0,213}$")]
    version: Annotated[str, StringConstraints(pattern=r"^[0-9A-Za-z][0-9A-Za-z.+_:~-]{0,127}$")] | None = None


class Finding(Contract):
    # Keyed per state: stable across scans without exposing the matched content.
    fingerprint: Digest
    requirement_id: RequirementId
    tool: ToolId
    rule_id: SafeId
    severity: FindingSeverity
    title: ShortText
    location: FindingLocation | None = None
    redacted_span: RedactedSpan | None = None
    flow: FindingFlow | None = None
    package: PackageRef | None = None
    advisories: tuple[SafeId, ...] = ()
    cwe: tuple[PositiveInt, ...] = ()
    remediation: ShortText | None = None


class FindingRecord(Contract):
    finding: Finding
    status: Literal["open", "resolved"]
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    first_version: Digest
    last_version: Digest
    resolved_at: AwareDatetime | None = None
    resolved_version: Digest | None = None


class ReportedFinding(FindingRecord):
    # Derived when reading, never persisted with the finding lifecycle.
    current_evidence: bool


class ToolComponent(Contract):
    name: SafeId
    path: Annotated[str, StringConstraints(min_length=1, max_length=4096)]
    sha256: Digest


class ToolRegistration(Contract):
    tool: ToolId
    executable: Annotated[str, StringConstraints(min_length=1, max_length=4096)]
    executable_sha256: Digest
    version: ToolVersion
    data_dir: Annotated[str, StringConstraints(min_length=1, max_length=4096)] | None = None
    components: tuple[ToolComponent, ...] = ()
    settings: tuple[tuple[SafeId, ShortText], ...] = ()
    registered_by: OsAccount
    registered_at: AwareDatetime

    def setting(self, name: str) -> str | None:
        return dict(self.settings).get(name)


class Environment(Contract):
    name: EnvironmentName
    base_url: Annotated[str, StringConstraints(pattern=r"^https?://[^\s/?#@\\]+$", max_length=300)]
    paths: tuple[UrlPath, ...] = Field(min_length=1, max_length=50)
    isolated: bool = Field(strict=True)
    addresses: tuple[Annotated[str, StringConstraints(max_length=64)], ...] = Field(min_length=1)
    registered_by: OsAccount
    registered_at: AwareDatetime
    # Older registrations identify an origin, not a tested build.
    application_version: Digest | None = None


class ReviewDetails(Contract):
    approver: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
    justification: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=20, max_length=1000)
    ]


class RiskAcceptance(ReviewDetails):
    requirement_id: RequirementId
    application_version: Digest
    policy_fingerprint: Digest
    # Blocked only for a scan that is incomplete because of the scanner's own limits.
    accepted_state: Literal[State.FAILED, State.BLOCKED]
    # Scanner decisions cover only the exact reviewed finding set, or the exact gap and what was found
    # around it (see execute.gap_digest); null for built-in checks.
    findings_digest: Digest | None = None
    environment_digest: Digest | None = None
    os_account: OsAccount
    approved_at: AwareDatetime
    expires_at: AwareDatetime


class AvailableMethod(Contract):
    id: Method
    available: bool


class RequirementResult(Contract):
    requirement: Requirement
    state: State
    evidence: Evidence | None = None
    risk_acceptance: RiskAcceptance | None = None
    reason: str | None = None
    reason_code: ReasonCode | None = None
    verification_methods: tuple[AvailableMethod, ...]


SCHEMA_VERSION = 2
SCOPE = "source_and_test_environment"


class ScannerCoverage(Contract):
    completed: tuple[RequirementId, ...]
    pending: tuple[RequirementId, ...]


class Assessment(Contract):
    schema_version: Literal[2] = 2
    scope: Literal["source_and_test_environment"] = "source_and_test_environment"
    application_version: Digest
    policy_fingerprint: Digest
    technologies: tuple[Technology, ...]
    requirements: tuple[RequirementResult, ...]
    scanner_coverage: ScannerCoverage
    # Operator-chosen exclusions the snapshot does not cover; shown so reviewers see the scope.
    excluded: tuple[RelativePath, ...] = ()
    # Code and packages in the snapshot that no LEAS check can read, such as "Python code (3 files)".
    not_checked: tuple[ShortText, ...] = ()
    skipped_files: dict[str, str] = Field(default_factory=dict)


class Report(Assessment):
    findings: tuple[ReportedFinding, ...]


class GateDecision(Contract):
    schema_version: Literal[2] = 2
    scope: Literal["source_and_test_environment"] = "source_and_test_environment"
    application_version: Digest
    policy_fingerprint: Digest
    allowed: bool
    blockers: tuple[RequirementId, ...]
    accepted_risks: tuple[RequirementId, ...]
    excluded: tuple[RelativePath, ...] = ()
    not_checked: tuple[ShortText, ...] = ()


class NextResult(Contract):
    schema_version: Literal[2] = 2
    application_version: Digest
    policy_fingerprint: Digest
    next: RequirementResult | None
    # Open findings for the returned requirement, most severe first.
    findings: tuple[ReportedFinding, ...] = ()
    findings_truncated: bool = False
    # Whether a verification method for "next" can run now; unresolved requirements that need an
    # operator first (tool registration or a test environment) are listed by priority.
    actionable: bool = False
    awaiting_operator: tuple[RequirementId, ...] = ()


class SuggestedExclusion(Contract):
    path: DisplayPath
    reason: ShortText
    files: NonNegativeInt


class DiscoveryResult(Contract):
    schema_version: Literal[2] = 2
    technologies: tuple[Technology, ...]
    files_scanned: NonNegativeInt
    excluded: tuple[RelativePath, ...] = ()
    # Up to five sorted relative paths that triggered each technology; never file contents.
    signals: dict[Technology, tuple[DisplayPath, ...]] = Field(default_factory=dict)
    # Advisory only: the scope is fixed at init, and a different scope needs a new state directory.
    suggested_exclusions: tuple[SuggestedExclusion, ...] = ()
