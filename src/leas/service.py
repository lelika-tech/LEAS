"""Read-only operations shared by the CLI and the MCP interface."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Literal

from . import engine
from .discovery import Snapshot, collect, target_root
from .models import Assessment, FindingRecord, LeasError, Method, Observation, ReasonCode, SCHEMA_VERSION
from .scanners import registry
from .scanners.base import RegistrationError
from .store import Store, open_store, state_directory

RUNS = "runs"
FindingStatus = Literal["open", "resolved", "all"]


def leas_version() -> str:
    try:
        return version("leas")
    except PackageNotFoundError:
        return "unknown"


@dataclass(frozen=True)
class Target:
    root: Path
    state: Path
    timeout: float

    @classmethod
    def resolve(cls, root: Path, state: Path, timeout: float) -> Target:
        resolved = target_root(root)
        return cls(resolved, state_directory(state, resolved), timeout)


@dataclass(frozen=True)
class View:
    policy: engine.Policy
    snapshot: Snapshot
    assessment: Assessment
    context: engine.Context
    records: tuple[FindingRecord, ...]
    # Why a scan did not finish, by check ID; only for checks that are incomplete now (see kept_summaries).
    summaries: Mapping[str, str] = field(default_factory=dict)


# The plain-text summary a scanner keeps when it could not cover everything, such as Semgrep's.
SUMMARY_MEDIA_TYPE = "text/plain"
DAMAGED_SUMMARY = "LEAS left out the kept summary, because it no longer matches its digest."


def kept_summaries(store: Store, assessment: Assessment) -> dict[str, str]:
    """The kept summaries of the checks that are incomplete now, each bound to its current evidence."""
    kept = {}
    for result in assessment.requirements:
        evidence = result.evidence
        run = None if evidence is None else evidence.tool_run
        if (
            evidence is None or run is None or evidence.observation != Observation.INCOMPLETE
            or result.reason_code not in (ReasonCode.MISSING_COVERAGE, ReasonCode.RISK_ACCEPTED)
            or run.artifact_sha256 is None or run.artifact_media_type != SUMMARY_MEDIA_TYPE
        ):
            continue
        try:
            stored = store.artifact(result.requirement.id)
        except LeasError:
            # An advisory text must not hide the rest of the report; the check stays blocked either way.
            kept[result.requirement.id] = DAMAGED_SUMMARY
            continue
        if stored is not None and stored[0] == run.artifact_sha256 and stored[1] == SUMMARY_MEDIA_TYPE:
            kept[result.requirement.id] = stored[2].decode("utf-8", errors="replace")
    return kept


def context(store: Store) -> engine.Context:
    return engine.Context(
        tools=store.tools(), environments=store.environments(), findings=store.open_findings()
    )


def assess(store: Store, policy: engine.Policy, snapshot: Snapshot) -> tuple[Assessment, engine.Context]:
    """Assess within the caller's transaction so all inputs come from one state revision."""
    current = context(store)
    return engine.assess(policy, snapshot, store.read(), store.read_risks(), context=current), current


def read_view(target: Target, *, all_findings: bool = False) -> View:
    policy = engine.load_policy()
    with open_store(target.state, target.root) as store:
        snapshot = collect(
            target.root, store.key, target.timeout, store.excludes, include_generated=store.include_generated,
        )
        with store.transaction():
            assessment, current = assess(store, policy, snapshot)
            records = tuple(store.findings()) if all_findings else ()
            summaries = kept_summaries(store, assessment)
    return View(policy, snapshot, assessment, current, records, summaries)


def findings(target: Target, requirement_id: str | None, status: FindingStatus) -> dict[str, object]:
    view = read_view(target, all_findings=True)
    view.policy.select(requirement_id)
    selected = [
        engine.reported_finding(view.assessment, record).model_dump(mode="json") for record in view.records
        if (status == "all" or record.status == status)
        and (requirement_id is None or record.finding.requirement_id == requirement_id)
    ]
    return {
        "schema_version": SCHEMA_VERSION, "status": status,
        "application_version": view.assessment.application_version, "findings": selected,
    }


def doctor(target: Target | None) -> dict[str, object]:
    """Report what this installation implements and, with state, which tools are usable."""
    registrations = {}
    environments = {}
    if target is not None:
        with open_store(target.state, target.root) as store:
            with store.transaction():
                registrations = store.tools()
                environments = store.environments()
    integrations = []
    for name, tool, methods in registry.INTEGRATIONS:
        try:
            registry.adapter(tool)
            status = "implemented"
        except RegistrationError:
            status = "unavailable"
        entry: dict[str, object] = {
            "name": name,
            "tool": tool.value,
            "status": status,
            "methods": [
                {"id": method.value, "authorization": registry.authorization(method).value}
                for method in methods
            ],
        }
        if target is not None:
            registration = registrations.get(tool)
            entry["registered"] = registration is not None
            if registration is not None:
                entry["version"] = registration.version
                try:
                    registry.verify(registration)
                    entry["verified"] = True
                except RegistrationError as error:
                    entry["verified"] = False
                    entry["problem"] = str(error)
        integrations.append(entry)
    result: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "leas_version": leas_version(),
        "built_in_methods": [method.value for method in engine.CHECKS],
        "scanner_integrations": integrations,
        "planned_methods": [
            method.value for method in Method
            if method not in engine.CHECKS and method not in engine.SCANNERS
        ],
    }
    if target is not None:
        result["environments"] = [
            {"name": item.name, "base_url": item.base_url, "isolated": item.isolated}
            for item in environments.values()
        ]
    return result


def require_state(state: Path | None) -> Path:
    if state is None:
        raise LeasError("Specify --state before the command.")
    return state
