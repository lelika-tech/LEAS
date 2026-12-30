"""Scanner requirements through the engine, the format-5 store and the CLI.

Evidence is produced by the real normalization and store code; only the external tool
run is replaced by explicit raw findings, so no scanner result is fabricated as a pass
without being asserted against the exact decision rules.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from leas import engine, service
from leas.discovery import collect
from leas.models import (
    Environment,
    Evidence,
    FindingSeverity,
    LeasError,
    Method,
    Observation,
    ReasonCode,
    State,
    ToolId,
    ToolRegistration,
    ToolRun,
)
from leas.scanners import execute, registry
from leas.scanners.base import RawFinding, ScanContext, ScanResult
from leas.store import initialize, open_store
from scanner_support import PRINCIPAL, live_tool

SEC = "LEAS-SEC-001"
DAST = "LEAS-DAST-001"
PERF = "LEAS-PERF-001"


def cli(*args: str, code: int = 0, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [sys.executable, "-m", "leas.cli", *args], capture_output=True, text=True, encoding="utf-8",
        timeout=60, env=env,
    )
    assert result.returncode == code, (result.stdout, result.stderr)
    return result


@pytest.fixture(autouse=True)
def operator_process(monkeypatch):
    monkeypatch.delenv("LEAS_AGENT", raising=False)


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    (root / "CHANGELOG.md").write_bytes(b"notes")
    (root / "config.txt").write_bytes(b"setting = 1\n")
    state = tmp_path / "state"
    initialize(state, root.resolve())
    return root.resolve(), state


def _registration(tmp_path: Path, tool: ToolId = ToolId.GITLEAKS, version: str = "8.30.1") -> ToolRegistration:
    executable = tmp_path / f"{tool.value}.exe"
    if not executable.exists():
        executable.write_bytes(b"pinned")
    return ToolRegistration(
        tool=tool, executable=str(executable), executable_sha256=registry.digest_path(executable),
        version=version, registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
    )


def _environment(name: str = "local", url: str = "http://127.0.0.1:3000") -> Environment:
    return Environment(
        name=name, base_url=url, paths=("/",), isolated=True, addresses=("127.0.0.1",),
        registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
    )


_last_scan = datetime.min.replace(tzinfo=UTC)


def _scan_time() -> datetime:
    """A later time for every recorded scan, as for real scans; on Windows two calls in a row can get the same."""
    global _last_scan
    _last_scan = max(datetime.now(UTC), _last_scan + timedelta(microseconds=1))
    return _last_scan


def _record(store, policy, snapshot, requirement_id, registration, *, raw=(), observation=None,
            environment=None, artifact=None, media_type="application/json", gap=()):
    """Record evidence exactly as execute.scan would after the tool finished."""
    (requirement,) = policy.select(requirement_id)
    tool_run = dict(
        tool=registration.tool, version=registration.version,
        registration_digest=registry.registration_digest(registration),
        environment=None if environment is None else environment.name,
        environment_digest=None if environment is None else execute.environment_digest(environment),
        duration_ms=1,
    )
    findings = summary = None
    if observation is None or raw:
        context = ScanContext(
            method=requirement.method, requirement_id=requirement.id, source=Path("/nonexistent"),
            files=frozenset(snapshot.digests), technologies=snapshot.technologies,
            work=Path("/nonexistent"), environment=environment, timeout=1,
        )
        findings = execute.normalize(store.key, requirement, registration, context,
                                     ScanResult(True, tuple(raw), len(snapshot.digests)))
    if observation is None:
        summary = execute.summarize(findings, len(snapshot.digests))
        observation = Observation.SCAN_COMPLETED
    if artifact is not None:
        tool_run.update(artifact_sha256=__import__("hashlib").sha256(artifact).hexdigest(),
                        artifact_media_type=media_type)
    if gap:
        tool_run["result_sha256"] = execute.gap_digest(tuple(gap), [f.fingerprint for f in findings or ()])
    evidence = Evidence(
        requirement_id=requirement.id, application_version=snapshot.version,
        policy_fingerprint=policy.fingerprint, evaluator=requirement.method,
        collected_at=_scan_time(), observation=observation, tool=registration.tool,
        tool_run=ToolRun(**tool_run), findings=summary,
        detail=None if observation == Observation.SCAN_COMPLETED else "The tool did not complete.",
    )
    with store.transaction(write=True):
        store.record_scan(evidence, findings, artifact)
    return evidence, findings


def _result(store, policy, snapshot, requirement_id):
    with store.transaction():
        assessment, _ = service.assess(store, policy, snapshot)
    return next(r for r in assessment.requirements if r.requirement.id == requirement_id), assessment


def _secret(line: int, rule: str = "leas-postgres-uri-credentials", severity=FindingSeverity.HIGH):
    return RawFinding(rule, severity, "PostgreSQL connection string with embedded credentials",
                      path="config.txt", line=line, cwe=(798,))


def _web_policy() -> engine.Policy:
    """The packaged policy with dynamic requirements in scope for every target."""
    raw = (Path(engine.__file__).parent / "policy" / "baseline.yaml").read_bytes()
    items = yaml.safe_load(raw)
    for item in items:
        if item["id"] in (DAST, PERF):
            item["applies_when"] = []
    return engine.parse_policy(yaml.safe_dump(items, sort_keys=False).encode())


# Gate semantics through the real CLI and packaged policy


def test_unregistered_scanner_is_not_tested_and_blocks_the_gate(project):
    root, state = project
    base = ("--root", str(root), "--state", str(state))
    audit = json.loads(cli(*base, "audit").stdout)
    result = next(r for r in audit["requirements"] if r["requirement"]["id"] == SEC)
    assert result["state"] == "not_tested" and result["reason_code"] == "missing_evidence"
    assert "not registered" in result["reason"]
    assert result["verification_methods"] == [{"id": "gitleaks", "available": False}]
    decision = json.loads(cli(*base, "gate", code=1).stdout)
    assert decision["blockers"] == [SEC] and not decision["allowed"]
    pending = json.loads(cli(*base, "next").stdout)
    assert pending["next"]["requirement"]["id"] == SEC and pending["findings"] == []
    assert pending["actionable"] is False and pending["awaiting_operator"] == [SEC, "LEAS-OPS-001"]
    refused = cli(*base, "verify", SEC, code=3)
    assert "Register gitleaks" in json.loads(refused.stderr)["error"] and not refused.stdout


def test_audit_gate_distinguishes_no_scanners_from_a_clean_scan(project):
    root, state = project
    base = ("--root", str(root), "--state", str(state))
    checked = json.loads(cli(*base, "audit", "--gate", code=1).stdout)
    assert checked["gate"] == json.loads(cli(*base, "gate", code=1).stdout)
    assert checked["attempted_scanners"] == []
    assert checked["assessment"]["scanner_coverage"] == {"completed": [], "pending": [SEC]}
    human = cli(*base, "audit", "--gate", "--human", code=1).stdout
    assert "DENIED" in human and "0 of 1" in human and "not registered" in human


def test_next_prefers_runnable_work_over_work_awaiting_an_operator(project):
    root, state = project
    (root / "CHANGELOG.md").unlink()
    pending = json.loads(cli("--root", str(root), "--state", str(state), "next").stdout)
    # SEC-001 ranks higher by severity, but nothing can verify it until gitleaks is registered.
    assert pending["next"]["requirement"]["id"] == "LEAS-REL-001" and pending["actionable"] is True
    assert pending["awaiting_operator"] == [SEC, "LEAS-OPS-001"]


# Engine and store


def test_scan_threshold_and_finding_lifecycle(project, tmp_path):
    root, state = project
    policy = engine.load_policy()
    registration = _registration(tmp_path)
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
        _record(store, policy, snapshot, SEC, registration)
        clean, _ = _result(store, policy, snapshot, SEC)
        assert clean.state == State.PASSED and clean.evidence.findings.coverage == 2

        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1), _secret(2)])
        failed, assessment = _result(store, policy, snapshot, SEC)
        assert failed.state == State.FAILED and failed.reason_code == ReasonCode.CHECK_FAILED
        assert failed.evidence.findings.high == 2
        assert not engine.gate(assessment).allowed

        _record(store, policy, snapshot, SEC, registration, raw=[_secret(2)])
        statuses = sorted(r.status for r in store.findings())
        assert statuses == ["open", "resolved"]
        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1), _secret(2)])
        assert [r.status for r in store.findings()] == ["open", "open"]
        kinds = [e["kind"] for e in store.journal()]
        assert kinds.count("finding_opened") == 3 and kinds.count("finding_resolved") == 1
        assert {e["subject"] for e in store.journal() if e["kind"].startswith("finding")} == {SEC}


def test_findings_below_the_threshold_pass(project, tmp_path):
    root, state = project
    policy = _web_policy()
    registration = _registration(tmp_path, ToolId.ZAP, "2.16.1")
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        environment = _environment().model_copy(update={"application_version": snapshot.version})
        with store.transaction(write=True):
            store.save_tool(registration)
            store.save_environment(environment)
        low = RawFinding("10021", FindingSeverity.LOW, "Missing header", url_path="/")
        _record(store, policy, snapshot, DAST, registration, raw=[low], environment=environment)
        result, _ = _result(store, policy, snapshot, DAST)
        assert result.state == State.PASSED and result.evidence.findings.low == 1
        medium = RawFinding("10038", FindingSeverity.MEDIUM, "CSP not set", url_path="/")
        _record(store, policy, snapshot, DAST, registration, raw=[low, medium], environment=environment)
        assert _result(store, policy, snapshot, DAST)[0].state == State.FAILED


def test_reregistering_same_url_invalidates_dynamic_evidence_and_waiver(project, tmp_path):
    root, state = project
    policy = _web_policy()
    registration = _registration(tmp_path, ToolId.ZAP, "2.16.1")
    issue = RawFinding("10038", FindingSeverity.MEDIUM, "CSP not set", url_path="/")
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        environment = _environment().model_copy(update={"application_version": snapshot.version})
        with store.transaction(write=True):
            store.save_tool(registration)
            store.save_environment(environment)
        _record(store, policy, snapshot, DAST, registration, raw=[issue], environment=environment)
        _, assessment = _result(store, policy, snapshot, DAST)
        approval = engine.accept_risk(
            policy, assessment, DAST, approver="Owner", justification="Reviewed for this build only.", days=1
        )
        replacement = environment.model_copy(update={"registered_at": environment.registered_at + timedelta(seconds=1)})
        with store.transaction(write=True):
            store.save_approval(approval, reviewed_revision=store.revision(DAST))
        assert _result(store, policy, snapshot, DAST)[0].state == State.RISK_ACCEPTED
        with store.transaction(write=True):
            store.save_environment(replacement)
        assert _result(store, policy, snapshot, DAST)[0].state == State.STALE
        _record(store, policy, snapshot, DAST, registration, raw=[issue], environment=replacement)
        result, assessment = _result(store, policy, snapshot, DAST)
        assert result.state == State.FAILED and DAST in engine.gate(assessment).blockers


@pytest.mark.parametrize("observation,code", [
    (Observation.TOOL_FAILED, ReasonCode.TOOL_FAILED),
    (Observation.TOOL_UNAVAILABLE, ReasonCode.TOOL_UNAVAILABLE),
    (Observation.INCOMPLETE, ReasonCode.MISSING_COVERAGE),
])
def test_unfinished_scans_block_and_cannot_be_waived(project, tmp_path, observation, code):
    root, state = project
    policy = engine.load_policy()
    registration = _registration(tmp_path)
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1)])
        _record(store, policy, snapshot, SEC, registration, observation=observation)
        result, assessment = _result(store, policy, snapshot, SEC)
        assert result.state == State.BLOCKED and result.reason_code == code
        assert SEC in engine.gate(assessment).blockers
        # Findings from the last completed scan stay open; an unfinished scan resolves nothing.
        assert [r.status for r in store.findings()] == ["open"]
        report = engine.build_report(assessment, store.findings())
        assert not report.findings[0].current_evidence
        assert report.scanner_coverage.pending == (SEC,)
        assert not engine.next_requirement(assessment, store.open_findings()).findings[0].current_evidence
        with pytest.raises(LeasError, match="complete evidence"):
            engine.accept_risk(policy, assessment, SEC, approver="Owner",
                               justification="Compensating controls are documented.", days=1)


def test_an_incomplete_scan_reports_what_it_found_without_passing_or_resolving(project, tmp_path):
    root, state = project
    policy = engine.load_policy()
    registration = _registration(tmp_path)
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1)])
        _record(store, policy, snapshot, SEC, registration, raw=[_secret(2)], observation=Observation.INCOMPLETE)
        result, assessment = _result(store, policy, snapshot, SEC)
        assert result.state == State.BLOCKED and SEC in engine.gate(assessment).blockers
        assert assessment.scanner_coverage.pending == (SEC,)
        records = {r.finding.location.line: r for r in engine.build_report(assessment, store.findings()).findings}
        assert {line: (r.status, r.current_evidence) for line, r in records.items()} == {
            1: ("open", False), 2: ("open", True),
        }
        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1)])
        assert _result(store, policy, snapshot, SEC)[0].state == State.FAILED
        assert {r.finding.location.line: r.status for r in store.findings()} == {1: "open", 2: "resolved"}


def test_an_accepted_gap_covers_only_the_reviewed_files_and_never_counts_as_finished(project, tmp_path):
    root, state = project
    policy = engine.load_policy()
    registration = _registration(tmp_path)
    review = dict(approver="Owner", justification="The large files were reviewed by hand.", days=7)
    gap = dict(observation=Observation.INCOMPLETE, gap=("src/a.js: timeout",))
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1)], **gap)
        blocked, assessment = _result(store, policy, snapshot, SEC)
        assert engine.acceptable_gap(blocked) and SEC in engine.gate(assessment).blockers
        decision = engine.accept_risk(policy, assessment, SEC, **review)
        assert decision.accepted_state == State.BLOCKED
        with store.transaction(write=True):
            store.save_approval(decision, reviewed_revision=store.revision(SEC))

        # The same gap and the same findings: still accepted, visible as a risk, never as finished.
        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1)], **gap)
        accepted, assessment = _result(store, policy, snapshot, SEC)
        assert accepted.state == State.RISK_ACCEPTED and "an incomplete result" in accepted.reason
        gate = engine.gate(assessment)
        assert SEC not in gate.blockers and gate.accepted_risks == (SEC,)
        assert assessment.scanner_coverage.pending == (SEC,)

        for raw, files in (
            ([_secret(1)], ("src/a.js: timeout", "src/b.js: timeout")),
            ([_secret(1)], ("src/a.js: partial parse",)),
            ([_secret(1), _secret(5)], ("src/a.js: timeout",)),
            ([], ("src/a.js: timeout",)),
            ([_secret(1)], ()),
        ):
            _record(store, policy, snapshot, SEC, registration, raw=raw,
                    observation=Observation.INCOMPLETE, gap=files)
            changed, assessment = _result(store, policy, snapshot, SEC)
            assert changed.state == State.BLOCKED and SEC in engine.gate(assessment).blockers

        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1)], **gap)
        (root / "config.txt").write_bytes(b"setting = 2\n")
        assert _result(store, policy, collect(root, store.key, 30), SEC)[0].state == State.STALE


def test_a_gap_is_accepted_at_a_terminal_and_kept_by_resume(project, operator, tmp_path, monkeypatch):
    from leas import cli as module

    root, state = project
    policy = engine.load_policy()
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(_registration(tmp_path))
        _record(store, policy, snapshot, SEC, _registration(tmp_path),
                observation=Observation.INCOMPLETE, gap=("src/a.js: timeout",))
    accept = ("risk", "accept", SEC, "--approver", "Owner", "--justification",
              "The large files were reviewed by hand.", "--days", "7")
    refused = operator(*accept, confirm="yes")
    assert refused.exit_code != 0 and "not confirmed" in str(refused.exception)
    done = operator(*accept, confirm=SEC)
    assert done.exit_code == 0, done.output
    assert "This check is incomplete." in done.output and "never be shown as passed" in done.output

    started = []
    monkeypatch.setattr(module.execute, "scan", lambda **kwargs: started.append(kwargs["requirement"].id))
    target = service.Target.resolve(root, state, 30)
    assessment, attempted = module._run_audit(target, policy, None, 60, resume=True)
    assert started == attempted == [] and engine.gate(assessment).accepted_risks == (SEC,)


def test_new_findings_are_counted_only_against_the_last_finished_scan(project, tmp_path):
    from leas import quickstart

    root, state = project
    policy = engine.load_policy()
    registration = _registration(tmp_path)

    def fresh():
        with store.transaction():
            earlier = store.last_finished_scan()
        assessment = _result(store, policy, snapshot, SEC)[1]
        return quickstart.new_findings(engine.build_report(assessment, store.findings()), earlier)

    def finish():
        with store.transaction(write=True):
            store.record_event("scan_finished", "run", "{}")

    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
        assert fresh() is None and quickstart.new_note(None) == ""
        # A check without an earlier result has nothing to compare with.
        _record(store, policy, snapshot, SEC, registration, observation=Observation.TOOL_FAILED)
        finish()
        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1)])
        assert fresh().total == 0
        finish()
        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1), _secret(2), _secret(3)])
        assert fresh().counts == (("Possible exposed secrets", 2),)
        assert "2 findings (2 in Possible exposed secrets)" in quickstart.new_note(fresh())
        assert "package warnings" not in quickstart.new_note(fresh())
        # An interrupted scan does not move the comparison point; a finished one does.
        with store.transaction(write=True):
            store.record_event("scan_started", "run", "{}")
        assert fresh().total == 2
        finish()
        assert fresh().total == 0


def test_risk_acceptance_covers_only_the_reviewed_finding_set(project, tmp_path):
    root, state = project
    policy = engine.load_policy()
    registration = _registration(tmp_path)
    review = dict(approver="Owner", justification="Rotated credentials; removal is scheduled.", days=7)
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1)])
        failed, assessment = _result(store, policy, snapshot, SEC)
        decision = engine.accept_risk(policy, assessment, SEC, **review)
        assert decision.findings_digest == failed.evidence.findings.digest
        with store.transaction(write=True):
            store.save_approval(decision, reviewed_revision=store.revision(SEC))
        accepted, assessment = _result(store, policy, snapshot, SEC)
        assert accepted.state == State.RISK_ACCEPTED and SEC not in engine.gate(assessment).blockers

        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1)])
        assert _result(store, policy, snapshot, SEC)[0].state == State.RISK_ACCEPTED

        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1), _secret(5)])
        widened, assessment = _result(store, policy, snapshot, SEC)
        assert widened.state == State.FAILED and "no longer applies" in widened.reason
        assert SEC in engine.gate(assessment).blockers

        forged = decision.model_copy(update={"findings_digest": None})
        risks = {SEC: forged.model_dump_json()}
        with store.transaction():
            current = service.context(store)
            reassessed = engine.assess(policy, snapshot, store.read(), risks, context=current)
        assert next(r for r in reassessed.requirements if r.requirement.id == SEC).state == State.FAILED


@pytest.mark.parametrize("change", ["reregistered", "removed"])
def test_tool_change_makes_scanner_evidence_stale(project, tmp_path, change):
    root, state = project
    policy = engine.load_policy()
    registration = _registration(tmp_path)
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
        _record(store, policy, snapshot, SEC, registration)
        assert _result(store, policy, snapshot, SEC)[0].state == State.PASSED
        with store.transaction(write=True):
            if change == "removed":
                store.remove_tool(ToolId.GITLEAKS, "{}")
            else:
                store.save_tool(_registration(tmp_path, version="8.30.2"))
        stale, assessment = _result(store, policy, snapshot, SEC)
        assert stale.state == State.STALE and stale.evidence is None
        assert SEC in engine.gate(assessment).blockers


@pytest.mark.parametrize("change", ["redefined", "removed"])
def test_environment_change_makes_dynamic_evidence_stale(project, tmp_path, change):
    root, state = project
    policy = _web_policy()
    registration = _registration(tmp_path, ToolId.ZAP, "2.16.1")
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        environment = _environment().model_copy(update={"application_version": snapshot.version})
        with store.transaction(write=True):
            store.save_tool(registration)
            store.save_environment(environment)
        _record(store, policy, snapshot, DAST, registration, environment=environment)
        assert _result(store, policy, snapshot, DAST)[0].state == State.PASSED
        with store.transaction(write=True):
            if change == "removed":
                store.remove_environment("local", "{}")
            else:
                store.save_environment(environment.model_copy(update={"base_url": "http://127.0.0.1:4000"}))
        assert _result(store, policy, snapshot, DAST)[0].state == State.STALE


def test_application_change_makes_scanner_evidence_stale(project, tmp_path):
    root, state = project
    policy = engine.load_policy()
    registration = _registration(tmp_path)
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
        _record(store, policy, snapshot, SEC, registration)
        (root / "config.txt").write_bytes(b"setting = 2\n")
        changed = collect(root, store.key, 30)
        assert _result(store, policy, changed, SEC)[0].state == State.STALE


@pytest.mark.parametrize("tamper", ["delete", "severity", "status", "foreign"])
def test_tampered_findings_are_operational_errors(project, tmp_path, tamper):
    root, state = project
    policy = engine.load_policy()
    registration = _registration(tmp_path)
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
        _record(store, policy, snapshot, SEC, registration, raw=[_secret(1), _secret(2)])
    with closing(sqlite3.connect(state / "observations.sqlite3")) as db, db:
        (fingerprint, payload), _ = db.execute("SELECT fingerprint, payload FROM findings").fetchall()
        record = json.loads(payload)
        if tamper == "delete":
            db.execute("DELETE FROM findings WHERE fingerprint = ?", (fingerprint,))
        elif tamper == "severity":
            record["finding"]["severity"] = "low"
            db.execute("UPDATE findings SET payload = ? WHERE fingerprint = ?", (json.dumps(record), fingerprint))
        elif tamper == "status":
            record["status"] = "resolved"
            db.execute("UPDATE findings SET payload = ?, status = 'resolved' WHERE fingerprint = ?",
                       (json.dumps(record), fingerprint))
        else:
            record["status"] = "resolved"
            db.execute("UPDATE findings SET payload = ? WHERE fingerprint = ?", (json.dumps(record), fingerprint))
    with open_store(state, root) as store:
        snapshot = collect(root, store.key, 30)
        with pytest.raises(LeasError, match="inconsistent"):
            _result(store, policy, snapshot, SEC)
    error = cli("--root", str(root), "--state", str(state), "gate", code=3)
    assert not error.stdout and "inconsistent" in json.loads(error.stderr)["error"]


def test_scanner_evidence_requires_matching_provenance(project, tmp_path):
    root, state = project
    policy = engine.load_policy()
    registration = _registration(tmp_path)
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
        evidence, _ = _record(store, policy, snapshot, SEC, registration)
        forgeries = [
            evidence.model_copy(update={"tool": None, "tool_run": None}),
            evidence.model_copy(update={"tool": ToolId.SEMGREP}),
            evidence.model_copy(update={"findings": None}),
            evidence.model_copy(update={"observation": Observation.PRESENT}),
        ]
        rel = Evidence(
            requirement_id="LEAS-REL-001", application_version=snapshot.version,
            policy_fingerprint=policy.fingerprint, evaluator=Method.RELEASE_NOTES,
            collected_at=datetime.now(UTC), observation=Observation.PRESENT, tool=ToolId.GITLEAKS,
        )
        for forged in forgeries + [rel]:
            records = {**store.read(), forged.requirement_id: forged.model_dump_json()}
            with store.transaction():
                context = service.context(store)
            with pytest.raises(LeasError):
                engine.assess(policy, snapshot, records, context=context)


def test_next_lists_open_findings_by_severity_with_a_bound(project, tmp_path):
    root, state = project
    policy = engine.load_policy()
    registration = _registration(tmp_path)
    raw = [_secret(i, severity=FindingSeverity.LOW) for i in range(1, 106)]
    raw.append(_secret(200, rule="critical-rule", severity=FindingSeverity.CRITICAL))
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
            store.write(engine.evaluate(policy, snapshot))
        _record(store, policy, snapshot, SEC, registration, raw=raw)
    result = json.loads(cli("--root", str(root), "--state", str(state), "next").stdout)
    assert result["next"]["requirement"]["id"] == SEC and result["next"]["state"] == "failed"
    assert len(result["findings"]) == engine.NEXT_FINDINGS_LIMIT and result["findings_truncated"]
    assert result["findings"][0]["finding"]["severity"] == "critical"
    assert all(r["status"] == "open" for r in result["findings"])


def test_private_writes_refuse_toolkit_checkout(project, tmp_path):
    root, state = project
    checkout = tmp_path / "checkout"
    (checkout / "tools").mkdir(parents=True)
    (checkout / "tools" / "public-files.txt").touch()
    nested = checkout / "output"
    nested.mkdir()
    private = nested / "local-state"
    refused = cli("--root", str(root), "--state", str(private), "init", code=3)
    assert "LEAS" in json.loads(refused.stderr)["error"] and not private.exists()
    base = ("--root", str(root), "--state", str(state))
    for args in (("report", "--format", "html"), ("artifact", SEC)):
        refused = cli(*base, *args, "--output", str(nested / "data"), code=3)
        assert "LEAS" in json.loads(refused.stderr)["error"]
        assert not refused.stdout and not list(nested.iterdir())


def test_existing_state_cannot_be_updated_after_move_into_checkout(project, tmp_path):
    root, state = project
    checkout = tmp_path / "source"
    package = checkout / "src" / "leas"
    package.mkdir(parents=True)
    (package / "cli.py").touch()
    relocated = checkout / "state"
    state.rename(relocated)
    database = relocated / "observations.sqlite3"
    before = database.read_bytes()
    result = cli("--root", str(root), "--state", str(relocated), "audit", code=3)
    assert "LEAS" in json.loads(result.stderr)["error"] and database.read_bytes() == before


@pytest.mark.parametrize("format_", ["html", "json"])
def test_report_exports_are_private_exclusive_and_external(project, tmp_path, format_):
    from leas import authority

    root, state = project
    base = ("--root", str(root), "--state", str(state), "report", "--format", format_)
    for forbidden in (root, state):
        destination = forbidden / "result"
        cli(*base, "--output", str(destination), code=3)
        assert not destination.exists()
    destination = tmp_path / f"report.{format_}"
    exported = cli(*base, "--output", str(destination))
    authority.check_private(destination, authority.principal())
    data = destination.read_bytes()
    assert json.loads(exported.stdout) == {"schema_version": 2, "bytes": len(data)}
    if format_ == "json":
        assert json.loads(data)["requirements"]
    else:
        assert b"<html" in data and b"<script" not in data.lower()
    cli(*base, "--output", str(destination), code=3)
    assert destination.read_bytes() == data


def test_artifacts_are_bound_to_current_evidence(project, tmp_path):
    from leas import authority

    root, state = project
    policy = engine.load_policy()
    registration = _registration(tmp_path)
    content = b'{"bomFormat":"CycloneDX"}'
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
        evidence, findings = _record(store, policy, snapshot, SEC, registration, artifact=content)
        with pytest.raises(LeasError, match="does not match"), store.transaction(write=True):
            store.record_scan(evidence, findings, content + b" ")
    base = ("--root", str(root), "--state", str(state))
    inside = cli(*base, "artifact", SEC, "--output", str(root / "sbom.json"), code=3)
    assert "outside the application" in json.loads(inside.stderr)["error"]
    exported = tmp_path / "out" / "sbom.json"
    exported.parent.mkdir()
    result = json.loads(cli(*base, "artifact", SEC, "--output", str(exported)).stdout)
    authority.check_private(exported, authority.principal())
    assert exported.read_bytes() == content and result["bytes"] == len(content)
    again = cli(*base, "artifact", SEC, "--output", str(exported), code=3)
    assert "already exists" in json.loads(again.stderr)["error"]
    with closing(sqlite3.connect(state / "observations.sqlite3")) as db, db:
        db.execute("UPDATE artifacts SET content = ?", (b"tampered",))
    tampered = cli(*base, "artifact", SEC, "--output", str(tmp_path / "out" / "other.json"), code=3)
    assert "does not match its digest" in json.loads(tampered.stderr)["error"]
    assert not (tmp_path / "out" / "other.json").exists()
    (root / "config.txt").write_bytes(b"changed")
    with closing(sqlite3.connect(state / "observations.sqlite3")) as db, db:
        db.execute("UPDATE artifacts SET content = ?", (content,))
    stale = cli(*base, "artifact", SEC, "--output", str(tmp_path / "out" / "stale.json"), code=3)
    assert "No artifact is bound to current evidence" in json.loads(stale.stderr)["error"]


def _kept_summary(project, tmp_path, kept: bytes, media_type: str = "text/plain"):
    root, state = project
    policy = engine.load_policy()
    registration = _registration(tmp_path)
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
        _record(store, policy, snapshot, SEC, registration, observation=Observation.INCOMPLETE,
                artifact=kept, media_type=media_type)
    return ("--root", str(root), "--state", str(state))


def _check_reason(base, requirement_id=SEC):
    report = json.loads(cli(*base, "report").stdout)
    return next(r for r in report["requirements"] if r["requirement"]["id"] == requirement_id)["reason"]


def test_the_report_shows_why_an_incomplete_scan_did_not_finish(project, tmp_path):
    base = _kept_summary(project, tmp_path, b"Files that could not be fully checked:\n  src/<b>app</b>.js: ran out\n")
    page = cli(*base, "report", "--format", "html").stdout
    assert "Why this check did not finish" in page
    assert "src/&lt;b&gt;app&lt;/b&gt;.js: ran out" in page and "<b>app" not in page
    assert "The report shows why, under 'Why this check did not finish'" in _check_reason(base)
    root, state = project
    with closing(sqlite3.connect(state / "observations.sqlite3")) as db, db:
        db.execute("UPDATE artifacts SET content = ?", (b"tampered",))
    damaged = cli(*base, "report", "--format", "html").stdout
    assert service.DAMAGED_SUMMARY in damaged and "tampered" not in damaged
    # Once the code changes, the summary belongs to an old result and is no longer shown.
    (root / "config.txt").write_bytes(b"changed")
    assert "Why this check did not finish" not in cli(*base, "report", "--format", "html").stdout


def test_kept_data_that_is_not_text_is_not_shown_in_the_report(project, tmp_path):
    base = _kept_summary(project, tmp_path, b'{"paths": []}', media_type="application/json")
    assert "Why this check did not finish" not in cli(*base, "report", "--format", "html").stdout
    assert "The data LEAS kept can be saved as a file" in _check_reason(base)


def test_artifact_reads_the_results_of_leas_scan_without_state(tmp_path, monkeypatch):
    from leas import quickstart

    monkeypatch.setenv("LEAS_HOME", str(tmp_path / "home"))
    root = tmp_path / "app"
    root.mkdir()
    (root / "config.txt").write_bytes(b"setting = 1\n")
    root = root.resolve()
    missing = cli("--root", str(root), "artifact", SEC, "--output", str(tmp_path / "none.txt"), code=3)
    assert "Run 'leas scan' on it first" in json.loads(missing.stderr)["error"]
    state = quickstart.project_state(root)
    state.parent.mkdir(parents=True)
    initialize(state, root)
    _kept_summary((root, state), tmp_path, b"kept summary\n")
    exported = tmp_path / "summary.txt"
    result = json.loads(cli("--root", str(root), "artifact", SEC, "--output", str(exported)).stdout)
    assert exported.read_bytes() == b"kept summary\n" and result["media_type"] == "text/plain"


# CLI trust decisions


@pytest.mark.parametrize("args", [
    ("tool", "register", "gitleaks", sys.executable),
    ("tool", "remove", "gitleaks"),
    ("env", "add", "local", "--url", "http://127.0.0.1:3000", "--isolated"),
    ("env", "remove", "local"),
    ("verify", SEC),
])
def test_agents_cannot_change_tools_environments_or_evidence(project, args):
    root, state = project
    before = (state / "observations.sqlite3").read_bytes()
    refused = cli("--root", str(root), "--state", str(state), *args, code=3,
                  env={**os.environ, "LEAS_AGENT": "1"})
    assert "LEAS_AGENT" in json.loads(refused.stderr)["error"] and not refused.stdout
    assert (state / "observations.sqlite3").read_bytes() == before


@pytest.mark.parametrize("args,message", [
    (("env", "add", "local", "--url", "http://127.0.0.1:3000"), "interactive confirmation"),
    (("env", "add", "stage", "--url", "https://staging.example.com", "--isolated"), "loopback or private"),
    (("env", "add", "meta", "--url", "http://169.254.169.254", "--isolated"), "loopback or private"),
    (("env", "add", "creds", "--url", "http://user:pw@127.0.0.1"), "without credentials"),
    (("env", "add", "Bad Name", "--url", "http://127.0.0.1"), "lowercase name"),
    (("tool", "register", "gitleaks", sys.executable), "interactive confirmation"),
])
def test_trust_decisions_need_valid_input_and_a_human(project, args, message):
    root, state = project
    refused = cli("--root", str(root), "--state", str(state), *args, code=3)
    assert message in json.loads(refused.stderr)["error"] and not refused.stdout
    assert "pw" not in refused.stderr
    journal = json.loads(cli("--root", str(root), "--state", str(state), "journal").stdout)
    assert journal["entries"] == []


@pytest.fixture
def operator(project, monkeypatch):
    from typer.testing import CliRunner

    from leas import cli as module

    root, state = project
    monkeypatch.setattr(module, "_stdin_is_interactive", lambda: True)

    def run(*args: str, confirm: str):
        return CliRunner().invoke(
            module.app, ["--root", str(root), "--state", str(state), *args], input=f"{confirm}\n"
        )

    return run


def test_environment_registration_is_confirmed_and_journalled(project, operator):
    root, state = project
    wrong = operator("env", "add", "local", "--url", "http://127.0.0.1:3000", "--isolated", confirm="yes")
    assert isinstance(wrong.exception, LeasError) and "not confirmed" in str(wrong.exception)
    added = operator("env", "add", "local", "--url", "http://127.0.0.1:3000/", "--isolated",
                     "--path", "/", "--path", "/login", confirm="local")
    assert added.exit_code == 0, added.output
    listed = json.loads(cli("--root", str(root), "--state", str(state), "env", "list").stdout)
    (environment,) = listed["environments"]
    assert environment["base_url"] == "http://127.0.0.1:3000" and environment["paths"] == ["/", "/login"]
    assert environment["isolated"] is True and environment["addresses"] == ["127.0.0.1"]
    journal = json.loads(cli("--root", str(root), "--state", str(state), "journal").stdout)["entries"]
    assert [(e["kind"], e["subject"]) for e in journal] == [("environment_registered", "env:local")]


def test_build_source_must_match_and_binding_expires_on_source_change(project, operator, tmp_path):
    root, state = project
    (root / "next.config.js").write_bytes(b"module.exports = {};")
    build = shutil.copytree(root, tmp_path / "build")
    args = ("env", "add", "lab", "--url", "http://127.0.0.1:3000", "--build-root", str(build))
    (build / "config.txt").write_bytes(b"different")
    rejected = operator(*args, confirm="lab")
    assert isinstance(rejected.exception, LeasError) and "does not match" in str(rejected.exception)
    with open_store(state, root) as store:
        assert not store.environments() and not store.journal()
    shutil.copyfile(root / "config.txt", build / "config.txt")
    approved = operator(*args, confirm="lab")
    assert approved.exit_code == 0, approved.output
    with open_store(state, root, writable=True) as store:
        binding = store.environments()["lab"]
        assert binding.application_version == collect(root, store.key, 30).version
        with store.transaction(write=True):
            store.save_tool(_registration(tmp_path, ToolId.PLAYWRIGHT))
        before = store.journal()
    (root / "config.txt").write_bytes(b"new version")
    base = ("--root", str(root), "--state", str(state))
    for command in (("audit",), ("verify", "LEAS-E2E-001")):
        rejected = cli(*base, *command, "--env", "lab", code=3)
        assert "build" in json.loads(rejected.stderr)["error"] and not rejected.stdout
    with open_store(state, root) as store:
        assert store.journal() == before
    status = json.loads(cli(*base, "status").stdout)
    browser = next(r for r in status["requirements"] if r["requirement"]["id"] == "LEAS-E2E-001")
    assert not browser["verification_methods"][0]["available"]


def test_old_environment_cannot_supply_current_evidence(project, tmp_path):
    root, state = project
    policy = _web_policy()
    registration = _registration(tmp_path, ToolId.ZAP, "2.16.1")
    environment = _environment()
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30)
        with store.transaction(write=True):
            store.save_tool(registration)
            store.save_environment(environment)
        _record(store, policy, snapshot, DAST, registration, environment=environment)
        result, assessment = _result(store, policy, snapshot, DAST)
        assert result.state == State.STALE and DAST in engine.gate(assessment).blockers
        assert DAST in assessment.scanner_coverage.pending


def test_audit_refuses_to_issue_decision_after_target_changes(project, tmp_path, operator, monkeypatch):
    from leas import cli as module

    root, state = project
    with open_store(state, root, writable=True) as store, store.transaction(write=True):
        store.save_tool(_registration(tmp_path))
    monkeypatch.setattr(module, "_run_scan", lambda *args: (root / "config.txt").write_bytes(b"changed"))
    result = operator("audit", "--gate", confirm="")
    assert isinstance(result.exception, LeasError) and "changed during the audit" in str(result.exception)
    assert not result.stdout


def test_active_testing_needs_an_isolated_environment_and_typed_approval(project, operator, tmp_path):
    root, state = project
    (root / "next.config.js").write_bytes(b"module.exports = {};\n")
    with open_store(state, root, writable=True) as store, store.transaction(write=True):
        store.save_tool(_registration(tmp_path, ToolId.K6, "1.0.0"))
    shared = operator("env", "add", "shared", "--url", "http://127.0.0.1:3000",
                      "--build-root", str(root), confirm="shared")
    assert shared.exit_code == 0, shared.output
    refused = operator("verify", PERF, "--env", "shared", confirm="shared")
    assert "isolated environments" in str(refused.exception)
    missing = operator("verify", PERF, confirm="")
    assert "specify a registered --env" in str(missing.exception)
    assert operator("env", "add", "lab", "--url", "http://127.0.0.1:3001", "--isolated", "--build-root", str(root),
                    confirm="lab").exit_code == 0
    declined = operator("verify", PERF, "--env", "lab", confirm="shared")
    assert "not confirmed" in str(declined.exception)
    kinds = [e["kind"] for e in json.loads(cli("--root", str(root), "--state", str(state),
                                               "journal").stdout)["entries"]]
    assert "active_scan_approved" not in kinds and "evidence_recorded" not in kinds
    # Non-interactive active testing is refused before any approval is journalled.
    batch = cli("--root", str(root), "--state", str(state), "verify", PERF, "--env", "lab", code=3)
    assert "interactive confirmation" in json.loads(batch.stderr)["error"]


def test_audit_never_runs_active_methods(project, tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from leas import cli as module

    root, state = project
    (root / "next.config.js").write_bytes(b"module.exports = {};\n")
    with open_store(state, root, writable=True) as store, store.transaction(write=True):
        for tool, version in ((ToolId.K6, "1.0.0"), (ToolId.ZAP, "2.16.1")):
            store.save_tool(_registration(tmp_path, tool, version))
        version = collect(root, store.key, 30).version
        store.save_environment(_environment("lab").model_copy(update={"application_version": version}))
    ran = []
    monkeypatch.setattr(module, "_run_scan", lambda *args: ran.append(args[4].method))
    result = CliRunner().invoke(module.app, ["--root", str(root), "--state", str(state), "audit", "--env", "lab"])
    assert result.exit_code == 0, result.output
    assert Method.ZAP_BASELINE in ran
    assert Method.ZAP_ACTIVE not in ran and Method.K6 not in ran


def test_a_large_project_gets_more_scan_time_unless_a_time_is_chosen(project, tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from leas import cli as module
    from leas.scanners import semgrep

    root, state = project
    for index in range(10):
        (root / f"page{index}.js").write_bytes(b"export const x = 1;\n")
    with open_store(state, root, writable=True) as store, store.transaction(write=True):
        store.save_tool(_registration(tmp_path, ToolId.SEMGREP, "1.185.0"))
    # Ten files at 100 s each need 1,120 s, more than the usual 900.
    monkeypatch.setattr(semgrep, "_SECONDS_PER_FILE", 100.0)
    timeouts = []

    def stop(**kwargs):
        timeouts.append(kwargs["timeout"])
        raise RuntimeError("stop before the scanner starts")

    monkeypatch.setattr(module.execute, "scan", stop)
    base = ["--root", str(root), "--state", str(state), "audit"]
    for extra in ([], ["--scan-timeout", "900"], ["--scan-timeout", "60"]):
        CliRunner().invoke(module.app, base + extra)
    assert timeouts == [1120, 900.0, 60.0]
    # The guided scan says why it waits longer.
    said = []
    target = SimpleNamespace(root=root, state=state, timeout=30)
    with open_store(state, root) as store, pytest.raises(RuntimeError):
        module._run_scan(
            store, target, SimpleNamespace(fingerprint="f"), collect(root, store.key, 30),
            SimpleNamespace(method=Method.SEMGREP), _registration(tmp_path, ToolId.SEMGREP, "1.185.0"), None,
            900.0, said.append, True,
        )
    assert said == [
        "allowing up to 18 min 40 s because the project is large "
        "(choose another limit with --scan-timeout SECONDS)"
    ]
    # Only the attack test of ZAP needs longer than the usual time.
    timeouts.clear()
    for method in (Method.ZAP_ACTIVE, Method.ZAP_BASELINE):
        with open_store(state, root) as store, pytest.raises(RuntimeError):
            module._run_scan(
                store, target, SimpleNamespace(fingerprint="f"), collect(root, store.key, 30),
                SimpleNamespace(method=method), _registration(tmp_path, ToolId.ZAP, "2.17.1"), None,
                900.0, None, True,
            )
    assert timeouts == [3600, 900.0]


# Live end-to-end with a real Gitleaks installation


def test_live_gitleaks_gate_lifecycle(project, operator, tmp_path):
    gitleaks = live_tool("LEAS_TEST_GITLEAKS")
    root, state = project
    copy = tmp_path / "bin" / gitleaks.name
    copy.parent.mkdir()
    shutil.copy2(gitleaks, copy)
    password = "Synthetic-Pw-7f3e1"
    (root / "config.txt").write_text(f"DATABASE_URL=postgres://leasuser:{password}@db.invalid/app\n")
    base = ("--root", str(root), "--state", str(state))

    registered = operator("tool", "register", "gitleaks", str(copy), confirm="gitleaks")
    assert registered.exit_code == 0, registered.output
    assert not (state / "runs").exists() or not any((state / "runs").iterdir())

    audit = json.loads(cli(*base, "audit").stdout)
    result = next(r for r in audit["requirements"] if r["requirement"]["id"] == SEC)
    assert result["state"] == "failed" and result["evidence"]["findings"]["high"] >= 1
    assert audit["scanner_coverage"] == {"completed": [SEC], "pending": []}
    assert result["evidence"]["tool_run"]["version"].startswith("8.")
    found = json.loads(cli(*base, "findings").stdout)["findings"]
    assert {f["finding"]["location"]["path"] for f in found} == {"config.txt"}
    assert all(r["current_evidence"] for r in found)
    outputs = [cli(*base, *command).stdout for command in (
        ("findings",), ("next",), ("report",), ("report", "--format", "html"), ("status",), ("journal",),
    )]
    assert all(password not in output for output in outputs)
    assert password not in (state / "observations.sqlite3").read_bytes().decode("latin-1")
    assert not any((state / "runs").iterdir())
    assert json.loads(cli(*base, "gate", code=1).stdout)["blockers"] == [SEC]

    (root / "config.txt").write_text("DATABASE_URL=${DATABASE_URL}\n")
    stale = json.loads(cli(*base, "gate", code=1).stdout)
    assert stale["blockers"] == ["LEAS-REL-001", SEC]
    states = {r["requirement"]["id"]: r["state"] for r in json.loads(cli(*base, "status").stdout)["requirements"]}
    assert states["LEAS-REL-001"] == states[SEC] == "stale"
    stale_findings = json.loads(cli(*base, "findings").stdout)["findings"]
    assert stale_findings and not any(r["current_evidence"] for r in stale_findings)
    checked = json.loads(cli(*base, "audit", "--gate").stdout)
    assert checked["gate"]["allowed"] and checked["attempted_scanners"] == [SEC]
    audit = checked["assessment"]
    assert next(r for r in audit["requirements"] if r["requirement"]["id"] == SEC)["state"] == "passed"
    assert json.loads(cli(*base, "gate").stdout)["allowed"] is True
    assert json.loads(cli(*base, "findings", "--status", "resolved").stdout)["findings"]

    with copy.open("ab") as handle:
        handle.write(b"\0")
    doctor = json.loads(cli(*base, "doctor").stdout)
    entry = next(i for i in doctor["scanner_integrations"] if i["tool"] == "gitleaks")
    assert entry["registered"] and entry["verified"] is False
    blocked = json.loads(cli(*base, "audit").stdout)
    result = next(r for r in blocked["requirements"] if r["requirement"]["id"] == SEC)
    assert result["state"] == "blocked" and result["reason_code"] == "tool_unavailable"
    assert json.loads(cli(*base, "gate", code=1).stdout)["blockers"] == [SEC]


def test_packaged_gitleaks_rules_have_no_path_allowlists():
    import tomllib
    from importlib.resources import files

    config = tomllib.loads(
        files("leas.scanners").joinpath("assets", "gitleaks", "leas-gitleaks.toml").read_text("utf-8")
    )
    # Extending the Gitleaks default would inherit its path allowlists (node_modules, *.svg, ...).
    assert "extend" not in config
    assert set(config["allowlist"]) <= {"description", "regexes", "stopwords"}
    rules = config["rules"]
    assert len(rules) > 200 and {"aws-access-token", "leas-postgres-uri-credentials"} <= {r["id"] for r in rules}
    assert all("paths" not in entry for rule in rules for entry in rule.get("allowlists", []))


def test_live_gitleaks_scans_paths_the_upstream_default_allowlists(project, operator, tmp_path):
    gitleaks = live_tool("LEAS_TEST_GITLEAKS")
    root, state = project
    copy = tmp_path / "bin" / gitleaks.name
    copy.parent.mkdir()
    shutil.copy2(gitleaks, copy)
    token = "AKIA" + "Z3MQWX7B5PLQ4N2T"
    planted = {
        "node_modules/pkg/index.js", "src/bootstrapServer.js", "public/logo.svg",
        "settings.gitleaks.toml.js", "package-lock.json",
    }
    for name in planted:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(f'const key = "{token}";\n')
    base = ("--root", str(root), "--state", str(state))
    assert operator("tool", "register", "gitleaks", str(copy), confirm="gitleaks").exit_code == 0
    audit = json.loads(cli(*base, "audit").stdout)
    result = next(r for r in audit["requirements"] if r["requirement"]["id"] == SEC)
    assert result["state"] == "failed"
    found = json.loads(cli(*base, "findings").stdout)["findings"]
    assert {f["finding"]["location"]["path"] for f in found} == planted


def _full_assessment(root, state, tmp_path):
    policy = engine.load_policy()
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, 30, store.excludes)
        registration = _registration(tmp_path)
        with store.transaction(write=True):
            store.save_tool(registration)
            store.write(engine.evaluate(policy, snapshot))
        _record(store, policy, snapshot, SEC, registration)
        with store.transaction():
            return service.assess(store, policy, snapshot)[0]


def test_a_project_whose_code_cannot_be_read_is_never_allowed(project, tmp_path):
    root, state = project
    assert engine.gate(_full_assessment(root, state, tmp_path)).allowed
    (root / "app.py").write_bytes(b"import os\n")
    (root / "requirements.txt").write_bytes(b"django==1.11\n")
    assessment = _full_assessment(root, state, tmp_path)
    decision = engine.gate(assessment)
    assert not decision.allowed and decision.blockers == ("LEAS-SAST-001",)
    assert decision.not_checked == ("Python code (1 file)", "Python packages")
    result = next(r for r in assessment.requirements if r.requirement.id == "LEAS-SAST-001")
    assert result.reason_code == ReasonCode.MISSING_COVERAGE and "Python" in result.reason


@pytest.mark.parametrize(("name", "allowed"), [("deploy.sh", False), ("deploy.ps1", False), ("index.html", True)])
def test_scripts_and_pages_are_named_as_not_checked(project, tmp_path, name, allowed):
    root, state = project
    (root / name).write_bytes(b"content")
    decision = engine.gate(_full_assessment(root, state, tmp_path))
    assert decision.allowed is allowed and len(decision.not_checked) == 1


def test_plain_javascript_needs_the_code_check(project, tmp_path):
    root, state = project
    (root / "page.js").write_bytes(b"eval(location.hash)\n")
    decision = engine.gate(_full_assessment(root, state, tmp_path))
    assert decision.blockers == ("LEAS-SAST-001",) and decision.not_checked == ()
