"""The one-command guided scan: private storage, scanner discovery and human-only trust.

The offline tests never fabricate scanner results: programs that LEAS merely finds are not scanners,
and the tests prove that finding a program never counts as trusting it or as a passed check. The live
tests run a real Syft or Gitleaks and are skipped unless LEAS_TEST_SYFT or LEAS_TEST_GITLEAKS is set.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from leas import cli as module
from leas import discovery, quickstart
from leas.models import LeasError, ToolId
from leas.store import open_store
from scanner_support import live_tool
from test_gitindex import Entry, build

EXE = ".exe" if sys.platform == "win32" else ""


@pytest.fixture(autouse=True)
def private_home(tmp_path, monkeypatch):
    for name in ("LEAS_AGENT", "LEAS_OSV_DB"):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "tools").mkdir()
    monkeypatch.setenv("LEAS_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("LEAS_TOOLS", str(tmp_path / "tools"))
    monkeypatch.setenv("PATH", str(tmp_path / "no-programs-here"))
    return tmp_path / "home"


@pytest.fixture
def app(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    (root / "CHANGELOG.md").write_bytes(b"notes")
    return root.resolve()


def fake_program(directory: Path, name: str) -> Path:
    path = directory / (name + EXE)
    path.write_bytes(b"this is not a scanner")
    path.chmod(0o755)
    return path


def run(monkeypatch, *args: str, interactive: bool = False, answer: str = ""):
    monkeypatch.setattr(module, "_stdin_is_interactive", lambda: interactive)
    return CliRunner().invoke(module.app, list(args), input=answer + "\n")


def subprocess_scan(*args: str, code: int = 0) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [sys.executable, "-m", "leas.cli", *args], capture_output=True, text=True, encoding="utf-8",
        timeout=120, stdin=subprocess.DEVNULL,
    )
    assert result.returncode == code, (result.stdout, result.stderr)
    return result


def test_state_and_report_stay_in_the_private_home_and_the_project_is_untouched(app, private_home, monkeypatch):
    before = sorted(path.name for path in app.iterdir())
    result = run(monkeypatch, "scan", str(app), "--no-open")
    assert result.exit_code == 0, result.output
    assert sorted(path.name for path in app.iterdir()) == before
    assert quickstart.project_state(app).is_relative_to(private_home) and quickstart.project_state(app).is_dir()
    (report,) = (private_home / "reports").glob("*.html")
    assert str(report) in result.output and "not changed or uploaded" in result.output
    # No scanner is installed, so nothing was checked; that is never "no problems found".
    assert "RESULT: NOT CHECKED" in result.output
    assert "RESULT: UNKNOWN" not in result.output and "no problems were found" not in result.output
    assert "Not checked: no code scanner returned results" in report.read_text(encoding="utf-8")
    with open_store(quickstart.project_state(app), app) as store:
        assert set(quickstart.DEFAULT_EXCLUDES) <= set(store.excludes)
    assert "node_modules" in result.output and "SKIPPED FOLDERS" in result.output


def test_checks_that_did_not_run_are_never_counted_as_passed(app, monkeypatch):
    result = run(monkeypatch, "scan", str(app), "--no-open")
    assert "[ -- ] Possible exposed secrets (Gitleaks)" in result.output
    assert "was not found on this computer" in result.output
    assert "[PASS] Possible exposed secrets" not in result.output and "RESULT: READY" not in result.output
    assert "LEAS never counts these as passed." in result.output


def test_a_slow_read_of_the_project_is_not_silent(app, monkeypatch):
    monkeypatch.setattr(discovery, "PROGRESS_SECONDS", 0.0)
    result = run(monkeypatch, "scan", str(app), "--no-open")
    assert result.exit_code == 0, result.output
    assert "still reading project files: 0 read so far (0 MB)" in result.output
    assert "still reading project files: 1 read so far" in result.output

@pytest.mark.parametrize(("interactive", "answer"), [(False, "yes"), (True, ""), (True, "no"), (True, "y")])
def test_found_programs_are_only_trusted_when_a_person_types_yes(app, monkeypatch, interactive, answer):
    path = fake_program(Path(os.environ["LEAS_TOOLS"]), "gitleaks")
    result = run(monkeypatch, "scan", str(app), "--no-open", interactive=interactive, answer=answer)
    assert result.exit_code == 0, result.output
    with open_store(quickstart.project_state(app), app) as store:
        assert store.tools() == {}
    assert "you have not approved it for this project yet" in result.output
    assert "[PASS] Possible exposed secrets" not in result.output
    if interactive:
        assert str(path) in result.output and "Type yes" in result.output
    else:
        assert "Type yes" not in result.output


def test_a_trusted_program_that_is_not_a_real_scanner_is_still_refused(app, monkeypatch):
    fake_program(Path(os.environ["LEAS_TOOLS"]), "gitleaks")
    result = run(monkeypatch, "scan", str(app), "--no-open", interactive=True, answer="yes")
    assert result.exit_code == 0, result.output
    with open_store(quickstart.project_state(app), app) as store:
        assert store.tools() == {}
    assert "was found but cannot be used" in result.output
    assert "[PASS] Possible exposed secrets" not in result.output


def test_agents_cannot_start_a_scan(app, private_home, monkeypatch):
    monkeypatch.setenv("LEAS_AGENT", "assistant")
    result = run(monkeypatch, "scan", str(app), "--no-open", interactive=True, answer="yes")
    assert isinstance(result.exception, LeasError) and "LEAS_AGENT" in str(result.exception)
    assert not private_home.exists()


def test_scope_is_fixed_by_the_first_scan(app, monkeypatch):
    assert run(monkeypatch, "scan", str(app), "--no-open", "--exclude", "dist").exit_code == 0
    again = run(monkeypatch, "scan", str(app), "--no-open", "--exclude", "dist")
    assert again.exit_code == 0, again.output
    assert "SKIPPED FOLDERS" in again.output and "dist" in again.output
    refused = run(monkeypatch, "scan", str(app), "--no-open", "--exclude", "build")
    assert isinstance(refused.exception, LeasError) and "different scope" in str(refused.exception)


def test_a_failed_first_scan_does_not_fix_the_scope(app, tmp_path, monkeypatch):
    outside = tmp_path / "private.txt"
    outside.write_bytes(b"content")
    (app / "vendor").mkdir()
    os.link(outside, app / "vendor" / "linked.txt")
    stopped = run(monkeypatch, "scan", str(app), "--no-open")
    assert isinstance(stopped.exception, LeasError) and "'vendor/linked.txt'" in str(stopped.exception)
    assert not quickstart.project_state(app).exists()
    again = run(monkeypatch, "scan", str(app), "--no-open", "--exclude", "vendor/linked.txt")
    assert again.exit_code == 0, again.output


def test_a_scan_removes_project_copies_that_a_killed_scan_left_behind(app, tmp_path, monkeypatch):
    other = tmp_path / "other"
    other.mkdir()
    leftovers = []
    for root in (app, other.resolve()):
        assert run(monkeypatch, "scan", str(root), "--no-open").exit_code == 0
    for root in (app, other.resolve()):
        leftover = quickstart.project_state(root) / "runs" / ("a" * 32) / "src" / ".env"
        leftover.parent.mkdir(parents=True)
        leftover.write_text("KEY=synthetic", encoding="utf-8")
        leftovers.append(leftover)
    result = run(monkeypatch, "scan", str(app), "--no-open")
    assert result.exit_code == 0
    assert not any(leftover.exists() for leftover in leftovers)
    assert "Removed 2 private project copies left by an interrupted run." in result.output


def _interrupted_scan(app, monkeypatch) -> None:
    def stop(*args, **kwargs):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(module, "_run_audit", stop)
        assert run(patch, "scan", str(app), "--no-open").exit_code != 0


def test_a_scan_that_did_not_finish_is_mentioned_next_time(app, monkeypatch):
    assert run(monkeypatch, "scan", str(app), "--no-open").exit_code == 0
    _interrupted_scan(app, monkeypatch)
    real, resumed = module._run_audit, []

    def spy(*args, **kwargs):
        resumed.append(kwargs["resume"])
        return real(*args, **kwargs)

    monkeypatch.setattr(module, "_run_audit", spy)
    script = run(monkeypatch, "scan", str(app), "--no-open")
    assert script.exit_code == 0, script.output
    assert "did not finish. The checks it finished were saved." in script.output
    assert "add --resume to run only the missing ones" in script.output and "Type yes" not in script.output
    finished = run(monkeypatch, "scan", str(app), "--no-open")
    assert "did not finish" not in finished.output
    _interrupted_scan(app, monkeypatch)
    person = run(monkeypatch, "scan", str(app), "--no-open", interactive=True, answer="yes")
    assert person.exit_code == 0, person.output
    assert "Type yes to run only the missing checks" in person.output
    assert resumed == [False, False, True]


def test_ctrl_c_during_a_scan_says_how_to_continue(app, monkeypatch, capsys):
    assert run(monkeypatch, "scan", str(app), "--no-open").exit_code == 0

    def stop(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(module, "_run_audit", stop)
    monkeypatch.setattr(module, "_stderr_is_terminal", lambda: True)
    capsys.readouterr()
    monkeypatch.setattr(sys, "argv", ["leas", "scan", str(app), "--no-open"])
    with pytest.raises(SystemExit) as person:
        module.main()
    said = capsys.readouterr().err.strip().splitlines()[-1]
    assert person.value.code == 3 and said.startswith("LEAS stopped: You pressed Ctrl+C")
    assert "The checks that finished were saved" in said and said.endswith(" --resume") and str(app) in said
    # Scripts get the same message as JSON, also at a terminal.
    monkeypatch.setattr(sys, "argv", ["leas", "scan", str(app), "--no-open", "--json"])
    with pytest.raises(SystemExit) as script:
        module.main()
    error = json.loads(capsys.readouterr().err.strip().splitlines()[-1])["error"]
    assert script.value.code == 3 and error == said.removeprefix("LEAS stopped: ")


def test_the_version_is_shown_to_people_and_agents(monkeypatch):
    from leas import service

    expected = f"LEAS {service.leas_version()}"
    assert run(monkeypatch, "--version").stdout.strip() == expected
    monkeypatch.setenv("LEAS_AGENT", "1")
    agent = run(monkeypatch, "--version")
    assert agent.exit_code == 0 and agent.stdout.strip() == expected


def test_a_folder_that_is_not_leas_state_is_never_cleaned(app, tmp_path, private_home, monkeypatch):
    foreign = [tmp_path / "experiments", private_home / "projects" / "mine"]
    kept = [folder / "runs" / ("b" * 32) / "model.bin" for folder in foreign]
    for path in kept:
        path.parent.mkdir(parents=True)
        path.write_bytes(b"work")
    refused = run(monkeypatch, "--state", str(foreign[0]), "scan", str(app), "--no-open")
    assert isinstance(refused.exception, LeasError)
    assert run(monkeypatch, "scan", str(app), "--no-open").exit_code == 0
    assert all(path.read_bytes() == b"work" for path in kept)


def test_what_leas_cannot_read_is_listed(app, monkeypatch):
    (app / "app.py").write_bytes(b"import os")
    assert "release-check" not in run(monkeypatch, "scan", str(app), "--no-open").output
    (app / ".git").mkdir()
    result = run(monkeypatch, "scan", str(app), "--no-open")
    assert "NOT CHECKED" in result.output and "Python code (1 file)" in result.output
    assert "Git history" in result.output and "RESULT: NOT CHECKED" in result.output
    # A Git folder can hold files that are not in Git, so the clean-copy advice is a step of its own.
    assert "git clone <your repository> release-check" in result.output.split("\nNEXT\n")[1]
    data = json.loads(subprocess_scan("scan", str(app), "--json", "--gate", code=1).stdout)
    assert data["not_checked"][0] == "Python code (1 file)" and "LEAS-SAST-001" in data["blockers"]
    assert data["next"][-1] == quickstart.FRESH_CLONE


@pytest.mark.parametrize(("observations", "expected"), [
    ((None, None), "NOT CHECKED"),
    (("tool_unavailable", None), "NOT CHECKED"),
    (("tool_failed", None), "NOT CHECKED"),
    (("incomplete_coverage", None), "UNKNOWN"),
])
def test_not_checked_is_said_only_when_no_scanner_produced_a_result(observations, expected):
    from datetime import UTC, datetime

    from leas import engine
    from leas.models import (
        Evidence, Method, Observation, ReasonCode, Report, RequirementResult, ScannerCoverage, State,
    )
    from scanner_support import requirement

    results = []
    for number, (method, observation) in enumerate(zip((Method.GITLEAKS, Method.SEMGREP), observations), 1):
        rule = requirement(method).model_copy(update={"id": f"LEAS-TEST-00{number}"})
        evidence = None if observation is None else Evidence(
            requirement_id=rule.id, application_version="a" * 64, policy_fingerprint="b" * 64,
            evaluator=method, collected_at=datetime.now(UTC), observation=Observation(observation),
            detail="The tool stopped.",
        )
        results.append(RequirementResult(
            requirement=rule, state=State.BLOCKED, evidence=evidence, reason="The tool stopped.",
            reason_code={
                None: ReasonCode.MISSING_EVIDENCE,
                "incomplete_coverage": ReasonCode.MISSING_COVERAGE,
                "tool_failed": ReasonCode.TOOL_FAILED,
                "tool_unavailable": ReasonCode.TOOL_UNAVAILABLE,
            }[observation],
            verification_methods=(),
        ))
    report = Report(
        application_version="a" * 64, policy_fingerprint="b" * 64, technologies=(), requirements=tuple(results),
        findings=(), scanner_coverage=ScannerCoverage(completed=(), pending=()), not_checked=(),
    )
    label, lines = quickstart.verdict(report, engine.gate(report), quickstart.check_lines(report, {}))
    assert label == expected and lines[0].startswith(f"RESULT: {expected} - ")
    assert "no problems were found" not in lines[0]
    assert "no scanner has run" not in lines[0] or observations == (None, None)


@pytest.mark.parametrize("gaps, expected", [((), "RESULT: READY"), (("Vue code (1 file)",), "RESULT: PARTLY CHECKED")])
def test_ready_is_only_said_when_all_code_could_be_read(gaps, expected):
    from leas import engine
    from leas.models import Report, ScannerCoverage

    report = Report(
        application_version="a" * 64, policy_fingerprint="b" * 64, technologies=(), requirements=(), findings=(),
        scanner_coverage=ScannerCoverage(completed=(), pending=()), not_checked=gaps,
    )
    text = quickstart.summary_text(
        report, engine.gate(report), (), root=Path("app"), seconds=1, report_path=None, excluded=(),
    )
    assert expected in text and all(gap in text for gap in gaps)
    assert ("RESULT: READY" in text) is not bool(gaps)
    assert ("Nothing right now" in text) is not bool(gaps)


def test_optional_scanner_and_default_file_skips_prevent_ready():
    from leas import engine
    from leas.models import Report, ScannerCoverage

    for pending, skipped in (
        (("LEAS-PERF-001",), {}), ((), {"lib.min.js": "minified JavaScript filename"}),
    ):
        report = Report(
            application_version="a" * 64, policy_fingerprint="b" * 64, technologies=(),
            requirements=(), findings=(), scanner_coverage=ScannerCoverage(completed=(), pending=pending),
            skipped_files=skipped,
        )
        text = quickstart.summary_text(
            report, engine.gate(report), (), root=Path("app"), seconds=1, report_path=None, excluded=(),
        )
        assert "RESULT: PARTLY CHECKED" in text
        assert all(f"{path}: {why}" in text for path, why in skipped.items())


def test_an_accepted_unfinished_check_is_never_called_ready_or_passed():
    from datetime import UTC, datetime

    from leas import engine
    from leas.models import (
        Evidence, Method, Observation, ReasonCode, Report, RequirementResult, ScannerCoverage, State,
    )
    from leas.report import render_html
    from scanner_support import requirement

    rule = requirement(Method.SEMGREP).model_copy(update={"release_blocking": True})
    evidence = Evidence(
        requirement_id=rule.id, application_version="a" * 64, policy_fingerprint="b" * 64,
        evaluator=Method.SEMGREP, collected_at=datetime.now(UTC), observation=Observation.INCOMPLETE,
        detail="Semgrep could not fully check 1 of 9 files.",
    )
    report = Report(
        application_version="a" * 64, policy_fingerprint="b" * 64, technologies=(), findings=(),
        requirements=(RequirementResult(
            requirement=rule, state=State.RISK_ACCEPTED, evidence=evidence, reason="Accepted.",
            reason_code=ReasonCode.RISK_ACCEPTED, verification_methods=(),
        ),),
        scanner_coverage=ScannerCoverage(completed=(), pending=(rule.id,)),
    )
    decision = engine.gate(report)
    text = quickstart.summary_text(
        report, decision, (), root=Path("app"), seconds=1, report_path=None, excluded=(),
    )
    assert decision.allowed and "RESULT: RISKS ACCEPTED - " in text and "RESULT: READY" not in text
    assert "[RISK] Source code patterns (Semgrep) - not finished, but a person accepted that" in text
    assert "could not fully check 1 of 9 files" in text and "[PASS]" not in text
    page = render_html(report, fresh="New since <last> scan")
    assert "Allowed, with risks a person accepted" in page and "Not finished, accepted" in page
    assert "All required checks are resolved" not in page and "New since &lt;last&gt; scan" in page


def test_an_explicit_state_replaces_the_managed_one(app, tmp_path, private_home, monkeypatch):
    state = tmp_path / "chosen"
    result = run(monkeypatch, "--state", str(state), "scan", str(app), "--no-open")
    assert result.exit_code == 0, result.output
    assert state.is_dir() and not quickstart.project_state(app).exists()


def test_report_and_state_are_refused_inside_the_project(app, monkeypatch):
    refused = run(monkeypatch, "scan", str(app), "--no-open", "--output", str(app / "report.html"))
    assert isinstance(refused.exception, LeasError)
    assert not (app / "report.html").exists() and not quickstart.project_state(app).exists()
    inside = run(monkeypatch, "--state", str(app / ".leas"), "scan", str(app), "--no-open")
    assert isinstance(inside.exception, LeasError) and not (app / ".leas").exists()


def test_json_output_and_gate_exit_code_for_scripts(app, private_home):
    result = subprocess_scan("scan", str(app), "--json", "--gate", code=1)
    data = json.loads(result.stdout)
    assert data["release_allowed"] is False and data["blockers"]
    assert data["result"] == "NOT CHECKED"
    assert {entry["state"] for entry in data["scanners"]} == {"missing"}
    assert data["report"] and Path(data["report"]).is_file() and Path(data["report"]).is_relative_to(private_home)
    assert "RESULT:" not in result.stdout


def test_programs_inside_the_project_or_on_a_relative_path_are_never_used(app, tmp_path, monkeypatch):
    inside = app / "bin"
    inside.mkdir()
    fake_program(inside, "gitleaks")
    monkeypatch.setenv("LEAS_TOOLS", os.pathsep.join((str(inside), "relative-dir")))
    monkeypatch.setenv("PATH", os.pathsep.join((".", "relative-dir")))
    assert quickstart.find_candidates(app, (inside,)) == {}
    assert all(path.is_absolute() and not path.is_relative_to(app) for path in quickstart.search_directories(app))


def test_only_real_executables_are_found(app, tmp_path):
    tools = Path(os.environ["LEAS_TOOLS"])
    plain = tools / "syft"
    plain.write_bytes(b"plain file")
    plain.chmod(0o644)
    (tools / ("trivy" + EXE)).mkdir()
    assert quickstart.find_candidates(app) == {}
    fake_program(tools, "gitleaks")
    assert set(quickstart.find_candidates(app)) == {ToolId.GITLEAKS}


def test_a_link_into_the_project_is_not_followed(app, tmp_path):
    target = fake_program(app, "gitleaks")
    link = Path(os.environ["LEAS_TOOLS"]) / ("gitleaks" + EXE)
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("Creating symbolic links is not permitted here.")
    assert quickstart.find_candidates(app) == {}


def test_osv_scanner_needs_its_offline_database(app, tmp_path, monkeypatch):
    tools = Path(os.environ["LEAS_TOOLS"])
    program = fake_program(tools, "osv-scanner")
    statuses = {s.tool: s for s in quickstart.plan_tools({}, quickstart.find_candidates(app))}
    assert statuses[ToolId.OSV_SCANNER].state == "missing"
    assert "offline vulnerability database" in statuses[ToolId.OSV_SCANNER].detail
    database = tmp_path / "database"
    (database / "osv-scanner" / "npm").mkdir(parents=True)
    (database / "osv-scanner" / "npm" / "all.zip").write_bytes(b"PK")
    monkeypatch.setenv("LEAS_OSV_DB", str(database))
    found = quickstart.find_candidates(app)[ToolId.OSV_SCANNER]
    assert found.executable == program.resolve() and found.data_dir == database
    status = {s.tool: s for s in quickstart.plan_tools({}, {ToolId.OSV_SCANNER: found})}[ToolId.OSV_SCANNER]
    assert status.state == "found"


def test_the_documented_semgrep_environment_in_the_leas_tools_folder_is_found(app, private_home):
    environment = private_home / "tools" / "semgrep" / ("Scripts" if sys.platform == "win32" else "bin")
    environment.mkdir(parents=True)
    fake_program(environment, "semgrep")
    interpreter = fake_program(environment, "python" if sys.platform == "win32" else "python3")
    found = quickstart.find_candidates(app)[ToolId.SEMGREP]
    assert found.executable == interpreter


def test_a_registration_inside_the_project_is_not_reused(app):
    from leas.models import ToolRegistration
    from datetime import UTC, datetime
    inside = ToolRegistration(
        tool=ToolId.GITLEAKS, executable=str(app / "gitleaks.exe"), executable_sha256="0" * 64,
        version="8.30.1", registered_by="uid:1000", registered_at=datetime.now(UTC),
    )
    outside = inside.model_copy(update={"executable": str(app.parent / "gitleaks.exe")})
    assert quickstart.inside_project(inside, app)
    assert not quickstart.inside_project(outside, app)


def test_setup_explains_what_is_missing_without_creating_anything(app, private_home, monkeypatch):
    fake_program(Path(os.environ["LEAS_TOOLS"]), "syft")
    result = run(monkeypatch, "--root", str(app), "setup")
    assert result.exit_code == 0, result.output
    assert "[FOUND  ] Syft" in result.output and "[MISSING] Gitleaks" in result.output
    assert "MISSING" in result.output
    assert not private_home.exists() and not quickstart.project_state(app).exists()


def test_private_home_must_be_absolute(monkeypatch):
    monkeypatch.setenv("LEAS_HOME", "relative")
    with pytest.raises(LeasError):
        quickstart.home()


def test_each_project_has_its_own_private_results(tmp_path):
    first, second = tmp_path / "a" / "site", tmp_path / "b" / "site"
    assert quickstart.project_state(first) != quickstart.project_state(second)
    assert quickstart.project_state(first) == quickstart.project_state(first)


def test_scan_with_a_real_syft_is_trusted_once_and_then_reused(tmp_path, app, monkeypatch):
    syft = live_tool("LEAS_TEST_SYFT").resolve()
    (app / "package.json").write_bytes(
        b'{"name":"sample","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}'
    )
    (app / "package-lock.json").write_bytes(
        b'{"name":"sample","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":'
        b'{"":{"name":"sample","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}},'
        b'"node_modules/left-pad":{"version":"1.3.0"}}}'
    )
    first = run(
        monkeypatch, "scan", str(app), "--no-open", "--tools", str(syft.parent),
        interactive=True, answer="yes",
    )
    assert first.exit_code == 0, first.output
    assert "Type yes" in first.output and "[PASS] Software inventory (Syft)" in first.output
    assert "packages listed (an inventory, not a vulnerability count)" in first.output
    with open_store(quickstart.project_state(app), app) as store:
        assert store.tools()[ToolId.SYFT].executable_sha256
    second = run(monkeypatch, "scan", str(app), "--no-open", "--tools", str(syft.parent))
    assert second.exit_code == 0, second.output
    assert "Type yes" not in second.output and "[PASS] Software inventory (Syft)" in second.output


def test_resume_keeps_only_results_that_still_match_the_project(tmp_path, app, monkeypatch):
    syft = live_tool("LEAS_TEST_SYFT").resolve()
    (app / "package.json").write_bytes(b'{"name":"sample","version":"1.0.0"}')
    first = run(
        monkeypatch, "scan", str(app), "--no-open", "--tools", str(syft.parent), interactive=True, answer="yes",
    )
    assert first.exit_code == 0 and "[PASS] Software inventory (Syft)" in first.output, first.output
    real, started = module.execute.scan, []

    def spy(**kwargs):
        started.append(kwargs["requirement"].id)
        return real(**kwargs)

    monkeypatch.setattr(module.execute, "scan", spy)
    kept = run(monkeypatch, "scan", str(app), "--no-open", "--resume")
    assert kept.exit_code == 0, kept.output
    # The tools folder can hold other scanners; only results that are not finished run again.
    assert "LEAS-SBOM-001" not in started and "keeping the finished Syft result" in kept.output
    assert "[PASS] Software inventory (Syft)" in kept.output
    notice = "start again from the beginning: LEAS does not keep their parts"
    assert kept.output.count(notice) == 1
    # A changed project makes the earlier result out of date, so it runs again.
    (app / "CHANGELOG.md").write_bytes(b"new notes")
    again = run(monkeypatch, "scan", str(app), "--no-open", "--resume")
    assert again.exit_code == 0, again.output
    assert "LEAS-SBOM-001" in started and "keeping the finished" not in again.output
    assert again.output.count(notice) == 1
    assert "[PASS] Software inventory (Syft)" in again.output


def test_only_findings_in_files_git_does_not_list_are_marked(tmp_path, app, monkeypatch):
    gitleaks = live_tool("LEAS_TEST_GITLEAKS").resolve()
    tools = tmp_path / "only-gitleaks"
    tools.mkdir()
    shutil.copy2(gitleaks, tools / gitleaks.name)
    password = "Synthetic-Pw-7f3e1"
    for name in ("tracked.txt", "local.txt"):
        (app / name).write_text(f"DATABASE_URL=postgres://leasuser:{password}@db.invalid/app\n")
    (app / ".git").mkdir()
    (app / ".git" / "index").write_bytes(build([Entry(b"CHANGELOG.md"), Entry(b"tracked.txt")]))
    first = run(monkeypatch, "scan", str(app), "--no-open", "--tools", str(tools), interactive=True, answer="yes")
    assert first.exit_code == 0, first.output
    assert "[local.txt:1 (not in Git)]" in first.output and "[tracked.txt:1]" in first.output
    assert "'not in Git': 1 file with findings is not tracked by Git" in first.output
    result = run(monkeypatch, "scan", str(app), "--no-open", "--json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["git_index"] == {"state": "read", "reason": None, "files_not_in_git": 1}
    items = [item for action in data["plan"] for item in action["items"]]
    assert {where: item["not_in_git"] for item in items for where in item["where"]} == {
        "local.txt:1": ["local.txt:1"], "tracked.txt:1": [],
    }
    assert password not in result.output


def test_a_swapped_program_is_never_started(app, monkeypatch):
    path = fake_program(Path(os.environ["LEAS_TOOLS"]), "gitleaks")

    def swap_then_approve(*args, **kwargs):
        path.write_bytes(b"swapped after it was shown")
        return "yes"

    monkeypatch.setattr(module, "_typed", swap_then_approve)
    monkeypatch.setattr(module.registry, "register", lambda *a, **k: pytest.fail("the program was started"))
    result = run(monkeypatch, "scan", str(app), "--no-open", interactive=True)
    assert result.exit_code == 0, result.output
    assert "changed after confirmation" in result.output


def test_leas_alone_guides_a_person_and_remembers_the_project(app, private_home, monkeypatch):
    opened = []
    monkeypatch.setattr("webbrowser.open", opened.append)
    monkeypatch.setattr(module.provision, "installable", lambda: ())
    first = run(monkeypatch, interactive=True, answer=f'"{app}"')
    assert first.exit_code == 0, first.output
    assert "WHAT WAS CHECKED" in first.output and len(opened) == 1
    again = run(monkeypatch, interactive=True, answer="")
    assert again.exit_code == 0 and f"check this one again: {app}" in again.output and len(opened) == 2
    script = run(monkeypatch)
    assert script.exit_code == 2 and "WHAT WAS CHECKED" not in script.output


def test_nothing_is_downloaded_unless_a_person_types_yes(app, monkeypatch):
    monkeypatch.setattr(module.provision, "installable", lambda: (ToolId.GITLEAKS,))
    monkeypatch.setattr(module.provision, "install", lambda *a, **k: pytest.fail("a download was started"))
    for answer in ("", "no", "y"):
        skipped = run(monkeypatch, "--root", str(app), "setup", "--install", interactive=True, answer=answer)
        assert skipped.exit_code == 0 and "Nothing was downloaded." in skipped.output
    assert isinstance(run(monkeypatch, "--root", str(app), "setup", "--install", answer="yes").exception, LeasError)
    monkeypatch.setenv("LEAS_AGENT", "assistant")
    agent = run(monkeypatch, "--root", str(app), "setup", "--install", interactive=True, answer="yes")
    assert isinstance(agent.exception, LeasError)
