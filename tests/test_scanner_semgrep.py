"""Semgrep adapter tests (method semgrep).

Live tests run the real Semgrep CE (verified with 1.185.0) from a dedicated virtual
environment, using only the LEAS-authored rules bundled with LEAS. They are skipped unless
these variables are set:

* LEAS_TEST_SEMGREP: the python.exe in the Scripts directory (bin/python elsewhere) of
  the Semgrep virtual environment. The venv configuration, library and scripts trees and
  the base interpreter named in pyvenv.cfg are derived from it and pinned as components.
* LEAS_TEST_SEMGREP_RUNS: a directory for the run directories. Optional on hosts with a
  short temp path, but on Windows its 8.3 short path must leave each run's work directory
  at 79 characters or less, because semgrep-core creates an AF_UNIX socket in TMP.

The parser tests replay JSON captured from real Semgrep 1.185.0 runs of the fixture
projects below through this adapter's own command line (tests/fixtures/semgrep/captured/:
<case>.json as written by Semgrep, <case>.context.json naming the staged source directory,
snapshot files and exit code, version.stdout from the version command). The capture root
was rewritten to C:/leas-capture so no local path is stored. Expected findings come from
the "ruleid:" annotations in the fixture sources, each marking the line that follows.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath

import pytest
import yaml
from scanner_support import PRINCIPAL, live_tool, register, requirement

from leas.discovery import CHECKED_SUFFIXES
from leas.discovery import collect
from leas.models import FindingSeverity, Method, Observation, ToolId, ToolRegistration
from leas.scanners import registry, runner
from leas.scanners import semgrep as semgrep_adapter
from leas.scanners.base import (
    AdapterError,
    ProcessOutcome,
    RegistrationError,
    RegistrationRequest,
    ScanContext,
    Steps,
)
from leas.scanners.execute import ScanOutcome, clean_text, scan

FIXTURES = Path(__file__).parent / "fixtures" / "semgrep"
CAPTURED = FIXTURES / "captured"
VULNERABLE = FIXTURES / "vulnerable"
CLEAN = FIXTURES / "clean"
BROKEN = FIXTURES / "broken"
UNICODE = FIXTURES / "unicode"
ADAPTER = registry.adapter(ToolId.SEMGREP)
REGISTRATION = ToolRegistration(
    tool=ToolId.SEMGREP, executable=str(Path("python.exe").absolute()),
    executable_sha256="0" * 64, version="1.185.0",
    registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
)
ANNOTATION = re.compile(r"//\s*ruleid:\s*(.+)$")
# Source fragments from the vulnerable fixture that must never reach LEAS evidence.
SOURCE_FRAGMENTS = (
    "eval(expression)", "rejectUnauthorized: false", "__html: html", "SELECT * FROM users",
    "req.body.username", "userInput", "Access-Control-Allow-Credentials", "toString(36)",
)
REQUIRED_CWES = {95, 78, 79, 89, 943, 295, 614, 1004, 338, 942}


def annotations(project: Path) -> set[tuple[str, int, str]]:
    expected = set()
    for path in sorted(project.rglob("*")):
        if path.is_file() and path.suffix.lower() in CHECKED_SUFFIXES:
            name = path.relative_to(project).as_posix()
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                match = ANNOTATION.search(line)
                if match:
                    expected |= {(name, number + 1, rule.strip()) for rule in match.group(1).split(",")}
    return expected


def replay(case: str, tmp_path: Path, mutate=None, files: set[str] | None = None):
    recorded = json.loads((CAPTURED / f"{case}.context.json").read_text(encoding="utf-8"))
    report = (CAPTURED / f"{case}.json").read_bytes()
    if mutate is not None:
        document = json.loads(report)
        mutate(document)
        report = json.dumps(document).encode()
    work = tmp_path / "work"
    work.mkdir()
    (work / semgrep_adapter.OUTPUT.format(1)).write_bytes(report)
    (work / "stdout.bin").write_bytes(b"")
    (work / "stderr.bin").write_bytes(b"")
    context = ScanContext(
        method=Method.SEMGREP, requirement_id="LEAS-TEST-001",
        # Captured on Windows; PureWindowsPath keeps the prefix comparison host-independent.
        source=PureWindowsPath(recorded["source"]),  # type: ignore[arg-type]
        files=frozenset(recorded["files"] if files is None else files),
        technologies=(), work=work, environment=None, timeout=60,
    )
    outcome = ProcessOutcome(recorded["exit_code"], 1, work / "stdout.bin", work / "stderr.bin")
    return ADAPTER.interpret(context, REGISTRATION, outcome)


def test_replayed_vulnerable_report_matches_annotations(tmp_path: Path) -> None:
    result = replay("vulnerable", tmp_path)
    catalog = semgrep_adapter.catalog()
    assert result.complete and result.detail is None
    assert result.coverage == 16
    assert {(f.path, f.line, f.rule_id) for f in result.findings} == annotations(VULNERABLE)
    assert len(result.findings) == 46
    for finding in result.findings:
        rule = catalog[finding.rule_id]
        assert (finding.severity, finding.title, finding.cwe, finding.remediation) == (
            rule.severity, rule.title, rule.cwe, rule.remediation
        )
        assert finding.discriminator.isdigit()
    paths = {f.path for f in result.findings}
    # Ignore files, node_modules and nosemgrep comments in the target do not hide findings.
    assert {"src/legacy/old.js", "src/lib/eval.js", "node_modules/legacy-lib/index.js"} <= paths
    assert {("src/lib/eval.js", 14), ("src/lib/eval.js", 16)} <= {(f.path, f.line) for f in result.findings}
    assert "next.config.mts" in paths


def test_replayed_clean_report_is_complete_without_findings(tmp_path: Path) -> None:
    result = replay("clean", tmp_path)
    assert result.complete and result.findings == () and result.coverage == 6


def test_replayed_parse_error_is_incomplete(tmp_path: Path) -> None:
    result = replay("broken", tmp_path)
    assert not result.complete and len(result.findings) == 1
    assert result.detail is not None and "src/unfinished.ts" in result.detail
    assert "unfinished(value" not in result.detail
    # The issue found in the parsable file is reported, although the scan stays incomplete.
    assert result.detail == (
        "Semgrep could not fully check 1 of 2 files: 1 could not be fully read. "
        "Found 1 issue (1 high or critical). Affected: src/unfinished.ts."
    )


def test_a_function_that_semgrep_gave_up_on_makes_the_scan_incomplete(tmp_path: Path) -> None:
    recorded = json.loads((CAPTURED / "vulnerable.context.json").read_text(encoding="utf-8"))

    def give_up(document: dict) -> None:
        document["time"] = {"fixpoint_timeouts": [{
            "error_type": "Fixpoint timeout", "severity": "warn", "message": "untrusted text",
            "location": {"path": f"{recorded['source']}/src/client/dom.js"},
        }]}

    def add_untraced(document: dict) -> None:
        give_up(document)
        template = next(r for r in document["results"] if r["path"].replace("\\", "/").endswith("src/client/dom.js"))
        for path, line in (("src/client/dom.js", 1), ("src/client/dom.js", template["start"]["line"]),
                           ("src/lib/shell.js", 1)):
            document["results"].append({
                **template, "check_id": "leas-dom-html-injection-untraced", "path": f"{recorded['source']}/{path}",
                "start": {**template["start"], "line": line},
            })

    result = replay("vulnerable", tmp_path, add_untraced)
    assert not result.complete
    # The shape-only rules count in that file alone, and not where a line is reported already.
    untraced = [(f.path, f.line) for f in result.findings if f.rule_id.endswith("-untraced")]
    assert untraced == [("src/client/dom.js", 1)] and len(result.findings) == 47
    assert "src/client/dom.js" in result.detail and "untrusted text" not in result.detail
    assert b"src/client/dom.js [timeout]" in result.artifact


def test_live_report_names_the_functions_that_semgrep_gave_up_on(
    registration: ToolRegistration, runs: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = []
    original = type(ADAPTER).interpret

    def look(self, context, registration, outcome):
        seen.append(json.loads((context.work / semgrep_adapter.OUTPUT.format(1)).read_text(encoding="utf-8")))
        return original(self, context, registration, outcome)

    monkeypatch.setattr(type(ADAPTER), "interpret", look)
    scan_project(CLEAN, registration, runs)
    assert isinstance(seen[0]["time"]["fixpoint_timeouts"], list)


def test_one_problem_gives_one_finding(tmp_path: Path) -> None:
    def add(document: dict) -> None:
        results = document["results"]
        tls = next(r for r in results if r["check_id"] == "leas-tls-verification-disabled")
        token = next(r for r in results if r["check_id"] == "leas-insecure-random-token" and r["start"]["line"] == 6)
        low = "leas-tls-verification-disabled-outside-production"
        results += [
            # Same place: replaces the high finding. Another column: replaces nothing.
            {**tls, "check_id": low},
            {**tls, "check_id": low, "start": {**tls["start"], "col": tls["start"]["col"] + 1}},
            # Lines inside the function that is reported already.
            {**token, "start": {**token["start"], "line": 7, "col": 3}, "end": {**token["end"], "line": 7}},
            {**token, "start": {**token["start"], "col": 2}},
        ]

    result = replay("vulnerable", tmp_path, add)
    (tmp_path / "before").mkdir()
    before = replay("vulnerable", tmp_path / "before")
    seen = {(f.rule_id, f.path, f.line, f.discriminator) for f in result.findings}
    assert seen - {(f.rule_id, f.path, f.line, f.discriminator) for f in before.findings} == {
        ("leas-tls-verification-disabled-outside-production", "src/net/tls.cjs", 5, "31"),
        ("leas-tls-verification-disabled-outside-production", "src/net/tls.cjs", 5, "32"),
    }
    assert ("leas-tls-verification-disabled", "src/net/tls.cjs", 5, "31") not in seen
    assert len(result.findings) == len(before.findings) + 1
    low = next(f for f in result.findings if f.rule_id.endswith("-outside-production"))
    assert low.severity == FindingSeverity.LOW


def test_parse_error_without_partial_findings_reports_no_counts(tmp_path: Path) -> None:
    result = replay("broken", tmp_path, lambda document: document.update(results=[]))
    assert not result.complete and result.findings == ()
    assert result.detail == (
        "Semgrep could not fully check 1 of 2 files: 1 could not be fully read. Affected: src/unfinished.ts."
    )


def test_long_file_names_cannot_cut_off_the_partial_result_warning(tmp_path: Path) -> None:
    recorded = json.loads((CAPTURED / "broken.context.json").read_text(encoding="utf-8"))
    names = [f"src/{'/'.join(['nested'] * 14)}/{leaf}.ts" for leaf in ("first", "second")]

    def two_errors(document: dict) -> None:
        document["errors"] = [
            {**document["errors"][0], "path": f"{recorded['source']}/{name}"} for name in names
        ]

    result = replay("broken", tmp_path, two_errors, files={*recorded["files"], *names})
    # Evidence text is cut at 300 characters; the names get only what the counts leave.
    assert result.detail is not None and len(result.detail) <= 300
    assert result.detail.endswith("first.ts and 1 more.")
    assert clean_text(result.detail).startswith(
        "Semgrep could not fully check 2 of 4 files: 2 could not be fully read. "
        "Found 1 issue (1 high or critical). Affected: "
    )


def test_unscanned_required_file_is_incomplete(tmp_path: Path) -> None:
    def drop(document: dict) -> None:
        document["paths"]["scanned"] = [
            p for p in document["paths"]["scanned"] if not p.endswith("next.config.mts")
        ]

    result = replay("vulnerable", tmp_path, drop)
    assert not result.complete and result.coverage == 15
    assert "1 of 16" in result.detail and "next.config.mts" in result.detail


def test_skipped_rules_are_incomplete(tmp_path: Path) -> None:
    result = replay("clean", tmp_path, lambda d: d.update(skipped_rules=[{"rule_id": "x"}]))
    assert not result.complete and "skipped 1" in result.detail


def test_snapshot_without_javascript_is_incomplete(tmp_path: Path) -> None:
    def empty(document: dict) -> None:
        document["paths"]["scanned"] = []

    result = replay("clean", tmp_path, empty, files={"README.md"})
    assert not result.complete and result.coverage == 0


def relocated(value: object, source: str) -> object:
    """A captured value with each path below the capture's source copy as scans name it now."""
    if isinstance(value, dict):
        return {key: relocated(item, source) for key, item in value.items()}
    if isinstance(value, list):
        return [relocated(item, source) for item in value]
    if isinstance(value, str) and value.replace("\\", "/").startswith(source + "/"):
        return "..\\src\\" + value.replace("\\", "/")[len(source) + 1:].replace("/", "\\")
    return value


def batched(case: str, tmp_path: Path, batches: int, finished: int, edit=None):
    """Replay a captured report as Semgrep writes it when the files run in batches.

    The files are split in name order; only the first `finished` batches wrote a report, and
    `edit` changes each of those reports. The source copy and the work directory are siblings,
    as in a scan run.
    """
    recorded = json.loads((CAPTURED / f"{case}.context.json").read_text(encoding="utf-8"))
    document = relocated(json.loads((CAPTURED / f"{case}.json").read_bytes()), recorded["source"])
    names = sorted(semgrep_adapter.required_files(frozenset(recorded["files"])))
    size = -(-len(names) // batches)
    groups = [set(names[start:start + size]) for start in range(0, len(names), size)]
    assert len(groups) == batches

    def name(raw: object) -> str | None:
        return raw.replace("\\", "/")[len("../src/"):] if isinstance(raw, str) else None

    work = tmp_path / "work"
    work.mkdir()
    for number, group in enumerate(groups[:finished], 1):
        first = number == 1
        report = {
            **{key: value for key, value in document.items() if key != "time"},
            "results": [r for r in document["results"] if name(r["path"]) in group],
            "errors": [e for e in document["errors"] if name(e.get("path")) in group
                       or (first and not any(name(e.get("path")) in g for g in groups))],
            "paths": {**document["paths"],
                      "scanned": [p for p in document["paths"]["scanned"] if name(p) in group]},
            **({"time": document["time"]} if first and "time" in document else {}),
        }
        if edit is not None:
            edit(report)
        (work / semgrep_adapter.OUTPUT.format(number)).write_text(json.dumps(report), encoding="utf-8")
    context = ScanContext(
        method=Method.SEMGREP, requirement_id="LEAS-TEST-001", source=tmp_path / "src",
        files=frozenset(recorded["files"]), technologies=(), work=work, environment=None, timeout=60,
    )
    outcome = ProcessOutcome(0, 1, work / "stdout.bin", work / "stderr.bin", finished, batches)
    return ADAPTER.interpret(context, REGISTRATION, outcome), groups


def located(result) -> set[tuple[str, str | None, int | None, str]]:
    return {(f.rule_id, f.path, f.line, f.discriminator) for f in result.findings}


def test_prepare_names_every_file_once_in_batches(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(semgrep_adapter, "_short_path", lambda path: "C:\\short\\work")
    names = {f"src/f{index}.ts": "x\n" for index in range(5)}
    context = staged_project(tmp_path, {**names, "src/f.test.ts": "x\n", "README.md": "x\n"})
    expected = [str(Path("..", "src", name)) for name in sorted(names)]

    def targets(invocation) -> list[str]:
        return list(invocation.argv[invocation.argv.index("--quiet") + 1:])

    monkeypatch.setattr(semgrep_adapter, "_BATCH_FILES", 2)
    steps = ADAPTER.prepare(context, REGISTRATION).invocations
    assert [targets(step) for step in steps] == [expected[:2], expected[2:4], expected[4:]]
    assert [step.argv[step.argv.index("--output") + 1] for step in steps] == [
        str(context.work / f"semgrep-{number}.json") for number in (1, 2, 3)
    ]
    # Apart from the report name and the files, every batch runs the same command.
    fixed = {tuple(a for a in step.argv[:step.argv.index("--quiet")] if not a.endswith(".json"))
             for step in steps}
    assert len(fixed) == 1
    # A batch also ends where the next name would not fit the command line, as Windows counts it.
    monkeypatch.setattr(semgrep_adapter, "_BATCH_FILES", 500)
    (whole,) = ADAPTER.prepare(context, REGISTRATION).invocations
    fixed = len(subprocess.list2cmdline(whole.argv[:whole.argv.index("--quiet") + 1]))
    room = sum(len(subprocess.list2cmdline([name])) + 1 for name in expected[:3])
    monkeypatch.setattr(semgrep_adapter, "_COMMAND_LINE_LIMIT", fixed + room)
    steps = ADAPTER.prepare(context, REGISTRATION).invocations
    assert [targets(step) for step in steps] == [expected[:3], expected[3:]]
    assert max(len(subprocess.list2cmdline(step.argv)) for step in steps) == fixed + room
    monkeypatch.setattr(semgrep_adapter, "_COMMAND_LINE_LIMIT", fixed + room - 1)
    steps = ADAPTER.prepare(context, REGISTRATION).invocations
    assert [targets(step) for step in steps] == [expected[:2], expected[2:4], expected[4:]]


def test_a_name_that_needs_quotes_counts_its_quotes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(semgrep_adapter, "_short_path", lambda path: "C:\\short\\work")
    context = staged_project(tmp_path, {"src/my file.ts": "x\n", "src/other.ts": "x\n"})
    (whole,) = ADAPTER.prepare(context, REGISTRATION).invocations
    length = len(subprocess.list2cmdline(whole.argv))
    spaced = next(arg for arg in whole.argv if arg.endswith("my file.ts"))
    assert f'"{spaced}"' in subprocess.list2cmdline(whole.argv)
    monkeypatch.setattr(semgrep_adapter, "_COMMAND_LINE_LIMIT", length - 1)
    steps = ADAPTER.prepare(context, REGISTRATION).invocations
    assert len(steps) == 2
    assert all(len(subprocess.list2cmdline(step.argv)) < length for step in steps)


def test_prepare_without_required_files_walks_the_copy(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(semgrep_adapter, "_short_path", lambda path: "C:\\short\\work")
    context = staged_project(tmp_path, {"README.md": "x\n"})
    (step,) = ADAPTER.prepare(context, REGISTRATION).invocations
    assert step.argv[-1] == str(context.source)


def test_batches_add_up_to_the_whole_scan(tmp_path: Path) -> None:
    (tmp_path / "whole").mkdir()
    whole = replay("vulnerable", tmp_path / "whole")
    result, _ = batched("vulnerable", tmp_path, 3, 3)
    assert result.complete and result.coverage == 16
    assert located(result) == located(whole) and len(result.findings) == 46


def test_time_running_out_keeps_the_finished_batches_but_never_passes(tmp_path: Path) -> None:
    (tmp_path / "whole").mkdir()
    whole = replay("vulnerable", tmp_path / "whole")
    result, groups = batched("vulnerable", tmp_path, 3, 1)
    assert not result.complete and result.coverage == len(groups[0])
    # What the finished batch found is kept; nothing of the other batches is claimed.
    assert located(result) == {f for f in located(whole) if f[1] in groups[0]} != set()
    serious = sum(f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL) for f in result.findings)
    assert result.detail == (
        f"The scan time ran out: Semgrep analyzed {len(groups[0])} of 16 JavaScript or TypeScript "
        "files. Allow more time with --scan-timeout SECONDS. "
        f"Found {len(result.findings)} issues ({serious} high or critical)."
    )
    text = (result.artifact or b"").decode("utf-8")
    assert "The scan time ran out before Semgrep analyzed every file" in text
    assert "Hint: allow more time with --scan-timeout SECONDS" in text
    assert f"Required files: 16; Semgrep reported {len(groups[0])} of them as scanned" in text


def test_unread_files_never_pass_even_when_nothing_was_found(tmp_path: Path) -> None:
    result, groups = batched("clean", tmp_path, 2, 1)
    assert not result.complete and result.findings == ()
    assert result.detail == (
        f"The scan time ran out: Semgrep analyzed {len(groups[0])} of 6 JavaScript or TypeScript "
        "files. Allow more time with --scan-timeout SECONDS."
    )


def test_a_rule_skipped_in_every_batch_is_counted_once(tmp_path: Path) -> None:
    def skip(report: dict) -> None:
        report["skipped_rules"] = [{"rule_id": "x", "details": "y"}]

    result, _ = batched("clean", tmp_path, 3, 3, skip)
    assert not result.complete and result.detail == "Semgrep skipped 1 LEAS rule(s)."
    # Also when each batch gives a different reason.
    reasons = iter(range(3))

    def skip_for_another_reason(report: dict) -> None:
        report["skipped_rules"] = [{"rule_id": "x", "details": f"reason {next(reasons)}"}]

    (tmp_path / "reasons").mkdir()
    result, _ = batched("clean", tmp_path / "reasons", 3, 3, skip_for_another_reason)
    assert result.detail == "Semgrep skipped 1 LEAS rule(s)."


@pytest.mark.parametrize("path", ["..\\src\\..\\outside.js", "..\\other\\src\\a.js", "..\\src\\"])
def test_batch_paths_outside_the_snapshot_are_rejected(tmp_path: Path, path: str) -> None:
    with pytest.raises(AdapterError):
        batched("clean", tmp_path, 2, 2, lambda report: report["paths"]["scanned"].append(path))


@pytest.mark.parametrize("mutate", [
    lambda d: d["results"][0].update(check_id="javascript.lang.security.audit.eval"),
    lambda d: d["results"][0].update(path="C:\\elsewhere\\x.js"),
    lambda d: d["results"][0].update(start={"line": "3"}),
    lambda d: d["paths"]["scanned"].append("C:\\elsewhere\\y.js"),
    lambda d: d.update(version="1.184.0"),
    lambda d: d.update(results={}),
    lambda d: d.pop("paths"),
])
def test_unexpected_report_content_is_rejected(tmp_path: Path, mutate) -> None:
    with pytest.raises(AdapterError):
        replay("vulnerable", tmp_path, mutate)


@pytest.mark.parametrize("check_id", [[], {}, ["javascript"], None, 7, True])
def test_rule_ids_that_are_not_strings_are_rejected(tmp_path: Path, check_id: object) -> None:
    # An unhashable value used to raise TypeError out of the membership test instead.
    with pytest.raises(AdapterError):
        replay("vulnerable", tmp_path, lambda d: d["results"][0].update(check_id=check_id))


@pytest.mark.parametrize("payload", [b"", b"[]", b'{"results": [', b"\xff\xfe"])
def test_malformed_report_is_rejected(tmp_path: Path, payload: bytes) -> None:
    (tmp_path / semgrep_adapter.OUTPUT.format(1)).write_bytes(payload)
    context = ScanContext(
        method=Method.SEMGREP, requirement_id="LEAS-TEST-001", source=tmp_path / "src",
        files=frozenset({"a.js"}), technologies=(), work=tmp_path, environment=None, timeout=60,
    )
    outcome = ProcessOutcome(0, 1, tmp_path / "semgrep.json", tmp_path / "semgrep.json")
    with pytest.raises(AdapterError):
        ADAPTER.interpret(context, REGISTRATION, outcome)


def test_version_parsing() -> None:
    assert ADAPTER.parse_version((CAPTURED / "version.stdout").read_bytes(), b"") == "1.185.0"
    with pytest.raises(RegistrationError):
        ADAPTER.parse_version(b"semgrep: command failed\r\n", b"")
    ADAPTER.check_version("1.185.0")
    with pytest.raises(RegistrationError):
        ADAPTER.check_version("1.184.0")


def test_bundled_rules_are_leas_authored_and_cover_required_weaknesses() -> None:
    document = yaml.safe_load(semgrep_adapter.rules_bytes())
    catalog = semgrep_adapter.catalog()
    assert [rule["id"] for rule in document["rules"]] == list(catalog)
    assert all(rule_id.startswith("leas-") for rule_id in catalog)
    assert all(set(rule["languages"]) == {"javascript", "typescript"} for rule in document["rules"])
    assert REQUIRED_CWES <= {cwe for rule in catalog.values() for cwe in rule.cwe}


def staged_project(tmp_path: Path, names: dict[str, str]) -> ScanContext:
    source = tmp_path / "src"
    for name, text in names.items():
        (source / name).parent.mkdir(parents=True, exist_ok=True)
        (source / name).write_text(text, encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    return ScanContext(
        method=Method.SEMGREP, requirement_id="LEAS-TEST-001", source=source,
        files=frozenset(names), technologies=(), work=work, environment=None, timeout=60,
    )


def test_prepare_disables_target_suppressions_and_telemetry(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(semgrep_adapter, "_short_path", lambda path: "C:\\short\\work")
    context = staged_project(tmp_path, {
        "a.js": "x\n", "lib/b.d.ts": "x\n", "c.mts": "x\n", "d.cts": "x\n", "E.JS": "x\n",
        "notes.md": "x\n", ".semgrepignore": "*\n", "sub/.semgrepignore": "*\n",
    })
    prepared = ADAPTER.prepare(context, REGISTRATION)
    assert isinstance(prepared, Steps) and len(prepared.invocations) == 1
    invocation = prepared.invocations[0]
    argv = invocation.argv
    # UTF-8 mode must precede -I, which ignores PYTHONUTF8 and so leaves Windows on cp1252.
    assert argv[:8] == (
        REGISTRATION.executable, "-X", "utf8", "-I", "-B", "-m", semgrep_adapter.ENTRY, "scan"
    )
    for flag in ("--disable-nosem", "--no-git-ignore", "--novcs", "--x-ignore-semgrepignore-files",
                 "--oss-only", "--disable-version-check", "--scan-unknown-extensions", "--json"):
        assert flag in argv
    assert argv[argv.index("--metrics") + 1] == "off"
    assert argv[argv.index("--max-target-bytes") + 1] == "0"
    config = Path(argv[argv.index("--config") + 1])
    assert config.parent == context.work and config.read_bytes() == semgrep_adapter.rules_bytes()
    # Every required file by name, relative to the working directory, which is the work directory.
    assert invocation.cwd == context.work
    assert argv[argv.index("--output") + 1] == str(context.work / "semgrep-1.json")
    assert argv[argv.index("--quiet") + 1:] == tuple(
        str(Path("..", "src", n)) for n in ("E.JS", "a.js", "c.mts", "d.cts", "lib/b.d.ts")
    )
    assert not (context.source / ".semgrepignore").exists()
    assert not (context.source / "sub" / ".semgrepignore").exists()
    assert invocation.env["SEMGREP_SEND_METRICS"] == "off"
    assert invocation.env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
    if sys.platform == "win32":
        assert invocation.env["TMP"] == invocation.env["TEMP"] == "C:\\short\\work"
    assert invocation.success_codes == frozenset({0})


@pytest.mark.skipif(sys.platform != "win32", reason="The temp path limit applies on Windows.")
def test_prepare_rejects_temp_path_semgrep_cannot_use(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(semgrep_adapter, "_short_path", lambda path: "C:\\" + "x" * 77)
    with pytest.raises(AdapterError):
        ADAPTER.prepare(staged_project(tmp_path, {"a.js": "x\n"}), REGISTRATION)


def venv_layout(root: Path, *, system_site: str = "false", core: bool = True) -> Path:
    """Directory layout of a virtual environment, for registration validation only."""
    windows = sys.platform == "win32"
    home = root / "base" if windows else root / "base" / "bin"
    venv = root / "venv"
    scripts = venv / ("Scripts" if windows else "bin")
    packages = venv / ("Lib" if windows else "lib/python3.12") / "site-packages"
    for directory in (home, scripts, packages / "semgrep" / "bin"):
        directory.mkdir(parents=True)
    (home / ("python.exe" if windows else "python3")).write_bytes(b"")
    executable = scripts / ("python.exe" if windows else "python")
    executable.write_bytes(b"")
    if core:
        (packages / "semgrep" / "bin" / ("semgrep-core.exe" if windows else "semgrep-core")).write_bytes(b"")
    (venv / "pyvenv.cfg").write_text(
        f"home = {home}\ninclude-system-site-packages = {system_site}\nversion = 3.12.10\n",
        encoding="utf-8",
    )
    return executable.resolve()


def test_normalize_derives_pinned_environment(tmp_path: Path) -> None:
    executable = venv_layout(tmp_path)
    venv = executable.parent.parent
    normalized = ADAPTER.normalize(RegistrationRequest(executable, None, {}, {}))
    assert normalized.settings == {}
    assert normalized.components == {
        "venv-config": venv / "pyvenv.cfg",
        "venv-lib": venv / ("Lib" if sys.platform == "win32" else "lib"),
        "venv-scripts": executable.parent,
        "python-home": (tmp_path / "base").resolve(),
    }
    confirmed = ADAPTER.normalize(RegistrationRequest(executable, None, {"venv-lib": normalized.components["venv-lib"]}, {}))
    assert confirmed == normalized


@pytest.mark.parametrize("case", [
    "system-site", "no-core", "unknown-component", "foreign-component", "settings", "data-dir",
    "not-in-venv",
])
def test_normalize_rejects_unpinnable_environments(tmp_path: Path, case: str) -> None:
    executable = venv_layout(
        tmp_path, system_site="true" if case == "system-site" else "false", core=case != "no-core"
    )
    components: dict[str, Path] = {}
    settings: dict[str, str] = {}
    data_dir = None
    if case == "unknown-component":
        components = {"semgrep-rules": tmp_path}
    elif case == "foreign-component":
        components = {"python-home": executable.parent}
    elif case == "settings":
        settings = {"config": "auto"}
    elif case == "data-dir":
        data_dir = tmp_path
    elif case == "not-in-venv":
        executable = (tmp_path / "base").resolve()
        executable = next(p for p in executable.rglob("python*") if p.is_file())
    with pytest.raises(RegistrationError):
        ADAPTER.normalize(RegistrationRequest(executable, data_dir, components, settings))


# Live tests against the real Semgrep installation.


@pytest.fixture(scope="module")
def registration(tmp_path_factory: pytest.TempPathFactory) -> ToolRegistration:
    executable = live_tool("LEAS_TEST_SEMGREP")
    return register(ToolId.SEMGREP, executable, tmp_path_factory.mktemp("semgrep-register"))


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory) -> Path:
    live_tool("LEAS_TEST_SEMGREP")
    value = os.environ.get("LEAS_TEST_SEMGREP_RUNS")
    path = Path(value).resolve() if value else tmp_path_factory.mktemp("runs")
    if sys.platform == "win32":
        # Measure a directory shaped like a run's work directory: <runs>\<32 hex>\work.
        probe = path / secrets.token_hex(16)
        (probe / "work").mkdir(parents=True)
        try:
            length = len(semgrep_adapter._short_path(probe / "work"))
        finally:
            shutil.rmtree(probe)
        if length > semgrep_adapter.MAX_WINDOWS_TEMP:
            pytest.fail("Set LEAS_TEST_SEMGREP_RUNS to a directory with a shorter (8.3) path.")
    return path


def scan_project(project: Path, registration: ToolRegistration, runs: Path) -> ScanOutcome:
    key = secrets.token_bytes(32)
    root = project.resolve()
    before = set(runs.iterdir())
    outcome = scan(
        requirement=requirement(Method.SEMGREP), policy_fingerprint="0" * 64, root=root,
        snapshot=collect(root, key, 120), key=key, registration=registration,
        environment=None, runs=runs, timeout=900, stage_timeout=120,
    )
    assert set(runs.iterdir()) == before, "the private run directory was not removed"
    return outcome


def test_live_registration_pins_the_environment(registration: ToolRegistration) -> None:
    executable = Path(registration.executable)
    assert registration.version == "1.185.0"
    assert executable.name.lower().startswith("python")
    names = {component.name: Path(component.path) for component in registration.components}
    assert set(names) == set(semgrep_adapter.COMPONENTS)
    assert names["venv-scripts"] == executable.parent
    assert names["venv-config"] == executable.parent.parent / "pyvenv.cfg"
    registry.verify(registration)


def test_live_vulnerable_project(registration: ToolRegistration, runs: Path) -> None:
    outcome = scan_project(VULNERABLE, registration, runs)
    evidence = outcome.evidence
    assert evidence.observation == Observation.SCAN_COMPLETED, evidence.detail
    assert evidence.tool_run.exit_code == 0 and evidence.findings.coverage == 16
    found = {(f.location.path, f.location.line, f.rule_id) for f in outcome.findings}
    assert found == annotations(VULNERABLE)
    catalog = semgrep_adapter.catalog()
    for finding in outcome.findings:
        rule = catalog[finding.rule_id]
        assert (finding.severity, finding.title, finding.cwe) == (
            rule.severity, rule.title, tuple(sorted(rule.cwe))
        )
    # The target's .semgrepignore (src/legacy/, src/lib/eval.js), node_modules and its
    # nosemgrep / nosem comments (eval.js lines 14 and 16) suppress nothing.
    assert "src/legacy/\nsrc/lib/eval.js\n" in (VULNERABLE / ".semgrepignore").read_text(encoding="utf-8")
    assert {"src/legacy/old.js", "src/lib/eval.js", "node_modules/legacy-lib/index.js"} <= {
        path for path, _, _ in found
    }
    assert {("src/lib/eval.js", 14), ("src/lib/eval.js", 16)} <= {(p, n) for p, n, _ in found}
    assert evidence.findings.high > 0 and evidence.findings.medium > 0
    recorded = evidence.model_dump_json() + "".join(f.model_dump_json() for f in outcome.findings)
    fixture_text = "".join(
        p.read_text(encoding="utf-8") for p in VULNERABLE.rglob("*") if p.is_file()
    )
    for fragment in SOURCE_FRAGMENTS:
        assert fragment in fixture_text and fragment not in recorded


def test_live_clean_project(registration: ToolRegistration, runs: Path) -> None:
    outcome = scan_project(CLEAN, registration, runs)
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED, outcome.evidence.detail
    assert outcome.findings == ()
    assert outcome.evidence.findings.coverage == 6


def live_found(outcome: ScanOutcome) -> list[tuple[str, int | None, str]]:
    return sorted((f.location.path, f.location.line, f.rule_id) for f in outcome.findings or ())


def test_live_batches_find_what_one_run_finds(
    registration: ToolRegistration, runs: Path, monkeypatch
) -> None:
    whole = scan_project(VULNERABLE, registration, runs)
    commands = []
    run = runner.run

    def counted(invocation, **kwargs):
        commands.append(invocation)
        return run(invocation, **kwargs)

    monkeypatch.setattr(semgrep_adapter, "_BATCH_FILES", 5)
    monkeypatch.setattr(runner, "run", counted)
    split = scan_project(VULNERABLE, registration, runs)
    # Sixteen files in batches of five.
    assert len(commands) == 4
    assert split.evidence.observation == Observation.SCAN_COMPLETED, split.evidence.detail
    assert split.evidence.findings.coverage == 16
    assert live_found(split) == live_found(whole) and len(live_found(whole)) == 46


def test_live_time_running_out_keeps_the_first_batch(
    registration: ToolRegistration, runs: Path, monkeypatch
) -> None:
    whole = scan_project(VULNERABLE, registration, runs)
    commands = []
    run = runner.run

    def second_runs_out(invocation, **kwargs):
        commands.append(invocation)
        if len(commands) == 2:
            raise runner.ToolTimeout
        return run(invocation, **kwargs)

    monkeypatch.setattr(semgrep_adapter, "_BATCH_FILES", 8)
    monkeypatch.setattr(runner, "run", second_runs_out)
    outcome = scan_project(VULNERABLE, registration, runs)
    assert len(commands) == 2
    evidence = outcome.evidence
    assert evidence.observation == Observation.INCOMPLETE and evidence.findings is None
    assert evidence.detail.startswith(
        "The scan time ran out: Semgrep analyzed 8 of 16 JavaScript or TypeScript files. "
        "Allow more time with --scan-timeout SECONDS. Found "
    )
    snapshot = collect(VULNERABLE.resolve(), secrets.token_bytes(32), 120)
    first = set(sorted(semgrep_adapter.required_files(frozenset(snapshot.digests)))[:8])
    kept = live_found(outcome)
    assert kept and kept == [f for f in live_found(whole) if f[0] in first]
    assert outcome.artifact is not None
    assert b"The scan time ran out before Semgrep analyzed every file" in outcome.artifact


def test_live_partial_parse_is_incomplete(registration: ToolRegistration, runs: Path) -> None:
    outcome = scan_project(BROKEN, registration, runs)
    assert outcome.evidence.observation == Observation.INCOMPLETE
    assert len(outcome.findings or ()) == 1
    assert "src/unfinished.ts" in outcome.evidence.detail
    assert "Found 1 issue (1 high or critical)." in outcome.evidence.detail


def test_live_non_ascii_parse_error_is_incomplete_not_a_crash(
    registration: ToolRegistration, runs: Path
) -> None:
    # A bare "&" in JSX text is a parse error whose message quotes the "→" that follows it.
    # Without UTF-8 mode Semgrep dies writing that message to its report on Windows (exit 2,
    # empty file), which LEAS can only report as a failed tool run.
    assert "\u2192" in (UNICODE / "src" / "notice.tsx").read_text(encoding="utf-8")
    outcome = scan_project(UNICODE, registration, runs)
    evidence = outcome.evidence
    assert evidence.observation == Observation.INCOMPLETE, evidence.detail
    assert evidence.tool_run.exit_code == 0
    assert outcome.findings is None
    assert "src/notice.tsx" in evidence.detail
    assert "\u2192" not in evidence.model_dump_json(ensure_ascii=False)


@pytest.mark.skipif(sys.platform != "win32", reason="The temp path limit applies on Windows.")
def test_live_long_run_directory_fails_closed(registration: ToolRegistration, runs: Path) -> None:
    # Eight-character names have no shorter 8.3 alias, so the temp path stays too long while
    # the staged files stay within MAX_PATH.
    base = runs / ("l" + secrets.token_hex(3))
    nested = base.joinpath(*["d1234567"] * 6)
    nested.mkdir(parents=True)
    try:
        outcome = scan_project(CLEAN, registration, nested)
    finally:
        shutil.rmtree(base)
    assert outcome.evidence.observation == Observation.TOOL_FAILED
    assert outcome.evidence.detail is not None
    assert "too long for Semgrep" in outcome.evidence.detail
    assert outcome.evidence.tool_run.exit_code is None
    assert outcome.findings is None


def test_live_tampered_environment_is_unavailable(runs: Path) -> None:
    executable = live_tool("LEAS_TEST_SEMGREP").resolve()
    # Copied next to the run directories: the venv's deepest paths exceed MAX_PATH under the
    # pytest temp root. The real installation is never modified.
    base = runs / ("t" + secrets.token_hex(3))
    try:
        shutil.copytree(executable.parent.parent, base / "venv")
        copied = base / "venv" / executable.parent.name / executable.name
        tampered = register(ToolId.SEMGREP, copied, base / "register")
        registry.verify(tampered)
        library = Path(dict((c.name, c.path) for c in tampered.components)["venv-lib"])
        site = next(library.glob("site-packages" if sys.platform == "win32" else "python3.*/site-packages"))
        # A .pth file runs at interpreter start-up, so adding one must invalidate the registration.
        (site / "leas-tamper.pth").write_text("# added after registration\n", encoding="utf-8")
        outcome = scan_project(VULNERABLE, tampered, runs)
    finally:
        shutil.rmtree(base)
    assert outcome.evidence.observation == Observation.TOOL_UNAVAILABLE
    assert outcome.findings is None
