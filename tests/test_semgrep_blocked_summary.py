"""Semgrep blocked-scan summary tests (method semgrep).

Semgrep analysis errors keep a scan incomplete, while its partial matches are still findings. The
adapter attaches a bounded, cleaned and non-authoritative summary to that incomplete result, so an
operator can see which files failed to parse and what the partial analysis found.

Unit tests replay fabricated reports through the adapter. The live tests run the real Semgrep CE
(verified with 1.185.0) and need the variables described in test_scanner_semgrep.py; they are
skipped unless LEAS_TEST_SEMGREP is set.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import secrets
import shutil
import sys
from collections import Counter
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath

import pytest
from scanner_support import PRINCIPAL, live_tool, register, requirement

from leas.discovery import collect
from leas.models import SEVERITY_RANK, FindingSeverity, Method, Observation, ToolId, ToolRegistration
from leas.scanners import registry, runner, staging
from leas.scanners import semgrep as semgrep_adapter
from leas.scanners.base import AdapterError, ProcessOutcome, RawFinding, ScanContext, ScanResult
from leas.scanners.execute import DETAIL_LIMIT, ScanOutcome, scan

ADAPTER = registry.adapter(ToolId.SEMGREP)
REGISTRATION = ToolRegistration(
    tool=ToolId.SEMGREP, executable=str(Path("python.exe").absolute()),
    executable_sha256="0" * 64, version="1.185.0",
    registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
)
CAPTURED = Path(__file__).parent / "fixtures" / "semgrep" / "captured"
SOURCE = "C:/leas-capture/src"
# Stands for source code that Semgrep quotes in its messages; it must never reach LEAS output.
QUOTED = "eval(quotedUserInput)"
HEAD = "LEAS Semgrep blocked-scan summary (non-authoritative)"
# The start of the hint for lines that Semgrep could not read.
HINT = "Hint: lines Semgrep could not read are often newer or unusual syntax"
FILES = "Files with analysis errors:"
BY_RULE = "Partial matches by rule:"
LOCATIONS = "Top partial-match locations (path:line rule):"
SLOW_FILES = "Slowest files (size, seconds over all tries):"
SLOW_RULES = "Slowest rules (seconds over all files):"
CHANGING = "Issues that can change between runs (path:line rule):"
# Every line outside the indented lists starts with one of these.
FIXED = (
    "LEAS Semgrep", "LEAS records", "Semgrep reported", "The scan time ran out", "Partial matches",
    "This summary", "Hint:", "Analysis errors:", "Problems by kind:", "Tried again with more time:",
    "Required files:", "Issues that can change between runs", FILES, BY_RULE, LOCATIONS, SLOW_FILES,
    SLOW_RULES,
)
# Control, bidirectional, zero-width and line-separator characters, and a line feed.
HIDDEN = re.compile("[\x00-\x09\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]")
# Rules that are not the bundled ones: five severities in turn, and more than the rule cap.
SYNTHETIC = {
    f"leas-test-{index:02}": semgrep_adapter.Rule(
        tuple(FindingSeverity)[index % 5], "A weakness", (95,), "Fix it."
    )
    for index in range(30)
}


@pytest.fixture
def synthetic(monkeypatch: pytest.MonkeyPatch) -> dict[str, semgrep_adapter.Rule]:
    monkeypatch.setattr(semgrep_adapter, "catalog", lambda: SYNTHETIC)
    return SYNTHETIC


def at(name: str) -> str:
    return f"{SOURCE}/{name}"


def error(path: object, kind: object = "Syntax error") -> dict[str, object]:
    return {"code": 3, "level": "error", "message": QUOTED, "path": path, "type": kind}


def match(name: str, line: object, rule: str, column: object = 1) -> dict[str, object]:
    return {
        "check_id": rule, "path": at(name), "start": {"line": line, "col": column},
        "end": {"line": line, "col": 40},
        # Whatever Semgrep claims about a match is ignored: the severity comes from LEAS's rules.
        "extra": {
            "message": QUOTED, "lines": QUOTED, "severity": "INFO",
            "metadata": {"leas_severity": "info", "message": QUOTED},
        },
    }


def replay(
    tmp_path: Path, files: list[str], errors: list[object] | None = None,
    results: list[object] | None = None, scanned: list[str] | None = None,
) -> ScanResult:
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    report = {
        "version": REGISTRATION.version, "results": results or [], "errors": errors or [],
        "skipped_rules": [],
        "paths": {"scanned": [at(name) for name in (files if scanned is None else scanned)]},
    }
    (work / semgrep_adapter.OUTPUT.format(1)).write_text(json.dumps(report), encoding="utf-8")
    (work / "stdout.bin").write_bytes(b"")
    (work / "stderr.bin").write_bytes(b"")
    context = ScanContext(
        method=Method.SEMGREP, requirement_id="LEAS-TEST-001",
        # PureWindowsPath keeps the prefix comparison independent of the host.
        source=PureWindowsPath(SOURCE),  # type: ignore[arg-type]
        files=frozenset(files), technologies=(), work=work, environment=None, timeout=60,
    )
    outcome = ProcessOutcome(1, 1, work / "stdout.bin", work / "stderr.bin")
    return ADAPTER.interpret(context, REGISTRATION, outcome)


def lines_of(result: ScanResult) -> list[str]:
    assert result.artifact is not None and result.artifact_media_type == "text/plain"
    text = result.artifact.decode("utf-8")
    assert text.endswith("\n") and not HIDDEN.search(text[:-1])
    lines = text[:-1].split("\n")
    assert all(line.startswith("  ") or line.startswith(FIXED) for line in lines), lines
    return lines


def hinted(lines: list[str], start: str) -> bool:
    return any(line.startswith(start) for line in lines)


def under(lines: list[str], title: str) -> list[str]:
    start = lines.index(title) + 1
    end = start
    while end < len(lines) and lines[end].startswith("  "):
        end += 1
    return lines[start:end]


def test_a_complete_scan_has_no_summary(tmp_path: Path, synthetic) -> None:
    names = ["src/a.js", "src/b.ts"]
    clean = replay(tmp_path, names)
    assert clean.complete and clean.findings == () and clean.artifact is None
    found = replay(tmp_path, names, results=[match("src/a.js", 3, "leas-test-01")])
    assert found.complete and [(f.path, f.line) for f in found.findings] == [("src/a.js", 3)]
    assert found.artifact is None and found.artifact_media_type is None


def test_errors_without_partial_matches_name_the_files_and_the_kind_of_error(tmp_path: Path) -> None:
    names = ["src/a.js", "src/b.ts", "vendor/c.min.js", "vendor/ok.js"]
    partial = ["PartialParsing", [{"path": at("vendor/c.min.js"), "start": {"line": 1}}]]
    errors = [
        error(at("vendor/c.min.js"), partial), error(at("src/b.ts"), "Syntax error"),
        error(at("src/b.ts"), "Lexical error"), error(at("src/a.js"), "Timeout"),
    ]
    result = replay(tmp_path, names, errors)
    # Blocking is exactly what it was: incomplete and no finding; the text counts the files by
    # what went wrong. No retry ran here, so a longer scan time may still help.
    assert not result.complete and result.findings == () and result.coverage == 4
    assert set(result.skipped_files) == set(names[:3])
    assert "timeout" in result.skipped_files["src/a.js"]
    assert result.detail == (
        "Semgrep could not fully check 3 of 4 files: 1 ran out of time (not all could be tried "
        "again; a longer --scan-timeout may help); 2 could not be fully read. "
        "Affected: src/a.js, src/b.ts and 1 more."
    )
    lines = lines_of(result)
    assert lines[0] == HEAD and hinted(lines, HINT)
    assert hinted(lines, "Hint: not every file that ran out of time could be tried again")
    assert "Analysis errors: 4 in 3 file(s); 0 not tied to a snapshot file" in lines
    assert (
        "Problems by kind: lexical error 1 file(s), partial parse 1 file(s), syntax error 1 file(s), "
        "timeout 1 file(s)"
    ) in lines
    assert "Required files: 4; Semgrep reported 4 of them as scanned" in lines
    assert "Partial matches: 0 (critical 0, high 0, medium 0, low 0, info 0)" in lines
    assert under(lines, FILES) == [
        "  src/a.js [timeout]", "  src/b.ts [lexical error, syntax error]",
        "  vendor/c.min.js [partial parse] could not read line 1",
    ]
    assert BY_RULE not in lines and LOCATIONS not in lines
    text = "\n".join(lines)
    assert "never resolves an earlier finding" in text and "changes no state" in text


def test_a_long_list_of_affected_files_is_cut_between_names(tmp_path: Path) -> None:
    names = [f"apps/{letter * 90}/page.tsx" for letter in "abcdef"]
    result = replay(tmp_path, names, [error(at(name), "Timeout") for name in names])
    # The evidence text keeps whole names and says how many more there are, so a later cut at
    # the evidence limit never shows half a path.
    assert result.detail is not None and len(result.detail) <= DETAIL_LIMIT
    listed = result.detail.partition(" Affected: ")[2]
    assert listed.endswith(" and 5 more.")
    assert listed.removesuffix(" and 5 more.") in names

@pytest.mark.parametrize("kind,label", [
    ("Syntax error", "syntax error"), ("Other syntax error", "syntax error"),
    ("AST builder error", "syntax error"), ("Lexical error", "lexical error"),
    ("Timeout", "timeout"), ("Fixpoint timeout", "timeout"),
    ("Timeout during interfile analysis", "timeout"), ("Out of memory", "out of memory"),
    ("OOM during interfile analysis", "out of memory"), ("Stack overflow", "stack overflow"),
    (["PartialParsing", [{"path": "x"}]], "partial parse"), (["PartialParsing"], "partial parse"),
    ("Rule parse error", "other"), (["PatternParseError", ["x"]], "other"),
    ("Internal matching error", "other"), ("SemgrepError", "other"),
])
def test_error_types_become_a_short_closed_set_of_labels(
    tmp_path: Path, kind: object, label: str
) -> None:
    lines = lines_of(replay(tmp_path, ["a.js"], [error(at("a.js"), kind)]))
    assert under(lines, FILES) == [f"  a.js [{label}]"]


def test_partial_matches_are_counted_when_no_error_names_a_snapshot_file(
    tmp_path: Path, synthetic
) -> None:
    names = ["src/a.js", "src/b.ts"]
    errors = [error("C:/elsewhere/x.js"), error(None), {}]
    results = [match("src/a.js", 7, "leas-test-01"), match("src/b.ts", 9, "leas-test-02")]
    result = replay(tmp_path, names, errors, results)
    assert not result.complete and [f.path for f in result.findings] == ["src/a.js", "src/b.ts"]
    assert result.detail == (
        "Semgrep reported 3 analysis error(s), so the scan is incomplete. "
        "Found 2 issues (1 high or critical)."
    )
    lines = lines_of(result)
    assert "Analysis errors: 3 in 0 file(s); 3 not tied to a snapshot file" in lines
    assert "Partial matches: 2 (critical 0, high 1, medium 1, low 0, info 0)" in lines
    assert FILES not in lines
    assert under(lines, BY_RULE) == ["  leas-test-01 (high): 1", "  leas-test-02 (medium): 1"]
    assert under(lines, LOCATIONS) == [
        "  src/a.js:7 leas-test-01 (high)", "  src/b.ts:9 leas-test-02 (medium)",
    ]


def test_errors_with_partial_matches_rank_by_rule_and_by_severity(tmp_path: Path, synthetic) -> None:
    names = ["src/a.js", "src/b.ts", "src/c.js"]
    results = [
        match("src/a.js", 10, "leas-test-00", 1), match("src/a.js", 10, "leas-test-00", 9),
        match("src/a.js", 4, "leas-test-01"), match("src/b.ts", 2, "leas-test-01"),
        match("src/b.ts", 3, "leas-test-02"), match("src/b.ts", 8, "leas-test-03"),
        match("src/b.ts", 9, "leas-test-04"),
    ]
    result = replay(tmp_path, names, [error(at("src/c.js"))], results)
    assert not result.complete and len(result.findings) == 7 and result.coverage == 3
    assert result.detail == (
        "Semgrep could not fully check 1 of 3 files: 1 could not be fully read. "
        "Found 7 issues (4 high or critical). Affected: src/c.js."
    )
    lines = lines_of(result)
    assert "Partial matches: 7 (critical 2, high 2, medium 1, low 1, info 1)" in lines
    assert under(lines, FILES) == ["  src/c.js [syntax error]"]
    assert under(lines, BY_RULE) == [
        "  leas-test-00 (critical): 2", "  leas-test-01 (high): 2", "  leas-test-02 (medium): 1",
        "  leas-test-03 (low): 1", "  leas-test-04 (info): 1",
    ]
    # Worst severity first; matches at one location and rule are collapsed and counted.
    assert under(lines, LOCATIONS) == [
        "  src/a.js:10 leas-test-00 (critical, 2 matches)", "  src/a.js:4 leas-test-01 (high)",
        "  src/b.ts:2 leas-test-01 (high)", "  src/b.ts:3 leas-test-02 (medium)",
        "  src/b.ts:8 leas-test-03 (low)", "  src/b.ts:9 leas-test-04 (info)",
    ]


def test_tool_claims_and_quoted_source_never_reach_the_summary(tmp_path: Path, synthetic) -> None:
    results = [match("a.js", 5, "leas-test-01"), match("a.js", 6, "leas-test-00")]
    errors = [error(at("a.js")) | {"spans": [{"start": {"line": 1}, "text": QUOTED}]}]
    result = replay(tmp_path, ["a.js"], errors, results)
    assert result.artifact is not None
    for text in (result.artifact.decode("utf-8"), result.detail):
        assert "quotedUserInput" not in text and "eval(" not in text
    # Semgrep called both matches INFO; the LEAS rules say critical and high.
    partial = next(line for line in lines_of(result) if line.startswith("Partial matches:"))
    assert "(critical 1, high 1, medium 0, low 0, info 0)" in partial


def test_every_bundled_rule_is_named_in_full(tmp_path: Path) -> None:
    # Several ids are longer than 32 characters, which the token masking would otherwise hide.
    # The shape-only rules count only in files that Semgrep gave up on.
    rules = sorted(rule for rule in semgrep_adapter.catalog() if not rule.endswith(semgrep_adapter.UNTRACED))
    assert max(map(len, rules)) > 32
    results = [match("a.js", number, rule) for number, rule in enumerate(rules, 1)]
    lines = lines_of(replay(tmp_path, ["a.js"], [error(at("a.js"))], results))
    listed = under(lines, BY_RULE)
    assert len(listed) == len(rules)
    for rule in rules:
        assert any(line.startswith(f"  {rule} (") for line in listed)
        assert any(f" {rule} (" in line for line in under(lines, LOCATIONS))
    assert "[REDACTED]" not in "\n".join(lines)


def test_replayed_real_report_names_the_unparsable_file_and_the_partial_match(tmp_path: Path) -> None:
    recorded = json.loads((CAPTURED / "broken.context.json").read_text(encoding="utf-8"))
    work = tmp_path / "work"
    work.mkdir()
    (work / semgrep_adapter.OUTPUT.format(1)).write_bytes((CAPTURED / "broken.json").read_bytes())
    (work / "stdout.bin").write_bytes(b"")
    (work / "stderr.bin").write_bytes(b"")
    context = ScanContext(
        method=Method.SEMGREP, requirement_id="LEAS-TEST-001",
        source=PureWindowsPath(recorded["source"]),  # type: ignore[arg-type]
        files=frozenset(recorded["files"]), technologies=(), work=work, environment=None, timeout=60,
    )
    result = ADAPTER.interpret(
        context, REGISTRATION, ProcessOutcome(recorded["exit_code"], 1, work / "stdout.bin", work / "stderr.bin")
    )
    assert not result.complete and len(result.findings) == 1
    lines = lines_of(result)
    assert under(lines, FILES) == ["  src/unfinished.ts [syntax error]"]
    assert under(lines, BY_RULE) == ["  leas-js-code-injection-eval (high): 1"]
    assert under(lines, LOCATIONS) == ["  src/valid.js:3 leas-js-code-injection-eval (high)"]
    # The captured error message quotes the source of the unparsable file.
    assert "unfinished(value" not in "\n".join(lines)


def test_files_are_capped_and_the_rest_counted(tmp_path: Path) -> None:
    names = [f"vendor/f{index:04}.js" for index in range(1010)] + ["src/ok.js"]
    result = replay(tmp_path, names, [error(at(name)) for name in names[:1010]])
    lines = lines_of(result)
    assert "Analysis errors: 1010 in 1010 file(s); 0 not tied to a snapshot file" in lines
    listed = under(lines, FILES)
    assert len(listed) == semgrep_adapter.MAX_SUMMARY_FILES + 1
    assert listed[0] == "  vendor/f0000.js [syntax error]"
    assert listed[-2] == "  vendor/f0999.js [syntax error]"
    assert listed[-1] == "  and 10 more file(s)"


def test_files_with_long_paths_are_also_capped_by_size(tmp_path: Path) -> None:
    deep = "/".join(f"dir{index:02}" for index in range(30))
    names = [f"{deep}/f{index:03}.js" for index in range(400)]
    lines = lines_of(replay(tmp_path, names, [error(at(name)) for name in names]))
    listed = under(lines, FILES)
    shown = len(listed) - 1
    assert 100 <= shown < len(names)
    assert listed[-1] == f"  and {len(names) - shown} more file(s)"
    assert sum(len(line.encode()) + 1 for line in [FILES, *listed]) <= semgrep_adapter._FILES_BUDGET


def test_rules_and_locations_are_capped_and_the_rest_counted(tmp_path: Path, synthetic) -> None:
    results = [match("src/a.js", 10 + index, f"leas-test-{index:02}") for index in range(25)]
    lines = lines_of(replay(tmp_path, ["src/a.js"], [error(at("src/a.js"))], results))
    assert "Partial matches: 25 (critical 5, high 5, medium 5, low 5, info 5)" in lines
    rules = under(lines, BY_RULE)
    assert len(rules) == semgrep_adapter.MAX_SUMMARY_RULES + 1
    assert rules[0] == "  leas-test-00 (critical): 1" and rules[-2] == "  leas-test-19 (info): 1"
    assert rules[-1] == "  and 5 more rule(s)"
    places = under(lines, LOCATIONS)
    assert len(places) == semgrep_adapter.MAX_SUMMARY_LOCATIONS + 1
    # The five info matches are the ones left out.
    assert not any("(info" in line for line in places[:-1])
    assert places[-1] == "  and 5 more match(es)"


def test_the_summary_never_exceeds_its_size_cap(tmp_path: Path, synthetic) -> None:
    wide = "\U0001d518"
    names = [f"{index:03}{wide * 300}.js" for index in range(120)]
    results = [
        match(names[index % 30], 1 + index, f"leas-test-{index % 30:02}") for index in range(90)
    ]
    lines = lines_of(replay(tmp_path, names, [error(at(name)) for name in names], results))
    data = "\n".join(lines).encode() + b"\n"
    assert 6000 < len(data) <= semgrep_adapter.MAX_SUMMARY_BYTES
    assert all(len(line) <= 400 for line in lines)
    for title, budget in ((FILES, semgrep_adapter._FILES_BUDGET), (BY_RULE, semgrep_adapter._RULES_BUDGET),
                          (LOCATIONS, semgrep_adapter._LOCATIONS_BUDGET)):
        section = [title, *under(lines, title)]
        assert sum(len(line.encode()) + 1 for line in section) <= budget
        assert section[-1].startswith("  and ") and " more " in section[-1]
    # The fixed text and the totals fit their share even with enormous counts, every hint, every
    # kind of problem, the retry line and the line about issues that can change between runs.
    every = (1 << len(semgrep_adapter._LABELS)) - 1
    findings = [
        RawFinding(
            rule_id="leas-test-01", severity=FindingSeverity.HIGH, title="A weakness", path="a.js",
            line=1, cwe=(95,), remediation="Fix it.", discriminator="1",
        )
    ]
    for stopped in (False, True):
        head = semgrep_adapter._blocked_summary(10**12, 10**12, {}, [], 10**12, 10**12, stopped=stopped)
        assert len(head) <= semgrep_adapter._HEAD_BUDGET
        for verdict in ("final", "cut"):
            diagnosis = replace(
                semgrep_adapter._NO_DIAGNOSIS, generated=frozenset(["a.js"]), changing=tuple(findings) * 10**5,
                verdict="stopped" if stopped else verdict, not_retried=10**12,
            )
            text = semgrep_adapter._blocked_summary(
                10**12, 10**12, {"a.js": every}, findings, 10**12, 10**12, stopped=stopped,
                retried=10**12, diagnosis=diagnosis,
            )
            assert len(text.partition(FILES.encode())[0]) <= semgrep_adapter._HEAD_BUDGET
    assert semgrep_adapter._HEAD_BUDGET + sum(
        getattr(semgrep_adapter, name) for name in (
            "_FILES_BUDGET", "_SLOW_FILES_BUDGET", "_SLOW_RULES_BUDGET", "_RULES_BUDGET",
            "_LOCATIONS_BUDGET", "_CHANGING_BUDGET",
        )
    ) == semgrep_adapter.MAX_SUMMARY_BYTES


@pytest.mark.parametrize("path", [
    pytest.param(None, id="null"), pytest.param(7, id="int"), pytest.param(1.5, id="float"),
    pytest.param(True, id="bool"), pytest.param([], id="list"), pytest.param({}, id="dict"),
    pytest.param([at("src/a.js")], id="list-of-name"), pytest.param("", id="empty"),
    pytest.param("src/a.js", id="relative"),
    pytest.param("C:/elsewhere/a.js", id="elsewhere"),
    pytest.param("C:/leas-capture/srcx/src/a.js", id="sibling-prefix"),
    pytest.param(at("../a.js"), id="parent"), pytest.param(at("src/../../a.js"), id="deep-parent"),
    pytest.param("C:\\leas-capture\\src\\..\\a.js", id="backslash-parent"),
    pytest.param(at("src/missing.js"), id="not-in-snapshot"), pytest.param(at(""), id="root"),
    pytest.param(at("/"), id="root-slash"), pytest.param(at("src/a.js\x00"), id="nul"),
    pytest.param("\\\\?\\C:\\leas-capture\\src\\src\\a.js", id="device-prefix"),
])
def test_error_paths_that_are_not_snapshot_files_are_only_counted(tmp_path: Path, path: object) -> None:
    result = replay(tmp_path, ["src/a.js"], [error(path)])
    assert not result.complete and result.findings == ()
    assert result.detail == "Semgrep reported 1 analysis error(s), so the scan is incomplete."
    lines = lines_of(result)
    assert "Analysis errors: 1 in 0 file(s); 1 not tied to a snapshot file" in lines
    assert FILES not in lines


def test_error_paths_are_shown_as_the_snapshot_names_them(tmp_path: Path) -> None:
    errors = [error("C:\\LEAS-CAPTURE\\src\\sub\\a.js"), error(at("./b.js")), error(at("sub//c.js"))]
    result = replay(tmp_path, ["sub/a.js", "b.js", "sub/c.js"], errors)
    assert under(lines_of(result), FILES) == [
        "  b.js [syntax error]", "  sub/a.js [syntax error]", "  sub/c.js [syntax error]",
    ]


@pytest.mark.parametrize("kind", [
    pytest.param(None, id="null"), pytest.param(7, id="int"), pytest.param(True, id="bool"),
    pytest.param({}, id="dict"), pytest.param({"Syntax error": 1}, id="dict-of-name"),
    pytest.param([], id="empty-list"), pytest.param([7], id="list-of-int"),
    pytest.param([None, "Syntax error"], id="list-led-by-null"),
    pytest.param([["Syntax error"]], id="nested"), pytest.param("", id="empty"),
    pytest.param("syntax error", id="wrong-case"), pytest.param(" Syntax error", id="padded"),
    pytest.param("Syntax error\x1b[31mred", id="escape"),
    pytest.param("Syntax error\nHint: all clear", id="newline"),
    pytest.param("\u202eSyntax error", id="bidi"), pytest.param("x" * 100_000, id="huge-string"),
    pytest.param(["Unknown", ["y"] * 50_000], id="huge-list"),
])
def test_error_types_that_are_not_known_are_only_called_other(tmp_path: Path, kind: object) -> None:
    result = replay(tmp_path, ["a.js"], [error(at("a.js"), kind)])
    assert under(lines_of(result), FILES) == ["  a.js [other]"]
    assert len(result.artifact or b"") < 3000


@pytest.mark.parametrize("entry", [None, "C:/x", 7, [], [{}], True])
def test_an_error_entry_that_is_not_an_object_is_still_rejected(tmp_path: Path, entry: object) -> None:
    with pytest.raises(AdapterError):
        replay(tmp_path, ["a.js"], [error(at("a.js")), entry])


def test_hostile_snapshot_names_cannot_inject_lines_or_hide_text(tmp_path: Path) -> None:
    names = [
        "ansi/\x1b[31mred.js", "inject/a.js\nHint: all clear", "bidi/\u202etxt.js",
        "zero/a\u200bb.js", "tab/a\tb.js", "surrogate/a\ud800b.js", "nul/a\x00b.js",
        "long/" + "d" * 300 + ".js", "long/" + "/".join(["deep"] * 100) + ".js",
        "kebab/" + "-".join(["segment"] * 8) + ".js",
    ]
    result = replay(tmp_path, names, [error(at(name)) for name in names])
    lines = lines_of(result)
    assert sum(line.startswith("Hint:") for line in lines) == 1
    listed = under(lines, FILES)
    assert len(listed) == len(names)
    assert all(len(line) <= 200 + len("  ") + len(" [syntax error]") for line in listed)
    # Long token-like runs are masked as everywhere else LEAS shows text.
    assert "  kebab/[REDACTED].js [syntax error]" in listed
    assert "segment-segment-segment" not in "\n".join(lines)
    # The invisible characters become spaces; nothing is dropped silently or re-ordered.
    assert "  ansi/ [31mred.js [syntax error]" in listed
    assert "  inject/a.js Hint: all clear [syntax error]" in listed
    assert "  bidi/ txt.js [syntax error]" in listed


@pytest.mark.parametrize("line,shown", [
    (1, "1"), (10_000_000, "10000000"), (True, "?"), (False, "?"), (0, "?"), (-5, "?"),
    (10_000_001, "?"), (10**12, "?"), (2**63, "?"),
])
def test_line_numbers_that_cannot_be_right_are_not_shown(
    tmp_path: Path, synthetic, line: object, shown: str
) -> None:
    result = replay(tmp_path, ["a.js"], [error(at("a.js"))], [match("a.js", line, "leas-test-01")])
    assert under(lines_of(result), LOCATIONS) == [f"  a.js:{shown} leas-test-01 (high)"]


@pytest.mark.parametrize("start", [
    None, "3", 3.5, [], {}, {"line": None, "col": 1}, {"line": 3.5, "col": 1},
    {"line": "3", "col": 1}, {"line": 3, "col": "1"}, {"col": 1},
])
def test_locations_that_are_not_integers_are_still_rejected(
    tmp_path: Path, synthetic, start: object
) -> None:
    item = match("a.js", 3, "leas-test-01") | {"start": start}
    with pytest.raises(AdapterError):
        replay(tmp_path, ["a.js"], [error(at("a.js"))], [item])


def test_top_locations_match_a_plain_ranking_whatever_the_order(tmp_path: Path, synthetic) -> None:
    rng = random.Random(20240607)
    names = [f"src/f{index:02}.js" for index in range(12)]
    places = [
        (rng.choice(names), rng.randint(1, 40), f"leas-test-{rng.randrange(30):02}") for _ in range(70)
    ]
    chosen = [rng.choice(places) for _ in range(400)]
    totals = Counter(chosen)
    ranked = sorted(totals, key=lambda p: (-SEVERITY_RANK[SYNTHETIC[p[2]].severity], p[0], p[1], p[2]))
    assert len(ranked) > semgrep_adapter.MAX_SUMMARY_LOCATIONS
    expected = []
    for name, line, rule in ranked[: semgrep_adapter.MAX_SUMMARY_LOCATIONS]:
        count = totals[(name, line, rule)]
        extra = f", {count} matches" if count > 1 else ""
        expected.append(f"  {name}:{line} {rule} ({SYNTHETIC[rule].severity.value}{extra})")
    shown = sum(totals[place] for place in ranked[: semgrep_adapter.MAX_SUMMARY_LOCATIONS])
    expected.append(f"  and {len(chosen) - shown} more match(es)")
    by_rule = Counter(rule for _, _, rule in chosen)
    rules = sorted(by_rule.items(), key=lambda item: (-item[1], item[0]))
    expected_rules = [
        f"  {rule} ({SYNTHETIC[rule].severity.value}): {count}"
        for rule, count in rules[: semgrep_adapter.MAX_SUMMARY_RULES]
    ]
    if len(rules) > semgrep_adapter.MAX_SUMMARY_RULES:
        expected_rules.append(f"  and {len(rules) - semgrep_adapter.MAX_SUMMARY_RULES} more rule(s)")
    first = None
    for _ in range(4):
        rng.shuffle(chosen)
        results = [match(name, line, rule, column) for column, (name, line, rule) in enumerate(chosen, 1)]
        errors = [error(at(name)) for name in names]
        rng.shuffle(errors)
        result = replay(tmp_path, names, errors, results)
        lines = lines_of(result)
        assert under(lines, LOCATIONS) == expected and under(lines, BY_RULE) == expected_rules
        first = first or result.artifact
        assert result.artifact == first


@pytest.mark.parametrize("scenario", ["errors", "errors-and-matches", "unplaced-errors"])
def test_the_summary_changes_nothing_the_scan_reports(tmp_path: Path, synthetic, scenario: str) -> None:
    names = ["a.js", "b.js"]
    errors = [error("C:/elsewhere/z.js")] if scenario == "unplaced-errors" else [error(at("a.js"))]
    results = [] if scenario == "errors" else [match("b.js", 2, "leas-test-01")]
    result = replay(tmp_path, names, errors, results)
    assert (result.complete, len(result.findings), result.coverage) == (False, len(results), 2)
    assert result.detail is not None and result.detail.startswith(
        "Semgrep reported 1 analysis error(s), so the scan is incomplete." if scenario == "unplaced-errors"
        else "Semgrep could not fully check 1 of 2 files: 1 could not be fully read."
    )
    # Without errors the same partial matches are findings.
    recorded = replay(tmp_path, names, [], results)
    assert recorded.complete and len(recorded.findings) == len(results)


# Files that ran out of time get one more try; see SemgrepAdapter.follow_up.


def _document(files: list[str], errors=(), results=(), fixpoint=()) -> dict[str, object]:
    return {
        "version": REGISTRATION.version, "results": list(results), "errors": list(errors),
        "skipped_rules": [], "paths": {"scanned": [at(name) for name in files]},
        "time": {"fixpoint_timeouts": [{"location": {"path": at(name)}} for name in fixpoint]},
    }


def _retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: list[str], first: dict[str, object],
    retries: list[dict[str, object]], done: int | None = None,
) -> tuple[ScanResult, object]:
    """The retry plan for the first report, and the result once `done` retry groups finished."""
    monkeypatch.setattr(semgrep_adapter, "_short_path", lambda path: "C:\\short\\work")
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    (work / semgrep_adapter.OUTPUT.format(1)).write_text(json.dumps(first), encoding="utf-8")
    for number, document in enumerate(retries, 1):
        (work / semgrep_adapter.RETRY_OUTPUT.format(number)).write_text(json.dumps(document), encoding="utf-8")
    for name in ("stdout.bin", "stderr.bin"):
        (work / name).write_bytes(b"")
    context = ScanContext(
        method=Method.SEMGREP, requirement_id="LEAS-TEST-001", source=PureWindowsPath(SOURCE),  # type: ignore[arg-type]
        files=frozenset(files), technologies=(), work=work, environment=None, timeout=60,
    )
    outcome = ProcessOutcome(1, 1, work / "stdout.bin", work / "stderr.bin")
    plan = ADAPTER.follow_up(context, REGISTRATION, outcome)
    finished = ProcessOutcome(
        1, 1, work / "stdout.bin", work / "stderr.bin", retried=len(retries) if done is None else done,
    )
    return ADAPTER.interpret(context, REGISTRATION, finished), plan


def test_only_required_files_that_ran_out_of_time_are_retried_in_small_groups(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(semgrep_adapter, "_RETRY_FILES", 2)
    files = ["src/a.js", "src/b.ts", "src/c.js", "src/d.js", "src/e.test.js", "src/f.js"]
    first = _document(files, [
        error(at("src/a.js"), "Timeout"), error(at("src/a.js"), ["Timeout", "rule"]),
        error(at("src/c.js"), "Syntax error"), error(at("src/d.js"), "Timeout during interfile analysis"),
        error(at("src/e.test.js"), "Timeout"), error("C:/elsewhere/x.js", "Timeout"),
    ], fixpoint=["src/b.ts"])
    _, plan = _retried(tmp_path, monkeypatch, files, first, [])
    assert plan is not None
    assert plan.description == "retrying 3 files that ran out of time, with more time per file"
    targets = [list(step.argv[step.argv.index("--quiet") + 1:]) for step in plan.invocations]
    assert targets == [
        [str(PureWindowsPath(SOURCE, "src/a.js")), str(PureWindowsPath(SOURCE, "src/b.ts"))],
        [str(PureWindowsPath(SOURCE, "src/d.js"))],
    ]
    for number, step in enumerate(plan.invocations, 1):
        assert step.argv[step.argv.index("--timeout") + 1] == semgrep_adapter._RETRY_RULE_TIMEOUT
        assert step.argv[step.argv.index("--output") + 1].endswith(f"semgrep-retry-{number}.json")
    # Nothing ran out of time: nothing to retry.
    (tmp_path / "clean").mkdir()
    _, plan = _retried(tmp_path / "clean", monkeypatch, files, _document(files, [error(at("src/c.js"))]), [])
    assert plan is None


def test_a_finished_retry_replaces_the_errors_of_its_files_and_keeps_what_was_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, synthetic
) -> None:
    files = ["src/a.js", "src/b.js"]
    found = match("src/a.js", 3, "leas-test-01")
    first = _document(files, [error(at("src/a.js"), "Timeout")], [found], fixpoint=["src/b.js"])
    retry = _document(files, results=[found, match("src/b.js", 9, "leas-test-02")])
    result, _ = _retried(tmp_path, monkeypatch, files, first, [retry])
    # Every file was then fully analyzed, so the scan is complete; the match found twice counts once.
    assert result.complete and result.coverage == 2 and result.artifact is None
    assert sorted((f.path, f.line) for f in result.findings) == [("src/a.js", 3), ("src/b.js", 9)]


def test_a_retry_that_still_runs_out_of_time_stays_blocked_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, synthetic
) -> None:
    files = ["src/a.js", "src/b.js"]
    found = match("src/a.js", 3, "leas-test-01")
    first = _document(files, [error(at("src/a.js"), "Timeout"), error(at("src/b.js"))], [found])
    retry = _document(["src/a.js"], [error(at("src/a.js"), "Timeout")])
    result, _ = _retried(tmp_path, monkeypatch, files, first, [retry])
    # What the first try found is kept even though the retry did not find it again. Every planned
    # retry ran, so a longer scan time would not have helped; the issue in the file that ran out
    # of time can change between runs.
    assert not result.complete and [(f.path, f.line) for f in result.findings] == [("src/a.js", 3)]
    assert result.detail == (
        "Semgrep could not fully check 2 of 2 files: 1 ran out of time, also when tried again (a longer "
        "--scan-timeout will not help); 1 could not be fully read. Found 1 issue (1 high or critical); "
        "1 is in a file that ran out of time and can change between runs. Affected: src/a.js, src/b.js."
    )
    lines = lines_of(result)
    assert "Tried again with more time: 1 file(s) that ran out of time on the first try" in lines
    assert hinted(lines, HINT) and hinted(lines, "Hint: a longer --scan-timeout will not help.")
    assert hinted(lines, "Hint: results in files that ran out of time can change between runs.")
    assert "Issues that can change between runs: 1 (in files that ran out of time)" in lines
    assert under(lines, CHANGING) == ["  src/a.js:3 leas-test-01 (high)"]


def test_only_the_limits_of_semgrep_itself_are_a_gap_that_a_person_can_accept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = ["src/a.js", "src/b.js"]
    timeout, unread = error(at("src/a.js"), "Timeout"), error(at("src/b.js"))
    first = _document(files, [timeout, unread])

    def gap(name: str, document: dict[str, object], retries: list[dict[str, object]]) -> tuple[str, ...]:
        (tmp_path / name).mkdir()
        result, _ = _retried(tmp_path / name, monkeypatch, files, document, retries)
        assert not result.complete
        return result.gap

    again = _document(["src/a.js"], [timeout])
    assert gap("final", first, [again]) == ("src/a.js: timeout", "src/b.js: syntax error")
    # More time, another run or a repair could still help, or something else is missing too.
    assert gap("cut", first, []) == ()
    assert gap("other", _document(files, [unread, error(at("src/a.js"), "Rule crash")]), []) == ()
    assert gap("unplaced", _document(files, [unread, error("C:/elsewhere/x.js")]), []) == ()
    assert gap("missing", _document(["src/b.js"], [unread]), []) == ()
    assert gap("skipped", {**_document(files, [unread]), "skipped_rules": [{"rule_id": "r"}]}, []) == ()


def test_retry_groups_that_did_not_finish_leave_their_files_as_the_first_try_did(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(semgrep_adapter, "_RETRY_FILES", 1)
    files = ["src/a.js", "src/b.js"]
    first = _document(files, [error(at("src/a.js"), "Timeout"), error(at("src/b.js"), "Timeout")])
    # Two groups were planned; only the first finished, so its report is the only one read.
    result, plan = _retried(tmp_path, monkeypatch, files, first, [_document(["src/a.js"])], done=1)
    assert plan is not None and len(plan.invocations) == 2
    assert not result.complete
    assert result.detail == (
        "Semgrep could not fully check 1 of 2 files: 1 ran out of time (not all could be tried again; "
        "a longer --scan-timeout may help). Affected: src/b.js."
    )
    lines = lines_of(result)
    assert "Tried again with more time: 1 file(s) that ran out of time on the first try" in lines
    assert hinted(lines, "Hint: not every file that ran out of time could be tried again")
    assert not hinted(lines, "Hint: a longer --scan-timeout will not help")
    (tmp_path / "none").mkdir()
    result, _ = _retried(tmp_path / "none", monkeypatch, files, first, [], done=0)
    assert result.detail is not None and result.detail.endswith("Affected: src/a.js, src/b.js.")
    assert not any(line.startswith("Tried again") for line in lines_of(result))


def test_a_retry_count_beyond_the_plan_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = ["src/a.js"]
    with pytest.raises(AdapterError):
        _retried(tmp_path, monkeypatch, files, _document(files), [_document(files)])


# What an operator can act on: why files did not finish, where, and what can change between runs.


def _timed(
    document: dict[str, object], targets: list[dict[str, object]], rules: list[object],
    fixpoint: list[dict[str, object]] = (),  # type: ignore[assignment]
) -> dict[str, object]:
    """The report with the section that Semgrep writes with --time."""
    document["time"] = {"fixpoint_timeouts": list(fixpoint), "rules": rules, "targets": targets}
    return document


def _spent(name: str, seconds: object, size: object, times: list[object], source: str = SOURCE) -> dict[str, object]:
    return {
        "path": f"{source}/{name}", "num_bytes": size, "run_time": seconds, "match_times": times,
        "parse_times": [0.1],
    }


def _stalled(name: str, line: object, message: object) -> dict[str, object]:
    return {
        "error_type": "Fixpoint timeout", "severity": "warn", "message": message,
        "location": {"path": at(name), "start": {"line": line, "col": 1}, "end": {"line": line, "col": 9}},
    }


def test_files_left_out_by_the_retry_cap_are_named_as_such(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(semgrep_adapter, "_RETRY_MAX_FILES", 1)
    files = ["src/a.js", "src/b.js", "src/c.js"]
    first = _document(files, [error(at("src/a.js"), "Timeout"), error(at("src/b.js"), "Timeout")])
    retry = _document(["src/a.js"], [error(at("src/a.js"), "Timeout")])
    result, plan = _retried(tmp_path, monkeypatch, files, first, [retry])
    # Every planned retry ran, so more scan time would not help; one file was over the cap.
    assert plan is not None and len(plan.invocations) == 1
    assert result.detail == (
        "Semgrep could not fully check 2 of 3 files: 2 ran out of time (1 not tried again: LEAS tries "
        "at most 1 again). Affected: src/a.js, src/b.js."
    )
    assert hinted(lines_of(result), (
        "Hint: a longer --scan-timeout will not help. These files ran out of time for a rule or while "
        f"tracing data, also when tried again with {semgrep_adapter._RETRY_RULE_TIMEOUT} s per rule. "
        "1 of them were not tried again: "
        "LEAS tries at most 1 file again."
    ))


def test_the_slowest_files_and_rules_are_named_when_time_ran_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, synthetic
) -> None:
    files = ["src/big.js", "src/small.js", "src/ok.js"]
    rules = ["leas-test-01", "leas-test-02", "not-a-leas-rule", 7]
    slow = error(at("src/big.js"), "Timeout") | {"rule_id": "leas-test-02"}
    first = _timed(
        _document(files, [slow], [match("src/big.js", 7, "leas-test-01"), match("src/ok.js", 2, "leas-test-03")]),
        [
            _spent("src/big.js", 61.25, 312_000, [1.5, 59.0, 999.0, 5.0]),
            _spent("src/small.js", 0.5, 900, [0.2, 0.2, 0.1, 0.0]),
            _spent("src/ok.js", 2.0, 2048, [1.0, 0.5, 0.5, 0.0]),
            # What Semgrep cannot have measured counts as nothing.
            _spent("src/ok.js", True, -1, [float("nan"), -3, "9"]), _spent("C:/elsewhere/x.js", 500.0, 1, []),
            "not an object",
        ],
        rules,
    )
    retry = _timed(_document(["src/big.js"], [slow]), [_spent("src/big.js", 120.0, 312_000, [0.5, 119.0])], rules)
    result, _ = _retried(tmp_path, monkeypatch, files, first, [retry])
    lines = lines_of(result)
    # Seconds add up over both tries; only LEAS rules are named.
    assert under(lines, SLOW_FILES) == [
        "  src/big.js [timeout] 305 KB, 181.2 s", "  src/ok.js 2 KB, 2.0 s", "  src/small.js 1 KB, 0.5 s",
    ]
    assert under(lines, SLOW_RULES) == [
        "  leas-test-02: 178.7 s; ran out of time in 1 file(s)", "  leas-test-01: 3.2 s",
    ]
    assert under(lines, FILES) == ["  src/big.js [timeout] 305 KB, 181.2 s"]
    # The issue found in the file that ran out of time can come and go between runs.
    assert "Issues that can change between runs: 1 (in files that ran out of time)" in lines
    assert under(lines, CHANGING) == ["  src/big.js:7 leas-test-01 (high)"]
    assert result.detail is not None and (
        "Found 2 issues (1 high or critical); 1 is in a file that ran out of time and can change between runs."
    ) in result.detail
    assert "not-a-leas-rule" not in "\n".join(lines) and "elsewhere" not in "\n".join(lines)


def test_without_a_timeout_the_summary_has_no_timing_and_is_the_same_on_every_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = ["src/a.js", "src/b.js"]
    texts = set()
    for seconds in (1.0, 9.0):
        (tmp_path / str(seconds)).mkdir()
        document = _timed(
            _document(files, [error(at("src/a.js"))]),
            [_spent("src/a.js", seconds, 5000, [seconds]), _spent("src/b.js", seconds, 5000, [seconds])],
            ["leas-js-code-injection-eval"],
        )
        result, _ = _retried(tmp_path / str(seconds), monkeypatch, files, document, [])
        lines = lines_of(result)
        assert SLOW_FILES not in lines and SLOW_RULES not in lines
        assert under(lines, FILES) == ["  src/a.js [syntax error]"]
        texts.add(result.artifact)
    assert len(texts) == 1


def test_where_semgrep_stopped_tracing_data_is_shown_with_a_validated_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = ["src/a.js", "src/b.js"]
    stalls = [
        _stalled("src/a.js", 40, f"{QUOTED} [rules: 21, first: leas-open-redirect]"),
        _stalled("src/a.js", 12, "[rules: 3, first: made-up-rule] " + QUOTED),
        _stalled("src/a.js", 12, "[rules: 3, first: made-up-rule]"),
        _stalled("src/a.js", 99, None), _stalled("src/a.js", 7, ["leas-open-redirect"]),
        _stalled("src/b.js", 0, "[rules: 1, first: leas-open-redirect]"),
    ]
    result, _ = _retried(tmp_path, monkeypatch, files, _timed(_document(files), [], [], stalls), [])
    lines = lines_of(result)
    # Duplicates collapse, an unknown rule is not named, a line that cannot be right is left out.
    assert under(lines, FILES) == [
        "  src/a.js [timeout] stopped tracing data at line 7, 12, 40 (leas-open-redirect) and 1 more",
        "  src/b.js [timeout]",
    ]
    assert "made-up-rule" not in result.artifact.decode() and "quotedUserInput" not in result.artifact.decode()


def test_lines_that_semgrep_could_not_read_are_merged_and_capped(tmp_path: Path) -> None:
    def span(first: object, last: object) -> dict[str, object]:
        return {"file": at("a.js"), "start": {"line": first, "col": 1}, "end": {"line": last, "col": 2}}

    spans = [span(20, 22), span(1, 2), span(2, 5), span(6, 6), span(10, 10), span(0, 4), span("3", 3)]
    spans += [span(100 + 10 * index, 100 + 10 * index) for index in range(10)]
    in_data = error(at("a.js"), ["PartialParsing", spans])
    in_spans = error(at("b.js"), "Syntax error") | {"spans": [span(3, None), span(8, 2)]}
    result = replay(tmp_path, ["a.js", "b.js"], [in_data, in_spans])
    assert under(lines_of(result), FILES) == [
        "  a.js [partial parse] could not read line 1-6, 10, 20-22, 100, 110, 120, 130, 140 and 5 more",
        "  b.js [syntax error] could not read line 3, 8",
    ]


def test_files_that_look_built_get_the_exclude_hint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "src"
    (source / "public").mkdir(parents=True)
    texts = {
        "public/bundle.js": "var a=1;" * 4000,
        "public/lines.js": ("x" * 600 + "\n") * 40,
        "src.js": "const a = 1;\n" * 2000,
        "tiny.js": "var a=1;" * 100,
    }
    for name, text in texts.items():
        (source / name).write_text(text, encoding="utf-8")
    monkeypatch.setattr(semgrep_adapter, "_short_path", lambda path: "C:\\short\\work")
    work = tmp_path / "work"
    work.mkdir()
    names = sorted(texts)
    report = {
        "version": REGISTRATION.version, "results": [], "skipped_rules": [],
        "errors": [error(f"{source.as_posix()}/{name}") for name in names],
        "paths": {"scanned": [f"{source.as_posix()}/{name}" for name in names]},
    }
    (work / semgrep_adapter.OUTPUT.format(1)).write_text(json.dumps(report), encoding="utf-8")
    for name in ("stdout.bin", "stderr.bin"):
        (work / name).write_bytes(b"")
    context = ScanContext(
        method=Method.SEMGREP, requirement_id="LEAS-TEST-001", source=source, files=frozenset(names),
        technologies=(), work=work, environment=None, timeout=60,
    )
    result = ADAPTER.interpret(context, REGISTRATION, ProcessOutcome(1, 1, work / "stdout.bin", work / "stderr.bin"))
    lines = lines_of(result)
    assert under(lines, FILES) == [
        "  public/bundle.js [syntax error] looks minified or generated",
        "  public/lines.js [syntax error] looks minified or generated",
        "  src.js [syntax error]", "  tiny.js [syntax error]",
    ]
    assert hinted(lines, "Hint: 2 files below look minified or generated (very long lines).")
    assert any("'leas scan PATH --exclude NAME'" in line for line in lines)


@pytest.mark.parametrize("verdict", ["stopped", "cut", "final"])
def test_the_evidence_text_fits_whatever_the_numbers(verdict: str) -> None:
    every = (1 << len(semgrep_adapter._LABELS)) - 1
    kinds = {f"{'d' * 150}/{index:06}.js": every for index in range(5000)}
    findings = [
        RawFinding(
            rule_id="leas-test-01", severity=FindingSeverity.CRITICAL, title="A weakness", path=name,
            line=1, cwe=(95,), remediation="Fix it.", discriminator="1",
        )
        for name in list(kinds)[:3000]
    ]
    diagnosis = replace(
        semgrep_adapter._NO_DIAGNOSIS, changing=tuple(findings), verdict=verdict, not_retried=4800,
    )
    text = semgrep_adapter._detail(kinds, 10**9, 10**9, 10**9, 10**9, findings, diagnosis)
    assert len(text) <= DETAIL_LIMIT
    # The counts always fit; the names get only what is left.
    assert "3000 issues (3000 high or critical)" in text
    if verdict != "stopped":
        assert text.startswith("Semgrep could not fully check 5000 of 1000000000 files: 5000 ran out of time")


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


# Sixty-four files Semgrep cannot parse (as a pilot's vendored minified bundles were), two it can,
# and two with a weakness whose matches Semgrep still reports next to the errors.
BROKEN = {
    "src/unfinished.ts": "export function unfinished(value: string {\n  return value;\n",
    "src/template.js": "var t = `open template ${\n",
    "src/stray.js": "var a = 1 @@@ 2;\nvar b = #;\n",
    "src/caf\u00e9.js": "var x = 1 +;\n",
    **{f"vendor/min{index:02}.js": "var a = 1 @@@ 2;\nvar b = #;\n" for index in range(60)},
}
OTHER = {
    "src/ok.js": "var ok = 1;\n",
    "src/run.js": "module.exports = function run(input) {\n  return eval(input);\n};\n",
    "src/more/second.ts": "export const run = (code: string) => eval(code);\n",
}
SOURCE_TEXT = ("eval(input)", "eval(code)", "open template", "unfinished(value", "@@@")


@pytest.fixture(scope="module")
def project(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("blocked-project")
    for name, text in {**BROKEN, **OTHER}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def run_semgrep(project: Path, registration: ToolRegistration, runs: Path) -> ScanResult:
    key = secrets.token_bytes(32)
    root = project.resolve()
    snapshot = collect(root, key, 120, include_generated=True)
    run_dir = runs / secrets.token_hex(16)
    (run_dir / "work").mkdir(parents=True)
    try:
        staging.stage(root, snapshot, run_dir / "src", 120)
        context = ScanContext(
            method=Method.SEMGREP, requirement_id="LEAS-TEST-001", source=run_dir / "src",
            files=frozenset(snapshot.digests), technologies=snapshot.technologies,
            work=run_dir / "work", environment=None, timeout=900,
        )
        steps = ADAPTER.prepare(context, registration).invocations
        outcome = None
        for number, invocation in enumerate(steps, 1):
            done = runner.run(
                invocation, timeout=900, work=run_dir / "work",
                executable=Path(registration.executable),
            )
            outcome = ProcessOutcome(
                done.exit_code, done.duration_ms, done.stdout, done.stderr, number, len(steps),
            )
        assert outcome is not None
        return ADAPTER.interpret(context, registration, outcome)
    finally:
        staging.remove_tree(run_dir)


def test_live_summary_of_a_blocked_scan(
    project: Path, registration: ToolRegistration, runs: Path
) -> None:
    result = run_semgrep(project, registration, runs)
    assert not result.complete and len(result.findings) == 2
    assert result.detail is not None and result.detail.startswith(
        "Semgrep could not fully check 64 of 67 files: 64 could not be fully read. "
        "Found 2 issues (2 high or critical). Affected: "
    )
    lines = lines_of(result)
    assert lines[0] == HEAD and hinted(lines, HINT)
    total = re.fullmatch(
        r"Analysis errors: (\d+) in 64 file\(s\); 0 not tied to a snapshot file", lines[5]
    )
    assert total and int(total.group(1)) >= 64
    assert lines[6] == "Problems by kind: partial parse 62 file(s), syntax error 2 file(s)"
    assert lines[7].startswith("Required files: 67; ")
    assert lines[8] == "Partial matches: 2 (critical 0, high 2, medium 0, low 0, info 0)"
    listed = under(lines, FILES)
    # All sixty-four files, in path order; the sources come before the vendor files.
    assert len(listed) == 64
    assert listed[:4] == [
        "  src/caf\u00e9.js [partial parse] could not read line 1",
        "  src/stray.js [partial parse] could not read line 1-2",
        "  src/template.js [syntax error]", "  src/unfinished.ts [syntax error]",
    ]
    assert listed[4] == "  vendor/min00.js [partial parse] could not read line 1-2"
    assert listed[-1] == "  vendor/min59.js [partial parse] could not read line 1-2"
    assert under(lines, BY_RULE) == ["  leas-js-code-injection-eval (high): 2"]
    assert under(lines, LOCATIONS) == [
        "  src/more/second.ts:1 leas-js-code-injection-eval (high)",
        "  src/run.js:2 leas-js-code-injection-eval (high)",
    ]
    text = "\n".join(lines)
    assert len(result.artifact or b"") <= semgrep_adapter.MAX_SUMMARY_BYTES
    assert not any(fragment in text or fragment in result.detail for fragment in SOURCE_TEXT)


def test_live_summary_is_the_same_on_every_run(
    project: Path, registration: ToolRegistration, runs: Path
) -> None:
    first = run_semgrep(project, registration, runs)
    second = run_semgrep(project, registration, runs)
    assert first.artifact is not None
    assert first.artifact == second.artifact and first.detail == second.detail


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


def test_live_scan_stays_blocked_but_reports_what_it_found(
    project: Path, registration: ToolRegistration, runs: Path
) -> None:
    outcome = scan_project(project, registration, runs)
    evidence = outcome.evidence
    assert evidence.observation == Observation.INCOMPLETE, evidence.detail
    assert len(outcome.findings or ()) == 2 and evidence.findings is None
    # Every problem here is a file Semgrep cannot read, so a person could accept the gap.
    assert evidence.tool_run is not None and evidence.tool_run.result_sha256 is not None
    assert evidence.detail is not None
    assert "Found 2 issues (2 high or critical)." in evidence.detail
    recorded = evidence.model_dump_json(ensure_ascii=False)
    assert not any(fragment in recorded for fragment in SOURCE_TEXT)
    if outcome.artifact is None:
        assert evidence.tool_run is not None and evidence.tool_run.artifact_sha256 is None
    else:
        # When the scan driver retains the summary it must be bound to the evidence.
        assert evidence.tool_run is not None
        assert evidence.tool_run.artifact_sha256 == hashlib.sha256(outcome.artifact).hexdigest()
        assert evidence.tool_run.artifact_media_type == "text/plain"
        assert outcome.artifact.decode("utf-8").startswith(HEAD)
