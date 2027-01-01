import time

from leas.models import Method
from leas.scanners import semantic_detectors, semgrep
from leas.scanners.base import RawFinding, ScanContext, ScanResult


def _context(tmp_path, sources):
    for name, source in sources.items():
        (tmp_path / name).write_text(source, encoding="utf-8")
    return ScanContext(
        method=Method.SEMGREP, requirement_id="LEAS-SAST-001", source=tmp_path,
        files=frozenset(sources), technologies=(), work=tmp_path, environment=None, timeout=30,
    )


def test_supplement_reports_semantic_regex_and_deduplicates(tmp_path):
    source = "function f(x) { return /[a-z]+(?:-)?[a-f]+!/.test(x); }"
    context = _context(tmp_path, {"source.ts": source})
    rule_id = "leas-regex-backtracking-on-input"
    rule = semgrep.catalog()[rule_id]
    original = RawFinding(
        rule_id=rule_id, severity=rule.severity, title=rule.title, path="source.ts", line=1,
        discriminator=str(source.rfind("x") + 1),
    )
    result = semantic_detectors.supplement(
        context, ScanResult(True, (original,), 1), time.monotonic() + 30,
    )
    assert result.complete
    assert result.findings == (original,)


def test_distinct_findings_on_one_line_are_kept(tmp_path):
    source = "function f(x) { /a+a+!/.test(x); return /b+b+!/.test(x); }"
    context = _context(tmp_path, {"source.ts": source})
    result = semantic_detectors.supplement(
        context, ScanResult(True, (), 1), time.monotonic() + 30,
    )
    assert len([f for f in result.findings if f.rule_id == "leas-regex-backtracking-on-input"]) == 2


def test_unsupported_syntax_records_a_coverage_gap(tmp_path):
    context = _context(tmp_path, {"source.ts": "function f(x) { return /a+(?=b)a+/.test(x); }"})
    result = semantic_detectors.supplement(
        context, ScanResult(True, (), 1), time.monotonic() + 30,
    )
    assert not result.complete
    assert result.coverage == 0
    assert result.gap == ()
    assert result.skipped_files == {"source.ts": "semantic regex analysis encountered unsupported syntax"}


def test_expired_semantic_deadline_marks_each_file_unchecked(tmp_path):
    context = _context(tmp_path, {"first.ts": "", "second.ts": ""})
    result = semantic_detectors.supplement(
        context, ScanResult(True, (), 2), time.monotonic() - 1,
    )
    assert not result.complete
    assert set(result.skipped_files) == {"first.ts", "second.ts"}
    assert all("time limit" in reason for reason in result.skipped_files.values())


def test_redirect_limitation_preserves_findings_and_marks_coverage(tmp_path):
    source = (
        "function f(raw) { const path = new URL(raw, 'https://test').pathname; "
        "while (raw) { raw = next(raw); } return Response.redirect(path); }"
    )
    context = _context(tmp_path, {"source.ts": source})
    result = semantic_detectors.supplement(
        context, ScanResult(True, (), 1), time.monotonic() + 30,
    )
    assert not result.complete
    assert any(f.rule_id == "leas-open-redirect-normalized-path" for f in result.findings)
    assert "loop" in result.skipped_files["source.ts"]


def test_coverage_excludes_both_semgrep_and_semantic_gaps(tmp_path):
    context = _context(tmp_path, {
        "first.ts": "const value = 1;",
        "second.ts": "function f(x) { return /a+(?=b)a+/.test(x); }",
    })
    original = ScanResult(False, (), 2, skipped_files={"first.ts": "Semgrep timeout"})
    result = semantic_detectors.supplement(context, original, time.monotonic() + 30)
    assert result.coverage == 0
    assert set(result.skipped_files) == {"first.ts", "second.ts"}


def test_existing_parse_gap_can_still_be_explicitly_accepted(tmp_path):
    context = _context(tmp_path, {"source.ts": "function {"})
    original = ScanResult(
        False, (), 1, gap=("source.ts: syntax error",), skipped_files={"source.ts": "syntax error"},
    )
    result = semantic_detectors.supplement(context, original, time.monotonic() + 30)
    assert not result.complete
    assert result.gap
    assert "semantic regex analysis could not parse the file" in result.skipped_files["source.ts"]
