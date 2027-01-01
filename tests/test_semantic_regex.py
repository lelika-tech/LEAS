from pathlib import Path

import pytest

from leas.scanners.semantic_regex import UnsupportedRegex, analyze, overlapping_repetitions


@pytest.mark.parametrize("pattern", [
    r"\s*(?:label)?\s*[.:]?\s*X",
    r"\d+(?:tag)?\d+X",
    r"[a-z]+(?:-)?[a-f]+!",
    r"[a-z]+(?:-)?[A-F]+!",
    r"(?:a|b)+(?:X)?[bc]+!",
    r"a+(?:b*|)a+!",
])
def test_overlapping_repetitions(pattern):
    assert overlapping_repetitions(pattern, "i")


@pytest.mark.parametrize("pattern", [
    r"^\s*:\s*END$",
    r"^\d+(?:-)?[a-z]+!$",
    r"^[a-z]{1,20}(?:-)?[a-z]{1,20}!$",
    r"^[a-m]+(?:-)?[n-z]+!$",
])
def test_distinct_or_bounded_repetitions(pattern):
    assert not overlapping_repetitions(pattern)


def test_unsupported_constructs_are_explicit():
    with pytest.raises(UnsupportedRegex):
        overlapping_repetitions(r"(a+)(?=b)\1")


def test_constant_alias_is_not_untrusted_input():
    source = b'function f() { const value = "fixed"; return /a+a+!/.test(value); }'
    assert not analyze("sample.ts", source).findings


def test_template_substitution_can_be_untrusted():
    source = b'function f(value) { return /a+a+!/.test(`${value}`); }'
    assert analyze("sample.ts", source).findings


def test_nested_constant_does_not_hide_untrusted_parameter():
    source = b'function f(value) { function g() { const value = "fixed"; } return /a+a+!/.test(value); }'
    assert analyze("sample.ts", source).findings


def test_same_file_regex_constant_is_resolved():
    source = b"const pattern = /[a-z]+(?:-)?[a-f]+!/; function f(value) { return pattern.test(value); }"
    assert analyze("sample.ts", source).findings == ((1, source.rfind(b"value") + 1),)


def test_dynamic_regex_is_recorded_as_unsupported():
    source = b"function f(pattern, value) { return pattern.test(value); }"
    assert analyze("sample.ts", source).unsupported == 1


def test_javascript_file_can_contain_jsx():
    source = b"function f(value) { return <p>{/[a-z]+[a-f]+!/.test(value)}</p>; }"
    assert analyze("sample.js", source).findings


def test_child_process_exec_is_not_a_dynamic_regex():
    source = b"const cp = require('child_process'); function f(x) { cp.exec(x); require('node:child_process').exec(x); }"
    result = analyze("sample.js", source)
    assert not result.findings
    assert not result.unsupported


@pytest.mark.parametrize("name", [
    "optional-group.ts", "optional-digits.ts", "optional-class.ts", "overlapping-classes.ts",
])
def test_semantic_fixtures_detected(name):
    path = Path(__file__).parent / "fixtures" / "redos" / "vulnerable" / name
    result = analyze(str(path), path.read_bytes())
    assert len(result.findings) == 1
    assert not result.unsupported


@pytest.mark.parametrize("name", [
    "mandatory-separator.ts", "disjoint-optional.ts", "bounded-optional.ts",
])
def test_semantic_safe_fixtures(name):
    path = Path(__file__).parent / "fixtures" / "redos" / "safe" / name
    result = analyze(str(path), path.read_bytes())
    assert not result.findings
    assert not result.unsupported
