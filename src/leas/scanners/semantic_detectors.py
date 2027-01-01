"""Supplement Semgrep findings with bounded same-file semantic analysis."""

from __future__ import annotations

import time
from dataclasses import replace
from pathlib import PurePosixPath

from . import semantic_redirect, semantic_regex, semantic_rules, semgrep
from .base import AdapterError, RawFinding, ScanContext, ScanResult

_MAX_FILE_BYTES = 1024 * 1024
_REGEX = "leas-regex-backtracking-on-input"
_REDIRECT = "leas-open-redirect-normalized-path"


def supplement(context: ScanContext, result: ScanResult, deadline: float) -> ScanResult:
    required = semgrep.required_files(context.files)
    rules = semgrep.catalog()
    skipped = dict(result.skipped_files)
    semantic_skipped: set[str] = set()
    semantic_reasons: dict[str, list[str]] = {}
    findings = list(result.findings)
    existing = {(f.rule_id, f.path, f.line, f.discriminator) for f in findings}

    def skip(name: str, reason: str) -> None:
        semantic_skipped.add(name)
        semantic_reasons.setdefault(name, []).append(reason)
        old = skipped.get(name)
        skipped[name] = f"{old}; {reason}" if old else reason

    def add(rule_id: str, name: str, locations: tuple[tuple[int, int], ...] | list[tuple[int, int]]) -> None:
        rule = rules[rule_id]
        for line, column in locations:
            identity = (rule_id, name, line, str(column))
            if identity in existing:
                continue
            existing.add(identity)
            findings.append(RawFinding(
                rule_id=rule_id, severity=rule.severity, title=rule.title, path=name,
                line=line, cwe=rule.cwe, remediation=rule.remediation, discriminator=str(column),
            ))

    for name in sorted(required):
        if time.monotonic() >= deadline:
            skip(name, "semantic analysis exceeded the scan time limit")
            continue
        path = context.source.joinpath(*PurePosixPath(name).parts)
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                skip(name, "semantic analysis exceeded the file size limit")
                continue
            data = path.read_bytes()
        except OSError:
            raise AdapterError("A staged file could not be read for semantic analysis.") from None
        try:
            regex = semantic_regex.analyze(name, data)
            add(_REGEX, name, regex.findings)
            if regex.unsupported:
                skip(name, "semantic regex analysis encountered unsupported syntax")
        except (ValueError, UnicodeError, RecursionError):
            skip(name, "semantic regex analysis could not parse the file")
        try:
            redirect = semantic_redirect.analyze_detailed(name, data)
            add(_REDIRECT, name, redirect.findings)
            if redirect.limitations:
                reasons = ", ".join(sorted({item.reason for item in redirect.limitations}))
                skip(name, f"semantic redirect analysis: {reasons}")
        except (ValueError, UnicodeError, RecursionError):
            skip(name, "semantic redirect analysis could not fully analyze the file")

    _class_detectors(context, deadline, findings, existing, skip)

    normalized_redirects = {
        (f.path, f.line, f.discriminator) for f in findings if f.rule_id == _REDIRECT
    }
    findings = [
        f for f in findings
        if f.rule_id != "leas-open-redirect"
        or (f.path, f.line, f.discriminator) not in normalized_redirects
    ]
    if not semantic_skipped:
        return replace(result, findings=tuple(findings))
    semantic_detail = (
        f"Semantic analysis could not fully check {len(semantic_skipped)} of "
        f"{len(required | semantic_skipped)} files."
    )
    detail = f"{result.detail} {semantic_detail}" if result.detail else semantic_detail
    parse_failures = {
        "semantic regex analysis could not parse the file",
        "semantic redirect analysis could not fully analyze the file",
        semantic_rules.PARSE_FAILURE,
    }
    compatible_gap = bool(result.gap) and all(
        name in result.skipped_files
        and any(reason in result.skipped_files[name] for reason in ("syntax error", "lexical error", "partial parse"))
        and set(semantic_reasons[name]) <= parse_failures
        for name in semantic_skipped
    )
    gap = (
        result.gap + tuple(
            f"{name}: {', '.join(semantic_reasons[name])}" for name in sorted(semantic_skipped)
        )
        if compatible_gap else ()
    )
    return replace(
        result, complete=False, findings=tuple(findings),
        coverage=min(result.coverage, len(required - set(skipped))),
        detail=detail, gap=gap, skipped_files=skipped,
    )


def _class_detectors(context: ScanContext, deadline: float, findings: list[RawFinding],
                     existing: set[tuple[str, str | None, int | None, str]], skip) -> None:
    """Run the project-wide bug-class detectors and record every file they could not fully check."""
    names: dict[str, object] = {}
    for name in sorted(context.files):
        if not semantic_rules.wants(name):
            continue
        path = context.source.joinpath(*PurePosixPath(name).parts)
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                if name.lower().endswith(semantic_rules.sj.JS_SUFFIXES):
                    continue  # already reported by the per-file pass
                skip(name, "class detectors exceeded the file size limit")
                continue
        except OSError:
            raise AdapterError("A staged file could not be read for semantic analysis.") from None
        names[name] = path

    def load(name: str) -> bytes | None:
        path = names.get(name)
        if path is None:
            return None
        try:
            return path.read_bytes()
        except OSError:
            raise AdapterError("A staged file could not be read for semantic analysis.") from None

    hits, skipped = semantic_rules.analyze(names, load, deadline)
    for name, reason in sorted(skipped.items()):
        skip(name, reason)
    for hit in hits:
        rule = semantic_rules.catalog[hit.rule]
        identity = (hit.rule, hit.path, hit.line, str(hit.column))
        if identity in existing:
            continue
        existing.add(identity)
        findings.append(RawFinding(
            rule_id=hit.rule, severity=rule.severity, title=rule.title, path=hit.path, line=hit.line,
            column=hit.column, cwe=rule.cwe, remediation=rule.remediation, discriminator=str(hit.column),
            flow=(hit.source, hit.sink, hit.origin),
        ))
