"""Gitleaks secret detection over the private snapshot copy."""

from __future__ import annotations

import json
import mmap
import os
import re
from importlib.resources import files
from pathlib import Path

from ..models import Authorization, FindingSeverity, Method, ToolId, ToolRegistration
from . import runner
from .base import (
    Adapter,
    AdapterError,
    Invocation,
    NormalizedRegistration,
    ProcessOutcome,
    RawFinding,
    RegistrationError,
    ScanContext,
    ScanResult,
)

_SCANNED = re.compile(rb"scanned ~(\d+) bytes")


# Eight or more plain characters that are each followed by zero bytes: text stored as UTF-16 or UTF-32.
# The quantifiers are possessive so that the matcher's memory does not grow with the length of the text.
_WIDE_TEXT = re.compile(rb"(?:[\t\n\r\x20-\x7e]\0{1,3}+){8,}+")
_ZERO_BYTES = re.compile(rb"\0+")
_SOURCE_LIMIT = 2 * 1024**2
_REDACTOR = r"\bredact(?:String|Secrets|Value|Payload|Object|Log)?\s*\("
_NON_SECRET = re.compile(
    r"^\s*(?:(?:const|let|var)\s+)?(?:[A-Za-z0-9_]*(?:salt|keylen(?:gth)?|key_length))"
    r"\s*(?:,|[=:])", re.IGNORECASE
)
_FIREBASE_CONFIG = re.compile(
    r"\b(?:firebase[\w]*api[\w]*key|defaultFirebase[\w]*ApiKey)\b|"
    r"\bapiKey\s*:\s*process\.env\.[A-Z_]*FIREBASE[A-Z_]*API_KEY\b",
    re.IGNORECASE,
)


def _classification(path: str, lines: list[str], start: int, end: int, rule: str) -> str:
    match = "\n".join(lines[start - 1:end])
    if rule == "generic-api-key" and _NON_SECRET.match(match):
        return "not-secret"
    if rule == "gcp-api-key":
        # A literal may begin on its own line, after a comment and an incomplete assignment.
        index = start - 2
        while index >= max(0, start - 6) and lines[index].lstrip().startswith("//"):
            index -= 1
        assignment = (
            lines[index] if index >= 0 and lines[index].rstrip().endswith(("=", ":")) else ""
        )
        if (
            _FIREBASE_CONFIG.search(assignment + "\n" + match)
            or (Path(path).name.casefold() == "google-services.json" and re.search(r'"current_key"\s*:', match))
        ):
            return "firebase"
    parts = path.casefold().split("/")
    test_file = bool(set(parts[:-1]) & {"__tests__", "tests", "test", "fixtures"}) or bool(
        re.search(r"\.(?:test|spec)\.[cm]?[jt]sx?$", parts[-1])
    )
    if not test_file:
        return "secret"
    if re.search(_REDACTOR, match, re.IGNORECASE):
        return "fixture"
    assignment = re.match(r"\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=", match)
    if assignment:
        continuation = "\n".join(lines[end:end + 8])
        if re.search(_REDACTOR + rf"[^;\n]*\b{re.escape(assignment[1])}\b", continuation, re.IGNORECASE):
            return "fixture"
    return "secret"


def make_text_readable(source: Path, names: frozenset[str], scratch: Path) -> None:
    """Drop the zero bytes inside wide text in the private copy, because Gitleaks cannot match across them.

    Windows PowerShell's '>' and '>>' write such text, also into the middle of an ordinary file. Nothing is
    decoded: that would turn the ordinary part of a mixed file, and a key in it, into unreadable characters.
    Zero bytes elsewhere separate values, so they stay.
    """
    for name in sorted(names):
        path = source.joinpath(*name.split("/"))
        if not path.is_file() or path.stat().st_size == 0:
            continue
        with path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as view:
            if _WIDE_TEXT.search(view) is None:
                continue
            with scratch.open("wb") as writer:
                position = 0
                for match in _WIDE_TEXT.finditer(view):
                    writer.write(view[position:match.start()])
                    writer.write(_ZERO_BYTES.sub(b"", match.group()))
                    position = match.end()
                writer.write(view[position:])
        os.replace(scratch, path)


class GitleaksAdapter(Adapter):
    tool = ToolId.GITLEAKS
    display_name = "Gitleaks"
    methods = {Method.GITLEAKS: Authorization.LOCAL}
    supported_versions = ((8, 28, 0), (9, 0, 0))

    def version_invocation(
        self, executable: Path, normalized: NormalizedRegistration, work: Path
    ) -> Invocation:
        return Invocation((str(executable), "version"), work)

    def parse_version(self, stdout: bytes, stderr: bytes) -> str:
        match = re.search(rb"\b(\d+\.\d+\.\d+)\b", stdout)
        if match is None:
            raise RegistrationError("Gitleaks did not report a version.")
        return match.group(1).decode()

    def prepare(self, context: ScanContext, registration: ToolRegistration) -> Invocation:
        config = context.work / "leas-gitleaks.toml"
        config.write_bytes(
            files("leas.scanners").joinpath("assets", "gitleaks", "leas-gitleaks.toml").read_bytes()
        )
        # Target-controlled suppressions must not apply: Gitleaks reads .gitleaksignore from
        # the scanned root, so the private copy drops it; inline allow comments are disabled.
        (context.source / ".gitleaksignore").unlink(missing_ok=True)
        make_text_readable(context.source, context.files, context.work / "readable.tmp")
        ignore = context.work / "no-ignore"
        ignore.mkdir()
        return Invocation(
            (
                registration.executable, "dir", str(context.source),
                "--config", str(config),
                "--gitleaks-ignore-path", str(ignore),
                "--ignore-gitleaks-allow",
                "--redact=100",
                "--report-format", "json",
                "--report-path", str(context.work / "gitleaks.json"),
                "--exit-code", "0",
                "--no-banner", "--no-color",
                "--log-level", "info",
                "--max-target-megabytes", "0",
            ),
            context.work,
        )

    def interpret(
        self, context: ScanContext, registration: ToolRegistration, outcome: ProcessOutcome
    ) -> ScanResult:
        scanned = _SCANNED.search(runner.read_bounded(outcome.stderr, 4 * 1024**2))
        if scanned is None:
            raise AdapterError("Gitleaks did not report its scan summary.")
        if context.files and int(scanned.group(1)) == 0:
            return ScanResult(False, (), 0, "Gitleaks scanned no content from the snapshot.")
        report = json.loads(runner.read_bounded(context.work / "gitleaks.json"))
        if not isinstance(report, list):
            raise AdapterError("The Gitleaks report is not a list.")
        findings = []
        cached_path: str | None = None
        lines: list[str] = []
        for item in report:
            if not isinstance(item, dict) or not isinstance(item.get("RuleID"), str):
                raise AdapterError("A Gitleaks finding is malformed.")
            path = context.snapshot_path(item.get("File") if isinstance(item.get("File"), str) else None)
            line, column = item.get("StartLine"), item.get("StartColumn")
            end_line, end_column = item.get("EndLine"), item.get("EndColumn")
            if (
                path is None or type(line) is not int or type(column) is not int
                or type(end_line) is not int or type(end_column) is not int
                or not (0 < line <= end_line < 10**9 and 0 < column < 10**9 and 0 < end_column < 10**9)
                or (end_line == line and end_column < column)
            ):
                raise AdapterError("A Gitleaks finding has an invalid redacted location.")
            if cached_path != path:
                cached_path = path
                source = context.source / path
                lines = (
                    source.read_text(encoding="utf-8", errors="replace").splitlines()
                    if source.stat().st_size <= _SOURCE_LIMIT else []
                )
            rule = item["RuleID"]
            category = _classification(path, lines, line, end_line, rule) if line <= len(lines) else "secret"
            if category == "not-secret":
                continue
            note = category != "secret"
            if category == "fixture":
                rule, title = "leas-secret-fixture", "Credential-shaped fixture passed to a redactor."
            elif category == "firebase":
                rule, title = "leas-firebase-client-config", "Public Firebase client API configuration."
            else:
                title = item.get("Description") or "Potential secret"
            findings.append(RawFinding(
                rule_id=rule, severity=FindingSeverity.INFO if note else FindingSeverity.HIGH,
                title=title, path=path, line=line, column=column, end_line=end_line, end_column=end_column,
                cwe=() if note else (798,),
                remediation=(
                    "Verify that this is synthetic or restricted client configuration, not a private credential."
                    if note else "Remove the secret from the source, rotate it, and load it at runtime."
                ),
                discriminator=str(column),
            ))
        return ScanResult(True, tuple(findings), len(context.files))
