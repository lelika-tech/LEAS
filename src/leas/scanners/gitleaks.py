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
        for item in report:
            if not isinstance(item, dict) or not isinstance(item.get("RuleID"), str):
                raise AdapterError("A Gitleaks finding is malformed.")
            line = item.get("StartLine")
            column = item.get("StartColumn")
            findings.append(RawFinding(
                rule_id=item["RuleID"],
                severity=FindingSeverity.HIGH,
                title=item.get("Description") or "Potential secret",
                path=item.get("File") if isinstance(item.get("File"), str) else None,
                line=line if isinstance(line, int) else None,
                cwe=(798,),
                remediation="Remove the secret from the source, rotate it, and load it at runtime.",
                discriminator=str(column) if isinstance(column, int) else "",
            ))
        return ScanResult(True, tuple(findings), len(context.files))
