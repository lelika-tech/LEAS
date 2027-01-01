"""Run one scanner method against a verified snapshot copy and produce evidence."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TypeVar

from pydantic import ValidationError

from ..discovery import Snapshot
from .. import environments
from ..models import (
    SEVERITY_RANK,
    Authorization,
    Environment,
    Evidence,
    Finding,
    FindingFlow,
    FindingLocation,
    FindingSeverity,
    FindingSummary,
    LeasError,
    Observation,
    PackageRef,
    RedactedSpan,
    Requirement,
    ToolId,
    ToolRegistration,
    ToolRun,
)
from . import registry, runner, staging
from .base import AdapterError, RawFinding, RegistrationError, ScanContext, ScanResult, Steps

MAX_FINDINGS = 10_000
_Result = TypeVar("_Result")
_ASCII_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# Control, format (bidirectional, zero-width and tag characters), line and paragraph separator
# and surrogate characters can hide or reorder text; the Unicode tables name every one of them.
_HIDDEN = frozenset(("Cc", "Cf", "Zl", "Zp", "Cs"))
# Invisible characters outside those categories: the Unicode Default_Ignorable_Code_Point set
# (combining grapheme joiner, Hangul and Khmer fillers, Mongolian and other variation selectors,
# the reserved ranges, tags), the Braille blank, and the few other characters that are named
# blank or filler and render as nothing (Egyptian hieroglyph blanks, Khitan small script filler,
# musical null notehead). Some are strong left-to-right letters that change how the text around
# them is displayed, or pass for an empty name. Characters that are merely look-alikes are not
# detected.
_INVISIBLE = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180d\u180f\u2065\u2800\u3164\ufe00-\ufe0f\uffa0"
    "\ufff0-\ufff8\U00013441\U00013442\U00016fe4\U0001d159\U000e0000-\U000e0fff]"
)
# Defence in depth: adapters use rule metadata, but long token-like runs are never shown.
_TOKEN = re.compile(r"[A-Za-z0-9+_\-=]{32,}")
_SAFE_ID = re.compile(r"[^A-Za-z0-9._:/@+~-]")
_PACKAGE = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9@._/+:~-]{0,213}$")
_PACKAGE_VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_:~-]{0,127}$")


MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
_MEDIA_TYPE = re.compile(r"^[a-z]+/[a-z0-9.+-]{1,100}$")
_OSV_STDERR_MEDIA_TYPE = "application/vnd.leas.osv-stderr"
_OSV_STDERR_NOTICE = " Raw stderr was retained; it may contain sensitive data."


@dataclass(frozen=True)
class ScanOutcome:
    evidence: Evidence
    # None when nothing was reported. Only a completed scan can resolve earlier findings.
    findings: tuple[Finding, ...] | None
    artifact: bytes | None = None


def _blank_hidden(value: str) -> str:
    if value.isascii():
        return _ASCII_CONTROL.sub(" ", value)
    value = _INVISIBLE.sub(" ", value)
    return "".join(" " if unicodedata.category(char) in _HIDDEN else char for char in value)


def _guarded(function: Callable[..., _Result], *arguments: object) -> _Result:
    """Run adapter code over untrusted tool output.

    A structure the adapter did not anticipate (a list where it expects a string, a missing key)
    is malformed output. It must be recorded as a failed run, never abort the audit.
    """
    try:
        return function(*arguments)
    except (TypeError, KeyError, IndexError, AttributeError, ArithmeticError):
        raise AdapterError("The tool output has an unexpected structure.") from None


DETAIL_LIMIT = 300


def clean_text(value: object, limit: int = DETAIL_LIMIT) -> str | None:
    if not isinstance(value, str):
        return None
    text = " ".join(_blank_hidden(value).split())
    text = _TOKEN.sub("[REDACTED]", text)
    if len(text) > limit:
        cut = text[: limit - 3]
        # Cut between words where possible, so a file name is never shown half.
        space = cut.rfind(" ")
        if space >= limit // 2:
            cut = cut[:space]
        text = cut.rstrip(" ,;:") + "..."
    return text or None


def clean_id(value: object, limit: int = 200) -> str | None:
    if not isinstance(value, str):
        return None
    # The substitution leaves only ASCII identifier characters.
    text = _SAFE_ID.sub("_", value.strip())
    if text and not text[0].isalnum():
        text = "x" + text
    return text[:limit] or None


_ORIGIN = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/]*(/.*)?", re.DOTALL)
MAX_URL_PATH = 2048


def _reported_url_path(raw: str | None) -> str | None:
    """The path of a reported URL without its origin, query and fragment. Nothing else changes."""
    if not raw:
        return None
    text = raw.split("#", 1)[0].split("?", 1)[0]
    match = _ORIGIN.fullmatch(text)
    return (match.group(1) or "/") if match else text


def _url_path(raw: str | None) -> str | None:
    """The reported path exactly as reported, or None when it cannot be shown faithfully.

    A path is never altered: nothing is trimmed, truncated or removed, so two different
    reported paths cannot become one location. A path with whitespace, a hidden character, a
    backslash or more than 2048 characters has no location (see `_unplaced_url`).
    """
    text = _reported_url_path(raw)
    if (
        not text or not text.startswith("/") or len(text) > MAX_URL_PATH or "\\" in text
        or _blank_hidden(text) != text or any(char.isspace() for char in text)
    ):
        return None
    return text


def _unplaced_url(raw: object, url_path: str | None) -> str | None:
    """A digest of a reported URL path that LEAS could not record, if there is one.

    The digest goes into the finding's identity, so findings at different reported URLs stay
    separate findings even though none of them shows its location. The text itself is never
    stored: it comes from the application under test, can be hostile, and is not shown.
    """
    reported = _reported_url_path(raw) if isinstance(raw, str) else None
    if not reported or url_path is not None:
        return None
    return hashlib.sha256(
        b"LEAS unplaced url path v1\0" + reported.encode("utf-8", "surrogatepass")
    ).hexdigest()


def _fingerprint(key: bytes, requirement: Requirement, registration: ToolRegistration,
                 item: RawFinding, rule_id: str, location: FindingLocation | None,
                 package: PackageRef | None, advisories: tuple[str, ...],
                 unplaced: str | None) -> str:
    parts: list[object] = [
        requirement.id, registration.tool.value, rule_id,
        # The detector already supplies the column as its discriminator.
        None if location is None else location.model_dump(mode="json", exclude={"column"}),
        None if package is None else package.model_dump(mode="json"),
        sorted(advisories), item.discriminator,
    ]
    # Added only when a location was dropped, so the identity of every other finding is unchanged.
    if unplaced is not None:
        parts.append(unplaced)
    material = json.dumps(parts, separators=(",", ":"), ensure_ascii=True).encode()
    return hmac.new(key, b"LEAS finding v1\0" + material, hashlib.sha256).hexdigest()


def normalize(
    key: bytes, requirement: Requirement, registration: ToolRegistration,
    context: ScanContext, result: ScanResult,
) -> tuple[Finding, ...]:
    if len(result.findings) > MAX_FINDINGS:
        raise AdapterError("The tool reported more findings than LEAS records.")
    findings: dict[str, Finding] = {}
    for item in result.findings:
        rule_id = clean_id(item.rule_id) or "unknown"
        title = clean_text(item.title) or "Untitled finding"
        line = item.line if isinstance(item.line, int) and 0 < item.line < 10**9 else None
        path = context.snapshot_path(item.path)
        url_path = _url_path(item.url_path)
        location = None
        column = item.column if path and line and type(item.column) is int and 0 < item.column < 10**9 else None
        if path or url_path:
            location = FindingLocation(path=path, url_path=url_path, line=line if path else None, column=column)
        span = None
        if registration.tool == ToolId.GITLEAKS and item.end_line is not None:
            if (
                not path or line is None or column is None
                or type(item.end_line) is not int or type(item.end_column) is not int
                or not (line <= item.end_line < 10**9 and 0 < item.end_column < 10**9)
                or (item.end_line == line and item.end_column < column)
            ):
                raise AdapterError("A secret finding has no valid redacted source span.")
            span = RedactedSpan(end_line=item.end_line, end_column=item.end_column)
        package = None
        name = item.package if isinstance(item.package, str) else None
        if name and _PACKAGE.match(name):
            version = item.package_version
            package = PackageRef(
                ecosystem=clean_id(item.ecosystem) or "unknown",
                name=name,
                version=version if isinstance(version, str) and _PACKAGE_VERSION.match(version) else None,
            )
        advisories = tuple(sorted({a for a in map(clean_id, item.advisories) if a}))[:50]
        flow = None
        if item.flow is not None:
            try:
                flow = FindingFlow(source=item.flow[0], sink=item.flow[1], origin=item.flow[2])
            except (ValueError, IndexError, TypeError):
                raise AdapterError("A finding has an invalid source, sink or input origin.") from None
        cwe = tuple(sorted({c for c in item.cwe if isinstance(c, int) and 0 < c < 100_000}))[:20]
        fingerprint = _fingerprint(
            key, requirement, registration, item, rule_id, location, package, advisories,
            _unplaced_url(item.url_path, url_path),
        )
        finding = Finding(
            fingerprint=fingerprint, requirement_id=requirement.id, tool=registration.tool,
            rule_id=rule_id, severity=FindingSeverity(item.severity), title=title,
            location=location, redacted_span=span, flow=flow, package=package, advisories=advisories, cwe=cwe,
            remediation=clean_text(item.remediation),
        )
        previous = findings.get(fingerprint)
        if previous is None or SEVERITY_RANK[finding.severity] > SEVERITY_RANK[previous.severity]:
            findings[fingerprint] = finding
    return tuple(sorted(findings.values(), key=lambda f: (-SEVERITY_RANK[f.severity], f.fingerprint)))


def findings_digest(fingerprints: list[str] | tuple[str, ...]) -> str:
    return hashlib.sha256(
        b"LEAS findings v1\0" + "\n".join(sorted(fingerprints)).encode()
    ).hexdigest()


def gap_digest(gap: tuple[str, ...], fingerprints: list[str]) -> str:
    """Binds a person's decision to the files that were not fully checked and to what was found."""
    material = json.dumps([sorted(gap), sorted(fingerprints)], separators=(",", ":")).encode()
    return hashlib.sha256(b"LEAS scan gap v1\0" + material).hexdigest()


def summarize(findings: tuple[Finding, ...], coverage: int) -> FindingSummary:
    counts = {severity.value: 0 for severity in FindingSeverity}
    for finding in findings:
        counts[finding.severity.value] += 1
    return FindingSummary(
        **counts, digest=findings_digest([f.fingerprint for f in findings]), coverage=coverage
    )


def elapsed(seconds: float) -> str:
    """A duration for progress lines, such as '4 min 05 s'."""
    whole = int(seconds)
    return f"{whole // 60} min {whole % 60:02d} s" if whole >= 60 else f"{whole} s"


def environment_digest(environment: Environment) -> str:
    # Each operator registration is a new build attestation, even for the same URL.
    pinned = environment.model_dump(mode="json")
    encoded = json.dumps(pinned, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(b"LEAS environment v2\0" + encoded).hexdigest()


def scan(
    *, requirement: Requirement, policy_fingerprint: str, root: Path, snapshot: Snapshot,
    key: bytes, registration: ToolRegistration, environment: Environment | None,
    runs: Path, timeout: float, stage_timeout: float,
    progress: Callable[[str], None] | None = None,
) -> ScanOutcome:
    """Run one scanner on a private copy of the snapshot; progress, if given, receives short status lines."""
    method = requirement.method
    tool = registry.METHOD_TOOLS[method]
    if registration.tool != tool:
        raise LeasError("The registration does not belong to the requirement's tool.")
    authorization = registry.authorization(method)
    if (authorization == Authorization.LOCAL) != (environment is None):
        raise LeasError("Dynamic methods need a registered environment; local methods take none.")
    if environment is not None and environment.isolated:
        # Re-checked at run time so a changed definition cannot redirect active tests.
        _, host = environments.parse_base_url(environment.base_url)
        if not environments.is_isolated_host(host):
            raise LeasError("The isolated environment must use a loopback or private address.")
    if authorization == Authorization.ACTIVE and (environment is None or not environment.isolated):
        raise LeasError("Active testing is restricted to isolated environments.")
    if environment is not None:
        environments.require_build(environment, snapshot.version)
    started = time.monotonic()
    run = staging.RunDirectory(runs)

    def tell(text: str) -> None:
        if progress is not None:
            progress(text)

    def still_running(_: float) -> None:
        tell(f"still running, {elapsed(time.monotonic() - started)} so far")

    def evidence(
        observation: Observation, detail: str | None, *, exit_code: int | None = None,
        result_sha256: str | None = None, summary: FindingSummary | None = None,
        artifact_sha256: str | None = None, artifact_media_type: str | None = None,
        skipped_files: dict[str, str] | None = None,
    ) -> Evidence:
        return Evidence(
            requirement_id=requirement.id,
            application_version=snapshot.version,
            policy_fingerprint=policy_fingerprint,
            evaluator=method,
            collected_at=datetime.now(UTC),
            observation=observation,
            skipped_files=skipped_files or {},
            tool=tool,
            tool_run=ToolRun(
                tool=tool,
                version=registration.version,
                registration_digest=registry.registration_digest(registration),
                environment=None if environment is None else environment.name,
                environment_digest=None if environment is None else environment_digest(environment),
                result_sha256=result_sha256,
                artifact_sha256=artifact_sha256,
                artifact_media_type=artifact_media_type,
                exit_code=exit_code,
                duration_ms=int((time.monotonic() - started) * 1000),
            ),
            findings=summary,
            detail=detail,
        )

    def retain_osv_stderr(path: Path) -> bytes:
        try:
            return runner.read_bounded(path, runner.MAX_STREAM_BYTES)
        except AdapterError:
            raise LeasError("OSV-Scanner's stderr could not be retained.") from None

    def failure(
        detail: str, stderr: Path | None = None, exit_code: int | None = None,
    ) -> ScanOutcome:
        artifact = (
            retain_osv_stderr(stderr)
            if tool == ToolId.OSV_SCANNER and stderr is not None else None
        )
        if artifact is not None:
            detail += _OSV_STDERR_NOTICE
        return ScanOutcome(evidence(
            Observation.TOOL_FAILED, detail, exit_code=exit_code,
            artifact_sha256=None if artifact is None else hashlib.sha256(artifact).hexdigest(),
            artifact_media_type=None if artifact is None else _OSV_STDERR_MEDIA_TYPE,
        ), None, artifact)

    try:
        tell("checking that the approved program is unchanged")
        registry.verify(registration)
    except RegistrationError:
        return ScanOutcome(evidence(
            Observation.TOOL_UNAVAILABLE,
            "The registered tool changed or is no longer supported; register it again.",
        ), None)
    instance = registry.adapter(tool)
    exit_code = None
    outcome = None
    try:
        run.create()
        source = run.path / "src"
        work = run.path / "work"
        work.mkdir()
        tell(f"preparing a private copy of {len(snapshot.digests):,} project files")
        staging.stage(
            root, snapshot, source, stage_timeout,
            None if progress is None else lambda done, total: tell(f"copied {done:,} of {total:,} files"),
        )
        context = ScanContext(
            method=method, requirement_id=requirement.id, source=source,
            files=frozenset(snapshot.digests), technologies=snapshot.technologies,
            work=work, environment=environment, timeout=timeout,
        )
        try:
            prepared = instance.prepare(context, registration)
        except AdapterError as error:
            # Preparation messages are LEAS-authored and contain no tool output.
            detail = clean_text(str(error)) or "The tool run could not be prepared."
            return ScanOutcome(evidence(Observation.TOOL_FAILED, detail), None)
        steps = prepared.invocations if isinstance(prepared, Steps) else (prepared,)
        if not steps:
            raise AdapterError("The adapter prepared no command.")
        # All steps share the one scan timeout. When it runs out after a step has finished,
        # the finished steps are interpreted and the rest count as not analyzed.
        deadline = time.monotonic() + timeout
        spent = 0
        for number, invocation in enumerate(steps, 1):
            left = deadline - time.monotonic()
            try:
                if left <= 0:
                    raise runner.ToolTimeout
                if len(steps) > 1:
                    tell(f"part {number} of {len(steps)}")
                step = runner.run(
                    invocation, timeout=left, work=work, executable=Path(registration.executable),
                    heartbeat=None if progress is None else still_running,
                )
            except runner.ToolTimeout as error:
                if outcome is None:
                    raise error
                break
            exit_code = step.exit_code
            if step.exit_code not in invocation.success_codes:
                return failure(
                    f"The tool exited with unexpected status {step.exit_code}.", step.stderr, exit_code,
                )
            spent += step.duration_ms
            outcome = replace(step, duration_ms=spent, finished=number, steps=len(steps))
        if outcome is None:
            raise AdapterError("No step of the tool run finished.")
        extra = (
            _guarded(instance.follow_up, context, registration, outcome)
            if outcome.finished == outcome.steps else None
        )
        if extra is not None and extra.invocations and deadline > time.monotonic():
            tell(extra.description)
            for number, invocation in enumerate(extra.invocations, 1):
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                if len(extra.invocations) > 1:
                    tell(f"retry part {number} of {len(extra.invocations)}")
                try:
                    step = runner.run(
                        invocation, timeout=left, work=work, executable=Path(registration.executable),
                        heartbeat=None if progress is None else still_running,
                    )
                except runner.ToolTimeout:
                    tell("ERROR: scanner retry timed out; the original coverage gap remains.")
                    break
                except runner.ToolLaunchError as error:
                    tell(f"ERROR: scanner retry could not be started: {error}.")
                    break
                if step.exit_code not in invocation.success_codes:
                    tell(f"ERROR: scanner retry exited with unexpected status {step.exit_code}.")
                    break
                outcome = replace(outcome, duration_ms=outcome.duration_ms + step.duration_ms, retried=number)
        result = _guarded(instance.interpret, context, registration, outcome)
        if tool == ToolId.SEMGREP:
            try:
                from . import semantic_detectors
            except ModuleNotFoundError as error:
                if error.name not in ("tree_sitter", "tree_sitter_typescript"):
                    raise
                return ScanOutcome(evidence(
                    Observation.TOOL_FAILED,
                    "Semantic analysis dependencies are missing; reinstall LEAS.",
                    exit_code=exit_code,
                ), None)

            result = _guarded(semantic_detectors.supplement, context, result, deadline)
        if result.complete and outcome.finished < outcome.steps:
            raise AdapterError("An adapter reported a scan whose time ran out as complete.")
        artifact = result.artifact
        if artifact is not None and (
            not isinstance(artifact, bytes) or len(artifact) > MAX_ARTIFACT_BYTES
            or not isinstance(result.artifact_media_type, str)
            or not _MEDIA_TYPE.match(result.artifact_media_type)
        ):
            raise AdapterError("The tool artifact is not acceptable.")
        if not result.complete:
            detail = clean_text(result.detail) or "The tool did not cover the required scope."
            artifact_media_type = result.artifact_media_type
            if tool == ToolId.OSV_SCANNER and artifact is None:
                artifact = retain_osv_stderr(outcome.stderr)
                artifact_media_type = _OSV_STDERR_MEDIA_TYPE
                detail = (clean_text(detail, DETAIL_LIMIT - len(_OSV_STDERR_NOTICE)) or "") + _OSV_STDERR_NOTICE
            partial = (
                _guarded(normalize, key, requirement, registration, context, result)
                if result.findings else None
            )
            # An unfinished scan may retain a non-authoritative summary for the operator.
            return ScanOutcome(evidence(
                Observation.INCOMPLETE, detail, exit_code=exit_code,
                result_sha256=gap_digest(result.gap, [f.fingerprint for f in partial or ()]) if result.gap else None,
                artifact_sha256=None if artifact is None else hashlib.sha256(artifact).hexdigest(),
                artifact_media_type=None if artifact is None else artifact_media_type,
                skipped_files=dict(result.skipped_files),
            ), partial, artifact)
        findings = _guarded(normalize, key, requirement, registration, context, result)
        summary = summarize(findings, result.coverage)
    except runner.ToolTimeout as error:
        return failure(
            "The tool exceeded the scan timeout and was terminated. Allow more time with "
            "--scan-timeout SECONDS.",
            error.stderr, exit_code,
        )
    except runner.ToolLaunchError as error:
        return ScanOutcome(evidence(
            Observation.TOOL_UNAVAILABLE, f"The tool could not be started: {error or 'unknown launch error'}."
        ), None)
    except runner.ToolOutputError as error:
        return failure(
            "The tool exceeded the output limit; retained stderr may be truncated.",
            error.stderr, exit_code,
        )
    except (AdapterError, ValidationError, ValueError, UnicodeError, RecursionError):
        return failure(
            "The tool output could not be interpreted.",
            None if outcome is None else outcome.stderr, exit_code,
        )
    except OSError:
        raise LeasError("Private tool storage could not be prepared.") from None
    finally:
        run.remove()
    result_sha256 = hashlib.sha256(
        json.dumps([f.model_dump(mode="json") for f in findings], separators=(",", ":")).encode()
    ).hexdigest()
    return ScanOutcome(evidence(
        Observation.SCAN_COMPLETED, clean_text(result.note), exit_code=exit_code,
        result_sha256=result_sha256, summary=summary,
        artifact_sha256=None if artifact is None else hashlib.sha256(artifact).hexdigest(),
        artifact_media_type=None if artifact is None else result.artifact_media_type,
    ), findings, artifact)
