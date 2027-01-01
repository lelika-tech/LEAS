"""Contract between the LEAS core and external tool adapters.

An adapter turns a LEAS method into a fixed argument vector and turns the tool's
result files back into raw findings. Adapters never decide pass or fail; the
engine applies the policy threshold. All tool output is untrusted input.
"""

from __future__ import annotations

import abc
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import ClassVar

from ..models import (
    Authorization,
    Environment,
    FindingSeverity,
    Method,
    Technology,
    ToolId,
    ToolRegistration,
)


class AdapterError(Exception):
    """Tool output could not be interpreted; the scan is recorded as a tool failure."""


class RegistrationError(Exception):
    """A tool registration was rejected; the message is LEAS-authored and safe to show."""


@dataclass(frozen=True)
class RawFinding:
    rule_id: str
    severity: FindingSeverity
    # Must come from rule metadata, never from matched content.
    title: str
    path: str | None = None
    url_path: str | None = None
    line: int | None = None
    ecosystem: str | None = None
    package: str | None = None
    package_version: str | None = None
    advisories: tuple[str, ...] = ()
    cwe: tuple[int, ...] = ()
    remediation: str | None = None
    # Stable, non-secret discriminator for findings that are otherwise identical.
    discriminator: str = ""
    column: int | None = None
    end_line: int | None = None
    end_column: int | None = None
    # (source, sink, origin) labels chosen by a LEAS detector, never matched content.
    flow: tuple[str, str, str] | None = None


@dataclass(frozen=True)
class ScanResult:
    complete: bool
    findings: tuple[RawFinding, ...]
    # Scanned units: files, packages, components, pages or requests.
    coverage: int
    # LEAS-authored explanation for an incomplete result. Tool messages appear only as short
    # excerpts without addresses, paths or token-like text.
    detail: str | None = None
    # A deliverable produced by the tool, such as an SBOM, retained as evidence.
    artifact: bytes | None = None
    artifact_media_type: str | None = None
    # LEAS-authored remark on a complete result, such as what the scan could not reach.
    note: str | None = None
    # What an incomplete scan could not cover, one line per file. Set only when the tool's own limits are
    # all that is missing and another or longer run would not help; a person may then accept this gap.
    gap: tuple[str, ...] = ()
    skipped_files: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Invocation:
    argv: tuple[str, ...]
    cwd: Path
    env: Mapping[str, str] = field(default_factory=dict)
    # Exit codes meaning the tool finished its analysis, with or without findings.
    success_codes: frozenset[int] = frozenset({0})


@dataclass(frozen=True)
class Steps:
    """Invocations that run one after another within the one scan timeout.

    When the time runs out after at least one step, the steps that finished are still
    interpreted; the adapter must report what the others would have covered as not analyzed.
    """

    invocations: tuple[Invocation, ...]


@dataclass(frozen=True)
class ProcessOutcome:
    exit_code: int
    duration_ms: int
    stdout: Path
    stderr: Path
    # The streams and exit code are those of the last step that finished. Fewer finished
    # steps than prepared means the scan time ran out, and the result cannot be complete.
    finished: int = 1
    steps: int = 1
    # How many steps of the adapter's follow-up (see Adapter.follow_up) finished, in order.
    retried: int = 0


@dataclass(frozen=True)
class FollowUp:
    """A second pass over part of a scan, such as the files whose analysis ran out of time.

    It runs only after every step finished and only within the time that is left. A step that
    does not finish, and every step after it, counts as not run; the first pass then stands.
    """

    invocations: tuple[Invocation, ...]
    # A short line for the person waiting, such as "retrying 12 files that ran out of time".
    description: str


@dataclass(frozen=True)
class ScanContext:
    method: Method
    requirement_id: str
    # Private copy of the snapshot whose bytes were verified against the snapshot digests.
    source: Path
    files: frozenset[str]
    technologies: tuple[Technology, ...]
    # Private scratch directory for configuration and result files; deleted after the run.
    work: Path
    environment: Environment | None
    timeout: float

    def snapshot_path(self, raw: str | None) -> str | None:
        if not raw:
            return None
        text = raw.replace("\\", "/")
        source = self.source.as_posix().rstrip("/") + "/"
        if text.lower().startswith(source.lower()):
            text = text[len(source):]
        parts = PurePosixPath(text.removeprefix("./")).parts
        if not parts or any(part in ("", ".", "..", "/") for part in parts):
            return None
        candidate = "/".join(parts)
        return candidate if candidate in self.files else None


@dataclass(frozen=True)
class RegistrationRequest:
    executable: Path
    data_dir: Path | None
    components: Mapping[str, Path]
    settings: Mapping[str, str]


@dataclass(frozen=True)
class NormalizedRegistration:
    # Every file or directory listed here is hashed at registration and before each run.
    components: Mapping[str, Path]
    settings: Mapping[str, str]


_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def describe_names(names: Iterable[str], budget: int = 160) -> str:
    """Name up to two snapshot paths in about budget characters, then how many more there are.

    A list is cut only between names; callers pass only paths already validated against the snapshot.
    """
    ordered = sorted(set(names))
    shown: list[str] = []
    for name in ordered[:2]:
        if len(", ".join([*shown, name])) > budget:
            break
        shown.append(name)
    if not shown and ordered and budget >= 20:
        # Keep the end of a long path: the file name is the useful part.
        shown.append("..." + ordered[0][3 - budget:])
    rest = len(ordered) - len(shown)
    if not shown:
        return f"{rest} file(s)"
    return ", ".join(shown) + (f" and {rest} more" if rest > 0 else "")


def version_tuple(version: str) -> tuple[int, int, int]:
    match = _VERSION.search(version)
    if match is None:
        raise RegistrationError("The tool version could not be determined.")
    major, minor, patch = (int(value) for value in match.groups())
    return major, minor, patch


class Adapter(abc.ABC):
    tool: ClassVar[ToolId]
    display_name: ClassVar[str]
    methods: ClassVar[Mapping[Method, Authorization]]
    # Inclusive minimum and exclusive maximum (major, minor, patch).
    supported_versions: ClassVar[tuple[tuple[int, int, int], tuple[int, int, int]]]
    requires_data_dir: ClassVar[bool] = False

    def normalize(self, request: RegistrationRequest) -> NormalizedRegistration:
        """Validate operator-supplied components and settings; override when needed."""
        if request.components or request.settings:
            raise RegistrationError(f"{self.display_name} takes no components or settings.")
        return NormalizedRegistration({}, {})

    @abc.abstractmethod
    def version_invocation(
        self, executable: Path, normalized: NormalizedRegistration, work: Path
    ) -> Invocation:
        """Return a side-effect-free command that prints the tool version."""

    @abc.abstractmethod
    def parse_version(self, stdout: bytes, stderr: bytes) -> str:
        """Extract a version string; raise RegistrationError when it cannot be found."""

    @abc.abstractmethod
    def prepare(self, context: ScanContext, registration: ToolRegistration) -> Invocation | Steps:
        """Write LEAS-authored configuration under context.work and return the command or commands."""

    @abc.abstractmethod
    def interpret(
        self, context: ScanContext, registration: ToolRegistration, outcome: ProcessOutcome
    ) -> ScanResult:
        """Parse result files with bounded reads; raise AdapterError on malformed output."""

    def follow_up(
        self, context: ScanContext, registration: ToolRegistration, outcome: ProcessOutcome
    ) -> FollowUp | None:
        """A second pass to run after every step finished; most tools need none."""
        return None

    def time_needed(self, method: Method, files: frozenset[str]) -> float:
        """Seconds a scan of these snapshot files is likely to need; used only when no time was chosen."""
        return 0.0

    def check_version(self, version: str) -> None:
        low, high = self.supported_versions
        if not low <= version_tuple(version) < high:
            raise RegistrationError(
                f"{self.display_name} {version} is outside the supported range "
                f"{'.'.join(map(str, low))} to below {'.'.join(map(str, high))}."
            )
