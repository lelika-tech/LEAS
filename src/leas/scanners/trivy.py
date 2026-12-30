"""Trivy misconfiguration scanning of Dockerfiles and infrastructure as code.

Only the checks embedded in the registered binary are used: check updates are
skipped and a downloaded checks bundle in the data directory is refused, because
the data directory is not hash-pinned. Trivy resolves remote Terraform modules on
its own; the environment points every HTTP client at a closed local port, so a
remote module is reported as an error and the result is marked incomplete.
"""

from __future__ import annotations

import hashlib
import json
import math
import mmap
import os
import re
from dataclasses import replace
from pathlib import Path, PurePosixPath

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
    RegistrationRequest,
    ScanContext,
    ScanResult,
    describe_names,
)

SEVERITY = {
    "CRITICAL": FindingSeverity.CRITICAL,
    "HIGH": FindingSeverity.HIGH,
    "MEDIUM": FindingSeverity.MEDIUM,
    "LOW": FindingSeverity.LOW,
    "UNKNOWN": FindingSeverity.HIGH,
}
OFFLINE_ENV = {
    "HTTP_PROXY": "http://127.0.0.1:9",
    "HTTPS_PROXY": "http://127.0.0.1:9",
    "NO_PROXY": "",
    # Git, where present on PATH, may fetch Terraform modules; allow no transport.
    "GIT_ALLOW_PROTOCOL": "",
}
# Trivy parses a file as a Dockerfile from its name alone. With this pattern the stem before the
# last dot (Dockerfile, Containerfile) and the .dockerfile and .containerfile extensions match in
# any case (without it the stem is matched case-sensitively). *.dockerignore files are Docker
# ignore lists, which Trivy would otherwise fail to parse as Dockerfiles; that glob is
# case-sensitive, so only the lowercase extension is skipped. Checked against trivy 0.77.0.
DOCKERFILE_PATTERN = "dockerfile:(?i)(^|/)(dockerfile|containerfile)$"
_DOCKERFILE_STEMS = frozenset({"dockerfile", "containerfile"})
_DOCKERFILE_EXTENSIONS = frozenset({".dockerfile", ".containerfile"})
# Names Trivy reads as Dockerfiles although the extension shows another file type, such as an
# editor's syntax file "dockerfile.js" or a note "Dockerfile.md". They are removed from Trivy's
# private copy and not required. YAML and JSON are not listed: they may be infrastructure as code.
_OTHER_TYPES = frozenset({
    ".md", ".markdown", ".rst", ".adoc", ".txt", ".log", ".csv",
    ".html", ".htm", ".css", ".scss", ".less", ".svg", ".xml",
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".map", ".snap",
    ".py", ".rb", ".go", ".rs", ".java", ".kt", ".cs", ".php", ".lua", ".vim", ".el",
    ".sh", ".bash", ".ps1", ".bat", ".cmd",
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".pdf",
})
TERRAFORM_SUFFIXES = (".tf", ".tf.json", ".tofu", ".tofu.json")
# Directories Trivy 0.77 never walks: .git anywhere and proc, sys, dev at the scan root.
SKIPPED_ROOTS = frozenset({"proc", "sys", "dev"})
_IGNORE_FILES = (".trivyignore", ".trivyignore.yaml", ".trivyignore.yml")
# Trivy writes "<RFC 3339 time>\t<LEVEL>\t<message>[\t<attributes>]". Only the levels below are
# routine. A line at any other level, and any non-blank line that is not in this form, is an
# error, so a change in Trivy's log format cannot turn an error into a pass. Every line of the
# trivy 0.77.0 output captured so far is in this form.
_LOG_LINE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})"
    r"\t([^\t]+)\t(.*)$"
)
_ROUTINE_LEVELS = frozenset({"DEBUG", "INFO", "WARN"})
# The one ERROR line that is expected: Trivy uses the checks embedded in its binary because LEAS
# gives it an empty cache. It counts only as exactly this line, with a single err attribute; the
# same text followed by any other attribute (a file path, for example) is an error. The
# quantifiers are possessive so that the matcher's memory does not grow with the length of the
# value (the plain form needs about 150 bytes for every character of it).
_EMBEDDED_CHECKS = re.compile(
    r'^\[misconfig\] Falling back to embedded checks\terr="(?:[^"\\]++|\\.)*+"$'
)
# The file an error line is about. Trivy quotes the value, so an escaped quote in file content
# cannot end it early; values containing escapes simply are not matched.
_FILE_PATH = re.compile(r'\bfile_path="([^"\\]+)"')
_INLINE_PREFIX = re.compile(rb"t(?:rivy|fsec):")
_PART_END = re.compile(rb"[ \n]")


def is_dockerfile(path: str) -> bool:
    base = PurePosixPath(path).name
    dot = base.rfind(".")
    extension = base[dot:] if dot >= 0 else ""
    if extension == ".dockerignore":
        return False
    stem = base[: len(base) - len(extension)]
    return stem.lower() in _DOCKERFILE_STEMS or extension.lower() in _DOCKERFILE_EXTENSIONS


def is_other_type(path: str) -> bool:
    """A name Trivy takes for a Dockerfile although its extension shows another file type."""
    extension = PurePosixPath(path).suffix.lower()
    return extension in _OTHER_TYPES and is_dockerfile(path)


def neutralize_inline_ignores(root: Path, files: frozenset[str]) -> None:
    """Break `trivy:ignore` and `tfsec:ignore` comments in the private copy.

    Trivy splits every line on spaces and honours a part that starts with
    `trivy:` or `tfsec:` and carries an `ignore` section; no flag disables this.
    Replacing the colon keeps file sizes and line numbers unchanged.
    """
    for name in sorted(files):
        path = root.joinpath(*name.split("/"))
        if not path.is_file():
            continue
        with path.open("r+b") as handle:
            if os.fstat(handle.fileno()).st_size == 0:
                continue
            with mmap.mmap(handle.fileno(), 0) as view:
                _neutralize(view)


def _neutralize(view: mmap.mmap | bytearray) -> None:
    position = 0
    while (match := _INLINE_PREFIX.search(view, position)) is not None:
        end_match = _PART_END.search(view, match.start())
        end = len(view) if end_match is None else end_match.start()
        if view.find(b"ignore", match.end(), end) != -1:
            for prefix in _INLINE_PREFIX.finditer(view, match.start(), end):
                view[prefix.end() - 1] = ord("_")
        position = end


def _covered(path: str, targets: set[str]) -> bool:
    if path in targets or "." in targets:
        return True
    return any(str(parent) in targets for parent in PurePosixPath(path).parents)


def _skipped_by_trivy(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return ".git" in parts[:-1] or parts[0] in SKIPPED_ROOTS


CONTAINER_CAN_BE_ROOT = frozenset({"KSV-0001", "KSV-0012"})
POD_DEFAULTS = "The pod has no security settings of its own; its containers already forbid root"


class TrivyAdapter(Adapter):
    tool = ToolId.TRIVY
    display_name = "Trivy"
    methods = {Method.TRIVY_CONFIG: Authorization.LOCAL}
    supported_versions = ((0, 77, 0), (0, 78, 0))

    def normalize(self, request: RegistrationRequest) -> NormalizedRegistration:
        normalized = super().normalize(request)
        if request.data_dir is not None:
            raise RegistrationError(
                "Trivy takes no data directory; LEAS uses only the checks embedded in the "
                "registered binary with a new private cache for every scan."
            )
        return normalized

    def version_invocation(
        self, executable: Path, normalized: NormalizedRegistration, work: Path
    ) -> Invocation:
        return Invocation((str(executable), "version", "--format", "json"), work, OFFLINE_ENV)

    def parse_version(self, stdout: bytes, stderr: bytes) -> str:
        try:
            version = json.loads(stdout).get("Version")
        except (ValueError, UnicodeError, AttributeError):
            version = None
        if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
            raise RegistrationError("Trivy did not report a version.")
        return version

    def prepare(self, context: ScanContext, registration: ToolRegistration) -> Invocation:
        # Target-controlled suppressions must not apply: ignore files are removed and an
        # empty LEAS ignore file is named, trivy.yaml is disabled, inline ignores are broken.
        for name in _IGNORE_FILES:
            (context.source / name).unlink(missing_ok=True)
        for name in context.files:
            if is_other_type(name):
                context.source.joinpath(*name.split("/")).unlink(missing_ok=True)
        neutralize_inline_ignores(context.source, context.files)
        ignorefile = context.work / "leas-empty.trivyignore"
        ignorefile.write_bytes(b"")
        modules = context.work / "modules"
        modules.mkdir()
        # An empty private cache: no downloaded checks bundle can replace the embedded checks.
        cache = context.work / "cache"
        cache.mkdir()
        return Invocation(
            (
                registration.executable, "config",
                "--cache-dir", str(cache),
                "--skip-check-update",
                "--disable-telemetry",
                "--skip-version-check",
                "--config=",
                "--ignorefile", str(ignorefile),
                "--module-dir", str(modules),
                "--severity", "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
                "--file-patterns", DOCKERFILE_PATTERN,
                "--skip-files", "**/*.dockerignore",
                "--format", "json",
                "--output", str(context.work / "trivy.json"),
                "--exit-code", "0",
                "--timeout", f"{max(1, math.ceil(context.timeout))}s",
                str(context.source),
            ),
            context.work,
            OFFLINE_ENV,
        )

    def interpret(
        self, context: ScanContext, registration: ToolRegistration, outcome: ProcessOutcome
    ) -> ScanResult:
        log = runner.read_bounded(outcome.stderr, 16 * 1024**2).decode("utf-8", "replace")
        errors: list[str] = []
        embedded = False
        # Records end at a line feed only: other separators can occur inside a quoted file name.
        for line in log.removeprefix("\ufeff").split("\n"):
            line = line.removesuffix("\r")
            if not line.strip():
                continue
            logged = _LOG_LINE.match(line)
            if logged is None:
                errors.append(line)
                continue
            level, message = logged.groups()
            if level == "ERROR" and _EMBEDDED_CHECKS.match(message):
                embedded = True
            elif level not in _ROUTINE_LEVELS:
                errors.append(message)
        report = json.loads(runner.read_bounded(context.work / "trivy.json"))
        if not isinstance(report, dict) or report.get("SchemaVersion") != 2:
            raise AdapterError("The Trivy report has an unsupported format.")
        results = report.get("Results")
        results = [] if results is None else results
        if not isinstance(results, list):
            raise AdapterError("The Trivy results are not a list.")

        findings: list[RawFinding] = []
        evaluated: dict[str, str] = {}
        for result in results:
            if not isinstance(result, dict) or not isinstance(result.get("Target"), str):
                raise AdapterError("A Trivy result is malformed.")
            if result.get("Class") != "config":
                continue
            target = result["Target"]
            summary = result.get("MisconfSummary")
            if not isinstance(summary, dict):
                raise AdapterError("A Trivy result has no check summary.")
            checks = (summary.get("Successes"), summary.get("Failures"))
            if not all(isinstance(count, int) and count >= 0 for count in checks):
                raise AdapterError("A Trivy result has no check summary.")
            if sum(checks) > 0:
                evaluated[target] = str(result.get("Type"))
            items = result.get("Misconfigurations")
            items = [] if items is None else items
            if not isinstance(items, list):
                raise AdapterError("Trivy misconfigurations are not a list.")
            # Charts inside archives are reported as "<archive>:<file in archive>".
            path, in_archive = target, False
            if target not in context.files and target.split(":", 1)[0] in context.files:
                path, in_archive = target.split(":", 1)[0], True
            reported = [
                finding for finding in (_finding(item, target, path, in_archive) for item in items)
                if finding is not None
            ]
            # KSV-0118 looks only at the pod. When no container of the file fails the checks for running as root
            # and for gaining privileges, its containers forbid both themselves and the claim is wrong.
            if not {finding.rule_id for finding in reported} & CONTAINER_CAN_BE_ROOT:
                reported = [
                    replace(finding, severity=FindingSeverity.LOW, title=POD_DEFAULTS)
                    if finding.rule_id == "KSV-0118" else finding for finding in reported
                ]
            findings += reported

        if not embedded:
            return ScanResult(False, (), 0, (
                "Trivy did not confirm that it used the checks embedded in the registered binary."
            ))
        # From here on, what was found is real and is reported even when the scan is incomplete.
        if errors:
            # Error lines quote file content, so a file is named only if it is in the snapshot.
            affected = {
                match.group(1) for match in map(_FILE_PATH.search, errors)
                if match is not None and match.group(1) in context.files
            }
            if affected:
                return ScanResult(False, tuple(findings), 0, (
                    f"Trivy reported {len(errors)} error(s) while loading or evaluating "
                    f"configuration files and could not fully check {describe_names(affected)}."
                ))
            return ScanResult(False, tuple(findings), 0, (
                f"Trivy reported {len(errors)} error(s) while loading or evaluating configuration "
                "files, such as a file it could not parse or a remote Terraform module it may "
                "not download; those files were not fully checked."
            ))
        missing = sorted(
            path for path in context.files
            if is_dockerfile(path) and not is_other_type(path) and evaluated.get(path) != "dockerfile"
        )
        if missing:
            hint = (
                " Trivy never scans .git folders or top-level proc, sys and dev folders."
                if any(_skipped_by_trivy(path) for path in missing) else ""
            )
            return ScanResult(False, tuple(findings), 0, (
                f"Trivy evaluated no checks for {len(missing)} Dockerfile(s), "
                f"for example {missing[0]}.{hint}"
            ))
        terraform = {target for target, kind in evaluated.items() if kind == "terraform"}
        terraform_files = {path for path in context.files if path.endswith(TERRAFORM_SUFFIXES)}
        uncovered = sorted(path for path in terraform_files if not _covered(path, terraform))
        if uncovered:
            return ScanResult(False, tuple(findings), 0, (
                f"Trivy evaluated no Terraform module containing {len(uncovered)} file(s), "
                f"for example {uncovered[0]}."
            ))
        # Coverage counts snapshot files: Terraform is evaluated per module folder and
        # packaged charts per file inside the archive.
        scanned = set(terraform_files)
        for target in evaluated:
            if target in context.files:
                scanned.add(target)
            elif target.split(":", 1)[0] in context.files:
                scanned.add(target.split(":", 1)[0])
        if not scanned:
            return ScanResult(False, (), 0, (
                "Trivy found no Dockerfile or infrastructure-as-code file it supports in the snapshot."
            ))
        skipped = [path for path in context.files if is_other_type(path)]
        note = (
            f"{len(skipped)} file(s) named like a Dockerfile but of another type were not checked: "
            f"{describe_names(skipped)}."
        ) if skipped else None
        return ScanResult(True, tuple(findings), len(scanned), note=note)


def _finding(item: object, target: str, path: str, in_archive: bool) -> RawFinding | None:
    if not isinstance(item, dict) or not isinstance(item.get("ID"), str):
        raise AdapterError("A Trivy misconfiguration is malformed.")
    if item.get("Status") != "FAIL":
        return None
    severity = item.get("Severity")
    if not isinstance(severity, str) or severity not in SEVERITY:
        raise AdapterError("A Trivy misconfiguration has an unknown severity.")
    cause = item.get("CauseMetadata")
    start = cause.get("StartLine") if isinstance(cause, dict) else None
    start = start if isinstance(start, int) and start > 0 else None
    message = item.get("Message") if isinstance(item.get("Message"), str) else ""
    discriminator = (
        str(start) if start is not None
        else hashlib.sha256(message.encode("utf-8", "replace")).hexdigest()[:16]
    )
    title = item.get("Title")
    resolution = item.get("Resolution")
    return RawFinding(
        rule_id=item["ID"],
        severity=SEVERITY[severity],
        title=title if isinstance(title, str) and title else item["ID"],
        path=path,
        # Lines inside an archive do not point into the snapshot file.
        line=None if in_archive else start,
        remediation=resolution if isinstance(resolution, str) else None,
        discriminator=f"{target}:{discriminator}" if in_archive else discriminator,
    )
