"""Semgrep CE static analysis of JavaScript and TypeScript with LEAS-authored rules.

Semgrep runs from a dedicated Python virtual environment: the registered executable is the
environment's python.exe, started isolated (-I -B) with the pysemgrep entry module. The
environment's configuration, library tree (which holds semgrep-core), scripts directory and
the base interpreter it points to are pinned as components, so every byte of code that runs
is hashed at registration and before each scan.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from bisect import insort
from collections import Counter
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from pathlib import Path, PurePosixPath

import yaml

from ..discovery import is_checked_code, is_link
from ..models import (
    SEVERITY_RANK,
    Authorization,
    FindingSeverity,
    Method,
    ToolId,
    ToolRegistration,
)
from . import runner
from .base import (
    Adapter,
    AdapterError,
    FollowUp,
    Invocation,
    NormalizedRegistration,
    ProcessOutcome,
    RawFinding,
    RegistrationError,
    RegistrationRequest,
    ScanContext,
    ScanResult,
    Steps,
    describe_names,
)
from .execute import DETAIL_LIMIT, clean_id, clean_text

RULES = "leas-semgrep.yaml"
ENTRY = "semgrep.console_scripts.pysemgrep"
# The report of each batch of files; numbered from 1.
OUTPUT = "semgrep-{}.json"
# The report of each retry of files that ran out of time; numbered from 1.
RETRY_OUTPUT = "semgrep-retry-{}.json"
# semgrep-core creates an AF_UNIX socket in the temp directory on Windows; the socket path
# overflows sockaddr_un when TMP is longer than this.
MAX_WINDOWS_TEMP = 79
# The same names as in discovery.is_checked_code.
TEST_FILES = ("*.test.*", "*.spec.*", "__tests__", "__mocks__")
# Rules that look only at the shape of the code; see the comment in the rule file.
UNTRACED = "-untraced"
# A finding of the first rule takes the place of one of the second rule at the same position.
REPLACES = {
    "leas-tls-verification-disabled-outside-production": "leas-tls-verification-disabled",
    "leas-open-redirect-normalized-path": "leas-open-redirect",
}
# Rules that match both a whole function and lines inside it. Only the outermost match is
# reported, so that one problem gives one finding.
OUTERMOST_ONLY = frozenset({"leas-insecure-random-token"})
COMPONENTS = ("venv-config", "venv-lib", "venv-scripts", "python-home")
# Every required file is named on the command line, in batches. Windows refuses a command line
# of 32,767 characters or more, so LEAS measures the command it builds and fills each batch up to
# that. Fewer batches are faster: 800 files took 172 s in one run and 200 s in two. When the scan
# time runs out, the batches that finished are kept.
_COMMAND_LINE_LIMIT = 32_766
_BATCH_FILES = 2_000
_RULE_TIMEOUT = "45"
# Files whose analysis ran out of time get one more try, in small groups, with four times the
# time per rule. A group that does not finish leaves its files as they were after the first try.
# Semgrep's limit for following data inside one function has no option, but a small group
# competes less for the computer, so such files often finish on the second try.
_RETRY_RULE_TIMEOUT = "180"
_RETRY_FILES = 10
_RETRY_MAX_FILES = 200
# The default scan time grows with the number of files: a large project measured about 0.4 s per
# file on an ordinary laptop, so this leaves room for a slower computer and for the retry.
_SECONDS_PER_FILE = 0.75
_START_SECONDS = 120.0
_ENV = {"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}
_CWE = re.compile(r"^CWE-(\d{1,5})$")
_VERSION_LINE = re.compile(rb"^\s*(\d+\.\d+\.\d+)\s*$", re.MULTILINE)
# What a blocked scan retains for the operator (see _blocked_summary). The caps bound the work
# done on the report and the size of the retained text, which is measured in UTF-8 bytes.
SUMMARY_MEDIA_TYPE = "text/plain"
MAX_SUMMARY_BYTES = 64 * 1024
MAX_SUMMARY_FILES = 1000
MAX_SUMMARY_RULES = 20
MAX_SUMMARY_LOCATIONS = 20
_SUMMARY_PATH = 200
_SUMMARY_LINE = 10_000_000
# Byte budgets of the summary parts; the head, which holds the fixed text and the totals, gets
# what the lists leave. The file list takes most, so that every affected file is named.
_FILES_BUDGET = 51_200
_SLOW_FILES_BUDGET = 1536
_SLOW_RULES_BUDGET = 1536
_RULES_BUDGET = 1280
_LOCATIONS_BUDGET = 2048
_CHANGING_BUDGET = 2048
_HEAD_BUDGET = MAX_SUMMARY_BYTES - (
    _FILES_BUDGET + _SLOW_FILES_BUDGET + _SLOW_RULES_BUDGET + _RULES_BUDGET + _LOCATIONS_BUDGET
    + _CHANGING_BUDGET
)
# How many of the slowest files and rules the summary names, and how many places per file.
_SLOWEST = 10
_PLACES_PER_FILE = 3
_RANGES_PER_FILE = 8
# A file with problems "looks minified or generated" when, in its first _SAMPLE_BYTES, the lines
# are longer than _AVERAGE_LINE bytes on average or one is longer than _LONG_LINE bytes. Only the
# private copy is read, and at most _SAMPLE_TOTAL bytes per scan.
_MIN_SAMPLE = 10_000
_SAMPLE_BYTES = 1 << 20
_SAMPLE_TOTAL = 64 << 20
_AVERAGE_LINE = 400
_LONG_LINE = 20_000
# Semgrep's note on where it stopped following data names the first rule it was running; only a
# rule id that LEAS supplied is ever shown.
_FIRST_RULE = re.compile(r"\[rules: \d+, first: ([A-Za-z0-9_.-]{1,100})\]")
# Room kept in each list for its closing "and N more" line.
_TRAILER_BUDGET = 64
# Semgrep's error types (a string, or a list led by the type when the error carries data), as
# LEAS-authored labels, so that no text from the tool is ever shown. Anything else is "other".
_ERROR_LABELS = {
    "Syntax error": "syntax error",
    "Other syntax error": "syntax error",
    "AST builder error": "syntax error",
    "Lexical error": "lexical error",
    "PartialParsing": "partial parse",
    "Timeout": "timeout",
    "Fixpoint timeout": "timeout",
    "Timeout during interfile analysis": "timeout",
    "Out of memory": "out of memory",
    "OOM during interfile analysis": "out of memory",
    "Stack overflow": "stack overflow",
}
_LABELS = tuple(sorted({*_ERROR_LABELS.values(), "other"}))
_SEVERITIES = tuple(sorted(FindingSeverity, key=lambda severity: -SEVERITY_RANK[severity]))
_TIMEOUT = 1 << _LABELS.index("timeout")
# The kinds of problem that mean Semgrep could not read part of a file.
_UNREAD = sum(1 << _LABELS.index(label) for label in ("lexical error", "partial parse", "syntax error"))


@dataclass(frozen=True)
class Rule:
    severity: FindingSeverity
    title: str
    cwe: tuple[int, ...]
    remediation: str


def rules_bytes() -> bytes:
    return files("leas.scanners").joinpath("assets", "semgrep", RULES).read_bytes()


@cache
def catalog() -> dict[str, Rule]:
    """LEAS rule metadata, read from the bundled rule file rather than from tool output."""
    document = yaml.safe_load(rules_bytes())
    rules = document.get("rules") if isinstance(document, dict) else None
    if not isinstance(rules, list) or not rules:
        raise AdapterError("The bundled Semgrep rules are malformed.")
    result: dict[str, Rule] = {}
    for rule in rules:
        metadata = rule.get("metadata") if isinstance(rule, dict) else None
        if not isinstance(metadata, dict) or not isinstance(rule.get("id"), str):
            raise AdapterError("A bundled Semgrep rule is malformed.")
        cwe = metadata.get("cwe")
        title = metadata.get("leas_title")
        remediation = metadata.get("leas_remediation")
        try:
            severity = FindingSeverity(metadata.get("leas_severity"))
        except ValueError:
            raise AdapterError("A bundled Semgrep rule has no LEAS severity.") from None
        matches = [_CWE.match(item) for item in cwe] if isinstance(cwe, list) else []
        if (
            not matches or not all(matches) or not isinstance(title, str) or not title
            or not isinstance(remediation, str) or not remediation or rule["id"] in result
        ):
            raise AdapterError("A bundled Semgrep rule is missing LEAS metadata.")
        result[rule["id"]] = Rule(
            severity, title, tuple(int(m.group(1)) for m in matches if m), remediation
        )
    return result


def _existing(path: Path, *, directory: bool, what: str) -> Path:
    try:
        resolved = path.resolve(strict=True)
        info = resolved.lstat()
    except (OSError, RuntimeError):
        raise RegistrationError(f"The Semgrep {what} does not exist.") from None
    expected = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if is_link(info) or not expected:
        kind = "directory" if directory else "regular file"
        raise RegistrationError(f"The Semgrep {what} must be a {kind}, not a link.")
    return resolved


def _pyvenv(path: Path) -> dict[str, str]:
    try:
        with path.open("rb") as handle:
            data = handle.read(64 * 1024 + 1)
    except OSError:
        raise RegistrationError("The Semgrep virtual environment has no readable pyvenv.cfg.") from None
    if len(data) > 64 * 1024:
        raise RegistrationError("The Semgrep pyvenv.cfg is too large.")
    values: dict[str, str] = {}
    # Same parsing as CPython's site module: the last assignment of a key wins.
    for line in data.decode("utf-8", "replace").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key.strip().lower()] = value.strip()
    return values


def environment_components(executable: Path) -> dict[str, Path]:
    """Derive the pinned parts of the virtual environment that the executable belongs to."""
    scripts_name = "Scripts" if sys.platform == "win32" else "bin"
    if executable.parent.name != scripts_name or not executable.name.lower().startswith("python"):
        raise RegistrationError(
            f"Register the python executable in the {scripts_name} directory of the dedicated "
            "Semgrep virtual environment."
        )
    venv = executable.parent.parent
    config = _existing(venv / "pyvenv.cfg", directory=False, what="pyvenv.cfg")
    values = _pyvenv(config)
    if values.get("include-system-site-packages", "").lower() != "false":
        raise RegistrationError(
            "The Semgrep virtual environment must not include system site-packages."
        )
    if not values.get("home"):
        raise RegistrationError("The Semgrep pyvenv.cfg does not name its base interpreter.")
    home = Path(values["home"])
    if not home.is_absolute():
        raise RegistrationError("The Semgrep pyvenv.cfg must name an absolute base interpreter path.")
    if sys.platform == "win32":
        lib = _existing(venv / "Lib", directory=True, what="virtual environment library")
        packages = [lib / "site-packages"]
        home = _existing(home, directory=True, what="base interpreter directory")
        _existing(home / "python.exe", directory=False, what="base interpreter")
        core = "semgrep-core.exe"
    else:
        lib = _existing(venv / "lib", directory=True, what="virtual environment library")
        packages = sorted(lib.glob("python3.*/site-packages"))
        # POSIX venvs record the base interpreter's bin directory; pin its whole prefix.
        home = _existing(home.parent if home.name == "bin" else home, directory=True,
                         what="base interpreter prefix")
        core = "semgrep-core"
    if len(packages) != 1:
        raise RegistrationError("The Semgrep virtual environment has no unique site-packages.")
    _existing(packages[0] / "semgrep" / "bin" / core, directory=False, what="semgrep-core binary")
    return {
        "venv-config": config,
        "venv-lib": lib,
        "venv-scripts": _existing(executable.parent, directory=True, what="scripts directory"),
        "python-home": home,
    }


def _short_path(path: Path) -> str:
    import ctypes

    buffer = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetShortPathNameW(str(path), buffer, len(buffer))
    if not 0 < length < len(buffer):
        raise AdapterError("The Semgrep temporary directory could not be resolved.")
    return buffer.value


def _relative(raw: object, prefixes: tuple[str, ...], snapshot: frozenset[str]) -> str | None:
    if not isinstance(raw, str):
        return None
    text = raw.replace("\\", "/")
    prefix = next((p for p in prefixes if text.lower().startswith(p.lower())), None)
    if prefix is None:
        return None
    relative = text[len(prefix):]
    parts = PurePosixPath(relative).parts
    if not parts or any(part in ("", ".", "..", "/") for part in parts):
        return None
    candidate = "/".join(parts)
    return candidate if candidate in snapshot else None


def _target_base(context: ScanContext) -> str | None:
    """How Semgrep names the source copy from its working directory, which is context.work.

    In a scan run the source copy and the work directory are siblings, so a short relative
    name fits about three times as many files in a batch as the full path does.
    """
    if context.source.parent == context.work.parent:
        return f"../{context.source.name}"
    return None


def _prefixes(context: ScanContext) -> tuple[str, ...]:
    base = _target_base(context)
    absolute = context.source.as_posix().rstrip("/") + "/"
    return (absolute,) if base is None else (absolute, base + "/")


def _batches(targets: list[str], room: int, limit: int | None = None) -> list[list[str]]:
    """Split the targets so that their part of each command line is at most room characters."""
    limit = _BATCH_FILES if limit is None else limit
    batches: list[list[str]] = []
    used = 0
    for target in targets:
        # The quoted name and the space before it, as Windows receives them.
        cost = len(subprocess.list2cmdline([target])) + 1
        if cost > room:
            # Cannot be passed at all; interpret() reports it as not analyzed.
            continue
        if not batches or used + cost > room or len(batches[-1]) >= limit:
            batches.append([])
            used = 0
        batches[-1].append(target)
        used += cost
    return batches


def _target(context: ScanContext, name: str) -> str:
    base = _target_base(context)
    return str(Path(base, name)) if base is not None else str(context.source / name)


def _command(
    context: ScanContext, registration: ToolRegistration, env: dict[str, str], output: str,
    rule_timeout: str, targets: list[str],
) -> Invocation:
    jobs = max(1, min(4, os.cpu_count() or 1))
    return Invocation(
        (
            # Isolated mode ignores PYTHONUTF8. Without UTF-8 mode, Semgrep writes its
            # JSON report in the Windows ANSI code page and crashes on any other
            # character, such as one quoted in a parse error.
            registration.executable, "-X", "utf8", "-I", "-B", "-m", ENTRY, "scan",
            "--config", str(context.work / RULES),
            "--json", "--output", str(context.work / output),
            "--metrics", "off", "--disable-version-check", "--oss-only",
            "--disable-nosem", "--no-git-ignore", "--novcs",
            "--x-ignore-semgrepignore-files",
            "--scan-unknown-extensions", "--max-target-bytes", "0", "--no-rewrite-rule-ids",
            "--timeout", rule_timeout, "--timeout-threshold", "0",
            # Only a directory walk applies these; files named one by one are required.
            *(part for pattern in TEST_FILES for part in ("--exclude", pattern)),
            # Semgrep reports functions whose data flow it gave up on only in this section.
            "--time",
            "--jobs", str(jobs), "--quiet",
            *targets,
        ),
        context.work,
        env,
    )


def _room(
    context: ScanContext, registration: ToolRegistration, output: str, rule_timeout: str
) -> int:
    """How many characters of file names fit on one command line next to the options."""
    fixed = _command(context, registration, {}, output, rule_timeout, []).argv
    return _COMMAND_LINE_LIMIT - len(subprocess.list2cmdline(fixed))


def _retry_groups(
    context: ScanContext, registration: ToolRegistration, reports: list[_Report]
) -> list[list[str]]:
    """The required files that ran out of time in the first try, in small groups, by snapshot name.

    interpret() calls this again on the same reports to learn which files each retry covered.
    """
    prefixes = _prefixes(context)
    required = required_files(context.files)
    timeout = 1 << _LABELS.index("timeout")
    names: set[str] = set()
    for report in reports:
        for error in (*report.errors, *report.abandoned):
            if isinstance(error, dict) and _error_kind(error) & timeout:
                name = _relative(error.get("path"), prefixes, context.files)
                if name in required:
                    names.add(name)
    chosen = sorted(names)[:_RETRY_MAX_FILES]
    by_target = {_target(context, name): name for name in chosen}
    room = _room(context, registration, RETRY_OUTPUT.format(len(chosen)), _RETRY_RULE_TIMEOUT)
    return [
        [by_target[target] for target in group]
        for group in _batches(list(by_target), room, _RETRY_FILES)
    ]


@dataclass(frozen=True)
class _Report:
    results: list[object]
    errors: list[object]
    skipped_rules: list[object]
    scanned: list[object]
    abandoned: list[dict[str, object]]
    # (path as Semgrep wrote it, seconds, bytes) per file, and seconds per rule over all files.
    timing: tuple[tuple[object, float, int], ...] = ()
    rule_seconds: tuple[tuple[str, float], ...] = ()


def _report(path: Path, version: str) -> _Report:
    try:
        report = json.loads(runner.read_bounded(path))
    except (ValueError, RecursionError):
        raise AdapterError("The Semgrep report is not valid JSON.") from None
    if not isinstance(report, dict):
        raise AdapterError("The Semgrep report is not an object.")
    if report.get("version") != version:
        raise AdapterError("The Semgrep report was not produced by the registered version.")
    paths = report.get("paths")
    results = report.get("results")
    errors = report.get("errors")
    skipped_rules = report.get("skipped_rules", [])
    scanned = paths.get("scanned") if isinstance(paths, dict) else None
    if not (
        isinstance(results, list) and isinstance(errors, list)
        and isinstance(skipped_rules, list) and isinstance(scanned, list)
    ):
        raise AdapterError("The Semgrep report is missing its results, errors or paths.")
    timing = report.get("time")
    return _Report(
        results, errors, skipped_rules, scanned, _abandoned(timing), *_timing(timing)
    )


def _seconds(value: object) -> float:
    # A bool, NaN, infinity or a negative time counts as nothing.
    if type(value) not in (int, float) or not 0 <= value < 1e7:  # type: ignore[operator]
        return 0.0
    return float(value)  # type: ignore[arg-type]


def _timing(timing: object) -> tuple[tuple[tuple[object, float, int], ...], tuple[tuple[str, float], ...]]:
    """How long Semgrep spent on each file and on each rule. Only shown to the operator."""
    targets = timing.get("targets") if isinstance(timing, dict) else None
    rules = timing.get("rules") if isinstance(timing, dict) else None
    if not isinstance(targets, list):
        return (), ()
    names = rules if isinstance(rules, list) else []
    per_file = []
    per_rule: dict[str, float] = {}
    for target in targets:
        if not isinstance(target, dict):
            continue
        size = target.get("num_bytes")
        per_file.append((
            target.get("path"), _seconds(target.get("run_time")),
            size if type(size) is int and 0 <= size < 1 << 40 else 0,
        ))
        times = target.get("match_times")
        if isinstance(times, list):
            for rule, value in zip(names, times, strict=False):
                if isinstance(rule, str):
                    per_rule[rule] = per_rule.get(rule, 0.0) + _seconds(value)
    return tuple(per_file), tuple(per_rule.items())


def required_files(snapshot_files: frozenset[str]) -> frozenset[str]:
    return frozenset(name for name in snapshot_files if is_checked_code(name))


Span = tuple[tuple[int, int], tuple[int, int]]


def _one_per_problem(findings: list[RawFinding], spans: list[Span]) -> list[RawFinding]:
    """Findings without those that REPLACES and OUTERMOST_ONLY say are part of another one."""
    replaced = {
        (REPLACES[f.rule_id], f.path, f.line, f.discriminator) for f in findings if f.rule_id in REPLACES
    }
    outer: dict[tuple[str, str], list[Span]] = {}
    for finding, span in zip(findings, spans, strict=True):
        if finding.rule_id in OUTERMOST_ONLY:
            outer.setdefault((finding.rule_id, finding.path), []).append(span)
    kept = []
    for finding, (start, stop) in zip(findings, spans, strict=True):
        if (finding.rule_id, finding.path, finding.line, finding.discriminator) in replaced:
            continue
        if finding.rule_id in OUTERMOST_ONLY and any(
            first <= start and stop <= last and (first, last) != (start, stop)
            for first, last in outer[(finding.rule_id, finding.path)]
        ):
            continue
        kept.append(finding)
    return kept


def _error_kind(error: dict[str, object]) -> int:
    """The bit of the label for an error's type, which is a string or a list led by one."""
    kind = error.get("type")
    if isinstance(kind, list) and kind:
        kind = kind[0]
    label = _ERROR_LABELS.get(kind) if isinstance(kind, str) else None
    return 1 << _LABELS.index(label or "other")


def _abandoned(timing: object) -> list[dict[str, object]]:
    """Files in which Semgrep stopped following data because of its time limit, in the form of errors.

    Semgrep leaves them out of its error list, so without this a problem in a very large function could
    go unreported on a busy computer while the scan looks complete.
    """
    entries = timing.get("fixpoint_timeouts", []) if isinstance(timing, dict) else []
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        raise AdapterError("The Semgrep timing section is malformed.")
    errors = []
    for entry in entries:
        location = entry.get("location")
        path = location.get("path") if isinstance(location, dict) else None
        start = location.get("start") if isinstance(location, dict) else None
        message = entry.get("message")
        first = _FIRST_RULE.search(message) if isinstance(message, str) else None
        errors.append({
            "type": "Fixpoint timeout", "path": path,
            # Where it stopped and the first rule it was running; validated before use.
            "line": start.get("line") if isinstance(start, dict) else None,
            "rule_id": first.group(1) if first else None,
        })
    return errors


def _kind_labels(mask: int) -> list[str]:
    return [label for bit, label in enumerate(_LABELS) if (mask >> bit) & 1]


def _kind_counts(kinds: dict[str, int]) -> list[tuple[str, int]]:
    """How many files had each kind of problem, the most common first."""
    counts = Counter(label for mask in kinds.values() for label in _kind_labels(mask))
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))


def _section(
    title: str, rows: list[tuple[str, int]], total: int, budget: int, noun: str
) -> list[str]:
    """The title and the rows that fit in the byte budget, then how many items are left out.

    A row is a line and the number of items it stands for; total is the number of all items.
    """
    used = len(title.encode()) + 1 + _TRAILER_BUDGET
    lines = [title]
    covered = 0
    for line, items in rows:
        used += len(line.encode()) + 1
        if used > budget:
            break
        lines.append(line)
        covered += items
    if total > covered:
        lines.append(f"  and {total - covered} more {noun}")
    return lines


def _shown(path: str) -> str:
    return clean_text(path, _SUMMARY_PATH) or "?"


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _line(value: object) -> int:
    # A bool is an int, and a line number outside this range is not one.
    return value if type(value) is int and 1 <= value <= _SUMMARY_LINE else 0  # type: ignore[return-value]


def _spans(error: dict[str, object]) -> list[tuple[int, int]]:
    """The line ranges that Semgrep could not read, from the error's spans or its type's data."""
    spans = error.get("spans")
    if not isinstance(spans, list):
        kind = error.get("type")
        data = kind[1] if isinstance(kind, list) and len(kind) > 1 else None
        spans = data if isinstance(data, list) else []
    ranges = []
    for span in spans[:MAX_SUMMARY_FILES]:
        start = span.get("start") if isinstance(span, dict) else None
        end = span.get("end") if isinstance(span, dict) else None
        first = _line(start.get("line")) if isinstance(start, dict) else 0
        last = _line(end.get("line")) if isinstance(end, dict) else 0
        if first:
            ranges.append((first, max(first, last)))
    return ranges


def _merged(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for first, last in sorted(set(ranges)):
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], last))
        else:
            merged.append((first, last))
    return merged


def _looks_generated(path: Path, budget: list[int]) -> bool:
    """Whether the start of a file in the private copy has the very long lines of built code."""
    if budget[0] <= 0:
        return False
    try:
        with open(path, "rb") as handle:
            sample = handle.read(min(_SAMPLE_BYTES, budget[0]))
    except (OSError, TypeError, ValueError):
        return False
    budget[0] -= len(sample)
    if len(sample) < _MIN_SAMPLE:
        return False
    lines = sample.split(b"\n")
    return len(sample) / len(lines) > _AVERAGE_LINE or max(map(len, lines)) > _LONG_LINE


@dataclass(frozen=True)
class _Diagnosis:
    """What the operator can act on in an incomplete scan. Every name and rule is validated."""

    # Seconds over all tries and size in bytes, per snapshot file.
    seconds: dict[str, float]
    sizes: dict[str, int]
    # Seconds over all files, and in how many files the rule ran out of time, per LEAS rule.
    rule_seconds: dict[str, float]
    rule_timeouts: dict[str, int]
    # Where Semgrep stopped following data (line, LEAS rule or None), and the lines it could not read.
    places: dict[str, list[tuple[int, str | None]]]
    unread: dict[str, list[tuple[int, int]]]
    generated: frozenset[str]
    # Findings in files that ran out of time: a run that gets further can report others.
    changing: tuple[RawFinding, ...]
    # "stopped" when the scan time ran out in the first pass, "cut" when it ran out while files
    # were tried again, "final" when every planned retry ran; not_retried files exceeded the cap.
    verdict: str
    not_retried: int


_NO_DIAGNOSIS = _Diagnosis({}, {}, {}, {}, {}, {}, frozenset(), (), "", 0)


def _diagnose(
    context: ScanContext, prefixes: tuple[str, ...], reports: list[_Report], errors: list[object],
    kinds: dict[str, int], findings: list[RawFinding], retried: set[str], verdict: str,
) -> _Diagnosis:
    rules = catalog()
    seconds: dict[str, float] = {}
    sizes: dict[str, int] = {}
    rule_seconds: dict[str, float] = {}
    for report in reports:
        for raw, spent, size in report.timing:
            name = _relative(raw, prefixes, context.files)
            if name is not None:
                seconds[name] = seconds.get(name, 0.0) + spent
                sizes[name] = max(sizes.get(name, 0), size)
        for rule, spent in report.rule_seconds:
            if rule in rules:
                rule_seconds[rule] = rule_seconds.get(rule, 0.0) + spent
    rule_files: dict[str, set[str]] = {}
    places: dict[str, set[tuple[int, str | None]]] = {}
    unread: dict[str, list[tuple[int, int]]] = {}
    for error in errors:
        if not isinstance(error, dict):
            continue
        name = _relative(error.get("path"), prefixes, context.files)
        rule = error.get("rule_id")
        rule = rule if isinstance(rule, str) and rule in rules else None
        if name is None:
            continue
        if error.get("type") == "Fixpoint timeout":
            if _line(error.get("line")):
                places.setdefault(name, set()).add((_line(error.get("line")), rule))
        elif error.get("type") == "Timeout" and rule is not None:
            rule_files.setdefault(rule, set()).add(name)
        elif _error_kind(error) & _UNREAD:
            unread.setdefault(name, []).extend(_spans(error))
    timed = {name for name, mask in kinds.items() if mask & _TIMEOUT}
    if not timed and verdict != "stopped":
        # Timing helps only when time ran out; without it the summary is the same on every run.
        seconds, sizes, rule_seconds = {}, {}, {}
    slowest = sorted(seconds, key=lambda name: (-seconds[name], name))[:_SLOWEST]
    budget = [_SAMPLE_TOTAL]
    generated = frozenset(
        name for name in [*sorted(kinds)[:MAX_SUMMARY_FILES], *slowest]
        if _looks_generated(context.source / name, budget)
    )
    return _Diagnosis(
        seconds, sizes, rule_seconds, {rule: len(names) for rule, names in rule_files.items()},
        {name: sorted(found, key=lambda place: (place[0], place[1] or "")) for name, found in places.items()},
        {name: _merged(ranges) for name, ranges in unread.items()},
        generated, tuple(finding for finding in findings if finding.path in timed),
        verdict, 0 if verdict == "stopped" else len((timed & required_files(context.files)) - retried),
    )


def _size(size: int) -> str:
    return f"{(size + 1023) // 1024:,} KB"


def _file_row(name: str, mask: int, diagnosis: _Diagnosis, *, timing: bool) -> str:
    """One file of the summary with what went wrong in it and where."""
    parts = []
    if timing and name in diagnosis.seconds:
        parts.append(f"{_size(diagnosis.sizes.get(name, 0))}, {diagnosis.seconds[name]:.1f} s")
    if name in diagnosis.generated:
        parts.append("looks minified or generated")
    places = diagnosis.places.get(name, [])
    if places:
        shown = [
            f"{line or '?'}" + (f" ({clean_id(rule)})" if rule else "")
            for line, rule in places[:_PLACES_PER_FILE]
        ]
        more = f" and {len(places) - _PLACES_PER_FILE} more" if len(places) > _PLACES_PER_FILE else ""
        parts.append(f"stopped tracing data at line {', '.join(shown)}{more}")
    ranges = diagnosis.unread.get(name, [])
    if ranges:
        shown = [
            str(first) if first == last else f"{first}-{last}" for first, last in ranges[:_RANGES_PER_FILE]
        ]
        more = f" and {len(ranges) - _RANGES_PER_FILE} more" if len(ranges) > _RANGES_PER_FILE else ""
        parts.append(f"could not read line {', '.join(shown)}{more}")
    labels = f" [{', '.join(_kind_labels(mask))}]" if mask else ""
    return f"  {_shown(name)}{labels}" + (f" {'; '.join(parts)}" if parts else "")


def _hints(kinds: dict[str, int], unplaced: int, stopped: bool, diagnosis: _Diagnosis) -> list[str]:
    hints = []
    if stopped:
        hints.append(
            "Hint: allow more time with --scan-timeout SECONDS; the files of the batches that "
            "did not finish in time were not analyzed."
        )
    if any(mask & _TIMEOUT for mask in kinds.values()):
        if diagnosis.verdict == "final":
            hints.append(
                "Hint: a longer --scan-timeout will not help. These files ran out of time for a rule "
                f"or while tracing data, also when tried again with {_RETRY_RULE_TIMEOUT} s per rule."
                + (
                    f" {diagnosis.not_retried} of them were not tried again: LEAS tries at most "
                    f"{_plural(_RETRY_MAX_FILES, 'file')} again."
                    if diagnosis.not_retried else ""
                )
            )
        elif diagnosis.verdict == "cut":
            hints.append(
                "Hint: not every file that ran out of time could be tried again, usually because the "
                "scan time ran out, so a longer --scan-timeout may help."
            )
        hints.append(
            "Hint: results in files that ran out of time can change between runs. Semgrep stops "
            "tracing data through a function after a fixed time, and a busy computer gets there "
            "sooner. Run the scan when the computer is not busy, split very large functions or "
            "files, or check these files by hand."
        )
    if diagnosis.generated:
        hints.append(
            f"Hint: {_plural(len(diagnosis.generated), 'file')} below look minified or generated "
            "(very long lines). If they are not code you wrote, such as built or copied library "
            "files, leave them out with 'leas scan PATH --exclude NAME' (a file or folder name, "
            "or a path from the project root with '/'). If the project was scanned before, LEAS "
            "names the results folder to delete first, which erases earlier results; with "
            "'leas init', use --exclude in a new state directory. Left-out files are not checked."
        )
    if unplaced or any(mask & _UNREAD for mask in kinds.values()):
        hints.append(
            "Hint: lines Semgrep could not read are often newer or unusual syntax that it does "
            "not support yet, or a real syntax error. Fix real errors; check the other lines by hand."
        )
    if any(mask & ~(_TIMEOUT | _UNREAD) for mask in kinds.values()):
        hints.append(
            "Hint: other errors, such as running out of memory, often come from very large files; "
            "run the scan with fewer programs open, or check these files by hand."
        )
    return hints


def _blocked_summary(
    errors: int, unplaced: int, kinds: dict[str, int], findings: list[RawFinding],
    required: int, analyzed: int, *, stopped: bool = False, retried: int = 0,
    diagnosis: _Diagnosis = _NO_DIAGNOSIS,
) -> bytes:
    """What an operator needs to act on a scan that analysis errors or the time limit left incomplete.

    The text is non-authoritative: it names only snapshot paths that were validated, LEAS rule
    metadata, numbers and the closed set of error labels, never a tool message or source text.
    It is capped at MAX_SUMMARY_BYTES.
    """
    by_severity = Counter(finding.severity for finding in findings)
    by_rule = Counter((finding.rule_id, finding.severity) for finding in findings)
    # The nearest locations are a sorted list of at most MAX_SUMMARY_LOCATIONS distinct keys,
    # and only those are counted, however many matches there are. A key that is left out once
    # can never come back, because the largest key kept only ever decreases.
    top: list[tuple[int, str, int, str, str]] = []
    counts: dict[tuple[int, str, int, str, str], int] = {}
    for finding in findings:
        key = (
            -SEVERITY_RANK[finding.severity], finding.path or "", _line(finding.line),
            finding.rule_id, finding.severity.value,
        )
        if key in counts:
            counts[key] += 1
        elif len(top) < MAX_SUMMARY_LOCATIONS or key < top[-1]:
            insort(top, key)
            counts[key] = 1
            if len(top) > MAX_SUMMARY_LOCATIONS:
                del counts[top.pop()]
    ranked = sorted(by_rule.items(), key=lambda item: (-item[1], item[0][0]))
    files = sorted(kinds)
    kind_counts = _kind_counts(kinds)
    lines = [
        "LEAS Semgrep blocked-scan summary (non-authoritative)",
        "The scan time ran out before Semgrep analyzed every file, so this scan is incomplete and "
        "the requirement stays blocked." if stopped else
        "Semgrep reported analysis errors, so this scan is incomplete and the requirement stays "
        "blocked.",
        "LEAS records the partial matches as open findings, but files that were only partly read "
        "or not read can hide more, and an incomplete scan never resolves an earlier finding.",
        "This summary is operator information only and changes no state.",
        *_hints(kinds, unplaced, stopped, diagnosis),
        f"Analysis errors: {errors} in {len(kinds)} file(s); {unplaced} not tied to a snapshot file",
        *(
            ["Problems by kind: " + ", ".join(f"{label} {count} file(s)" for label, count in kind_counts)]
            if kind_counts else []
        ),
        *(
            [f"Tried again with more time: {retried} file(s) that ran out of time on the first try"]
            if retried else []
        ),
        f"Required files: {required}; Semgrep reported {analyzed} of them as scanned",
        f"Partial matches: {len(findings)} ("
        + ", ".join(f"{severity.value} {by_severity[severity]}" for severity in _SEVERITIES) + ")",
        *(
            [f"Issues that can change between runs: {len(diagnosis.changing)} (in files that ran out of time)"]
            if diagnosis.changing else []
        ),
    ]
    if files:
        rows = [
            (_file_row(path, kinds[path], diagnosis, timing=bool(kinds[path] & _TIMEOUT)), 1)
            for path in files[:MAX_SUMMARY_FILES]
        ]
        lines += _section("Files with analysis errors:", rows, len(files), _FILES_BUDGET, "file(s)")
    seconds = diagnosis.seconds
    if seconds:
        slowest = sorted(seconds, key=lambda name: (-seconds[name], name))[:_SLOWEST]
        rows = [(_file_row(name, kinds.get(name, 0), diagnosis, timing=True), 1) for name in slowest]
        lines += _section(
            "Slowest files (size, seconds over all tries):", rows, len(slowest), _SLOW_FILES_BUDGET,
            "file(s)",
        )
    timed_rules = diagnosis.rule_timeouts
    spent = diagnosis.rule_seconds
    if spent or timed_rules:
        slow_rules = sorted(spent, key=lambda rule: (-spent[rule], rule))[:_SLOWEST]
        shown_rules = sorted(
            {*slow_rules, *timed_rules}, key=lambda rule: (-spent.get(rule, 0.0), rule)
        )[:MAX_SUMMARY_RULES]
        rows = [
            (
                f"  {clean_id(rule) or 'unknown'}: {spent.get(rule, 0.0):.1f} s"
                + (f"; ran out of time in {timed_rules[rule]} file(s)" if rule in timed_rules else ""),
                1,
            )
            for rule in shown_rules
        ]
        lines += _section(
            "Slowest rules (seconds over all files):", rows, len(shown_rules), _SLOW_RULES_BUDGET,
            "rule(s)",
        )
    if ranked:
        rows = [
            (f"  {clean_id(rule) or 'unknown'} ({severity.value}): {count}", 1)
            for (rule, severity), count in ranked[:MAX_SUMMARY_RULES]
        ]
        lines += _section(
            "Partial matches by rule:", rows, len(ranked), _RULES_BUDGET, "rule(s)"
        )
    if top:
        rows = []
        for key in top:
            _, path, line, rule, severity = key
            more = f", {counts[key]} matches" if counts[key] > 1 else ""
            rows.append((
                f"  {_shown(path)}:{line or '?'} {clean_id(rule) or 'unknown'} ({severity}{more})",
                counts[key],
            ))
        lines += _section(
            "Top partial-match locations (path:line rule):", rows, len(findings),
            _LOCATIONS_BUDGET, "match(es)",
        )
    if diagnosis.changing:
        changing = sorted(
            diagnosis.changing,
            key=lambda f: (-SEVERITY_RANK[f.severity], f.path or "", _line(f.line), f.rule_id),
        )
        rows = [
            (
                f"  {_shown(f.path or '')}:{_line(f.line) or '?'} {clean_id(f.rule_id) or 'unknown'} "
                f"({f.severity.value})",
                1,
            )
            for f in changing[:MAX_SUMMARY_LOCATIONS]
        ]
        lines += _section(
            "Issues that can change between runs (path:line rule):", rows, len(changing),
            _CHANGING_BUDGET, "issue(s)",
        )
    return ("\n".join(lines) + "\n").encode()


def _detail(
    kinds: dict[str, int], errors: int, unplaced: int, required: int, analyzed: int,
    findings: list[RawFinding], diagnosis: _Diagnosis,
) -> str:
    """The evidence text of an incomplete scan, at most DETAIL_LIMIT characters.

    Shorter wordings are tried until one fits; the file names, which vary, come last and get what
    is left. What was found is real and is reported, but the scan stays incomplete and cannot pass.
    """
    timed = sum(1 for mask in kinds.values() if mask & _TIMEOUT)
    unread = sum(1 for mask in kinds.values() if mask & _UNREAD)
    other = sum(1 for mask in kinds.values() if mask & ~(_TIMEOUT | _UNREAD))
    if diagnosis.verdict == "stopped":
        # The files of the batches that did not finish are simply not analyzed.
        heads = [
            f"The scan time ran out: Semgrep analyzed {analyzed} of {required} JavaScript or "
            "TypeScript files. Allow more time with --scan-timeout SECONDS."
            + (f" It also reported {errors} analysis error(s)." if errors else "")
        ]
    elif kinds:
        if diagnosis.verdict == "cut":
            why = " (not all could be tried again; a longer --scan-timeout may help)"
        elif diagnosis.not_retried:
            why = f" ({diagnosis.not_retried} not tried again: LEAS tries at most {_RETRY_MAX_FILES} again)"
        else:
            why = ", also when tried again (a longer --scan-timeout will not help)"

        def head(why: str) -> str:
            parts = [f"{timed} ran out of time{why}"] if timed else []
            parts += [f"{unread} could not be fully read"] if unread else []
            parts += [f"{other} had other errors"] if other else []
            return f"Semgrep could not fully check {len(kinds)} of {_plural(required, 'file')}: {'; '.join(parts)}."

        more = f" It also reported {_plural(unplaced, 'error')} without a file." if unplaced else ""
        heads = [head(why) + more, head(why), head("")]
    else:
        heads = [f"Semgrep reported {errors} analysis error(s), so the scan is incomplete."]
    issues = [""]
    if findings:
        serious = sum(
            1 for finding in findings
            if SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[FindingSeverity.HIGH]
        )
        found = f" Found {_plural(len(findings), 'issue')} ({serious} high or critical)"
        changing = len(diagnosis.changing)
        issues = [
            f"{found}; 1 is in a file that ran out of time and can change between runs."
            if changing == 1 else
            f"{found}; {changing} are in files that ran out of time and can change between runs."
            if changing else f"{found}.",
            f"{found}.",
        ]
    text = next(
        (head + found for found in issues for head in heads if len(head + found) <= DETAIL_LIMIT),
        heads[-1] + issues[-1],
    )
    room = DETAIL_LIMIT - len(text) - len(" Affected: . and 99999 more")
    where = f" Affected: {describe_names(kinds, room)}." if kinds else ""
    return text + where if len(text + where) <= DETAIL_LIMIT else text


def _gap(kinds: dict[str, int], diagnosis: _Diagnosis) -> tuple[str, ...]:
    """The files Semgrep cannot finish or read, when every retry ran and nothing else went wrong."""
    if diagnosis.verdict != "final" or diagnosis.not_retried:
        return ()
    if any(mask & ~(_TIMEOUT | _UNREAD) for mask in kinds.values()):
        return ()
    return tuple(f"{name}: {', '.join(_kind_labels(mask))}" for name, mask in sorted(kinds.items()))


class SemgrepAdapter(Adapter):
    tool = ToolId.SEMGREP
    display_name = "Semgrep"
    methods = {Method.SEMGREP: Authorization.LOCAL}
    supported_versions = ((1, 185, 0), (2, 0, 0))

    def normalize(self, request: RegistrationRequest) -> NormalizedRegistration:
        if request.data_dir is not None:
            raise RegistrationError("Semgrep takes no data directory.")
        if request.settings:
            raise RegistrationError("Semgrep takes no settings.")
        unknown = set(request.components) - set(COMPONENTS)
        if unknown:
            raise RegistrationError(
                "Semgrep accepts only the components venv-config, venv-lib, venv-scripts and "
                "python-home, which are derived from the virtual environment."
            )
        derived = environment_components(request.executable)
        for name, path in request.components.items():
            try:
                given = path.resolve(strict=True)
            except (OSError, RuntimeError):
                raise RegistrationError(f"The Semgrep component {name} does not exist.") from None
            if os.path.normcase(given) != os.path.normcase(derived[name]):
                raise RegistrationError(
                    f"The Semgrep component {name} does not belong to the registered virtual "
                    "environment."
                )
        return NormalizedRegistration(derived, {})

    def version_invocation(
        self, executable: Path, normalized: NormalizedRegistration, work: Path
    ) -> Invocation:
        return Invocation((str(executable), "-I", "-B", "-m", ENTRY, "--version"), work, _ENV)

    def parse_version(self, stdout: bytes, stderr: bytes) -> str:
        match = _VERSION_LINE.search(stdout)
        if match is None:
            raise RegistrationError("Semgrep did not report a version.")
        return match.group(1).decode()

    def prepare(self, context: ScanContext, registration: ToolRegistration) -> Steps:
        config = context.work / RULES
        config.write_bytes(rules_bytes())
        # Target-controlled suppressions must not apply: ignore files are removed from the
        # private copy and also disabled by flag, and nosemgrep comments are disabled.
        for name in context.files:
            if PurePosixPath(name).name == ".semgrepignore":
                (context.source / name).unlink(missing_ok=True)
        env = dict(_ENV)
        if sys.platform == "win32":
            temp = _short_path(context.work)
            if len(temp) > MAX_WINDOWS_TEMP or not temp.isascii():
                raise AdapterError(
                    "The LEAS run directory path is too long for Semgrep on Windows; use a "
                    "shorter state directory."
                )
            env["TMP"] = env["TEMP"] = temp
        targets = [_target(context, name) for name in sorted(required_files(context.files))]
        # Without a required file Semgrep walks the copy, and interpret() reports that the
        # snapshot has no JavaScript or TypeScript.
        # The last report has the longest name, so every batch fits.
        room = _room(context, registration, OUTPUT.format(len(targets)), _RULE_TIMEOUT)
        batches = _batches(targets, room) or [[str(context.source)]]
        return Steps(tuple(
            _command(context, registration, env, OUTPUT.format(number), _RULE_TIMEOUT, batch)
            for number, batch in enumerate(batches, 1)
        ))

    def time_needed(self, method: Method, files: frozenset[str]) -> float:
        return _START_SECONDS + _SECONDS_PER_FILE * len(required_files(files))

    def follow_up(
        self, context: ScanContext, registration: ToolRegistration, outcome: ProcessOutcome
    ) -> FollowUp | None:
        reports = [
            _report(context.work / OUTPUT.format(number), registration.version)
            for number in range(1, outcome.finished + 1)
        ]
        groups = _retry_groups(context, registration, reports)
        if not groups:
            return None
        # The same environment as the first try, which prepare() checked.
        env = dict(_ENV)
        if sys.platform == "win32":
            env["TMP"] = env["TEMP"] = _short_path(context.work)
        count = sum(len(group) for group in groups)
        return FollowUp(
            tuple(
                _command(
                    context, registration, env, RETRY_OUTPUT.format(number), _RETRY_RULE_TIMEOUT,
                    [_target(context, name) for name in group],
                )
                for number, group in enumerate(groups, 1)
            ),
            f"retrying {count} file{'' if count == 1 else 's'} that ran out of time, with more time per file",
        )

    def interpret(
        self, context: ScanContext, registration: ToolRegistration, outcome: ProcessOutcome
    ) -> ScanResult:
        # Only the batches that finished wrote a report; see Steps.
        reports = [
            _report(context.work / OUTPUT.format(number), registration.version)
            for number in range(1, outcome.finished + 1)
        ]
        prefixes = _prefixes(context)
        stopped = outcome.finished < outcome.steps
        # The retry groups that finished replace the first try's errors for their files; what
        # the first try found stays, since a match it reported is real. The groups are planned
        # again to learn whether every retry ran.
        groups = _retry_groups(context, registration, reports) if outcome.retried or not stopped else []
        if outcome.retried > len(groups):
            raise AdapterError("Semgrep retried more groups of files than LEAS planned.")
        verdict = "stopped" if stopped else "cut" if outcome.retried < len(groups) else "final"
        retried = {name for group in groups[:outcome.retried] for name in group}
        retries = [
            _report(context.work / RETRY_OUTPUT.format(number), registration.version)
            for number in range(1, outcome.retried + 1)
        ]

        def kept(error: object) -> bool:
            return not (
                isinstance(error, dict)
                and _relative(error.get("path"), prefixes, context.files) in retried
            )

        results = [item for report in (*reports, *retries) for item in report.results]
        abandoned = [
            *(item for report in reports for item in report.abandoned if kept(item)),
            *(item for report in retries for item in report.abandoned),
        ]
        errors = [
            *(item for report in reports for item in report.errors if kept(item)),
            *(item for report in retries for item in report.errors),
            *abandoned,
        ]
        # Every batch loads the same rules, so a rule it skips is skipped in each of them.
        skipped_rules = {
            rule["rule_id"] if isinstance(rule, dict) and isinstance(rule.get("rule_id"), str)
            else json.dumps(rule, sort_keys=True)
            for report in (*reports, *retries) for rule in report.skipped_rules
        }
        scanned = [item for report in (*reports, *retries) for item in report.scanned]
        covered: set[str] = set()
        for raw in scanned:
            relative = _relative(raw, prefixes, context.files)
            if relative is None:
                raise AdapterError("Semgrep reported a scanned path outside the snapshot.")
            covered.add(relative)
        rules = catalog()
        findings = []
        spans: list[Span] = []
        seen: set[tuple[str, str, int, int, tuple[object, object]]] = set()
        for item in results:
            check_id = item.get("check_id") if isinstance(item, dict) else None
            if not isinstance(check_id, str) or check_id not in rules:
                raise AdapterError("Semgrep reported a rule that LEAS did not supply.")
            relative = _relative(item.get("path"), prefixes, context.files)
            start = item.get("start")
            line = start.get("line") if isinstance(start, dict) else None
            column = start.get("col") if isinstance(start, dict) else None
            if relative is None or not isinstance(line, int) or not isinstance(column, int):
                raise AdapterError("A Semgrep finding has no valid snapshot location.")
            end = item.get("end")
            stop = (end.get("line"), end.get("col")) if isinstance(end, dict) else None
            if stop is None or not all(isinstance(value, int) for value in stop):
                stop = (line, column)
            # A retried file is reported again, so the same match can appear twice.
            key = (check_id, relative, line, column, stop)
            if key in seen:
                continue
            seen.add(key)
            rule = rules[check_id]
            findings.append(RawFinding(
                rule_id=check_id,
                severity=rule.severity,
                title=rule.title,
                path=relative,
                line=line,
                cwe=rule.cwe,
                remediation=rule.remediation,
                discriminator=str(column),
            ))
            spans.append(((line, column), stop))
        findings = _one_per_problem(findings, spans)
        untraced = {_relative(error["path"], prefixes, context.files) for error in abandoned}
        known = {(f.path, f.line) for f in findings if not f.rule_id.endswith(UNTRACED)}
        findings = [
            f for f in findings if not f.rule_id.endswith(UNTRACED)
            or (f.path in untraced and (f.path, f.line) not in known)
        ]
        required = required_files(context.files)
        if not required:
            return ScanResult(
                False, (), 0, "The snapshot has no JavaScript or TypeScript files for Semgrep."
            )
        missing = required - covered
        missing_reason = (
            "no scan result before the scan time limit" if stopped else "Semgrep returned no scan result"
        )

        def coverage_gaps(kinds: dict[str, int], unplaced: int = 0) -> dict[str, str]:
            affected = required if skipped_rules or unplaced else (set(kinds) | missing)
            gaps = {}
            for name in sorted(affected):
                reasons = _kind_labels(kinds.get(name, 0))
                if name in missing:
                    reasons.append(missing_reason)
                if skipped_rules:
                    reasons.append("one or more LEAS rules were skipped")
                if not reasons and unplaced:
                    reasons.append("coverage uncertain: an analysis error had no file location")
                gaps[name] = ", ".join(reasons)
            return gaps

        if errors or stopped:
            # Error messages quote source text, so only validated snapshot paths are named.
            kinds: dict[str, int] = {}
            unplaced = 0
            for error in errors:
                if not isinstance(error, dict):
                    raise AdapterError("A Semgrep error entry is malformed.")
                relative = _relative(error.get("path"), prefixes, context.files)
                if relative is None:
                    unplaced += 1
                else:
                    kinds[relative] = kinds.get(relative, 0) | _error_kind(error)
            analyzed = len(required & covered)
            diagnosis = _diagnose(
                context, prefixes, [*reports, *retries], errors, kinds, findings, retried, verdict
            )
            return ScanResult(
                False, tuple(findings), analyzed,
                _detail(kinds, len(errors), unplaced, len(required), analyzed, findings, diagnosis),
                _blocked_summary(
                    len(errors), unplaced, kinds, findings, len(required), analyzed,
                    stopped=stopped, retried=len(retried), diagnosis=diagnosis,
                ),
                SUMMARY_MEDIA_TYPE,
                gap=_gap(kinds, diagnosis) if not (unplaced or skipped_rules or required - covered) else (),
                skipped_files=coverage_gaps(kinds, unplaced),
            )
        if skipped_rules:
            return ScanResult(
                False, tuple(findings), 0,
                f"Semgrep skipped {len(skipped_rules)} LEAS rule(s).",
                skipped_files=coverage_gaps({}),
            )
        if missing:
            return ScanResult(
                False, tuple(findings), len(required & covered),
                f"Semgrep did not analyze {len(missing)} of {len(required)} JavaScript or "
                f"TypeScript files, including {describe_names(missing)}.",
                skipped_files=coverage_gaps({}),
            )
        return ScanResult(True, tuple(findings), len(required))
