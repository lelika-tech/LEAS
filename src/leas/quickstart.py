"""Support for the one-command guided scan: private default storage, scanner discovery and results.

Nothing here executes a scanner or changes state. Discovery only reads file metadata; the CLI asks a
human before any program is trusted or run.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import engine
from .discovery import clean_path
from .models import (
    SCHEMA_VERSION,
    SEVERITY_RANK,
    Authorization,
    FindingSeverity,
    GateDecision,
    LeasError,
    Method,
    Observation,
    ReasonCode,
    Report,
    RequirementResult,
    State,
    ToolId,
    ToolRegistration,
)
from .guide import NOT_IN_GIT, Action, GitMarks, build_plan
from .report import CHECK_NAMES, no_code_scan_results
from .scanners import registry
from .scanners.base import RegistrationError

# Dependency, cache and environment folders: large, generated and not the project's own code.
DEFAULT_EXCLUDES = ("node_modules", ".next", ".nuxt", ".turbo", ".cache", ".venv", "venv", "__pycache__")
TOOL_LABELS = {
    ToolId.GITLEAKS: "Gitleaks",
    ToolId.SYFT: "Syft",
    ToolId.TRIVY: "Trivy",
    ToolId.OSV_SCANNER: "OSV-Scanner",
    ToolId.SEMGREP: "Semgrep",
}
LOCAL_TOOLS = tuple(TOOL_LABELS)
METHOD_TOOL_LABELS = {
    Method.GITLEAKS: "Gitleaks",
    Method.SEMGREP: "Semgrep",
    Method.OSV_SCANNER: "OSV-Scanner",
    Method.SYFT: "Syft",
    Method.TRIVY_CONFIG: "Trivy",
    Method.ZAP_BASELINE: "OWASP ZAP",
    Method.ZAP_ACTIVE: "OWASP ZAP",
    Method.PLAYWRIGHT: "Playwright",
    Method.AXE_CORE: "axe-core",
    Method.K6: "k6",
}
OSV_DATABASE = ("osv-scanner", "npm", "all.zip")
INSTALL_HINTS: dict[ToolId, str] = {
    ToolId.GITLEAKS: "Install Gitleaks 8.28 or newer 8.x.",
    ToolId.SYFT: "Install Syft 1.58 or newer 1.x.",
    ToolId.TRIVY: "Install Trivy 0.77.x.",
    ToolId.OSV_SCANNER: "Install OSV-Scanner 2.3.8 (2.3.8 up to, not including, 2.8.0) and its offline npm database.",
    ToolId.SEMGREP: "Install Semgrep 1.185 or newer 1.x into its own virtual environment.",
}
SEMGREP_BLOCKED = (
    "Windows Smart App Control blocks Semgrep on this computer, because Semgrep's files are not signed. "
    "The source-code check cannot run here now; all other checks work. Windows can change its mind about a file, "
    "so 'leas setup --install' may work another day."
)
_SEVERITIES = tuple(sorted(FindingSeverity, key=SEVERITY_RANK.__getitem__, reverse=True))


def home() -> Path:
    """The private per-user LEAS folder for results, reports and optional scanner copies."""
    override = os.environ.get("LEAS_HOME")
    if override:
        path = Path(override)
        if not path.is_absolute():
            raise LeasError("LEAS_HOME must be an absolute path.")
        return path
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA")
        if not base or not Path(base).is_absolute():
            raise LeasError("LOCALAPPDATA is not set; choose a private folder with --state.")
        return Path(base) / "LEAS"
    data = os.environ.get("XDG_DATA_HOME")
    base_path = Path(data) if data and Path(data).is_absolute() else Path.home() / ".local" / "share"
    return base_path / "leas"


def project_state(root: Path) -> Path:
    """A stable private results folder for one project folder, derived from its absolute path."""
    digest = hashlib.sha256(os.fsencode(os.path.normcase(str(root)))).hexdigest()[:12]
    slug = re.sub(r"[^a-z0-9]+", "-", root.name.lower()).strip("-")[:30] or "project"
    return home() / "projects" / f"{slug}-{digest}"


def report_name(root: Path, stamp: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", root.name.lower()).strip("-")[:30] or "project"
    return f"{slug}-{stamp}.html"


def typed_folder(text: str) -> Path | None:
    """The folder a person typed, pasted or dragged into a terminal, which may add quotes around it."""
    value = text.strip()
    if value.startswith("& "):
        value = value[2:].strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    elif sys.platform != "win32":
        # Terminals on macOS and Linux escape spaces in a dragged path.
        value = re.sub(r"\\(.)", r"\1", value)
    return Path(value).expanduser().absolute() if value else None


def semgrep_blocked_note() -> Path:
    """Written by the installer when Windows refused to run Semgrep, so that people are told why."""
    return home() / "tools" / "semgrep-blocked.txt"


def ensure_home() -> None:
    try:
        for directory in (home(), home() / "projects", home() / "reports"):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError:
        raise LeasError("The private LEAS folder could not be created; choose one with --state.") from None


@dataclass(frozen=True)
class Candidate:
    tool: ToolId
    executable: Path
    data_dir: Path | None = None


@dataclass(frozen=True)
class ToolStatus:
    tool: ToolId
    label: str
    # ready, found (not trusted yet), missing, blocked (by Windows), or problem
    state: str
    detail: str
    candidate: Candidate | None = None
    registration: ToolRegistration | None = None


def _executable(directory: Path, name: str) -> Path | None:
    candidate = directory / (name + ".exe" if sys.platform == "win32" else name)
    try:
        info = candidate.stat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    if sys.platform != "win32" and not os.access(candidate, os.X_OK):
        return None
    return candidate


def _inside(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root)
    except (OSError, RuntimeError):
        return True


def search_directories(root: Path, extra: Sequence[Path] = ()) -> list[Path]:
    """Absolute folders to search, never one inside the scanned project or a relative PATH entry."""
    entries = [*extra]
    entries += [Path(item) for item in os.environ.get("LEAS_TOOLS", "").split(os.pathsep) if item]
    entries.append(home() / "tools")
    # The documented Semgrep environment lives in tools/semgrep, with its programs in Scripts or bin.
    entries.append(home() / "tools" / "semgrep" / ("Scripts" if sys.platform == "win32" else "bin"))
    entries += [Path(item) for item in os.environ.get("PATH", "").split(os.pathsep) if item]
    found: list[Path] = []
    for entry in entries:
        # A scanner inside the project would be a program the project controls.
        if entry.is_absolute() and entry not in found and not _inside(entry, root):
            found.append(entry)
    return found


def _database(directories: Iterable[Path]) -> Path | None:
    candidates = [Path(item) for item in [os.environ.get("LEAS_OSV_DB", "")] if item]
    for directory in directories:
        candidates += [directory / "osv-db", directory]
    for path in candidates:
        if path.is_absolute() and path.joinpath(*OSV_DATABASE).is_file():
            return path
    return None


def _real(path: Path | None, root: Path) -> Path | None:
    """The file a link finally points to, unless that lies inside the scanned project."""
    if path is None:
        return None
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    return None if resolved.is_relative_to(root) else resolved


def inside_project(registration: ToolRegistration, root: Path) -> bool:
    """True when a registered program or its data lies in the scanned project, which the project controls."""
    paths = [registration.executable, registration.data_dir, *(item.path for item in registration.components)]
    return any(item is not None and _inside(Path(item), root) for item in paths)


def find_candidates(root: Path, extra: Sequence[Path] = ()) -> dict[ToolId, Candidate]:
    """Locate scanner programs by file name only; nothing is run."""
    directories = search_directories(root, extra)
    found: dict[ToolId, Candidate] = {}
    for directory in directories:
        for tool, name in (
            (ToolId.GITLEAKS, "gitleaks"), (ToolId.SYFT, "syft"),
            (ToolId.TRIVY, "trivy"), (ToolId.OSV_SCANNER, "osv-scanner"),
        ):
            executable = _real(_executable(directory, name), root)
            if executable is not None and tool not in found:
                found[tool] = Candidate(tool, executable)
        launcher = _executable(directory, "semgrep")
        if launcher is not None and ToolId.SEMGREP not in found:
            for interpreter in ("python",) if sys.platform == "win32" else ("python3", "python"):
                # Semgrep is pinned through the interpreter of its dedicated environment.
                python = _executable(directory, interpreter)
                # Keep the path inside the environment: on POSIX its python is a link to the base one.
                if python is not None and _real(python, root) is not None:
                    found[ToolId.SEMGREP] = Candidate(ToolId.SEMGREP, python)
                    break
    database = _database(directories)
    osv = found.get(ToolId.OSV_SCANNER)
    if osv is not None and database is not None:
        found[ToolId.OSV_SCANNER] = Candidate(osv.tool, osv.executable, database)
    return found


def plan_tools(
    registered: Mapping[ToolId, ToolRegistration], candidates: Mapping[ToolId, Candidate]
) -> list[ToolStatus]:
    """Combine trusted registrations with newly found programs; only a human can trust a new one."""
    statuses = []
    for tool in LOCAL_TOOLS:
        label = TOOL_LABELS[tool]
        registration = registered.get(tool)
        candidate = candidates.get(tool)
        problem = None
        if registration is not None:
            try:
                registry.verify(registration)
            except RegistrationError as error:
                problem = str(error)
            else:
                statuses.append(ToolStatus(
                    tool, label, "ready", f"{label} {registration.version}", None, registration,
                ))
                continue
        if candidate is None and tool == ToolId.SEMGREP and semgrep_blocked_note().is_file():
            statuses.append(ToolStatus(tool, label, "blocked", SEMGREP_BLOCKED))
        elif candidate is None:
            statuses.append(ToolStatus(
                tool, label, "problem" if problem else "missing",
                problem or f"{label} was not found on this computer. {INSTALL_HINTS[tool]}",
            ))
        elif tool == ToolId.OSV_SCANNER and candidate.data_dir is None:
            statuses.append(ToolStatus(
                tool, label, "missing",
                f"{label} was found, but its offline vulnerability database was not. {INSTALL_HINTS[tool]}",
            ))
        else:
            statuses.append(ToolStatus(tool, label, "found", str(candidate.executable), candidate))
    return statuses


def trust_prompt(pending: Sequence[ToolStatus], digests: Mapping[ToolId, str]) -> str:
    lines = ["LEAS found scanner programs it has not used for this project yet:"]
    for status in pending:
        candidate = status.candidate
        assert candidate is not None
        lines.append(f"  - {status.label}: {candidate.executable} (sha256 {digests[status.tool][:12]}...)")
    lines.append(
        "LEAS will run these programs on your computer, on a private copy of your files. Each one is "
        "pinned by checksum, and nothing is uploaded."
    )
    return "\n".join(lines)


def _plural(count: int, word: str) -> str:
    return f"{count:,} {word}{'' if count == 1 else 's'}"


def severity_text(counts: Mapping[FindingSeverity, int]) -> str:
    return ", ".join(
        f"{counts[severity]} {severity.value}" for severity in _SEVERITIES if counts.get(severity)
    ) or "none"


def _check_label(result: RequirementResult) -> str:
    name = CHECK_NAMES[result.requirement.method]
    tool = METHOD_TOOL_LABELS.get(result.requirement.method)
    return f"{name} ({tool})" if tool else name


def _why_not_checked(result: RequirementResult, statuses: Mapping[ToolId, ToolStatus]) -> str:
    tool = registry.METHOD_TOOLS.get(result.requirement.method)
    status = statuses.get(tool) if tool else None
    if result.reason_code == ReasonCode.MISSING_COVERAGE and result.evidence is None:
        return result.reason or "LEAS cannot read this code."
    if status is not None and status.state == "blocked":
        return status.detail
    if result.reason_code in (ReasonCode.TOOL_FAILED, ReasonCode.TOOL_UNAVAILABLE, ReasonCode.MISSING_COVERAGE):
        return result.reason or "The tool did not finish."
    if status is not None and status.state in ("missing", "problem"):
        return status.detail
    if status is not None and status.state == "found":
        return f"{status.label} is installed but you have not approved it for this project yet."
    return result.reason or "No result was recorded."


def _classify(result: RequirementResult) -> str:
    """ok, accepted, problem, partial, unchecked, site (needs a running website), planned or skip."""
    if result.state == State.NOT_APPLICABLE:
        return "skip"
    if result.state == State.PASSED:
        return "ok"
    if result.state == State.RISK_ACCEPTED:
        return "accepted"
    if result.state == State.FAILED:
        return "problem"
    if result.reason_code == ReasonCode.MISSING_EVALUATOR:
        return "planned"
    if result.reason_code == ReasonCode.MISSING_COVERAGE:
        return "partial" if result.evidence is not None else "unchecked"
    authorization = registry.METHOD_AUTHORIZATION.get(result.requirement.method)
    if authorization in (Authorization.PASSIVE, Authorization.ACTIVE) and result.evidence is None:
        return "site"
    return "unchecked"


def _inventory_note(result: RequirementResult) -> str:
    evidence = result.evidence
    if result.requirement.method == Method.SYFT and evidence and evidence.findings:
        return f"{_plural(evidence.findings.coverage, 'package')} listed (an inventory, not a vulnerability count)"
    return ""


def _scan_note(result: RequirementResult) -> str:
    """What a finished scan could not reach, such as pages behind a login."""
    evidence = result.evidence
    if evidence is None or evidence.observation != Observation.SCAN_COMPLETED:
        return ""
    return evidence.detail or ""


def check_lines(report: Report, statuses: Mapping[ToolId, ToolStatus]) -> list[dict[str, object]]:
    counts: dict[str, dict[FindingSeverity, int]] = {}
    for item in current_findings(report):
        group = counts.setdefault(item.finding.requirement_id, {})
        group[item.finding.severity] = group.get(item.finding.severity, 0) + 1
    checks = []
    for result in report.requirements:
        kind = _classify(result)
        if kind == "skip":
            continue
        found = counts.get(result.requirement.id, {})
        listed = f"{_plural(sum(found.values()), 'finding')}: {severity_text(found)}" if found else ""
        if kind == "problem":
            detail = "; ".join(filter(None, (listed, _scan_note(result)))) if listed else (
                result.reason or "The check failed."
            )
        elif kind == "accepted":
            detail = "a person accepted this risk for a limited time; the problem is not fixed"
            if result.evidence is not None and result.evidence.observation == Observation.INCOMPLETE:
                detail = f"not finished, but a person accepted that for a limited time. {result.evidence.detail or ''}"
        elif kind in ("partial", "unchecked"):
            detail = _why_not_checked(result, statuses)
            if listed:
                detail = f"{listed}. {detail}"
        elif kind == "site":
            detail = "needs a running test copy of your website"
        elif kind == "planned":
            detail = "not built into this version of LEAS"
        else:
            detail = "; ".join(filter(None, (
                _inventory_note(result) or (f"minor notes only: {severity_text(found)}" if found else ""),
                _scan_note(result),
            )))
        checks.append({
            "id": result.requirement.id, "name": _check_label(result), "state": result.state.value,
            "required": result.requirement.release_blocking, "kind": kind, "detail": detail,
            "skipped_files": {} if result.evidence is None else result.evidence.skipped_files,
        })
    return checks


def current_findings(report: Report) -> list:
    rank = SEVERITY_RANK
    return sorted(
        (item for item in report.findings if item.status == "open" and item.current_evidence),
        key=lambda item: (
            -rank[item.finding.severity], item.finding.requirement_id,
            item.finding.location.path if item.finding.location and item.finding.location.path else "",
            item.finding.location.line if item.finding.location and item.finding.location.line else 0,
        ),
    )


@dataclass(frozen=True)
class NewFindings:
    """Current findings first seen after the last finished scan, in checks that had results by then."""

    since: str
    # Plain check names, most new findings first.
    counts: tuple[tuple[str, int], ...]
    packages: bool

    @property
    def total(self) -> int:
        return sum(count for _, count in self.counts)


def new_findings(report: Report, earlier: tuple[str, frozenset[str]] | None) -> NewFindings | None:
    """What is new since the last finished scan (see Store.last_finished_scan); None without one."""
    if earlier is None:
        return None
    at = datetime.fromisoformat(earlier[0])
    fresh = [
        item for item in current_findings(report)
        if item.first_seen > at and item.finding.requirement_id in earlier[1]
    ]
    counts: dict[str, int] = {}
    methods = {result.requirement.id: result.requirement.method for result in report.requirements}
    for item in fresh:
        name = CHECK_NAMES[methods[item.finding.requirement_id]]
        counts[name] = counts.get(name, 0) + 1
    return NewFindings(
        earlier[0][:16].replace("T", " ") + " UTC",
        tuple(sorted(counts.items(), key=lambda entry: (-entry[1], entry[0]))),
        any(methods[item.finding.requirement_id] == Method.OSV_SCANNER for item in fresh),
    )


def new_note(fresh: NewFindings | None) -> str:
    if fresh is None:
        return ""
    if not fresh.counts:
        return f"No new findings since the last finished scan ({fresh.since})."
    parts = ", ".join(f"{count} in {name}" for name, count in fresh.counts)
    return (
        f"New since the last finished scan ({fresh.since}): {_plural(fresh.total, 'finding')} ({parts}). "
        "A finding also counts as new when its line moved."
        + (" New package warnings can appear without any change in your project, because new weaknesses in "
           "packages are published all the time." if fresh.packages else "")
    )


def _marked(where: str, untracked: frozenset[str]) -> str:
    return f"{where} ({NOT_IN_GIT})" if where in untracked else where


def plan_lines(plan: Sequence[Action], shown: int = 3, untracked: frozenset[str] = frozenset()) -> list[str]:
    lines = []
    for number, action in enumerate(plan, 1):
        lines.append(
            f"  {number}. [{action.severity.value.upper()}] {action.title} ({_plural(action.records, 'finding')})"
        )
        for item in action.items[:shown]:
            places = _marked(item.where[0], untracked)
            if len(item.where) > 1:
                hidden = sum(1 for where in item.where[1:] if where in untracked)
                places += f" and {len(item.where) - 1} more" + (f", {hidden} {NOT_IN_GIT}" if hidden else "")
            fix = f" -> {item.fix}" if item.fix and len(item.fix) <= 80 else ""
            lines.append(f"       - {item.what}{fix}  [{places}]")
        if len(action.items) > shown:
            lines.append(f"       ... and {len(action.items) - shown} more in the report")
    return lines


def git_note(git: GitMarks | None) -> list[str]:
    """Explain the 'not in Git' marks; an untracked file is never a reason to skip a fix."""
    if git is None:
        return []
    if git.state == "unknown":
        return [
            f"  Git: {git.reason or 'the Git index could not be read.'} "
            f"So LEAS cannot mark which files are {NOT_IN_GIT}.",
        ]
    if git.places:
        return [
            f"  '{NOT_IN_GIT}': {_plural(git.files, 'file')} with findings {'is' if git.files == 1 else 'are'} "
            "not tracked by Git. A push does not share such files unless someone adds them, but they are still "
            "on this computer and in every copy of this folder. Fix them too.",
        ]
    return []


GIT_HISTORY = "Git history: a key that was ever committed is still in there, even after you delete the line"
FRESH_CLONE = (
    "Before a release, also scan a fresh copy from Git: run 'git clone <your repository> release-check', "
    "then 'leas scan release-check'. Local logs and uncommitted changes can hide what you will ship. "
    "Revoke and replace any exposed key, even if you have deleted it."
)


def _not_checked(report: Report, git_history: bool) -> list[str]:
    return [*report.not_checked, *([GIT_HISTORY] if git_history else [])]


def next_steps(
    report: Report, statuses: Sequence[ToolStatus], *, unfinished: bool,
    database_age: float | None = None, git_history: bool = False,
) -> list[str]:
    """What the person should do next, most useful first."""
    steps = []
    if build_plan(report):
        steps.append("Fix number 1 above, then run LEAS again. Fixed items disappear from the list.")
    for result in report.requirements:
        if engine.acceptable_gap(result):
            steps.append(
                f"{CHECK_NAMES[result.requirement.method]}: the scanner cannot fully check some files, and running it "
                "again will not help. The report names them. Simplify or exclude them, or let the responsible person "
                "review them and accept the gap for a limited time. In the project folder, type: leas risk accept "
                f'{result.requirement.id} --approver "NAME" --justification "REASON" --days '
                f"{result.requirement.risk_acceptance_max_days}"
            )
    found = [s.label for s in statuses if s.state == "found"]
    if found:
        steps.append(f"Run LEAS in a terminal and type yes to approve {', '.join(found)}, so that check can run.")
    missing = [s.label for s in statuses if s.state in ("missing", "problem")]
    if missing:
        steps.append(f"Run 'leas setup --install' to install or repair: {', '.join(missing)}.")
    if database_age is not None and database_age > 7:
        steps.append(
            f"The list of known vulnerabilities is {database_age:.0f} days old, so newer ones are missed. "
            "Run 'leas setup --install' to refresh it."
        )
    if not steps and unfinished:
        steps.append("Read the PART and -- lines above. Each one says what stopped that check.")
    if not steps and report.not_checked:
        steps.append("Let somebody review the code and packages listed under NOT CHECKED.")
    # LEAS never runs Git itself: a project's Git settings can start programs.
    if git_history:
        steps.append(FRESH_CLONE)
    if not steps:
        steps.append("Nothing right now. Run LEAS again after your next change.")
    return steps


def verdict(report: Report, decision: GateDecision, checks: Sequence[Mapping[str, object]]) -> tuple[str, list[str]]:
    """The one-word result and the lines that explain it."""
    plan = build_plan(report)
    total = sum(action.records for action in plan)
    code = [c for c in checks if c["kind"] not in ("site", "planned")]
    unfinished = any(c["kind"] in ("unchecked", "partial") for c in code)
    failed = any(c["kind"] == "problem" for c in code)
    accepted = set(decision.accepted_risks) & {
        result.requirement.id for result in report.requirements if result.requirement.release_blocking
    }
    if decision.allowed and report.not_checked:
        return "PARTLY CHECKED", [
            f"RESULT: PARTLY CHECKED - every required check passed{' or was accepted by a person' if accepted else ''}, "
            "but LEAS cannot read all of this code.",
            "  Do not treat this as ready before somebody has looked at what is listed under NOT CHECKED.",
        ]
    if decision.allowed and accepted:
        return "RISKS ACCEPTED", [
            f"RESULT: RISKS ACCEPTED - a person accepted {_plural(len(accepted), 'required check')} that did not pass.",
            "  The other required checks passed. See the RISK lines below. Accepting a risk does not fix it.",
        ]
    if decision.allowed and (report.scanner_coverage.pending or report.skipped_files):
        return "PARTLY CHECKED", [
            "RESULT: PARTLY CHECKED - scanner coverage is incomplete.",
            "  See unfinished checks and skipped files below.",
        ]
    if decision.allowed:
        return "READY", [
            "RESULT: READY - every applicable scanner completed and every required check passed.",
            "  This is not a guarantee that the software is secure.",
        ]
    if plan:
        return "NOT READY", [
            f"RESULT: NOT READY - {_plural(total, 'finding')} in {_plural(len(plan), 'group')} to work through.",
            "  Start with number 1. The report explains each one and how to fix it.",
        ]
    if unfinished and no_code_scan_results(report):
        return "NOT CHECKED", [
            "RESULT: NOT CHECKED - no code scanner returned results for these files.",
            "  The lines below say what stopped each check."
            + (" A required check also failed." if failed else ""),
        ]
    if failed:
        return "NOT READY", ["RESULT: NOT READY - a required check failed; see below."]
    if unfinished:
        return "UNKNOWN", ["RESULT: UNKNOWN - some checks did not finish. See the reasons below."]
    return "CODE CHECKS PASSED", ["RESULT: CODE CHECKS PASSED - the website itself has not been tested yet."]


def summary_text(
    report: Report, decision: GateDecision, statuses: Sequence[ToolStatus], *, root: Path,
    seconds: float, report_path: Path | None, excluded: Sequence[str], database_age: float | None = None,
    git_history: bool = False, git: GitMarks | None = None, fresh: NewFindings | None = None,
) -> str:
    checks = check_lines(report, {status.tool: status for status in statuses})
    plan = build_plan(report)
    blockers = set(decision.blockers)
    code = [c for c in checks if c["kind"] not in ("site", "planned")]
    unfinished = [c for c in code if c["kind"] in ("unchecked", "partial")]
    site = [c for c in checks if c["kind"] == "site"]
    lines = [f"LEAS checked {root} in {seconds:.0f} seconds. Your files were not changed or uploaded.", ""]
    lines += verdict(report, decision, checks)[1]
    if fresh is not None:
        lines.append(f"  {new_note(fresh)}")
    if plan:
        untracked = git.places if git else frozenset()
        lines += ["", "WHAT TO FIX, MOST URGENT FIRST", *plan_lines(plan, untracked=untracked), *git_note(git)]
    lines += ["", "WHAT WAS CHECKED"]
    marks = {
        "problem": "FAIL", "partial": "PART", "unchecked": " -- ", "accepted": "RISK", "ok": "PASS",
    }
    for kind, mark in marks.items():
        for check in sorted((c for c in code if c["kind"] == kind), key=lambda c: not c["required"]):
            detail = f" - {check['detail']}" if check["detail"] else ""
            lines.append(f"  [{mark}] {check['name']}{detail}")
    if unfinished:
        lines.append("  PART and -- mean not finished. LEAS never counts these as passed.")
    for check in code:
        skipped = check["skipped_files"]
        if isinstance(skipped, dict) and skipped:
            lines += ["", f"FILES NOT FULLY CHECKED BY {check['name']}:", *(
                f"  - {clean_path(path)}: {reason}" for path, reason in skipped.items()
            )]
    gaps = _not_checked(report, git_history)
    if gaps:
        lines += ["", "NOT CHECKED: LEAS CANNOT READ THIS", *(f"  - {gap}" for gap in gaps)]
    if site:
        names = ", ".join(str(c["name"]) for c in site)
        required = sum(1 for c in site if c["id"] in blockers)
        lines += [
            "", "NOT CHECKED: THE RUNNING WEBSITE",
            f"  {names}.",
            "  This scan reads code. These checks need a test copy of the site that is running; "
            "run 'leas test-site' to set them up.",
        ]
        if required:
            lines.append(f"  {required} of them must also pass before LEAS says READY.")
    if excluded:
        lines += ["", f"SKIPPED FOLDERS (not checked): {', '.join(excluded)}"]
    if report.skipped_files:
        lines += ["", "SKIPPED GENERATED FILES (not checked):", *(
            f"  - {clean_path(path)}: {reason}" for path, reason in report.skipped_files.items()
        )]
    steps = next_steps(
        report, statuses, unfinished=bool(unfinished), database_age=database_age, git_history=git_history,
    )
    lines += ["", "NEXT", *(f"  {number}. {step}" for number, step in enumerate(steps, 1))]
    if report_path is not None:
        lines += ["", f"FULL REPORT (private, only on this computer): {report_path}"]
    return "\n".join(lines).rstrip() + "\n"


def summary_data(
    report: Report, decision: GateDecision, statuses: Sequence[ToolStatus], *, root: Path,
    seconds: float, report_path: Path | None, excluded: Sequence[str], database_age: float | None = None,
    git_history: bool = False, git: GitMarks | None = None, fresh: NewFindings | None = None,
) -> dict[str, object]:
    by_tool = {status.tool: status for status in statuses}
    findings = current_findings(report)
    checks = check_lines(report, by_tool)
    unfinished = any(c["kind"] in ("unchecked", "partial") for c in checks if c["kind"] not in ("site", "planned"))
    untracked = git.places if git else frozenset()
    return {
        "schema_version": SCHEMA_VERSION,
        "root": str(root),
        "seconds": round(seconds, 1),
        "result": verdict(report, decision, checks)[0],
        "release_allowed": decision.allowed,
        "blockers": list(decision.blockers),
        "excluded": list(excluded),
        "skipped_files": report.skipped_files,
        "not_checked": _not_checked(report, git_history),
        "next": next_steps(
            report, statuses, unfinished=unfinished, database_age=database_age, git_history=git_history,
        ),
        "vulnerability_list_age_days": None if database_age is None else round(database_age, 1),
        "checks": checks,
        "plan": [
            {
                "title": action.title, "severity": action.severity.value, "why": action.why,
                "steps": list(action.steps), "requirement_id": action.requirement_id,
                "required": action.required, "records": action.records,
                "items": [
                    {"severity": item.severity.value, "what": item.what, "where": list(item.where),
                     "not_in_git": [where for where in item.where if where in untracked],
                     "fix": item.fix, "records": item.records}
                    for item in action.items
                ],
            }
            for action in build_plan(report)
        ],
        "git_index": None if git is None else {
            "state": git.state, "reason": git.reason, "files_not_in_git": git.files,
        },
        "current_findings": {
            severity.value: sum(1 for f in findings if f.finding.severity == severity)
            for severity in _SEVERITIES
        },
        "new_findings": None if fresh is None else {
            "since": fresh.since, "count": fresh.total, "by_check": dict(fresh.counts),
        },
        "scanners": [
            {"tool": s.tool.value, "state": s.state, "detail": s.detail} for s in statuses
        ],
        "report": None if report_path is None else str(report_path),
    }


def setup_text(statuses: Sequence[ToolStatus], search: Sequence[Path], installable: Sequence[ToolId]) -> str:
    lines = ["Scanner programs LEAS can run on this computer:", ""]
    marks = {"ready": "READY  ", "found": "FOUND  ", "missing": "MISSING", "blocked": "BLOCKED", "problem": "PROBLEM"}
    for status in statuses:
        lines.append(f"  [{marks[status.state]}] {status.label}: {status.detail}")
    lines += ["", "FOUND means installed: LEAS asks you once per project before it runs the program."]
    absent = [status for status in statuses if status.state in ("missing", "problem")]
    if any(status.tool in installable for status in absent):
        lines += ["", "To install what is missing, run: leas setup --install"]
    manual = [status.label for status in absent if status.tool not in installable]
    if manual:
        lines += ["", f"Not available through LEAS on this computer: {', '.join(manual)}. See docs/scanners.md."]
    lines += [
        "",
        "LEAS looks in: " + "; ".join(str(path) for path in search[:5]) + (" ..." if len(search) > 5 else ""),
        f"Programs placed in {home() / 'tools'} are found automatically. "
        "Set LEAS_TOOLS to look in other folders. Nothing inside the scanned project is ever used.",
    ]
    return "\n".join(lines) + "\n"
