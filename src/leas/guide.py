"""Turn raw scanner records into a short, ordered fix plan that a person can act on.

The plan only groups and explains current findings. It never hides one, changes a severity or
decides that a finding is a false alarm: every record stays in the report and in the gate.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath

from .gitindex import GitIndex, not_tracked
from .models import SEVERITY_RANK, Finding, FindingSeverity, Method, Report

_FIXED = re.compile(r"^Upgrade \S+ to (\S+) or a later fixed release\.$")
_TEST_PARTS = frozenset({"test", "tests", "__tests__", "__mocks__", "spec", "specs", "fixtures", "e2e", ".test"})
_TEST_NAME = re.compile(r"(^test_|_test\.|\.(test|spec)\.|^(vitest|jest|playwright|cypress)\.)", re.IGNORECASE)
_HELPER_PARTS = frozenset({"script", "scripts", "tool", "tools", "bin", "dev", "examples", "docs"})
_DOCUMENTS = frozenset({".md", ".mdx", ".txt", ".log", ".csv", ".tsv", ".rst", ".html", ".pdf"})
_ENV_SAMPLE = re.compile(r"(example|sample|template|dist)$", re.IGNORECASE)
_CLIENT_KEY_FILES = frozenset({"google-services.json", "googleservice-info.plist"})


@dataclass(frozen=True)
class Item:
    """One thing to change; it can stand for several scanner records."""

    severity: FindingSeverity
    what: str
    where: tuple[str, ...]
    fix: str
    records: int


@dataclass(frozen=True)
class Action:
    """One card of the fix plan."""

    title: str
    severity: FindingSeverity
    why: str
    steps: tuple[str, ...]
    items: tuple[Item, ...]
    records: int
    requirement_id: str
    required: bool


@dataclass(frozen=True)
class GitMarks:
    """Which plan places are in files Git does not track. Advice only: it never changes a result."""

    state: str  # "read" | "absent" | "unknown", as in GitIndex
    reason: str | None
    places: frozenset[str]
    files: int


NOT_IN_GIT = "not in Git"


def place(finding: Finding) -> str:
    location = finding.location
    if location is None:
        return "no location recorded"
    if location.path:
        return f"{location.path}:{location.line}" if location.line else location.path
    return location.url_path or "no location recorded"


def git_marks(report: Report, index: GitIndex) -> GitMarks:
    """Mark the places of current open findings whose file the Git index does not list."""
    paths = {
        place(record.finding): record.finding.location.path
        for record in report.findings
        if record.status == "open" and record.current_evidence
        and record.finding.location and record.finding.location.path
    }
    outside = not_tracked(index, paths.values())
    return GitMarks(
        index.state, index.reason,
        frozenset(where for where, path in paths.items() if path in outside), len(outside),
    )


def _is_test(path: str) -> bool:
    file = PurePosixPath(path)
    return any(part.lower() in _TEST_PARTS for part in file.parts[:-1]) or bool(_TEST_NAME.search(file.name))


def _is_helper(finding: Finding) -> bool:
    """Tests and helper scripts: still worth checking, but visitors of the application do not reach them."""
    path = finding.location.path if finding.location and finding.location.path else ""
    return _is_test(path) or any(part.lower() in _HELPER_PARTS for part in PurePosixPath(path).parts[:-1])


_ACRONYMS = {
    "api": "API", "aws": "AWS", "gcp": "Google Cloud", "github": "GitHub", "gitlab": "GitLab", "jwt": "JWT",
    "npm": "npm", "openai": "OpenAI", "uri": "URI", "url": "URL", "pat": "access token", "id": "ID",
}


def _secret_name(finding: Finding) -> str:
    """A short name; the scanner's own titles are long sentences about possible consequences."""
    if finding.rule_id.startswith("leas-"):
        return finding.title
    words = [_ACRONYMS.get(word, word) for word in re.split(r"[-_]+", finding.rule_id.lower()) if word]
    text = " ".join(words) or finding.title
    return "Possible " + (text if finding.rule_id == "generic-api-key" else text[0].upper() + text[1:])


def secret_kind(path: str, rule: str) -> str:
    """Where a possible secret sits decides what to do about it; it never decides that it is harmless."""
    file = PurePosixPath(path)
    name = file.name.lower()
    if _is_test(path):
        return "test"
    if (name == ".env" or name.startswith(".env.")) and not _ENV_SAMPLE.search(name):
        return "env"
    if name in _CLIENT_KEY_FILES or rule == "gcp-api-key":
        return "client"
    return "document" if file.suffix.lower() in _DOCUMENTS else "code"


# A real settings file holds a few keys. Dozens of unspecific hits in one file are nearly always IDs in a log,
# a data dump or a bundled library; they would push everything else out of sight.
_BULK_RULE = "generic-api-key"
_BULK = 20
_RESCAN = "Run the scan again. The item disappears from this list when it is fixed."
_SECRETS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "code", "Remove passwords or keys written in code, scripts or configuration",
        "Anyone who can read these files can use the password or key. If the files were ever shared or "
        "pushed to Git, deleting the line is not enough, because the old version is still there.",
        (
            "Open each file at the line shown and look at the value.",
            "If it is real: create a new key at the provider, switch off the old one, and read the new one "
            "from an environment variable or a secret manager.",
            "If it is only a made-up value: replace it with something obviously fake, such as CHANGE_ME.",
            _RESCAN,
        ),
    ),
    (
        "env", "Keep local settings files (.env) with keys out of Git and out of releases",
        "A .env file on your own computer is a normal place for keys. It becomes a leak when the file is "
        "committed, copied into a container image, or synced to a shared folder.",
        (
            "In the project folder run: git ls-files \"*.env*\" - files listed there are in Git and must be "
            "removed from it.",
            "If a file was ever committed or shared, create new keys at the provider and switch off the old ones.",
            "For the release check, scan a clean copy of the project (a fresh git clone), which has no .env file.",
        ),
    ),
    (
        "document", "Clean passwords or keys out of documents, logs and exported data",
        "Logs, notes and exports are easy to share by accident. Long random-looking IDs can also be reported "
        "here, so look before you act.",
        (
            "Open each file at the line shown.",
            "Delete old logs and exports you do not need. Replace real values in documents with CHANGE_ME.",
            "If a value was real, create a new one at the provider and switch off the old one.",
            _RESCAN,
        ),
    ),
    (
        "client", "Restrict the Google API keys used by your app",
        "Keys inside a mobile or browser app can be read by every user, so they cannot be kept secret. "
        "What protects you is limiting what each key may do.",
        (
            "In Google Cloud Console open APIs & Services, then Credentials.",
            "Limit each key to your own app or website, and to only the APIs the app needs.",
            "A key that is also used on a server must be a separate, secret key.",
            "LEAS cannot see those limits, so this item stays listed until the key is moved out of the "
            "project or a person records a time-limited risk acceptance.",
        ),
    ),
    (
        "bulk", "Look at files with very many possible keys",
        "So many hits in one file usually mean random-looking IDs in a saved log, a data export or a bundled "
        "library, not real keys. LEAS cannot be sure, so check before you decide.",
        (
            "Open the file. If it is a saved log, a data dump or an old report, delete it from the project.",
            "If it belongs to a library that somebody else wrote, it can be left out of the check. The folders to "
            "skip are chosen at the first scan of a project: leas scan PROJECT --exclude FOLDER.",
            "If you find a real key in it, replace that key at the provider.",
            _RESCAN,
        ),
    ),
    (
        "test", "Confirm that values in test files are made up",
        "Test files often hold invented passwords and keys. LEAS does not assume that: a real key in a test "
        "leaks like any other.",
        (
            "Open each file at the line shown and check whether the value ever worked anywhere.",
            "If it is real, replace the key at the provider and remove it from the test.",
            "If it is made up, change it to something obviously fake, or build it from parts in the test, so "
            "that it is no longer reported.",
        ),
    ),
)


def _top(findings: Iterable[Finding]) -> FindingSeverity:
    return max((finding.severity for finding in findings), key=SEVERITY_RANK.__getitem__)


def _group(findings: Sequence[Finding], key: Callable[[Finding], object]) -> list[list[Finding]]:
    groups: dict[object, list[Finding]] = {}
    for finding in findings:
        groups.setdefault(key(finding), []).append(finding)
    return list(groups.values())


def _ordered(items: Iterable[Item]) -> tuple[Item, ...]:
    return tuple(sorted(items, key=lambda item: (-SEVERITY_RANK[item.severity], item.what.lower(), item.where)))


def _places(findings: Iterable[Finding]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(place(finding) for finding in findings))


def _by_title(findings: Sequence[Finding]) -> tuple[Item, ...]:
    return _ordered(
        Item(_top(group), group[0].title, _places(group), group[0].remediation or "", len(group))
        for group in _group(findings, lambda finding: (finding.rule_id, finding.title))
    )


def _version_key(version: str) -> tuple[object, ...]:
    """Order npm versions; a pre-release such as 2.0.0-beta.1 comes before 2.0.0."""
    release, _, preview = version.split("+")[0].partition("-")
    numbers = tuple(int(part) for part in re.findall(r"\d+", release))
    parts = tuple((0, int(p), "") if p.isdecimal() else (1, 0, p) for p in preview.split(".")) if preview else ()
    return numbers, not preview, parts


def _packages(findings: Sequence[Finding]) -> tuple[Item, ...]:
    items = []
    for group in _group(findings, lambda f: (f.package.name, f.package.version) if f.package else f.title):
        package = group[0].package
        if package is None:
            items.append(Item(_top(group), group[0].title, _places(group), group[0].remediation or "", len(group)))
            continue
        fixes = [_FIXED.match(finding.remediation or "") for finding in group]
        if all(fixes):
            fix = f"Update to {max((m.group(1) for m in fixes if m), key=_version_key)} or later"
        else:
            # One advisory without a fixed release means that no update clears all of them.
            fix = next((f.remediation for f, m in zip(group, fixes) if m is None and f.remediation),
                       "No fixed release is listed; remove or replace the dependency.")
        items.append(Item(
            _top(group), f"{package.name} {package.version or '(version unknown)'}", _places(group), fix, len(group),
        ))
    return _ordered(items)


def _package_steps(findings: Sequence[Finding]) -> tuple[str, ...]:
    names = {PurePosixPath(f.location.path).name for f in findings if f.location and f.location.path}
    commands = [command for lockfile, command in (
        ("pnpm-lock.yaml", "pnpm why NAME"), ("package-lock.json", "npm ls NAME"),
        ("npm-shrinkwrap.json", "npm ls NAME"), ("yarn.lock", "yarn why NAME"), ("bun.lock", "bun why NAME"),
    ) if lockfile in names]
    command = " or ".join(dict.fromkeys(commands)) or "npm ls NAME"
    return (
        f"For each package run: {command} - it shows whether you use the package directly or another package "
        "brings it in.",
        "Used directly: update it to the version shown. Brought in by another package: update that one first.",
        "A new first number in the version (for example 3 to 4) can break things, so run your tests afterwards.",
        _RESCAN,
    )


def _secret_actions(findings: Sequence[Finding], requirement_id: str, required: bool) -> list[Action]:
    kinds: dict[str, list[Finding]] = {}
    hits = Counter(f.location.path for f in findings if f.location and f.rule_id == _BULK_RULE)
    for finding in findings:
        path = finding.location.path if finding.location and finding.location.path else ""
        bulk = finding.rule_id == _BULK_RULE and hits[path] >= _BULK
        kinds.setdefault("bulk" if bulk else secret_kind(path, finding.rule_id), []).append(finding)
    actions = []
    for kind, title, why, steps in _SECRETS:
        group = kinds.get(kind)
        if group:
            items = _ordered(
                Item(_top(same), _secret_name(same[0]), _places(same), "", len(same))
                for same in _group(group, lambda f: (f.rule_id, f.location.path if f.location else None))
            )
            actions.append(Action(title, _top(group), why, steps, items, len(group), requirement_id, required))
    return actions


_GENERIC: dict[Method, tuple[str, str]] = {
    Method.TRIVY_CONFIG: (
        "Tighten the container and server configuration",
        "These settings decide how much damage an attacker can do after getting into one container.",
    ),
    Method.ZAP_BASELINE: (
        "Fix the security settings of the website", "The running test site answered with weak settings.",
    ),
    Method.ZAP_ACTIVE: (
        "Fix weaknesses found by attacking the test site", "The test site reacted to simulated attacks.",
    ),
    Method.PLAYWRIGHT: ("Fix pages that load with errors", "Visitors can meet broken pages."),
    Method.AXE_CORE: (
        "Fix accessibility problems", "Some visitors cannot use these pages with a keyboard or screen reader.",
    ),
    Method.K6: ("Improve speed under load", "The test site was slow or failed with several visitors."),
}


def _source_action(findings: Sequence[Finding], requirement_id: str, required: bool) -> Action:
    helper = _is_helper(findings[0])
    if _top(findings) not in (FindingSeverity.HIGH, FindingSeverity.CRITICAL):
        return Action(
            "Worth a look: LEAS cannot tell whether these are safe", _top(findings),
            "Data from outside reaches these lines. It may have been cleaned somewhere LEAS cannot see, for "
            "example on the server, and then nothing is wrong. These items do not block a release.",
            (
                "Open each place and find out where the value comes from.",
                "If other people can influence it and nothing cleans it, apply the fix shown below the item.",
                "If it is already cleaned or not secret, you can leave it as it is.",
            ),
            _by_title(findings), len(findings), requirement_id, False,
        )
    return Action(
        "Check risky code in tests and helper scripts" if helper else "Fix risky code in the application",
        _top(findings),
        "Visitors normally cannot reach this code, but it can still run with your rights on your computer or "
        "build server." if helper else
        "These lines match patterns that often lead to attacks, such as running commands or database queries "
        "built from user input.",
        (
            "Open each place shown and ask: can a value from a user or from outside reach this line?",
            "If yes, apply the fix shown below the item.",
            "If no, the code may be safe as it is. Prefer the safe form anyway, because the check passes only "
            "when no high-severity item is left.",
            _RESCAN,
        ),
        _by_title(findings), len(findings), requirement_id, required,
    )


# Leaked keys can be used today, so they come first; test values come last because most are invented.
_ORDER = {Method.GITLEAKS: 0, Method.SEMGREP: 1, Method.OSV_SCANNER: 2}


def build_plan(report: Report) -> list[Action]:
    """Every current open finding, grouped into ordered actions; the record counts always add up."""
    requirements = {result.requirement.id: result.requirement for result in report.requirements}
    current = [r.finding for r in report.findings if r.status == "open" and r.current_evidence]
    ranked: list[tuple[tuple[int, int, int], Action]] = []
    for group in _group(current, lambda finding: finding.requirement_id):
        requirement = requirements.get(group[0].requirement_id)
        method = requirement.method if requirement else None
        required = bool(requirement and requirement.release_blocking)
        identifier = group[0].requirement_id
        if method == Method.GITLEAKS:
            actions = _secret_actions(group, identifier, required)
        elif method == Method.OSV_SCANNER:
            items = _packages(group)
            actions = [Action(
                f"Update or replace {len(items)} package{'' if len(items) == 1 else 's'} with known weaknesses",
                _top(group),
                "Attackers read the same public lists. Some of these packages may only be used while developing, "
                "which lowers the risk but does not remove it.",
                _package_steps(group), items, len(group), identifier, required,
            )]
        else:
            if method == Method.SEMGREP:
                urgent = [f for f in group if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[FindingSeverity.HIGH]]
                other = [f for f in group if SEVERITY_RANK[f.severity] < SEVERITY_RANK[FindingSeverity.HIGH]]
                for part, order in (
                    ([f for f in urgent if not _is_helper(f)], _ORDER[method]),
                    ([f for f in urgent if _is_helper(f)], 7), (other, 8),
                ):
                    if part:
                        ranked.append(((order, 0, 0), _source_action(part, identifier, required)))
                continue
            title, why = _GENERIC.get(method, ("Review these findings", "A scanner reported these items.")) \
                if method else ("Review these findings", "A scanner reported these items.")
            actions = [Action(
                title, _top(group), why,
                ("Open each place shown and apply the suggested fix.", _RESCAN),
                _by_title(group), len(group), identifier, required,
            )]
        for position, action in enumerate(actions):
            last = method == Method.GITLEAKS and action.title in (_SECRETS[-1][1], _SECRETS[-2][1])
            order = 9 if last else _ORDER.get(method, 5) if method else 5
            ranked.append(((order, -SEVERITY_RANK[action.severity], position), action))
    return [action for _, action in sorted(ranked, key=lambda pair: pair[0])]
