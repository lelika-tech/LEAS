"""Find the website checkers for guided setup: OWASP ZAP, Playwright with axe-core, and k6.

Nothing here runs, hashes or changes a program. Candidates are found by file and folder names and
small metadata (directory entries and a JDK's release file). Nothing inside the scanned project is
offered, also not through a link, and a person approves each program before LEAS registers it.
"""

from __future__ import annotations

import os
import re
import shlex
import stat
import sys
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from . import quickstart
from .discovery import is_link
from .models import Authorization, Environment, FindingSeverity, Requirement, RequirementResult, State, ToolId
from .report import CHECK_NAMES
from .scanners import registry
from .scanners.zap import ZapAdapter

WEB_TOOLS = (ToolId.ZAP, ToolId.PLAYWRIGHT, ToolId.K6)
WEB_LABELS = {ToolId.ZAP: "OWASP ZAP", ToolId.PLAYWRIGHT: "Playwright with axe-core", ToolId.K6: "k6"}
MIN_JAVA = 17
# Linux install locations; tests point these at temporary folders.
POSIX_JAVA_ROOTS = (Path("/usr/lib/jvm"),)
POSIX_ZAP_HOMES = (Path("/opt/zaproxy"), Path("/usr/share/zaproxy"))
POSIX_BROWSERS = (
    ("chrome", Path("/opt/google/chrome/chrome")),
    ("msedge", Path("/opt/microsoft/msedge/msedge")),
)
BROWSER_NAMES = {"msedge": "Microsoft Edge", "chrome": "Google Chrome"}
# The files the Playwright adapter requires in its toolchain component.
TOOLCHAIN_FILES = (
    ("playwright-core", "package.json"),
    ("playwright-core", "index.mjs"),
    ("axe-core", "package.json"),
    ("axe-core", "axe.min.js"),
)
NPM_INSTALL = "npm install --ignore-scripts --no-bin-links playwright-core axe-core"
_ZAP_JAR = re.compile(r"^zap-(\d+)\.(\d+)\.(\d+)\.jar$")
# Java 8 and older report 1.N.
_RELEASE_VERSION = re.compile(rb'^JAVA_VERSION="(?:1\.)?([0-9]{1,3})', re.MULTILINE)
_NAME_VERSION = re.compile(r"(?:jdk|jre|java|openjdk|temurin)[-_]?(?:1\.)?([0-9]{1,3})", re.IGNORECASE)
_RELEASE_LIMIT = 64 * 1024
# Registration refuses component trees with links; past this many entries it is left to registration.
_WALK_LIMIT = 100_000


@dataclass(frozen=True)
class WebCandidate:
    tool: ToolId
    label: str
    executable: Path
    # Exactly the components and settings `leas tool register` needs for this tool.
    components: Mapping[str, Path]
    settings: Mapping[str, str]


@dataclass(frozen=True)
class WebToolStatus:
    tool: ToolId
    label: str
    # found (not trusted yet) or missing
    state: str
    detail: str
    candidate: WebCandidate | None = None


@dataclass(frozen=True)
class _Java:
    home: Path
    executable: Path
    major: int


@dataclass(frozen=True)
class _Zap:
    home: Path
    version: str


class _Finder:
    def __init__(self, root: Path) -> None:
        written = Path(os.path.abspath(root))
        try:
            real = written.resolve()
        except (OSError, RuntimeError):
            real = written
        # The project as written and after following links: a path inside either is refused.
        self.roots = (written, real)

    def inside(self, path: Path) -> bool:
        return any(path.is_relative_to(root) for root in self.roots)

    def real(self, path: Path, *, directory: bool) -> Path | None:
        """The path a link finally points to, unless it is missing, of another kind or in the project."""
        try:
            resolved = path.resolve(strict=True)
            info = resolved.stat()
        except (OSError, RuntimeError, ValueError):
            return None
        kind = stat.S_ISDIR if directory else stat.S_ISREG
        if not kind(info.st_mode) or self.inside(path) or self.inside(resolved):
            return None
        return resolved

    def program(self, directory: Path, name: str) -> Path | None:
        resolved = self.real(directory / _exe(name), directory=False)
        if resolved is None:
            return None
        if sys.platform == "win32":
            # Registration accepts only a native .exe on Windows.
            return resolved if resolved.suffix.lower() == ".exe" else None
        return resolved if os.access(resolved, os.X_OK) else None

    def folders(self, paths: Iterable[Path]) -> Iterator[Path]:
        """Each existing folder outside the project once, by its real path, in search order."""
        seen: set[str] = set()
        for path in paths:
            resolved = self.real(path, directory=True)
            if resolved is not None and os.path.normcase(resolved) not in seen:
                seen.add(os.path.normcase(resolved))
                yield resolved


def _exe(name: str) -> str:
    return name + ".exe" if sys.platform == "win32" else name


def _env_folder(name: str) -> Path | None:
    value = os.environ.get(name, "")
    return Path(value) if value and Path(value).is_absolute() else None


def _matching(directory: Path, pattern: str) -> list[Path]:
    try:
        return sorted(directory.glob(pattern))
    except (OSError, ValueError):
        return []


def _links(directory: Path) -> str | None:
    """Why registration could not pin this folder (links or unreadable entries), or None."""
    pending, seen = [directory], 0
    try:
        while pending:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    seen += 1
                    if seen > _WALK_LIMIT:
                        return None
                    info = entry.stat(follow_symlinks=False)
                    if is_link(info):
                        return "contains links"
                    if stat.S_ISDIR(info.st_mode):
                        pending.append(Path(entry.path))
                    elif not stat.S_ISREG(info.st_mode):
                        return "contains special files"
    except OSError:
        return "cannot be read completely"
    return None


def _release_major(home: Path) -> int | None:
    release = home / "release"
    try:
        if not stat.S_ISREG(release.stat().st_mode):
            return None
        with release.open("rb") as handle:
            data = handle.read(_RELEASE_LIMIT)
    except OSError:
        return None
    match = _RELEASE_VERSION.search(data)
    return int(match.group(1)) if match else None


def _name_major(name: str) -> int | None:
    match = _NAME_VERSION.search(name)
    return int(match.group(1)) if match else None


def _java_homes(directories: Sequence[Path]) -> Iterator[Path]:
    for directory in directories:
        yield directory / "jdk"
        yield from _matching(directory, "jdk-*")
    java_home = _env_folder("JAVA_HOME")
    if java_home is not None:
        yield java_home
    if sys.platform == "win32":
        program_files = _env_folder("ProgramFiles")
        if program_files is not None:
            for vendor in ("Microsoft", "Eclipse Adoptium", "Java"):
                yield from _matching(program_files / vendor, "jdk-*")
    else:
        for root in POSIX_JAVA_ROOTS:
            yield from _matching(root, "*")


def _find_java(finder: _Finder, directories: Sequence[Path]) -> tuple[_Java | None, list[str]]:
    """The highest Java 17 or later, the first in search order on a tie, and why others were not used."""
    usable: list[tuple[int, int, _Java]] = []
    notes: list[str] = []
    for index, home in enumerate(finder.folders(_java_homes(directories))):
        java = home / "bin" / _exe("java")
        executable = finder.program(java.parent, "java")
        # Registration requires bin/java of the jdk component itself, not a link to elsewhere.
        if executable is None or os.path.normcase(executable) != os.path.normcase(java):
            continue
        major = _release_major(home) or _name_major(home.name)
        if major is None:
            notes.append(f"the Java version in {home} is unknown")
        elif major < MIN_JAVA:
            notes.append(f"Java {major} in {home} is too old")
        else:
            usable.append((-major, index, _Java(home, executable, major)))
    for _, _, java in sorted(usable, key=lambda item: item[:2]):
        problem = _links(java.home)
        if problem is None:
            return java, notes
        notes.append(f"Java {java.major} in {java.home} {problem}")
    return None, notes


def _zap_homes(directories: Sequence[Path]) -> Iterator[Path]:
    for directory in directories:
        yield directory / "zap"
        yield from _matching(directory, "ZAP*")
    if sys.platform == "win32":
        program_files = _env_folder("ProgramFiles")
        if program_files is not None:
            yield program_files / "ZAP" / "Zed Attack Proxy"
    else:
        yield from POSIX_ZAP_HOMES


def _zap_jars(home: Path) -> list[tuple[Path, tuple[int, int, int]]]:
    jars = []
    try:
        for entry in home.iterdir():
            match = _ZAP_JAR.match(entry.name)
            if match:
                jars.append((entry, (int(match[1]), int(match[2]), int(match[3]))))
    except OSError:
        return []
    return jars


def _find_zap(finder: _Finder, directories: Sequence[Path]) -> tuple[_Zap | None, list[str]]:
    """The first ZAP home, as the ZAP adapter expects it, in search order."""
    low, high = ZapAdapter.supported_versions
    notes: list[str] = []
    for home in finder.folders(_zap_homes(directories)):
        jars = _zap_jars(home)
        if not jars:
            continue
        if len(jars) > 1:
            notes.append(f"{home} holds more than one zap-<version>.jar")
            continue
        jar, version = jars[0]
        text = ".".join(map(str, version))
        try:
            info = jar.lstat()
        except OSError:
            continue
        if is_link(info) or not stat.S_ISREG(info.st_mode):
            notes.append(f"the ZAP jar in {home} is a link")
        elif not low <= version < high:
            notes.append(f"ZAP {text} in {home} is not supported")
        elif (problem := _links(home)) is not None:
            notes.append(f"ZAP {text} in {home} {problem}")
        else:
            return _Zap(home, text), notes
    return None, notes


def _find_node(finder: _Finder, directories: Sequence[Path]) -> Path | None:
    for directory in directories:
        # The documented TOOLS_DIR/node layout, an unpacked Linux release, then the folder itself.
        for folder in (directory / "node", directory / "node" / "bin", directory):
            executable = finder.program(folder, "node")
            if executable is not None:
                return executable
    return None


def _toolchain_problem(finder: _Finder, toolchain: Path) -> str | None:
    """None for a usable toolchain, "" for a folder that is not one, or why it cannot be used."""
    for package, name in TOOLCHAIN_FILES:
        path = toolchain / "node_modules" / package / name
        try:
            info = path.lstat()
        except OSError:
            return ""
        if is_link(info) or not stat.S_ISREG(info.st_mode) or finder.real(path, directory=False) is None:
            return "contains links"
    return _links(toolchain)


def _find_toolchain(finder: _Finder, directories: Sequence[Path]) -> tuple[Path | None, list[str]]:
    notes: list[str] = []
    for toolchain in finder.folders(directory / "browser-toolchain" for directory in directories):
        problem = _toolchain_problem(finder, toolchain)
        if problem is None:
            return toolchain, notes
        if problem:
            notes.append(f"the browser toolchain in {toolchain} {problem}")
    return None, notes


def _browser_paths() -> list[tuple[str, Path]]:
    if sys.platform != "win32":
        return list(POSIX_BROWSERS)
    # The places Playwright itself looks for each channel on Windows.
    prefixes = [
        folder for folder in map(_env_folder, ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"))
        if folder is not None
    ]
    return [
        (channel, prefix / vendor / product / "Application" / f"{channel}.exe")
        for channel, vendor, product in (("msedge", "Microsoft", "Edge"), ("chrome", "Google", "Chrome"))
        for prefix in prefixes
    ]


def _browser_channel() -> str | None:
    for channel, path in _browser_paths():
        try:
            if stat.S_ISREG(path.stat().st_mode):
                return channel
        except OSError:
            continue
    return None


def _find_k6(finder: _Finder, directories: Sequence[Path]) -> Path | None:
    for directory in directories:
        for folder in (directory, directory / "k6", *_matching(directory, "k6-*")):
            executable = finder.program(folder, "k6")
            if executable is not None:
                return executable
    return None


def _note(notes: Sequence[str]) -> str:
    return f" ({'; '.join(notes)})" if notes else ""


def _zap_status(finder: _Finder, directories: Sequence[Path], tools: Path) -> WebToolStatus:
    label = WEB_LABELS[ToolId.ZAP]
    java, java_notes = _find_java(finder, directories)
    zap, zap_notes = _find_zap(finder, directories)
    if java is not None and zap is not None:
        return WebToolStatus(
            ToolId.ZAP, label, "found", f"Found ZAP {zap.version} in {zap.home} and Java {java.major} in {java.home}.",
            WebCandidate(ToolId.ZAP, label, java.executable, {"jdk": java.home, "zap": zap.home}, {}),
        )
    lacking: list[str] = []
    fixes: list[str] = []
    notes: list[str] = []
    if zap is None:
        lacking.append("OWASP ZAP")
        fixes.append(f"ZAP 2.17.1 or later (the cross-platform release) in {tools / 'zap'}")
        notes += zap_notes[:1]
    else:
        notes.append(f"ZAP {zap.version} is in {zap.home}")
    if java is None:
        lacking.append(f"Java {MIN_JAVA} or later")
        fixes.append(f"a Java {MIN_JAVA} or later JDK in {tools / 'jdk'}")
        notes += java_notes[:1]
    else:
        notes.append(f"Java {java.major} is in {java.home}")
    verb = "was" if len(lacking) == 1 else "were"
    return WebToolStatus(
        ToolId.ZAP, label, "missing",
        f"{' and '.join(lacking)} {verb} not found{_note(notes)}. Put {' and '.join(fixes)}.",
    )


def _playwright_status(finder: _Finder, directories: Sequence[Path], tools: Path) -> WebToolStatus:
    label = WEB_LABELS[ToolId.PLAYWRIGHT]
    node = _find_node(finder, directories)
    toolchain, notes = _find_toolchain(finder, directories)
    install = f"run '{NPM_INSTALL}' in an empty folder {tools / 'browser-toolchain'}"
    if node is None and toolchain is None:
        return WebToolStatus(
            ToolId.PLAYWRIGHT, label, "missing",
            f"Node.js and the browser toolchain were not found{_note(notes[:1])}. "
            f"Install Node.js 20 or later, then {install}.",
        )
    if toolchain is None:
        return WebToolStatus(
            ToolId.PLAYWRIGHT, label, "missing",
            f"The browser toolchain was not found{_note([*notes[:1], f'Node.js is at {node}'])}. "
            f"{install[0].upper()}{install[1:]}.",
        )
    if node is None:
        return WebToolStatus(
            ToolId.PLAYWRIGHT, label, "missing",
            f"Node.js was not found (the browser toolchain is in {toolchain}). "
            f"Install Node.js 20 or later, or put it in {tools / 'node'}.",
        )
    channel = _browser_channel()
    browser = (
        f"It will use {BROWSER_NAMES[channel]}." if channel is not None
        else "No Microsoft Edge or Google Chrome was found; install one before running the browser checks."
    )
    return WebToolStatus(
        ToolId.PLAYWRIGHT, label, "found",
        f"Found the browser toolchain in {toolchain} and Node.js at {node}. {browser}",
        WebCandidate(
            ToolId.PLAYWRIGHT, label, node, {"toolchain": toolchain},
            {} if channel is None else {"channel": channel},
        ),
    )


def _k6_status(finder: _Finder, directories: Sequence[Path], tools: Path) -> WebToolStatus:
    label = WEB_LABELS[ToolId.K6]
    executable = _find_k6(finder, directories)
    if executable is None:
        return WebToolStatus(
            ToolId.K6, label, "missing",
            "k6 was not found. Download k6 2.x from the k6 project, check it against its published "
            f"checksums and put {_exe('k6')} in {tools}.",
        )
    return WebToolStatus(
        ToolId.K6, label, "found", f"Found k6 at {executable}.",
        WebCandidate(ToolId.K6, label, executable, {}, {}),
    )


def find_web_tools(root: Path, extra: Sequence[Path] = ()) -> list[WebToolStatus]:
    """ZAP, Playwright and k6, in that order, each found or missing; nothing is run or hashed."""
    finder = _Finder(root)
    directories = quickstart.search_directories(finder.roots[1], extra)
    tools = quickstart.home() / "tools"
    return [
        _zap_status(finder, directories, tools),
        _playwright_status(finder, directories, tools),
        _k6_status(finder, directories, tools),
    ]


def trust_prompt(pending: Sequence[WebToolStatus], digests: Mapping[ToolId, str]) -> str:
    lines = ["LEAS found website checkers it has not used for this project yet:"]
    for status in pending:
        candidate = status.candidate
        assert candidate is not None
        lines.append(f"  - {status.label}: {candidate.executable} (sha256 {digests[status.tool][:12]}...)")
        lines += [f"      with {name}: {path}" for name, path in candidate.components.items()]
    lines.append(
        "LEAS will run these programs on your computer against the test site you register. Each one is "
        "pinned by checksum, and nothing is uploaded."
    )
    return "\n".join(lines)


def site_checks(requirements: Iterable[Requirement]) -> tuple[list[Requirement], list[Requirement]]:
    """The website checks that only read pages, and the ones that send attack or load traffic."""
    reading: list[Requirement] = []
    active: list[Requirement] = []
    for requirement in requirements:
        if registry.METHOD_TOOLS.get(requirement.method) not in WEB_TOOLS:
            continue
        if registry.authorization(requirement.method) == Authorization.ACTIVE:
            active.append(requirement)
        else:
            reading.append(requirement)
    return reading, active


# Both shells pass through cmd.exe for leas.cmd. Even quoted %NAME% expands, and PowerShell can
# discard quotes around a word without spaces. Protect special characters until after CLI parsing.
# The prefix cannot start a Windows folder, a site address or a site path.
_WINDOWS_PREFIX = ":win:"
_WINDOWS_SPECIAL = frozenset('"%$`&|<>^![]*?\u201c\u201d\u201e\u201f')
_ESCAPE = str.maketrans({char: f"~{ord(char):04x}" for char in _WINDOWS_SPECIAL | {"~"}})
_UNESCAPE = {code: chr(point) for point, code in _ESCAPE.items()}
# Words that mean the same in every shell, so they need no quotes.
_PLAIN_WORD = re.compile(r"[A-Za-z0-9_./:-]+")


def _windows_word(value: str) -> str:
    if _WINDOWS_SPECIAL.isdisjoint(value):
        return value
    return _WINDOWS_PREFIX + value.translate(_ESCAPE)


def read_word(value: str) -> str:
    """Undo only the escapes LEAS prints, once. Leave ordinary arguments alone."""
    if sys.platform != "win32" or not value.startswith(_WINDOWS_PREFIX):
        return value
    raw = value.removeprefix(_WINDOWS_PREFIX)
    word = re.sub(r"~[0-9a-f]{4}", lambda m: _UNESCAPE.get(m[0], m[0]), raw)
    if _windows_word(word) != value:
        raise ValueError("Copy the whole Windows value printed by LEAS, including :win:.")
    return word


def read_folder(value: str | Path) -> Path:
    return Path(read_word(str(value)))


def shell_word(value: str) -> str:
    """Quote a LEAS folder or site value for a POSIX shell or both Windows shells."""
    if sys.platform != "win32":
        return shlex.quote(value)
    # A program reads backslashes before the closing quote as escaping it; doubled, they stay backslashes.
    tail = "\\" * (len(value) - len(value.rstrip("\\")))
    return f'"{_windows_word(value)}{tail}"'


def _word(value: str) -> str:
    return value if _PLAIN_WORD.fullmatch(value) else shell_word(value)


DEFAULT_SITE = "http://127.0.0.1:3000"


@dataclass(frozen=True)
class SavedSite:
    """A test site saved with 'leas env add' that the next steps use."""
    environment: Environment
    # Registered for the code as it is now, so it need not be registered again.
    bound: bool
    # Every saved test site, to show how to pick another one.
    names: tuple[str, ...] = ()


def _step_lines(steps: Sequence[Sequence[str]]) -> list[str]:
    """Number the steps; each is its first line followed by lines that are already indented."""
    lines: list[str] = []
    for number, (first, *rest) in enumerate(steps, start=1):
        lines += [f"  {number}. {first}", *rest]
    return lines


def next_steps(
    root: Path, state: Path, requirements: Iterable[Requirement], ready: Mapping[ToolId, str], *,
    managed: bool, url: str = DEFAULT_SITE, saved: SavedSite | None = None,
) -> str:
    """The commands that set up and run the website checks, with this project's folders filled in.

    With a saved test site, its name and address are used, and it is registered again only when it
    is not registered for the code as it is now.
    """
    reading, active = site_checks(requirements)
    folder = shell_word(str(root))
    # Reading a large project can take minutes, as in 'leas scan'.
    leas = f"leas --root {folder} --state {shell_word(str(state))} --timeout 900"
    scan = f"leas scan {folder}" if managed else f"leas --state {shell_word(str(state))} scan {folder}"
    missing = [WEB_LABELS[tool] for tool in WEB_TOOLS if tool not in ready]
    lines = ["", "WEBSITE CHECKS: NEXT STEPS", "  Only test a site that you own or are allowed to test."]
    if missing:
        lines.append(f"  Not ready yet: {', '.join(missing)}. Their checks are marked as not checked until then.")
    if saved is None:
        name, isolated = "local", None
        steps = [
            [f"Start a test copy of the site on this computer, for example at {url}."],
            [
                "Tell LEAS where it runs and confirm that it was built from this project folder:",
                f"       {leas} env add local --url {_word(url)} --path / --build-root {folder}",
                "     Add --isolated only for a throwaway copy on this computer or a private network: it allows",
                "     attack and load tests. Never use --isolated for a live site.",
            ],
        ]
    else:
        environment = saved.environment
        name, isolated = environment.name, environment.isolated
        kind = "an isolated test copy" if isolated else "not isolated"
        lines.append(f"  Using the saved test site {name} at {environment.base_url} ({kind}).")
        others = [other for other in saved.names if other != name]
        if others:
            lines.append(f"  Also saved: {', '.join(others)}. To use another one, add --env NAME to 'leas test-site'.")
        steps = [[f"Start the test copy of the site at {environment.base_url}, built from this project folder."]]
        if not saved.bound:
            why = (
                "the code changed since it was registered" if environment.application_version is not None
                else "it was saved without the project folder it was built from"
            )
            paths = "".join(f" --path {_word(path)}" for path in environment.paths)
            steps.append([
                f"Register it again, because {why}:",
                f"       {leas} env add {name} --url {_word(environment.base_url)}{paths}"
                f"{' --isolated' if isolated else ''} --build-root {folder}",
            ])
    steps.append([
        "Run the checks that only read pages:", *(f"       {leas} verify {item.id} --env {name}" for item in reading),
    ])
    if active and isolated is False:
        steps.append([f"The checks that send attack or load traffic need an isolated test copy; {name} is not one."])
    elif active:
        steps.append([
            "Optional, only with --isolated: the checks that send attack or load traffic. Each one asks you"
            if isolated is None else
            f"Optional: the checks that send attack or load traffic. Each one asks you to type {name}",
            "     to confirm first:",
            *(f"       {leas} verify {item.id} --env {name}" for item in active),
        ])
    steps.append([
        "See every result in one report. --resume keeps the code check results that are",
        "     still current, so only the missing checks run:",
        f"       {scan} --resume",
    ])
    if sys.platform == "win32" and any(f'"{_WINDOWS_PREFIX}' in line for step in steps for line in step):
        lines.append("  Copy the commands as shown, including :win: where it protects special characters.")
    return "\n".join([*lines, "", *_step_lines(steps)])


def check_label(requirement: Requirement) -> str:
    """A check's plain name with its ID, such as 'Web configuration (LEAS-DAST-001)'."""
    return f"{CHECK_NAMES[requirement.method]} ({requirement.id})"


def result_line(result: RequirementResult) -> str:
    """One plain line about a website check that just ran: passed, failed or not checked, and why."""
    if result.state == State.PASSED:
        return "passed"
    if result.state == State.NOT_APPLICABLE:
        return "not needed for this project"
    if result.state == State.RISK_ACCEPTED:
        return "failed, but a person accepted this risk for a limited time"
    if result.state == State.FAILED:
        summary = None if result.evidence is None else result.evidence.findings
        counts = {} if summary is None else {severity: getattr(summary, severity.value) for severity in FindingSeverity}
        total = sum(counts.values())
        if total:
            return f"failed with {total} finding{'' if total == 1 else 's'} ({quickstart.severity_text(counts)})"
        return f"failed: {result.reason or 'the check found a problem'}"
    return f"not checked: {result.reason or 'no result was recorded'}"
