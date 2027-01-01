import bisect
import codecs
import hashlib
import hmac
import io
import json
import os
import re
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from time import perf_counter, sleep
from typing import Callable, Iterable, Mapping

from .models import LeasError, Technology

if sys.platform == "win32":
    import pywintypes
    import win32file
    import winerror

CONTAINER_FILES = frozenset(
    {"Dockerfile", "compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}
)
NODE_LOCKFILES = frozenset(
    {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"}
)
MAX_ENTRIES = 100_000
MAX_BYTES = 4 * 1024**3
MAX_MANIFEST = 1024**2
# Every package.json outside node_modules is read for technology signals: each is capped by
# MAX_MANIFEST, and the whole set by a count and a byte budget.
MAX_MANIFESTS = 512
MAX_MANIFEST_TOTAL = 16 * 1024**2
MAX_SIGNAL_PATHS = 5
MAX_SUGGESTIONS = 10
SUGGEST_DIRECTORY_FILES = 2000
SUGGEST_DIRECTORY_DEPTH = 3
MAX_DISPLAY_PATH = 200
# How often collect() reports how far it is, when asked to; a fast read reports nothing.
PROGRESS_SECONDS = 5.0
# A project that changes while it is read is read again from the start, a few times at most.
CHANGE_RETRIES = 2
CHANGE_RETRY_PAUSE = 1.0
MAX_EXCLUDES = 64
MAX_EXCLUDE_LENGTH = 255
_EXCLUDE_FORBIDDEN = frozenset('\\<>:"|?*[]')
_MANIFEST_NAME = "package.json"
_ADVICE = "Fix the manifest or exclude that directory with 'leas init --exclude' in a new state directory."
_DEPENDENCY_FIELDS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
_DEPENDENCY_SIGNALS = {
    Technology.NEXT: frozenset({"next"}),
    Technology.REACT: frozenset({"react"}),
    Technology.PAYLOAD: frozenset({"payload"}),
    Technology.MONGO: frozenset({"mongodb", "mongoose", "@payloadcms/db-mongodb"}),
    Technology.POSTGRES: frozenset({"pg", "postgres", "@payloadcms/db-postgres"}),
}
# File names that signal a technology in any directory that is not below node_modules.
_FILE_SIGNALS = {
    name: technology
    for technology, names in (
        (Technology.NEXT, ("next.config.js", "next.config.mjs", "next.config.ts", "next.config.cjs")),
        (Technology.PAYLOAD, ("payload.config.ts", "payload.config.js")),
        (Technology.NODE, (*NODE_LOCKFILES, _MANIFEST_NAME, ".nvmrc", ".node-version")),
        (Technology.DOCKER, (*CONTAINER_FILES, ".dockerignore")),
    )
    for name in names
}
_LINUX_MARKERS = ("etc/os-release", "os-release", "debian/control")
_LINUX_SUFFIXES = tuple(f"/{marker}" for marker in _LINUX_MARKERS)
# The code LEAS can check for risky patterns, compared case-insensitively.
CHECKED_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})
# Automated tests are not shipped, and what they do on purpose (evaluating code, inserting HTML) looks like
# an attack. Only names that test tools reserve count: a folder called "test" can be a page of a website.
_TEST_FILE = re.compile(r"(^|/)(__tests__|__mocks__)/|\.(test|spec)\.[^/]+$")
_PAGES = "HTML page"
# Application code and packages that no LEAS check reads. Naming them keeps a clean result honest.
_UNCHECKED_CODE = {
    suffix: language
    for language, suffixes in (
        ("Python", (".py", ".pyw", ".ipynb")), ("PHP", (".php", ".php5", ".phtml")), ("Ruby", (".rb", ".erb")),
        ("Java", (".java", ".jsp")), ("Kotlin", (".kt", ".kts")), ("Scala", (".scala",)), ("Groovy", (".groovy",)),
        ("C#", (".cs", ".cshtml", ".razor", ".aspx", ".ascx")), ("Visual Basic", (".vb", ".vbs", ".asp")), ("F#", (".fs",)),
        ("Go", (".go",)), ("Rust", (".rs",)), ("C or C++", (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp")),
        ("Objective-C", (".m", ".mm")), ("Swift", (".swift",)), ("Dart", (".dart",)),
        ("Elixir", (".ex", ".exs")), ("Erlang", (".erl",)), ("Clojure", (".clj",)), ("Haskell", (".hs",)),
        ("Lua", (".lua",)), ("Perl", (".pl", ".pm")), ("R", (".r",)), ("Solidity", (".sol",)),
        ("Shell script", (".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd")), ("SQL", (".sql",)),
        ("Template", (".ejs", ".hbs", ".handlebars", ".pug", ".njk", ".liquid", ".twig", ".mustache")),
        (_PAGES, (".html", ".htm")),
        ("Vue", (".vue",)), ("Svelte", (".svelte",)), ("Astro", (".astro",)),
    )
    for suffix in suffixes
}
_UNCHECKED_PACKAGES = {
    name: language
    for language, names in (
        ("Python", ("requirements.txt", "pyproject.toml", "pipfile", "pipfile.lock", "poetry.lock", "uv.lock")),
        ("PHP", ("composer.json", "composer.lock")), ("Ruby", ("gemfile", "gemfile.lock")),
        ("Java or Kotlin", ("pom.xml", "build.gradle", "build.gradle.kts")), ("Go", ("go.mod",)),
        ("Rust", ("cargo.toml", "cargo.lock")), ("Dart", ("pubspec.yaml", "pubspec.lock")),
        (".NET", ("packages.config", "packages.lock.json", "directory.packages.props")),
        ("Swift", ("package.swift", "podfile", "podfile.lock")), ("Elixir", ("mix.exs", "mix.lock")),
    )
    for name in names
}
_LEAVE_OUT = "Remove it, or leave it out at the first check: leas scan PROJECT --exclude PATH"
# Windows marks files that came from a browser or e-mail with this stream. It is a note about the
# download, not content of the project, and Git and the scanners' copies never carry it.
_DOWNLOAD_MARK = ":Zone.Identifier:$DATA"
# Directory names that usually hold dependencies, generated output or caches, with what they suggest.
_SUGGEST_NAMES = {
    "node_modules": "installed dependencies",
    ".next": "build output",
    ".nuxt": "build output",
    "dist": "build output",
    "build": "build output",
    "target": "build output",
    "coverage": "test coverage output",
    ".turbo": "a tool cache",
    ".cache": "a tool cache",
    ".venv": "a virtual environment",
    "venv": "a virtual environment",
    "__pycache__": "a bytecode cache",
    "vendor": "vendored dependencies",
}


@dataclass(frozen=True)
class Snapshot:
    version: str
    sizes: Mapping[str, int]
    technologies: tuple[Technology, ...]
    # SHA-256 of each covered file; used to verify private copies handed to external tools.
    digests: Mapping[str, bytes]
    # Operator-chosen exclusions that this snapshot (and its version) does not cover.
    excluded: tuple[str, ...] = ()
    # Each detected technology with up to MAX_SIGNAL_PATHS sorted relative paths that triggered it.
    # Provenance only: it is not part of the version, and no file content is kept.
    signals: Mapping[Technology, tuple[str, ...]] = field(default_factory=dict)
    skipped_files: Mapping[str, str] = field(default_factory=dict)


def _generated_name(name: str) -> str | None:
    *folders, filename = name.casefold().split("/")
    if filename.endswith((".min.js", ".min.mjs", ".min.cjs")):
        return "minified JavaScript filename"
    bundled = folders[:1] == ["vendor"] or any(
        parent in {"public", "assets", "static"} and child == "vendor"
        for parent, child in zip(folders, folders[1:])
    )
    if filename in {"tsworker.js", "tsworker.mjs", "tsworker.cjs"} or set(folders) & {
        "monaco", "monaco-editor", "third_party", "third-party", "vendored",
    } or bundled:
        return "vendored or generated code"
    return None


def normalize_excludes(values: object) -> tuple[str, ...]:
    """Validate scope exclusions: entry names such as node_modules, or root-relative paths such as apps/mobile."""
    if not isinstance(values, (list, tuple)) or len(values) > MAX_EXCLUDES:
        raise LeasError(f"Specify at most {MAX_EXCLUDES} exclusions.")
    result: set[str] = set()
    for value in values:
        if (
            not isinstance(value, str) or not value or len(value) > MAX_EXCLUDE_LENGTH
            or value != value.strip() or any(ord(char) < 32 or char in _EXCLUDE_FORBIDDEN for char in value)
            or any(part in ("", ".", "..") for part in value.split("/"))
        ):
            raise LeasError(
                "An exclusion must be a directory or file name, or a root-relative path using '/', "
                "without wildcards, '.' or '..'."
            )
        result.add(value)
    return tuple(sorted(result))


def _fold(value: str) -> str:
    return value.casefold() if sys.platform == "win32" else value


def is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _check_windows_name(name: str) -> None:
    # Check the raw directory entry before constructing a path that Win32 may normalize.
    reserved = (
        os.path.isreserved(name)
        if sys.version_info >= (3, 13)
        else PureWindowsPath(name).is_reserved()
    )
    if (
        name.endswith((" ", "."))
        or any(ord(char) < 32 or char in '<>:"/\\|?*' for char in name)
        or reserved
    ):
        raise LeasError("The target contains an ambiguous or reserved Windows name.")


def _check_windows_streams(path: Path, *, directory: bool) -> None:
    try:
        streams = win32file.FindStreams(str(path))
    except pywintypes.error as exc:
        if directory and exc.winerror == winerror.ERROR_HANDLE_EOF:
            return
        raise LeasError("Windows stream coverage could not be verified.") from None
    if any(name not in ("::$DATA", _DOWNLOAD_MARK) for _, name in streams):
        raise LeasError("The target contains unsupported Windows data streams.")


def target_root(path: Path) -> Path:
    try:
        if sys.platform == "win32":
            for part in path.parts:
                if part not in (path.anchor, ".."):
                    _check_windows_name(part)
        info = path.lstat()
        if is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise LeasError("The target must be a regular directory, not a link.")
        if not os.access(path, os.R_OK):
            raise LeasError("The target directory is not accessible.")
        return path.resolve(strict=True)
    except (OSError, RuntimeError):
        raise LeasError("The target directory is not accessible.") from None


def _metadata(info: os.stat_result) -> tuple[int, ...]:
    mode = info.st_mode
    if sys.platform == "win32":
        # Windows synthesizes execute bits from a path's extension (.bat, .exe), which a handle
        # lacks; only the file type and the read-only attribute are real.
        mode = stat.S_IFMT(mode) | (mode & stat.S_IWRITE)
    return (info.st_dev, info.st_ino, mode, info.st_size, info.st_mtime_ns, info.st_nlink)


def _identity(info: os.stat_result) -> tuple[int, ...]:
    # NTFS, notably in OneDrive-managed trees, can advance the change time when a file is only
    # read, so Windows relies on the remaining metadata plus the content hash.
    if sys.platform == "win32":
        return _metadata(info)
    return (*_metadata(info), info.st_ctime_ns)


_IDENTITY_FIELDS = ("type or read-only setting", "size", "modification time", "link count", "change time")


def _difference(before: tuple[int, ...], after: tuple[int, ...]) -> str:
    """Name what changed between two _metadata or _identity values."""
    if before[:2] != after[:2]:
        return "it was replaced"
    fields = [label for label, old, new in zip(_IDENTITY_FIELDS, before[2:], after[2:]) if old != new]
    if not fields:
        return "it changed"
    listed = fields[0] if len(fields) == 1 else ", ".join(fields[:-1]) + " and " + fields[-1]
    return f"its {listed} changed"


class _Changed(LeasError):
    """The project changed while it was read; a fresh read may succeed."""

    def __init__(self, message: str, notice: str) -> None:
        super().__init__(message)
        self.notice = notice


def _listed(path: Path) -> bool:
    """Whether the folder above path still lists it."""
    try:
        with os.scandir(path.parent) as children:
            return any(child.name == path.name for child in children)
    except OSError:
        return False


def clean_path(value: str) -> str:
    """Make a target-controlled path safe to show: printable characters only, at most 200 of them."""
    text = "".join(char for char in value if char.isprintable())
    if len(text) > MAX_DISPLAY_PATH:
        text = text[: MAX_DISPLAY_PATH - 3] + "..."
    return text or "?"


def _in_node_modules(name: str) -> bool:
    return any(_fold(part) == "node_modules" for part in name.split("/")[:-1])


def is_checked_code(name: str) -> bool:
    return PurePosixPath(name).suffix.lower() in CHECKED_SUFFIXES and not _TEST_FILE.search(name)


def unchecked_code(names: Iterable[str], *, pages: bool = True) -> tuple[str, ...]:
    """Name the application code and packages of a snapshot that no LEAS check can read.

    A page may or may not hold a script, so it is listed, but on its own it is no proof of unread code.
    """
    code: dict[str, int] = {}
    packages: set[str] = set()
    for name in names:
        if _in_node_modules(name):
            continue
        file = PurePosixPath(name)
        language = _UNCHECKED_CODE.get(file.suffix.lower())
        if language is not None and (pages or language != _PAGES):
            code[language] = code.get(language, 0) + 1
        ecosystem = _UNCHECKED_PACKAGES.get(file.name.lower())
        if file.suffix.lower() in (".csproj", ".vbproj", ".fsproj"):
            ecosystem = ".NET"
        if ecosystem is not None:
            packages.add(ecosystem)
    return (
        *(f"{language} code ({count} file{'' if count == 1 else 's'})" for language, count in sorted(code.items())),
        *(f"{ecosystem} packages" for ecosystem in sorted(packages)),
    )


def _visit_order(path: Path) -> tuple[bool, str]:
    # The walk pops from the end of a stack, so sorting in reverse visits a directory's own
    # package.json first and its other entries by name, the same way on every platform; the
    # "first offending path" of a bad manifest is therefore reproducible.
    return (path.name != _MANIFEST_NAME, path.name)


def _manifest_failure(name: str, problem: str) -> LeasError:
    if name == _MANIFEST_NAME:
        return LeasError(f"The root package.json {problem}.")
    return LeasError(f"The package.json at '{clean_path(name)}' {problem}. {_ADVICE}")


def _dependency_names(manifest: bytes) -> set[str]:
    data = json.loads(manifest)
    if not isinstance(data, dict):
        raise ValueError
    names: set[str] = set()
    for section in _DEPENDENCY_FIELDS:
        values = data.get(section, {})
        if not isinstance(values, dict):
            raise ValueError
        names.update(values)
    return names


def _note(found: dict[Technology, list[str]], technology: Technology, path: str) -> None:
    paths = found.setdefault(technology, [])
    if path in paths:
        return
    if len(paths) < MAX_SIGNAL_PATHS:
        bisect.insort(paths, path)
    elif path < paths[-1]:
        bisect.insort(paths, path)
        paths.pop()


def suggest_exclusions(
    sizes: Mapping[str, int], excluded: Iterable[str] = ()
) -> list[dict[str, object]]:
    """Advise which in-scope directories look like dependencies, build output or caches.

    Advisory only: it reads the collected path mapping, walks nothing and changes neither a
    snapshot, its version nor the scope. A directory qualifies by name at any depth (counting
    every file below its outermost match) or, at depth 3 or less, by directly holding more than
    SUGGEST_DIRECTORY_FILES files. Paths already covered by an exclusion are never suggested.
    """
    excluded = tuple(excluded)
    names = {_fold(item) for item in excluded if "/" not in item}
    paths = {_fold(item) for item in excluded if "/" in item}
    named: dict[str, int] = {}
    kinds: dict[str, str] = {}
    direct: dict[str, int] = {}
    for name in sizes:
        parts = name.split("/")
        if len(parts) < 2:
            continue
        folded = [_fold(part) for part in parts]
        if (names and any(part in names for part in folded)) or (
            paths and any("/".join(folded[:end]) in paths for end in range(1, len(folded) + 1))
        ):
            continue
        for depth, part in enumerate(folded[:-1], 1):
            kind = _SUGGEST_NAMES.get(part)
            if kind is not None:
                path = "/".join(parts[:depth])
                named[path] = named.get(path, 0) + 1
                kinds[path] = kind
                break
        else:
            if len(parts) - 1 <= SUGGEST_DIRECTORY_DEPTH:
                path = "/".join(parts[:-1])
                direct[path] = direct.get(path, 0) + 1
    found = [(path, count, f"Directory name suggests {kinds[path]}") for path, count in named.items()]
    found.extend(
        (path, count, f"Directory directly holds more than {SUGGEST_DIRECTORY_FILES} files")
        for path, count in direct.items() if count > SUGGEST_DIRECTORY_FILES
    )
    found.sort(key=lambda item: (-item[1], clean_path(item[0]), item[0]))
    return [
        {"path": clean_path(path), "reason": reason, "files": count}
        for path, count, reason in found[:MAX_SUGGESTIONS]
    ]


def collect(
    root: Path, key: bytes, timeout: float, excludes: tuple[str, ...] = (),
    progress: Callable[[int, int], None] | None = None,
    notice: Callable[[str], None] | None = None,
    *, include_generated: bool = False,
) -> Snapshot:
    """Read and hash every file in scope. progress, if given, receives the files and bytes read so far.

    A project that changes while it is read is read again from the start, at most CHANGE_RETRIES
    times and only while the time limit allows; notice, if given, is told why.
    """
    excludes = normalize_excludes(excludes)
    deadline = perf_counter() + timeout
    attempt = 1
    while True:
        started = perf_counter()
        try:
            return _collect_once(root, key, deadline, excludes, progress, include_generated)
        except _Changed as error:
            # Every attempt is a complete read of its own, so a retry never mixes two versions.
            spent = perf_counter() - started
            if attempt > CHANGE_RETRIES or perf_counter() + spent + CHANGE_RETRY_PAUSE >= deadline:
                tries = f" LEAS read the project {attempt} times." if attempt > 1 else ""
                raise LeasError(f"{error}{tries}") from None
            attempt += 1
            if notice is not None:
                notice(f"The project changed while it was read ({error.notice}); reading it again, "
                       f"try {attempt} of {CHANGE_RETRIES + 1}.")
            sleep(CHANGE_RETRY_PAUSE)


def _collect_once(
    root: Path, key: bytes, deadline: float, excludes: tuple[str, ...],
    progress: Callable[[int, int], None] | None,
    include_generated: bool,
) -> Snapshot:
    excluded_names = {_fold(item) for item in excludes if "/" not in item}
    excluded_paths = {_fold(item) for item in excludes if "/" in item}
    report_at = perf_counter() + PROGRESS_SECONDS
    sizes: dict[str, int] = {}
    hashes: dict[str, bytes] = {}
    observed: dict[Path, tuple[int, ...]] = {}
    # A folder is compared by its in-scope entries, not its timestamps: a sync client or an
    # excluded build folder can touch those without changing anything that is read.
    folders: dict[Path, tuple[int, int, tuple[str, ...]]] = {}
    pending = [root]
    manifests: dict[str, bytes] = {}
    skipped_files: dict[str, str] = {}
    entries = total_bytes = manifest_bytes = read_bytes = 0
    path = root

    def place() -> str:
        shown = path.relative_to(root).as_posix()
        return "the project folder itself" if shown == "." else f"'{clean_path(shown)}'"

    def refuse(problem: str, advice: str = _LEAVE_OUT, name: str | None = None) -> LeasError:
        """Name the entry that stopped the check: in a large project nobody can find it otherwise."""
        where = place() if name is None else f"'{clean_path(name)}'"
        return LeasError(f"{problem} It is {where}. {advice}")

    def changed(detail: str) -> _Changed:
        message = (
            f"The target changed during collection: {detail}; retry on a stable snapshot. "
            f"It is {place()}. Close programs that write to it, or pause cloud sync."
        )
        return _Changed(message, f"{detail}: {place()}")

    def included(directory: Path, name: str) -> bool:
        # Excluded entries are skipped unopened, whatever their type.
        if (directory == root and name == ".git") or _fold(name) in excluded_names:
            return False
        return not (excluded_paths and _fold((directory / name).relative_to(root).as_posix()) in excluded_paths)

    def tick() -> None:
        nonlocal report_at
        now = perf_counter()
        if now >= deadline:
            raise LeasError("The local snapshot exceeded its timeout.")
        if progress is not None and now >= report_at:
            report_at = now + PROGRESS_SECONDS
            progress(len(sizes), read_bytes)

    def read(info: os.stat_result, keep: bool) -> tuple[bytes, bytes, bool]:
        """Hash the file at path, which must still match info, and keep its bytes if asked."""
        nonlocal read_bytes
        digest = hashlib.sha256()
        content = bytearray()
        decoder = None if include_generated else io.IncrementalNewlineDecoder(
            codecs.getincrementaldecoder("utf-8-sig")(), True,
        )
        chars = breaks = 0
        ends_in_break = False
        with path.open("rb") as handle:
            opened = os.fstat(handle.fileno())
            # Windows can report different ctimes through a directory entry and an open handle.
            if _metadata(opened) != _metadata(info):
                raise changed(_difference(_metadata(info), _metadata(opened)))
            remaining = info.st_size
            while remaining:
                tick()
                chunk = handle.read(min(remaining, 1024**2))
                if not chunk:
                    raise changed("it became shorter while it was read")
                digest.update(chunk)
                read_bytes += len(chunk)
                if decoder is not None:
                    try:
                        text = decoder.decode(chunk, final=len(chunk) == remaining)
                    except UnicodeDecodeError:
                        decoder = None
                    else:
                        if "\0" in text:
                            decoder = None
                        elif text:
                            chars += len(text)
                            breaks += text.count("\n")
                            ends_in_break = text.endswith("\n")
                if keep:
                    content.extend(chunk)
                remaining -= len(chunk)
            after = _identity(os.fstat(handle.fileno()))
            if after != _identity(opened):
                raise changed(_difference(_identity(opened), after))
        long_lines = decoder is not None and chars - breaks > 500 * (breaks + (not ends_in_break))
        return digest.digest(), bytes(content), long_lines

    try:
        while pending:
            tick()
            path = pending.pop()
            info = path.lstat()
            if is_link(info):
                raise refuse("The target contains a link or reparse point.")
            if sys.platform == "win32":
                if path in observed or path in folders:
                    raise refuse("The target contains colliding Windows paths.")
                try:
                    _check_windows_streams(path, directory=stat.S_ISDIR(info.st_mode))
                except LeasError as error:
                    raise refuse(str(error)) from None
            if stat.S_ISDIR(info.st_mode):
                first = len(pending)
                names: list[str] = []
                with os.scandir(path) as children:
                    for child in children:
                        tick()
                        if path == root and child.name == ".git":
                            continue
                        if sys.platform == "win32":
                            try:
                                _check_windows_name(child.name)
                            except LeasError as error:
                                name = Path(path.relative_to(root)).as_posix() + "/" + child.name
                                raise refuse(str(error), "Rename it.", name.removeprefix("./")) from None
                        if not included(path, child.name):
                            continue
                        entries += 1
                        if entries > MAX_ENTRIES:
                            raise LeasError("The target exceeds the local snapshot entry limit.")
                        names.append(child.name)
                        pending.append(Path(child.path))
                folders[path] = (info.st_dev, info.st_ino, tuple(sorted(names)))
                pending[first:] = sorted(pending[first:], key=_visit_order, reverse=True)
                continue
            observed[path] = _identity(info)
            if not stat.S_ISREG(info.st_mode):
                raise refuse("The target contains a non-regular file.")
            if info.st_nlink > 1:
                raise refuse("The target contains a hard-linked file.")
            name = path.relative_to(root).as_posix()
            reason = None if include_generated else _generated_name(name)
            if reason:
                skipped_files[name] = reason
                continue
            total_bytes += info.st_size
            if total_bytes > MAX_BYTES:
                raise LeasError("The target exceeds the local snapshot byte limit.")
            # Dependencies below node_modules are not application workspaces.
            is_manifest = path.name == _MANIFEST_NAME and (
                name == _MANIFEST_NAME or not _in_node_modules(name)
            )
            if is_manifest:
                if info.st_size > MAX_MANIFEST:
                    raise _manifest_failure(name, "exceeds the discovery size limit")
                if len(manifests) >= MAX_MANIFESTS:
                    raise LeasError(
                        f"The target has more than {MAX_MANIFESTS} package.json manifests; "
                        f"the first one beyond the limit is '{clean_path(name)}'. {_ADVICE}"
                    )
                if manifest_bytes + info.st_size > MAX_MANIFEST_TOTAL:
                    raise LeasError(
                        f"The package.json manifests exceed the discovery limit of {MAX_MANIFEST_TOTAL} "
                        f"bytes at '{clean_path(name)}'. {_ADVICE}"
                    )
                manifest_bytes += info.st_size
            digest, content, long_lines = read(info, is_manifest)
            # Long lines in package metadata are ordinary structured data, not a bundle.
            if long_lines and not (is_manifest or path.name in NODE_LOCKFILES):
                skipped_files[name] = "average UTF-8 line length exceeds 500 characters"
                continue
            hashes[name] = digest
            if is_manifest:
                manifests[name] = content
            sizes[name] = info.st_size

        version = hmac.new(key, b"LEAS source snapshot v2\0", hashlib.sha256)
        # Bind the scope so evidence collected under different exclusions becomes stale.
        version.update(json.dumps(excludes).encode() + b"\0")
        if include_generated or skipped_files:
            version.update(json.dumps([include_generated, sorted(skipped_files)]).encode() + b"\0")
        for name in sorted(hashes):
            tick()
            encoded = os.fsencode(name)
            version.update(len(encoded).to_bytes(8, "big") + encoded + hashes[name])
        for path, (device, inode, listed) in folders.items():
            tick()
            info = path.lstat()
            if is_link(info) or not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != (device, inode):
                raise changed("it was replaced")
            with os.scandir(path) as children:
                if tuple(sorted(child.name for child in children if included(path, child.name))) != listed:
                    raise changed("entries were added, removed or renamed in it")
        for path, original in observed.items():
            tick()
            info = path.lstat()
            now = _identity(info)
            if now == original:
                continue
            # A sync client can touch a file without changing it, so a file whose times or
            # read-only setting alone changed is read again: only the same bytes are accepted.
            same = now[:2] == original[:2] and now[3] == original[3] and now[5] == original[5]
            if not same or is_link(info) or not stat.S_ISREG(info.st_mode):
                raise changed(_difference(original, now))
            if read(info, False)[0] != hashes[path.relative_to(root).as_posix()]:
                raise changed("its content changed")
        # Only the bytes hashed above are parsed, in the order the walk met the manifests.
        found: dict[Technology, list[str]] = {}
        for name, content in manifests.items():
            tick()
            try:
                dependencies = _dependency_names(content)
            except (ValueError, RecursionError):
                raise _manifest_failure(name, "is not a supported JSON manifest") from None
            for technology, wanted in _DEPENDENCY_SIGNALS.items():
                if dependencies & wanted:
                    _note(found, technology, name)
        for name in sizes:
            tick()
            by_name = _FILE_SIGNALS.get(name.rpartition("/")[2])
            linux = name in _LINUX_MARKERS or name.endswith(_LINUX_SUFFIXES)
            if (by_name is not None or linux) and not _in_node_modules(name):
                if by_name is not None:
                    _note(found, by_name, name)
                if linux:
                    _note(found, Technology.LINUX, name)
            if is_checked_code(name) and not _in_node_modules(name):
                _note(found, Technology.JAVASCRIPT, name)
        technologies = tuple(technology for technology in Technology if technology in found)
        signals = {technology: tuple(found[technology]) for technology in technologies}
        tick()
        return Snapshot(version.hexdigest(), sizes, technologies, hashes, excludes, signals, skipped_files)
    except FileNotFoundError:
        # Windows also says "not found" for a path that is too long: only an entry that its
        # folder no longer lists has really gone.
        if _listed(path):
            raise refuse("A target entry could not be read; no snapshot was accepted.") from None
        raise changed("it disappeared") from None
    except OSError:
        raise refuse("A target entry could not be read; no snapshot was accepted.") from None
