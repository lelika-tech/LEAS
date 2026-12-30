"""Which files Git tracks, read from <root>/.git/index without running Git.

The answer is advice for the report only ("this file is not in Git"); it is never evidence and
never decides a result. Anything LEAS cannot read with certainty is "unknown", with a reason that
LEAS wrote itself: nothing from the index file is ever repeated in it.
"""

from __future__ import annotations

import hashlib
import os
import stat
import struct
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .discovery import is_link

_MAX_CONFIG = 1024**2
_SIGNATURE = b"DIRC"
_HEADER = struct.Struct(">4sII")
_EXTENSION = struct.Struct(">4sI")
_U16 = struct.Struct(">H")
_U32 = struct.Struct(">I")
# ctime, mtime, dev, ino, mode, uid, gid and size: ten 32-bit fields before the object ID.
_STAT_SIZE = 40
_MODE_OFFSET = 24
# Object type bits of an entry mode; sparse-directory entries have the directory type.
_TYPE_MASK = 0o170000
_DIRECTORY = 0o040000
_EXTENDED = 0x4000
_STAGE = 0x3000
_NAME_MASK = 0xFFF
# Skip-worktree and intent-to-add; Git refuses an entry with any other extended bit.
_KNOWN_EXTENDED = 0x6000
_HASHES = {20: hashlib.sha1, 32: hashlib.sha256}
_OBJECT_FORMATS = {"sha1": 20, "sha256": 32}
# Format 4 builds each name from the one before, so a small index can describe huge names.
_MAX_NAMES = 64 * 1024 * 1024

_DAMAGED = "The Git index is damaged or in a format LEAS cannot read."
_UNREADABLE = "The Git index could not be read."
_TOO_LARGE = "The Git index is larger than LEAS reads."
_NOT_FILE = "The Git index is not a regular file."
_FORMAT = "The object format of this Git repository could not be confirmed."
_LINKED = "The .git folder is a link; LEAS does not follow links."
_WORKTREE = "This is a Git worktree or submodule; LEAS cannot read its index."
_NOT_FOLDER = "The .git entry is not a folder."
_SPLIT = "This Git repository uses a split index, which LEAS cannot read."
_SPARSE = "This Git repository uses a sparse index, which LEAS cannot read."


@dataclass(frozen=True)
class GitIndex:
    """What the Git index says is tracked; advice for the report only."""

    state: str  # "read" | "absent" | "unknown"
    # Tracked paths, '/'-separated, relative to root; empty unless state == "read".
    paths: frozenset[str]
    # A short LEAS-authored reason when state == "unknown".
    reason: str | None = None


class _Malformed(Exception):
    pass


class _TooLarge(Exception):
    pass


def _unknown(reason: str) -> GitIndex:
    return GitIndex("unknown", frozenset(), reason)


def not_tracked(index: GitIndex, paths: Iterable[str]) -> frozenset[str]:
    """The given root-relative paths that Git does not track; empty unless the index was read.

    A path below a tracked entry, such as a submodule, is left out, because that folder's own
    repository decides. Names compare without case on Windows and macOS, where Git ignores case
    by default.
    """
    if index.state != "read":
        return frozenset()
    fold = sys.platform in ("win32", "darwin")

    def key(path: str) -> str:
        path = path.replace("\\", "/")
        return path.casefold() if fold else path

    tracked = {key(path) for path in index.paths}
    outside = set()
    for path in paths:
        parts = key(path).split("/")
        if not any("/".join(parts[:end]) in tracked for end in range(1, len(parts) + 1)):
            outside.add(path)
    return frozenset(outside)


def read_index(
    root: Path, *, max_bytes: int = 64 * 1024 * 1024, max_names: int = _MAX_NAMES,
) -> GitIndex:
    """Read the stage-0 paths of root/.git/index; never raises and never follows a link.

    max_bytes limits the index file and max_names the total length of the names in it.
    """
    git_dir = root / ".git"
    try:
        info = git_dir.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return GitIndex("absent", frozenset())
    except (OSError, ValueError):
        return _unknown(_UNREADABLE)
    if is_link(info):
        return _unknown(_LINKED)
    if stat.S_ISREG(info.st_mode):
        return _unknown(_WORKTREE)
    if not stat.S_ISDIR(info.st_mode):
        return _unknown(_NOT_FOLDER)
    index = git_dir / "index"
    try:
        info = index.lstat()
    except FileNotFoundError:
        # A repository where nothing was ever added has no index: Git tracks no file yet.
        return GitIndex("read", frozenset())
    except (OSError, ValueError):
        return _unknown(_UNREADABLE)
    if is_link(info) or not stat.S_ISREG(info.st_mode):
        return _unknown(_NOT_FILE)
    limit = max(max_bytes, 0)
    if info.st_size > limit:
        return _unknown(_TOO_LARGE)
    hash_size = _hash_size(git_dir)
    if hash_size is None:
        return _unknown(_FORMAT)
    try:
        with index.open("rb") as handle:
            opened = os.fstat(handle.fileno())
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                return _unknown(_NOT_FILE)
            data = handle.read(limit + 1)
    except (OSError, ValueError):
        return _unknown(_UNREADABLE)
    if len(data) > limit:
        return _unknown(_TOO_LARGE)
    return _parse(data, hash_size, max(max_names, 0))


def _hash_size(git_dir: Path) -> int | None:
    """Object ID length from extensions.objectformat in .git/config: 20 for SHA-1, 32 for SHA-256."""
    path = git_dir / "config"
    try:
        info = path.lstat()
        if is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_CONFIG:
            return None
        with path.open("rb") as handle:
            raw = handle.read(_MAX_CONFIG + 1)
    except FileNotFoundError:
        return 20
    except (OSError, ValueError):
        return None
    if len(raw) > _MAX_CONFIG:
        return None
    section = ""
    value = "sha1"
    for line in raw.decode("utf-8-sig", "replace").split("\n"):
        line = line.strip()
        if line.startswith("["):
            end = line.find("]")
            if end < 0:
                continue
            section = line[1:end].strip().lower()
            line = line[end + 1 :].strip()
        if section != "extensions":
            continue
        key, _, rest = line.partition("=")
        if key.strip().lower() == "objectformat":
            value = _config_value(rest)
    # A misread here cannot give a wrong answer: the index checksum, or without one the entry
    # layout, would not match.
    return _OBJECT_FORMATS.get(value)


def _config_value(text: str) -> str:
    kept: list[str] = []
    quoted = False
    for char in text:
        if char == '"':
            quoted = not quoted
        elif not quoted and char in "#;":
            break
        else:
            kept.append(char)
    return "".join(kept).strip().lower()


def _parse(data: bytes, hash_size: int, max_names: int = _MAX_NAMES) -> GitIndex:
    try:
        return _decode(data, hash_size, max_names)
    except _TooLarge:
        return _unknown(_TOO_LARGE)
    except (_Malformed, struct.error, IndexError, ValueError):
        return _unknown(_DAMAGED)


def _decode(data: bytes, hash_size: int, max_names: int) -> GitIndex:
    end = len(data) - hash_size
    if end < _HEADER.size:
        raise _Malformed
    trailer = data[end:]
    # With index.skipHash (implied by feature.manyFiles) Git writes zeros and skips the check too.
    if any(trailer) and _HASHES[hash_size](memoryview(data)[:end], usedforsecurity=False).digest() != trailer:
        raise _Malformed
    signature, version, count = _HEADER.unpack_from(data)
    if signature != _SIGNATURE or version not in (2, 3, 4):
        raise _Malformed
    fixed = _STAT_SIZE + hash_size + _U16.size
    if count > (end - _HEADER.size) // (fixed + 1):
        raise _Malformed
    offset = _HEADER.size
    previous = b""
    names = 0
    paths: set[str] = set()
    for _ in range(count):
        if offset + fixed > end:
            raise _Malformed
        (mode,) = _U32.unpack_from(data, offset + _MODE_OFFSET)
        (flags,) = _U16.unpack_from(data, offset + fixed - _U16.size)
        start = offset + fixed
        if flags & _EXTENDED:
            if version < 3 or start + _U16.size > end:
                raise _Malformed
            (extended,) = _U16.unpack_from(data, start)
            if extended & ~_KNOWN_EXTENDED:
                raise _Malformed
            start += _U16.size
        length = flags & _NAME_MASK
        if version == 4:
            # Prefix compression: drop `strip` bytes from the previous name, then add the suffix.
            strip, start = _varint(data, start, end)
            if strip > len(previous):
                raise _Malformed
            stop = data.find(b"\0", start, end)
            if stop < 0:
                raise _Malformed
            kept = len(previous) - strip
            # Counted before the name is built, so a crafted index never gets to build it.
            names += kept + stop - start
            if names > max_names:
                raise _TooLarge
            name = previous[:kept] + data[start:stop]
            following = stop + 1
        else:
            if length < _NAME_MASK:
                stop = start + length
                if stop >= end or data[stop] != 0:
                    raise _Malformed
            else:
                stop = data.find(b"\0", start, end)
                if stop < 0:
                    raise _Malformed
            name = data[start:stop]
            names += len(name)
            if names > max_names:
                raise _TooLarge
            # One to eight NULs pad the entry to a multiple of eight bytes.
            following = offset + ((stop - offset + 8) & ~7)
            if following > end:
                raise _Malformed
        if len(name) < length or (length < _NAME_MASK and len(name) != length):
            raise _Malformed
        if mode & _TYPE_MASK == _DIRECTORY or name.endswith(b"/"):
            return _unknown(_SPARSE)
        if not flags & _STAGE:
            path = _clean(name)
            if path is not None:
                paths.add(path)
        previous = name
        offset = following
    while offset < end:
        if end - offset < _EXTENSION.size:
            raise _Malformed
        signature, size = _EXTENSION.unpack_from(data, offset)
        offset += _EXTENSION.size
        if size > end - offset:
            raise _Malformed
        if signature == b"link":
            return _unknown(_SPLIT)
        if signature == b"sdir":
            return _unknown(_SPARSE)
        # An extension whose name does not start with A-Z must be understood to read the index.
        if not 0x41 <= signature[0] <= 0x5A:
            raise _Malformed
        offset += size
    return GitIndex("read", frozenset(paths))


def _varint(data: bytes, offset: int, end: int) -> tuple[int, int]:
    """Git's offset varint: big-endian groups of seven bits, each continuation adding one."""
    if offset >= end:
        raise _Malformed
    byte = data[offset]
    offset += 1
    value = byte & 0x7F
    while byte & 0x80:
        if offset >= end or value > end:
            raise _Malformed
        byte = data[offset]
        offset += 1
        value = ((value + 1) << 7) | (byte & 0x7F)
    return value, offset


def _clean(name: bytes) -> str | None:
    try:
        text = name.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if "\\" in text or "\0" in text or any(part in ("", ".", "..") for part in text.split("/")):
        return None
    return text
