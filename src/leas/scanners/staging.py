"""Verified private copies of a snapshot for external tools.

Scanners never read the live target. Each run gets a copy whose bytes are checked
against the snapshot digests, so evidence binds to exactly the version it names.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import shutil
import stat
import sys
import time
from contextlib import suppress
from pathlib import Path
from typing import BinaryIO, Callable

from ..discovery import Snapshot, is_link
from ..models import LeasError

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

_CHUNK = 1024**2
_RUN_NAME = re.compile(r"[0-9a-f]{32}")
# How often stage() reports how many files it has copied, when asked to.
PROGRESS_SECONDS = 30.0


def stage(
    root: Path, snapshot: Snapshot, destination: Path, timeout: float,
    progress: Callable[[int, int], None] | None = None,
) -> None:
    """Copy the snapshot's files and check each copy; progress receives files copied and the total."""
    deadline = time.monotonic() + timeout
    report_at = time.monotonic() + PROGRESS_SECONDS
    changed = "The target changed after its snapshot; retry on a stable snapshot."
    try:
        destination.mkdir()
        names = sorted(snapshot.digests)
        for number, name in enumerate(names):
            if progress is not None and time.monotonic() >= report_at:
                report_at = time.monotonic() + PROGRESS_SECONDS
                progress(number, len(names))
            parts = name.split("/")
            if any(part in ("", ".", "..") for part in parts):
                raise LeasError("A snapshot path is not a safe relative path.")
            source = root.joinpath(*parts)
            target = destination.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            info = source.lstat()
            if is_link(info) or not stat.S_ISREG(info.st_mode):
                raise LeasError(changed)
            expected = snapshot.sizes[name]
            digest = hashlib.sha256()
            copied = 0
            with source.open("rb") as reader, target.open("xb") as writer:
                while chunk := reader.read(min(_CHUNK, expected + 1 - copied)):
                    if time.monotonic() >= deadline:
                        raise LeasError("Staging the snapshot for a tool exceeded its timeout.")
                    copied += len(chunk)
                    if copied > expected:
                        raise LeasError(changed)
                    digest.update(chunk)
                    writer.write(chunk)
            if copied != expected or digest.digest() != snapshot.digests[name]:
                raise LeasError(changed)
    except OSError:
        raise LeasError("The snapshot could not be copied to private tool storage.") from None


def _try_lock(path: Path) -> BinaryIO | None:
    """Lock a file for as long as it stays open. The system frees the lock when the process dies."""
    handle = path.open("ab")
    try:
        if sys.platform == "win32":
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return None
    return handle


class RunDirectory:
    """A private folder for one tool run, locked while in use so that an abandoned one can be told apart."""

    def __init__(self, runs: Path) -> None:
        self.path = runs / secrets.token_hex(16)
        self._lock_path = runs / f"{self.path.name}.lock"
        self._lock: BinaryIO | None = None

    def create(self) -> None:
        self.path.parent.mkdir(exist_ok=True)
        remove_abandoned(self.path.parent)
        # Locked before the folder exists, so another process never sees the folder without its lock.
        self._lock = _try_lock(self._lock_path)
        if self._lock is None:
            raise OSError("The run directory could not be locked.")
        self.path.mkdir()

    def remove(self) -> None:
        try:
            remove_tree(self.path)
        finally:
            if self._lock is not None:
                self._lock.close()
                with suppress(OSError):
                    self._lock_path.unlink()


def remove_abandoned(runs: Path) -> int:
    """Delete the project copies of runs that were killed and return how many were removed.

    A run that is still going keeps its lock.
    """
    try:
        entries = [entry for entry in runs.iterdir() if _RUN_NAME.fullmatch(entry.name)]
    except OSError:
        return 0
    removed = 0
    for entry in entries:
        # One that cannot be removed now is tried again at the next run.
        with suppress(OSError, LeasError):
            info = entry.lstat()
            if is_link(info) or not stat.S_ISDIR(info.st_mode):
                continue
            lock_path = runs / f"{entry.name}.lock"
            lock = _try_lock(lock_path)
            if lock is None:
                continue
            try:
                remove_tree(entry)
                removed += 1
            finally:
                lock.close()
                with suppress(OSError):
                    lock_path.unlink()
    return removed


def _extended_path(path: Path) -> str:
    """Windows extended-length form, so scanner trees deeper than MAX_PATH can be removed."""
    text = os.path.abspath(path)
    if os.name != "nt" or text.startswith("\\\\?\\"):
        return text
    if text.startswith("\\\\"):
        return "\\\\?\\UNC\\" + text[2:]
    return "\\\\?\\" + text


def remove_tree(path: Path) -> None:
    """Remove a run directory; Windows may hold handles briefly after a process tree ends."""

    def writable(function, target, _info) -> None:  # type: ignore[no-untyped-def]
        os.chmod(target, stat.S_IWRITE)
        function(target)

    target = _extended_path(path)
    for attempt in range(10):
        if not os.path.lexists(target):
            return
        try:
            # Python 3.12+ removes links and junctions without following them.
            shutil.rmtree(target, onexc=writable)
            return
        except OSError:
            time.sleep(0.2 * (attempt + 1))
    raise LeasError("A private tool run directory could not be removed; remove it manually.")
