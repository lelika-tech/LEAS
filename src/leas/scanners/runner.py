"""Shell-free, time-bounded execution of registered external tools."""

from __future__ import annotations

import os
import secrets
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import IO

from .base import AdapterError, Invocation, ProcessOutcome

if sys.platform == "win32":
    import ctypes

    import pywintypes
    import win32api
    import win32job

MAX_STREAM_BYTES = 64 * 1024**2
MAX_RESULT_BYTES = 128 * 1024**2
# How often run() reports that a tool is still running, when asked to.
HEARTBEAT_SECONDS = 30.0
_CHUNK = 64 * 1024
_WINDOWS_PASSTHROUGH = (
    "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PATHEXT", "COMSPEC", "OS",
    "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "NUMBER_OF_PROCESSORS",
    "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "PROGRAMDATA",
    "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432",
)


class ToolTimeout(Exception):
    """The tool exceeded its time budget; its process tree was terminated."""

    def __init__(self, stderr: Path | None = None) -> None:
        super().__init__()
        self.stderr = stderr


class ToolOutputError(AdapterError):
    """Tool output exceeded its limit; stderr contains at most the retained prefix."""

    def __init__(self, stderr: Path) -> None:
        super().__init__("Tool console output exceeded the LEAS size limit.")
        self.stderr = stderr


class ToolLaunchError(Exception):
    """The tool could not be started, for example because the OS blocked it."""

    @classmethod
    def from_os(cls, stage: str, error: BaseException) -> ToolLaunchError:
        # OS messages can contain a path or command arguments. Only expose the numeric code.
        code = getattr(error, "winerror", None) or getattr(error, "errno", None)
        if not isinstance(code, int) and isinstance(error, pywintypes.error if sys.platform == "win32" else OSError):
            code = error.args[0] if error.args else None
        return cls(f"{stage} (OS error {code})" if type(code) is int else stage)


def sanitized_environment(work: Path, executable: Path, extra: Mapping[str, str]) -> dict[str, str]:
    """Build a minimal environment: no proxies, tokens or inherited tool configuration."""
    home = work / "home"
    temp = work / "tmp"
    for path in (home, temp, home / "AppData" / "Roaming", home / "AppData" / "Local"):
        path.mkdir(parents=True, exist_ok=True)
    env: dict[str, str] = {}
    if sys.platform == "win32":
        for name in _WINDOWS_PASSTHROUGH:
            value = os.environ.get(name)
            if value:
                env[name] = value
        system = env.get("SYSTEMROOT", r"C:\Windows")
        env["PATH"] = os.pathsep.join(
            (str(executable.parent), rf"{system}\System32", system, rf"{system}\System32\Wbem")
        )
        env.update({
            "USERPROFILE": str(home),
            "HOME": str(home),
            "APPDATA": str(home / "AppData" / "Roaming"),
            "LOCALAPPDATA": str(home / "AppData" / "Local"),
            "TEMP": str(temp),
            "TMP": str(temp),
        })
    else:
        env["PATH"] = os.pathsep.join((str(executable.parent), "/usr/local/bin", "/usr/bin", "/bin"))
        env.update({
            "HOME": str(home),
            "TMPDIR": str(temp),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        })
    for name, value in extra.items():
        if not isinstance(name, str) or not isinstance(value, str) or "\0" in name + value:
            raise AdapterError("An adapter produced an invalid environment entry.")
        env[name] = value
    return env


def read_bounded(path: Path, limit: int = MAX_RESULT_BYTES) -> bytes:
    """Read a result file written by a tool without trusting its size."""
    try:
        with path.open("rb") as handle:
            data = handle.read(limit + 1)
    except OSError:
        raise AdapterError("An expected tool result file could not be read.") from None
    if len(data) > limit:
        raise AdapterError("A tool result file exceeded the LEAS size limit.")
    return data


def _drain(stream: IO[bytes], sink: Path, exceeded: list[bool]) -> None:
    written = 0
    with sink.open("xb") as out:
        while chunk := stream.read(_CHUNK):
            if written + len(chunk) > MAX_STREAM_BYTES:
                exceeded.append(True)
                continue
            out.write(chunk)
            written += len(chunk)


class _Tree:
    """Owns every process the tool starts so a timeout cannot leave descendants running."""

    def __init__(self) -> None:
        self.job = None
        if sys.platform == "win32":
            self.job = win32job.CreateJobObject(None, "")
            info = win32job.QueryInformationJobObject(
                self.job, win32job.JobObjectExtendedLimitInformation
            )
            info["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            win32job.SetInformationJobObject(
                self.job, win32job.JobObjectExtendedLimitInformation, info
            )

    def start(self, invocation: Invocation, env: dict[str, str]) -> subprocess.Popen[bytes]:
        common = {
            "cwd": invocation.cwd,
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "close_fds": True,
            "shell": False,
        }
        try:
            if sys.platform != "win32":
                return subprocess.Popen(list(invocation.argv), start_new_session=True, **common)
            # Start suspended so no child can be created before the job owns the process.
            flags = 0x00000004 | subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
            process = subprocess.Popen(list(invocation.argv), creationflags=flags, **common)
        except (OSError, ValueError) as error:
            raise ToolLaunchError.from_os("process creation failed", error) from None
        stage = "Windows job assignment failed"
        try:
            handle = int(process._handle)  # type: ignore[attr-defined]
            win32job.AssignProcessToJobObject(self.job, handle)
            stage = "Windows process resume failed"
            status = ctypes.WinDLL("ntdll").NtResumeProcess(ctypes.c_void_p(handle))
            if status != 0:
                raise OSError(status, stage)
        except (OSError, pywintypes.error) as error:
            process.kill()
            process.wait()
            raise ToolLaunchError.from_os(stage, error) from None
        return process

    def kill(self, process: subprocess.Popen[bytes]) -> None:
        if sys.platform == "win32":
            try:
                win32job.TerminateJobObject(self.job, 1)
            except pywintypes.error:
                process.kill()
        else:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass

    def close(self) -> None:
        if self.job is not None:
            win32api.CloseHandle(self.job)
            self.job = None


def run(
    invocation: Invocation, *, timeout: float, work: Path, executable: Path,
    heartbeat: Callable[[float], None] | None = None,
) -> ProcessOutcome:
    """Run one tool invocation; heartbeat, if given, receives the seconds elapsed every HEARTBEAT_SECONDS."""
    if not invocation.argv or invocation.argv[0] != str(executable):
        raise AdapterError("An adapter attempted to run an unregistered program.")
    env = sanitized_environment(work, executable, invocation.env)
    token = secrets.token_hex(8)
    stdout = work / f"stdout-{token}.bin"
    stderr = work / f"stderr-{token}.bin"
    try:
        tree = _Tree()
    except (OSError, pywintypes.error if sys.platform == "win32" else OSError) as error:
        raise ToolLaunchError.from_os("process containment setup failed", error) from None
    try:
        started = time.monotonic()
        process = tree.start(invocation, env)
        exceeded: list[bool] = []
        readers = [
            threading.Thread(target=_drain, args=(process.stdout, stdout, exceeded), daemon=True),
            threading.Thread(target=_drain, args=(process.stderr, stderr, exceeded), daemon=True),
        ]
        for reader in readers:
            reader.start()
        timed_out = False
        end = started + timeout
        while True:
            left = end - time.monotonic()
            try:
                code = process.wait(max(0.0, left if heartbeat is None else min(left, HEARTBEAT_SECONDS)))
                break
            except subprocess.TimeoutExpired:
                if time.monotonic() >= end:
                    timed_out = True
                    break
            if heartbeat is not None:
                # A progress message must never stop the tool or leave it running.
                try:
                    heartbeat(time.monotonic() - started)
                except Exception:
                    heartbeat = None
        # Descendants must not outlive the tool, whether it finished or not.
        tree.kill(process)
        code = process.wait()
        for reader in readers:
            reader.join(30)
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()
        duration = int((time.monotonic() - started) * 1000)
    finally:
        tree.close()
    if timed_out:
        raise ToolTimeout(stderr)
    if exceeded or any(reader.is_alive() for reader in readers):
        raise ToolOutputError(stderr)
    return ProcessOutcome(code, duration, stdout, stderr)
