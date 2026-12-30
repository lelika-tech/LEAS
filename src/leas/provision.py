"""Install the scanner programs LEAS drives, from their official releases, after a person agrees.

Every program and library is checked against a SHA-256 built into LEAS before it is unpacked. The one
exception is the public vulnerability list, which changes every day: it is data, not a program, and
is fetched over HTTPS from the OSV project. Installing a program does not trust it: 'leas scan'
still asks a person once per project, and pins the exact files.
"""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from urllib.parse import urlsplit

from . import quickstart
from .models import LeasError, ToolId

Log = Callable[[str], None]
MAX_DOWNLOAD = 1024 * 1024 * 1024
MAX_MEMBER = 512 * 1024 * 1024
MAX_UNPACKED = 512 * 1024 * 1024
MAX_FILES = 20_000
DATABASE_URL = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"
DATABASE_MINIMUM = 1_000
DATABASE_MAX_AGE_DAYS = 7
SEMGREP_LOCK = "requirements-win-x64.txt"
# STATUS_SYSTEM_INTEGRITY_POLICY_VIOLATION: Smart App Control or a company policy refused a file.
BLOCKED_BY_WINDOWS = 0xC0E90002

_GITLEAKS = "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_"
_SYFT = "https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_"
_TRIVY = "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_"
_OSV = "https://github.com/google/osv-scanner/releases/download/v2.3.8/osv-scanner_"


@dataclass(frozen=True)
class Download:
    url: str
    sha256: str
    # The one file to take out of the archive; None when the download is the program itself.
    member: str | None = None


PYTHON = Download(
    "https://www.nuget.org/api/v2/package/python/3.12.10",
    "0eb85c2dfccccf1b17352de4c397f69194035b7d37149eacc16f1147d93de3b8",
)
# Checksums as published by each project for exactly these releases.
PROGRAMS: dict[tuple[str, str], dict[ToolId, Download]] = {
    ("win32", "x64"): {
        ToolId.GITLEAKS: Download(
            _GITLEAKS + "windows_x64.zip",
            "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e", "gitleaks.exe"),
        ToolId.SYFT: Download(
            _SYFT + "windows_amd64.zip",
            "ded1dc54ffa38b527ec49d075ae3725ed1b772582c0388a848cfdaebbae73d5f", "syft.exe"),
        ToolId.TRIVY: Download(
            _TRIVY + "windows-64bit.zip",
            "a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb", "trivy.exe"),
        ToolId.OSV_SCANNER: Download(
            _OSV + "windows_amd64.exe",
            "cb04e79dd9698a7bc821bbfdddec916a416d1409fda79c927c509d37d00c9716"),
    },
    ("linux", "x64"): {
        ToolId.GITLEAKS: Download(
            _GITLEAKS + "linux_x64.tar.gz",
            "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb", "gitleaks"),
        ToolId.SYFT: Download(
            _SYFT + "linux_amd64.tar.gz",
            "8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8", "syft"),
        ToolId.TRIVY: Download(
            _TRIVY + "Linux-64bit.tar.gz",
            "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6", "trivy"),
        ToolId.OSV_SCANNER: Download(
            _OSV + "linux_amd64", "bc98e15319ed0d515e3f9235287ba53cdc5535d576d24fd573978ecfe9ab92dc"),
    },
    ("linux", "arm64"): {
        ToolId.GITLEAKS: Download(
            _GITLEAKS + "linux_arm64.tar.gz",
            "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080", "gitleaks"),
        ToolId.SYFT: Download(
            _SYFT + "linux_arm64.tar.gz",
            "3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2", "syft"),
        ToolId.TRIVY: Download(
            _TRIVY + "Linux-ARM64.tar.gz",
            "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595", "trivy"),
        ToolId.OSV_SCANNER: Download(
            _OSV + "linux_arm64", "8158b18edd2d03b1a30d905ca91b032bc62262167be8f206c27114f08823e27c"),
    },
    ("darwin", "x64"): {
        ToolId.GITLEAKS: Download(
            _GITLEAKS + "darwin_x64.tar.gz",
            "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709", "gitleaks"),
        ToolId.SYFT: Download(
            _SYFT + "darwin_amd64.tar.gz",
            "2c9a9b71cc4437e3cf32a4f1ff05867cb4afc8a8f7fa93ee1dc4dcd6de632cc4", "syft"),
        ToolId.TRIVY: Download(
            _TRIVY + "macOS-64bit.tar.gz",
            "80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7", "trivy"),
        ToolId.OSV_SCANNER: Download(
            _OSV + "darwin_amd64", "b8a80a9f14ca4c0cd0fc2d351b28f740da9e6a5b18385ac9f9d083360b5b504e"),
    },
    ("darwin", "arm64"): {
        ToolId.GITLEAKS: Download(
            _GITLEAKS + "darwin_arm64.tar.gz",
            "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5", "gitleaks"),
        ToolId.SYFT: Download(
            _SYFT + "darwin_arm64.tar.gz",
            "24818be31c9473ad791e80802412e0942da8a2747facb53432b0c3053a699053", "syft"),
        ToolId.TRIVY: Download(
            _TRIVY + "macOS-ARM64.tar.gz",
            "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5", "trivy"),
        ToolId.OSV_SCANNER: Download(
            _OSV + "darwin_arm64", "a8cd6507b06239f463a7642430cfd2d154882f150f6e30cdc0653e28dfc34216"),
    },
}


def current_platform() -> tuple[str, str]:
    machine = platform.machine().lower()
    arch = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(machine, machine)
    return sys.platform, arch


def installable() -> tuple[ToolId, ...]:
    """The tools LEAS can install on this computer."""
    key = current_platform()
    tools = tuple(PROGRAMS.get(key, {}))
    # Pinning Semgrep pins its Python too. Only the Windows package gives a self-contained, link-free one.
    return (*tools, ToolId.SEMGREP) if key == ("win32", "x64") else tools


def database_path() -> Path:
    return quickstart.home().joinpath("tools", "osv-db", *quickstart.OSV_DATABASE)


def database_age_days(data_dir: Path | None) -> float | None:
    if data_dir is None:
        return None
    try:
        written = data_dir.joinpath(*quickstart.OSV_DATABASE).stat().st_mtime
    except OSError:
        return None
    return max(0.0, (datetime.now(UTC).timestamp() - written) / 86_400)


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        if urlsplit(newurl).scheme != "https":
            raise LeasError("A download was redirected to an insecure address; nothing was installed.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, target: Path, sha256: str | None, *, limit: int = MAX_DOWNLOAD) -> None:
    """Download to a new file; a program whose checksum differs is deleted and never unpacked."""
    if urlsplit(url).scheme != "https":
        raise LeasError("Only HTTPS downloads are allowed.")
    digest = hashlib.sha256()
    size = 0
    request = urllib.request.Request(url, headers={"User-Agent": "LEAS-setup"})
    try:
        with urllib.request.build_opener(_HttpsOnly).open(request, timeout=60) as response:
            expected = response.headers.get("Content-Length")
            with target.open("xb") as handle:
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > limit:
                        raise LeasError("A download was larger than expected; nothing was installed.")
                    digest.update(chunk)
                    handle.write(chunk)
        if expected is not None and expected.isdecimal() and int(expected) != size:
            raise LeasError("A download was cut off. Check your internet connection and try again.")
        if sha256 is not None and digest.hexdigest() != sha256:
            raise LeasError("A download did not match its published checksum; it was deleted and not used.")
    except LeasError:
        target.unlink(missing_ok=True)
        raise
    except (urllib.error.URLError, OSError, ValueError):
        target.unlink(missing_ok=True)
        raise LeasError(
            f"Could not download from {urlsplit(url).hostname}. Check your internet connection or proxy."
        ) from None


def take_member(archive: Path, name: str, target: Path) -> None:
    """Copy one top-level file out of a zip or tar archive; no other path is ever written."""
    try:
        if zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as bundle:
                info = bundle.getinfo(name)
                if info.file_size > MAX_MEMBER:
                    raise LeasError("A downloaded program is larger than expected.")
                with bundle.open(info) as source, target.open("xb") as handle:
                    shutil.copyfileobj(source, handle)
        else:
            with tarfile.open(archive, "r:gz") as bundle:
                member = bundle.getmember(name)
                source_file = bundle.extractfile(member) if member.isreg() else None
                if source_file is None or member.size > MAX_MEMBER:
                    raise LeasError("A downloaded archive does not contain the expected program.")
                with source_file, target.open("xb") as handle:
                    shutil.copyfileobj(source_file, handle)
    except (KeyError, OSError, EOFError, tarfile.TarError, zipfile.BadZipFile):
        raise LeasError("A downloaded archive could not be unpacked.") from None


def _install_program(tool: ToolId, download: Download, work: Path) -> None:
    suffix = ".exe" if sys.platform == "win32" else ""
    archive = work / f"{tool.value}.download"
    fetch(download.url, archive, download.sha256)
    program = archive
    if download.member is not None:
        program = work / f"{tool.value}.program"
        take_member(archive, download.member, program)
    program.chmod(0o755)
    os.replace(program, quickstart.home() / "tools" / (tool.value + suffix))


def install_database(work: Path) -> None:
    archive = work / "vulnerabilities.zip"
    fetch(DATABASE_URL, archive, None)
    try:
        with zipfile.ZipFile(archive) as bundle:
            count = len(bundle.namelist())
    except (OSError, zipfile.BadZipFile):
        raise LeasError("The vulnerability list could not be read; the old one was kept.") from None
    if count < DATABASE_MINIMUM:
        raise LeasError("The vulnerability list is incomplete; the old one was kept.")
    destination = database_path()
    destination.parent.mkdir(parents=True, exist_ok=True)
    os.replace(archive, destination)


def _run(command: list[str], what: str) -> None:
    environment = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "PIP_"))}
    try:
        result = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=environment, timeout=1800, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise LeasError(f"{what} could not be completed; Windows or antivirus policy may block it.") from None
    if result.returncode != 0:
        raise LeasError(f"{what} failed. Check your internet connection and try again.")


def unpack_python(package: Path, target: Path) -> None:
    """Unpack the 'tools' folder of the official Python package for Windows."""
    total = 0
    try:
        with zipfile.ZipFile(package) as bundle:
            members = [i for i in bundle.infolist() if i.filename.startswith("tools/") and not i.is_dir()]
            if not members or len(members) > MAX_FILES:
                raise LeasError("The Python package has unexpected contents.")
            for info in members:
                parts = info.filename.split("/")[1:]
                total += info.file_size
                if total > MAX_UNPACKED or any(p in ("", ".", "..") or ":" in p or "\\" in p for p in parts):
                    raise LeasError("The Python package has unexpected contents.")
                destination = target.joinpath(*parts)
                destination.parent.mkdir(parents=True, exist_ok=True)
                with bundle.open(info) as source, destination.open("xb") as handle:
                    shutil.copyfileobj(source, handle)
    except (OSError, zipfile.BadZipFile):
        raise LeasError("The Python package could not be unpacked.") from None


def private_python(work: Path) -> Path:
    """A Python only LEAS uses. Semgrep's approval covers these files, so nothing else may change them."""
    folder = quickstart.home() / "python"
    interpreter = folder / "python.exe"
    if not interpreter.is_file():
        package = work / "python.download"
        fetch(PYTHON.url, package, PYTHON.sha256)
        unpacked = work / "python"
        unpack_python(package, unpacked)
        os.replace(unpacked, folder)
    # Compile once now, so that later use never adds cache files to the approved folder.
    _run([str(interpreter), "-I", "-m", "compileall", "-q", str(folder / "Lib")], "Preparing Python")
    return interpreter


def _install_semgrep(work: Path) -> None:
    interpreter = private_python(work)
    folder = quickstart.home() / "tools" / "semgrep"
    # Kept until the new copy works; a failed download must not take away a working scanner.
    previous = work / "semgrep-previous"
    if folder.exists():
        folder.rename(previous)
    lock = work / SEMGREP_LOCK
    lock.write_bytes(files("leas.scanners").joinpath("assets", "semgrep", SEMGREP_LOCK).read_bytes())
    try:
        _run([str(interpreter), "-I", "-B", "-m", "venv", str(folder)], "Preparing Semgrep")
        _run([
            str(folder / "Scripts" / "python.exe"), "-I", "-m", "pip", "--disable-pip-version-check",
            "install", "--no-input", "--no-deps", "--only-binary", ":all:", "--require-hashes",
            "--index-url", "https://pypi.org/simple", "-r", str(lock),
        ], "Installing Semgrep")
        _check_semgrep(folder)
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        if previous.exists():
            previous.rename(folder)
        raise


def _check_semgrep(folder: Path) -> None:
    """Start Semgrep's engine once: Windows can refuse it even though the installation succeeded."""
    note = quickstart.semgrep_blocked_note()
    note.unlink(missing_ok=True)
    engine = folder / "Lib" / "site-packages" / "semgrep" / "bin" / "semgrep-core.exe"
    try:
        code = subprocess.run(
            [str(engine), "-version"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=120, check=False,
        ).returncode
    except subprocess.TimeoutExpired:
        raise LeasError("Semgrep was installed but does not start.") from None
    except OSError as error:
        # 4551: an application control policy blocked the file.
        code = BLOCKED_BY_WINDOWS if getattr(error, "winerror", None) == 4551 else 1
    if code & 0xFFFFFFFF == BLOCKED_BY_WINDOWS:
        note.write_text(quickstart.SEMGREP_BLOCKED, encoding="utf-8")
        raise LeasError(quickstart.SEMGREP_BLOCKED)
    if code != 0:
        raise LeasError("Semgrep was installed but does not start.")


def install(tools: tuple[ToolId, ...], *, database: bool, log: Log) -> list[str]:
    """Install each tool on its own; one failure is reported and does not stop the others."""
    quickstart.ensure_home()
    root = quickstart.home() / "tools"
    root.mkdir(mode=0o700, exist_ok=True)
    programs = PROGRAMS.get(current_platform(), {})
    problems = []
    steps: list[tuple[str, Callable[[Path], None]]] = []
    for tool in tools:
        label = quickstart.TOOL_LABELS[tool]
        if tool == ToolId.SEMGREP:
            steps.append((f"{label} (the largest one, a few minutes)", _install_semgrep))
        else:
            steps.append((label, lambda work, t=tool: _install_program(t, programs[t], work)))
    if database:
        steps.append(("the list of known vulnerabilities (about 230 MB)", install_database))
    for label, step in steps:
        log(f"  getting {label} ...")
        # Same folder as the target, so the finished file can be moved into place in one step.
        with tempfile.TemporaryDirectory(dir=quickstart.home(), prefix="setup-", ignore_cleanup_errors=True) as work:
            try:
                step(Path(work))
            except LeasError as error:
                problems.append(f"{label}: {error}")
                log(f"    PROBLEM: {error}")
            except OSError:
                problems.append(f"{label}: the files could not be written.")
                log("    PROBLEM: the files could not be written. Is a scan still running?")
    return problems
