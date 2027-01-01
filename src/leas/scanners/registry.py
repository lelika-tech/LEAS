"""Adapter lookup and hash-pinned tool registration."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import stat
import sys
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from ..discovery import is_link
from ..models import Authorization, Method, ToolComponent, ToolId, ToolRegistration
from . import runner
from .base import Adapter, AdapterError, RegistrationError, RegistrationRequest

_ADAPTERS = {
    ToolId.SEMGREP: "leas.scanners.semgrep:SemgrepAdapter",
    ToolId.GITLEAKS: "leas.scanners.gitleaks:GitleaksAdapter",
    ToolId.OSV_SCANNER: "leas.scanners.osv:OsvScannerAdapter",
    ToolId.TRIVY: "leas.scanners.trivy:TrivyAdapter",
    ToolId.SYFT: "leas.scanners.syft:SyftAdapter",
    ToolId.ZAP: "leas.scanners.zap:ZapAdapter",
    ToolId.K6: "leas.scanners.k6:K6Adapter",
    ToolId.PLAYWRIGHT: "leas.scanners.playwright:PlaywrightAdapter",
}
METHOD_TOOLS = {
    Method.SEMGREP: ToolId.SEMGREP,
    Method.GITLEAKS: ToolId.GITLEAKS,
    Method.OSV_SCANNER: ToolId.OSV_SCANNER,
    Method.TRIVY_CONFIG: ToolId.TRIVY,
    Method.SYFT: ToolId.SYFT,
    Method.ZAP_BASELINE: ToolId.ZAP,
    Method.ZAP_ACTIVE: ToolId.ZAP,
    Method.K6: ToolId.K6,
    Method.PLAYWRIGHT: ToolId.PLAYWRIGHT,
    Method.AXE_CORE: ToolId.PLAYWRIGHT,
}
# The core, not the adapter, classifies how intrusive each method is.
METHOD_AUTHORIZATION = {
    Method.SEMGREP: Authorization.LOCAL,
    Method.GITLEAKS: Authorization.LOCAL,
    Method.OSV_SCANNER: Authorization.LOCAL,
    Method.TRIVY_CONFIG: Authorization.LOCAL,
    Method.SYFT: Authorization.LOCAL,
    Method.ZAP_BASELINE: Authorization.PASSIVE,
    Method.ZAP_ACTIVE: Authorization.ACTIVE,
    Method.K6: Authorization.ACTIVE,
    Method.PLAYWRIGHT: Authorization.PASSIVE,
    Method.AXE_CORE: Authorization.PASSIVE,
}
# Public integration names; axe-core runs inside the registered Playwright toolchain.
INTEGRATIONS = (
    ("Semgrep", ToolId.SEMGREP, (Method.SEMGREP,)),
    ("OWASP ZAP", ToolId.ZAP, (Method.ZAP_BASELINE, Method.ZAP_ACTIVE)),
    ("Gitleaks", ToolId.GITLEAKS, (Method.GITLEAKS,)),
    ("OSV-Scanner", ToolId.OSV_SCANNER, (Method.OSV_SCANNER,)),
    ("Trivy", ToolId.TRIVY, (Method.TRIVY_CONFIG,)),
    ("Syft", ToolId.SYFT, (Method.SYFT,)),
    ("Playwright", ToolId.PLAYWRIGHT, (Method.PLAYWRIGHT,)),
    ("k6", ToolId.K6, (Method.K6,)),
    ("axe-core", ToolId.PLAYWRIGHT, (Method.AXE_CORE,)),
)
MAX_TREE_ENTRIES = 300_000
MAX_TREE_BYTES = 8 * 1024**3
_cache: dict[ToolId, Adapter] = {}


def adapter(tool: ToolId) -> Adapter:
    if tool not in _cache:
        module, _, name = _ADAPTERS[tool].partition(":")
        try:
            instance = getattr(importlib.import_module(module), name)()
        except (ImportError, AttributeError):
            raise RegistrationError("The adapter for this tool is not installed.") from None
        expected = {m: a for m, a in METHOD_AUTHORIZATION.items() if METHOD_TOOLS[m] == tool}
        if instance.tool != tool or dict(instance.methods) != expected:
            raise RegistrationError("An adapter does not match its core registration.")
        _cache[tool] = instance
    return _cache[tool]


def authorization(method: Method) -> Authorization:
    return METHOD_AUTHORIZATION[method]


def _file_digest(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(1024**2):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def digest_path(path: Path) -> str:
    """Hash a regular file, or a directory tree that contains no links."""
    changed = "A registered tool file is missing, linked or unreadable."
    try:
        info = path.lstat()
        if is_link(info):
            raise RegistrationError(changed)
        if stat.S_ISREG(info.st_mode):
            return _file_digest(path)[0]
        if not stat.S_ISDIR(info.st_mode):
            raise RegistrationError(changed)
        entries: dict[str, str] = {}
        pending = [path]
        total = 0
        while pending:
            current = pending.pop()
            with os.scandir(current) as children:
                for child in children:
                    child_path = Path(child.path)
                    child_info = child_path.lstat()
                    if is_link(child_info):
                        raise RegistrationError("A registered tool directory contains a link.")
                    if len(entries) + len(pending) > MAX_TREE_ENTRIES:
                        raise RegistrationError("A registered tool directory is too large.")
                    if stat.S_ISDIR(child_info.st_mode):
                        pending.append(child_path)
                    elif stat.S_ISREG(child_info.st_mode):
                        name = child_path.relative_to(path).as_posix()
                        entries[name], size = _file_digest(child_path)
                        total += size
                        if total > MAX_TREE_BYTES:
                            raise RegistrationError("A registered tool directory is too large.")
                    else:
                        raise RegistrationError(changed)
        tree = hashlib.sha256(b"LEAS tool tree v1\0")
        for name in sorted(entries):
            encoded = name.encode("utf-8", "surrogateescape")
            tree.update(len(encoded).to_bytes(8, "big") + encoded + bytes.fromhex(entries[name]))
        return tree.hexdigest()
    except OSError:
        raise RegistrationError(changed) from None


def _absolute(path: Path, *, directory: bool) -> Path:
    try:
        resolved = path.resolve(strict=True)
        info = resolved.lstat()
    except (OSError, RuntimeError):
        raise RegistrationError("A registered path does not exist or cannot be read.") from None
    if is_link(info) or stat.S_ISDIR(info.st_mode) != directory:
        kind = "directory" if directory else "regular file"
        raise RegistrationError(f"A registered path must be a {kind}, not a link.")
    if not directory and not stat.S_ISREG(info.st_mode):
        raise RegistrationError("A registered executable must be a regular file.")
    return resolved


def register(
    tool: ToolId, request: RegistrationRequest, *, work: Path, principal: str, timeout: float
) -> ToolRegistration:
    """Pin a tool by hash after confirming that its version is supported."""
    instance = adapter(tool)
    executable = _absolute(request.executable, directory=False)
    # Batch files are parsed by cmd.exe, which defeats argument quoting.
    if sys.platform == "win32" and executable.suffix.lower() != ".exe":
        raise RegistrationError("On Windows, register a native .exe, not a script or batch file.")
    if instance.requires_data_dir and request.data_dir is None:
        raise RegistrationError(f"{instance.display_name} requires --data-dir with its offline database.")
    data_dir = None if request.data_dir is None else _absolute(request.data_dir, directory=True)
    normalized = instance.normalize(RegistrationRequest(
        executable, data_dir, request.components, request.settings
    ))
    components = tuple(sorted(normalized.components.items()))
    executable_sha256 = digest_path(executable)
    hashed = tuple((name, path, digest_path(path)) for name, path in components)
    invocation = instance.version_invocation(executable, normalized, work)
    try:
        outcome = runner.run(invocation, timeout=timeout, work=work, executable=executable)
        if outcome.exit_code not in invocation.success_codes:
            raise RegistrationError(f"{instance.display_name} did not report its version.")
        version = instance.parse_version(
            runner.read_bounded(outcome.stdout, 1024**2), runner.read_bounded(outcome.stderr, 1024**2)
        )
    except runner.ToolTimeout:
        raise RegistrationError(f"{instance.display_name} did not report its version in time.") from None
    except runner.ToolLaunchError as error:
        raise RegistrationError(
            f"{instance.display_name} could not be started: {error or 'unknown launch error'}."
        ) from None
    except AdapterError:
        raise RegistrationError(f"{instance.display_name} returned unusable version output.") from None
    instance.check_version(version)
    # The version probe must have run the same bytes that are being pinned.
    if digest_path(executable) != executable_sha256:
        raise RegistrationError("The executable changed during registration.")
    try:
        return ToolRegistration(
            tool=tool,
            executable=str(executable),
            executable_sha256=executable_sha256,
            version=version,
            data_dir=None if data_dir is None else str(data_dir),
            components=tuple(
                ToolComponent(name=name, path=str(path), sha256=digest)
                for name, path, digest in hashed
            ),
            settings=tuple(sorted(normalized.settings.items())),
            registered_by=principal,
            registered_at=datetime.now(UTC),
        )
    except ValidationError:
        raise RegistrationError("The tool registration contains unsupported values.") from None


def verify(registration: ToolRegistration) -> None:
    """Refuse to run a tool whose pinned files changed after registration."""
    instance = adapter(registration.tool)
    instance.check_version(registration.version)
    if digest_path(Path(registration.executable)) != registration.executable_sha256:
        raise RegistrationError("The registered executable changed; register it again.")
    for component in registration.components:
        if digest_path(Path(component.path)) != component.sha256:
            raise RegistrationError("A registered tool component changed; register it again.")
    if registration.data_dir is not None:
        _absolute(Path(registration.data_dir), directory=True)


def registration_digest(registration: ToolRegistration) -> str:
    pinned = registration.model_dump(mode="json", exclude={"registered_by", "registered_at"})
    encoded = json.dumps(pinned, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(b"LEAS tool registration v1\0" + encoded).hexdigest()
