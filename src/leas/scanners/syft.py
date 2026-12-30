"""Syft software bill of materials for the snapshot, delivered as CycloneDX JSON.

Syft catalogues manifests and lockfiles without installing or running anything.
A LEAS-authored configuration turns off update checks, enrichment and remote
license lookups, and the environment points HTTP clients at a closed local port.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from importlib.resources import files
from pathlib import Path, PurePosixPath

from ..discovery import MAX_MANIFEST, NODE_LOCKFILES
from ..models import Authorization, FindingSeverity, Method, ToolId, ToolRegistration
from . import runner
from .base import (
    Adapter,
    AdapterError,
    Invocation,
    NormalizedRegistration,
    ProcessOutcome,
    RawFinding,
    RegistrationError,
    ScanContext,
    ScanResult,
)

MEDIA_TYPE = "application/vnd.cyclonedx+json"
MAX_SBOM = 64 * 1024**2
OFFLINE_ENV = {
    "SYFT_CHECK_FOR_APP_UPDATE": "false",
    "HTTP_PROXY": "http://127.0.0.1:9",
    "HTTPS_PROXY": "http://127.0.0.1:9",
    "NO_PROXY": "",
}
# Lockfiles Syft 1.58 reads; npm-shrinkwrap.json and bun.lockb are not catalogued.
SUPPORTED_LOCKFILES = frozenset({"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"})
UNKNOWN_VERSION_RULE = "leas-sbom-unknown-version"
_LOCATION = re.compile(r"syft:location:\d+:path")


def _properties(component: dict) -> list[tuple[str, str]]:
    properties = component.get("properties", [])
    if not isinstance(properties, list):
        raise AdapterError("A CycloneDX component has malformed properties.")
    pairs = []
    for item in properties:
        if not isinstance(item, dict):
            raise AdapterError("A CycloneDX component has malformed properties.")
        name, value = item.get("name"), item.get("value")
        if isinstance(name, str) and isinstance(value, str):
            pairs.append((name, value))
    return pairs


def _is_npm(component: dict, properties: list[tuple[str, str]]) -> bool:
    purl = component.get("purl")
    return ("syft:package:type", "npm") in properties or (
        isinstance(purl, str) and purl.startswith("pkg:npm/")
    )


def read_manifest(source: Path, path: str) -> dict:
    try:
        data = json.loads(runner.read_bounded(source.joinpath(*path.split("/")), MAX_MANIFEST))
    except (AdapterError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _declares_dependencies(manifest: dict) -> bool:
    return any(
        isinstance(manifest.get(field), dict) and manifest[field]
        for field in ("dependencies", "devDependencies", "optionalDependencies")
    )


def dependency_free(manifest: dict, folder: PurePosixPath, files: frozenset[str]) -> bool:
    """Whether an empty lockfile in this folder is what its package manager writes, not a read error."""
    return (
        bool(manifest) and not _declares_dependencies(manifest) and "workspaces" not in manifest
        and str(folder / "pnpm-workspace.yaml") not in files
    )


class SyftAdapter(Adapter):
    tool = ToolId.SYFT
    display_name = "Syft"
    methods = {Method.SYFT: Authorization.LOCAL}
    supported_versions = ((1, 58, 0), (2, 0, 0))

    def version_invocation(
        self, executable: Path, normalized: NormalizedRegistration, work: Path
    ) -> Invocation:
        return Invocation((str(executable), "version", "--output", "json"), work, OFFLINE_ENV)

    def parse_version(self, stdout: bytes, stderr: bytes) -> str:
        try:
            version = json.loads(stdout).get("version")
        except (ValueError, UnicodeError, AttributeError, RecursionError):
            version = None
        if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
            raise RegistrationError("Syft did not report a version.")
        return version

    def prepare(self, context: ScanContext, registration: ToolRegistration) -> Invocation:
        # An explicit --config means Syft reads no .syft.yaml from the target or profile.
        config = context.work / "leas-syft.yaml"
        config.write_bytes(
            files("leas.scanners").joinpath("assets", "syft", "leas-syft.yaml").read_bytes()
        )
        return Invocation(
            (
                registration.executable, "scan", f"dir:{context.source}",
                "--config", str(config),
                "--source-name", "snapshot",
                "--output", f"cyclonedx-json={context.work / 'sbom.cdx.json'}",
                "--quiet",
            ),
            context.work,
            OFFLINE_ENV,
        )

    def interpret(
        self, context: ScanContext, registration: ToolRegistration, outcome: ProcessOutcome
    ) -> ScanResult:
        artifact = runner.read_bounded(context.work / "sbom.cdx.json", MAX_SBOM)
        staging = context.source.parent
        lowered = artifact.lower()
        for variant in {str(staging), staging.as_posix(), json.dumps(str(staging))[1:-1]}:
            if variant.lower().encode("utf-8") in lowered:
                raise AdapterError("The Syft SBOM contains the private staging path.")
        sbom = json.loads(artifact)
        if not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX":
            raise AdapterError("Syft did not write a CycloneDX SBOM.")
        components = sbom.get("components", [])
        if not isinstance(components, list):
            raise AdapterError("The CycloneDX components are not a list.")

        packages = 0
        versions: dict[tuple[str, str], set[str]] = defaultdict(set)
        for component in components:
            if not isinstance(component, dict) or not isinstance(component.get("name"), str):
                raise AdapterError("A CycloneDX component is malformed.")
            if component.get("type") == "file":
                continue
            packages += 1
            properties = _properties(component)
            if not _is_npm(component, properties):
                continue
            version = component.get("version")
            version = version if isinstance(version, str) and version != "UNKNOWN" else ""
            for name, value in properties:
                if _LOCATION.fullmatch(name):
                    versions[(value.lstrip("/"), component["name"])].add(version)

        # Lockfiles and manifests inside node_modules belong to installed packages.
        project = sorted(path for path in context.files if "node_modules" not in PurePosixPath(path).parts)
        lockfiles = [path for path in project if PurePosixPath(path).name in NODE_LOCKFILES]
        manifests = {
            path: read_manifest(context.source, path)
            for path in project if PurePosixPath(path).name == "package.json"
        }
        catalogued = {location for location, _ in versions}
        directories: dict[PurePosixPath, list[str]] = defaultdict(list)
        for lockfile in lockfiles:
            directories[PurePosixPath(lockfile).parent].append(lockfile)
        for directory, names in sorted(directories.items()):
            supported = [name for name in names if PurePosixPath(name).name in SUPPORTED_LOCKFILES]
            if not supported:
                return ScanResult(False, (), packages, (
                    f"Syft cannot read the lockfile {names[0]}; npm-shrinkwrap.json and bun.lockb "
                    "are not supported, so add a package-lock.json, yarn.lock, pnpm-lock.yaml "
                    "or bun.lock."
                ))
            # yarn, pnpm and bun lock nothing for a project without dependencies.
            sibling = manifests.get(str(directory / "package.json"), {})
            free = dependency_free(sibling, directory, context.files)
            for lockfile in supported:
                if lockfile not in catalogued and not free:
                    return ScanResult(False, (), packages, (
                        f"Syft catalogued no packages from {lockfile}; the lockfile may be "
                        "empty or in a format Syft could not parse."
                    ))
        for path, manifest in manifests.items():
            folder = PurePosixPath(path).parent
            # A lockfile covers its own folder, and nested packages only from a workspace root.
            locked = folder in directories or any(
                parent in directories and (
                    "workspaces" in manifests.get(str(parent / "package.json"), {})
                    or str(parent / "pnpm-workspace.yaml") in context.files
                )
                for parent in folder.parents
            )
            if not locked and _declares_dependencies(manifest):
                return ScanResult(False, (), packages, (
                    f"{path} declares dependencies but no lockfile covers it; Syft lists only "
                    "locked dependencies, so commit the package manager's lockfile."
                ))

        findings = []
        for (location, name), found in sorted(versions.items()):
            # The project itself is catalogued from its lockfile, usually without a version.
            own = manifests.get(str(PurePosixPath(location).parent / "package.json"), {})
            if found != {""} or own.get("name") == name:
                continue
            findings.append(RawFinding(
                rule_id=UNKNOWN_VERSION_RULE,
                severity=FindingSeverity.MEDIUM,
                title="Dependency has no resolved version in the SBOM",
                path=location,
                ecosystem="npm",
                package=name,
                remediation=(
                    "Regenerate the lockfile with the package manager so every dependency is "
                    "pinned to an exact registry version."
                ),
                discriminator=name,
            ))
        return ScanResult(True, tuple(findings), packages, None, artifact, MEDIA_TYPE)
