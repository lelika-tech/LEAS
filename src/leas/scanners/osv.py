"""OSV-Scanner dependency vulnerability scanning of Node.js lockfiles against an offline database."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable
from importlib.resources import files
from pathlib import Path, PurePosixPath

from ..discovery import NODE_LOCKFILES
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
    RegistrationRequest,
    ScanContext,
    ScanResult,
    describe_names,
)
from .syft import dependency_free, read_manifest

# Text lockfiles read by the extractors enabled below; anything else in NODE_LOCKFILES is unreadable.
_LOCKFILES = frozenset({"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"})
# A binary lockfile is covered only when its text equivalent sits beside it.
_TEXT_EQUIVALENT = {"bun.lockb": "bun.lock"}
_EXTRACTORS = (
    "javascript/packagelockjson", "javascript/yarnlock", "javascript/pnpmlock", "javascript/bunlock",
)
# Exit 1 means vulnerabilities were found; 128 means no package sources were found.
_SUCCESS = frozenset({0, 1, 128})
_NO_PACKAGES = 128
_REPORT = "osv.json"
_LOADED = re.compile(rb"^Loaded (\S+) local db from ", re.MULTILINE)
_EMPTY = re.compile(rb"^Scanned (.+) file and found 0 packages\r?$", re.MULTILINE)
_VERSION_TEXT = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_:~-]{0,127}$")
_SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(-)?")
_PLAIN_VERSION = re.compile(r"^v?\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_CWE = re.compile(r"^CWE-(\d{1,5})$")
# Unreachable proxy: a network call the offline flags failed to disable fails instead of leaving the host.
_NO_NETWORK = "http://127.0.0.1:9"


def severity(score: object) -> FindingSeverity:
    """Map an OSV group's maximum CVSS score; a missing or unusable score is never rated below HIGH."""
    if isinstance(score, bool):
        return FindingSeverity.HIGH
    if isinstance(score, str):
        try:
            value = float(score)
        except ValueError:
            return FindingSeverity.HIGH
    elif isinstance(score, int | float):
        value = float(score)
    else:
        return FindingSeverity.HIGH
    if not math.isfinite(value) or not 0 < value <= 10:
        return FindingSeverity.HIGH
    if value >= 9:
        return FindingSeverity.CRITICAL
    if value >= 7:
        return FindingSeverity.HIGH
    if value >= 4:
        return FindingSeverity.MEDIUM
    return FindingSeverity.LOW


def _strings(value: object) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise AdapterError("An OSV-Scanner identifier list is malformed.")
    return value


def _records(value: object) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise AdapterError("An OSV-Scanner result list is malformed.")
    return value


def _rank(advisory: str) -> tuple[int, str]:
    return {"GHSA": 0, "CVE": 1}.get(advisory.split("-", 1)[0], 2), advisory


def _semver(version: str) -> tuple[tuple[int, int, int], int] | None:
    match = _SEMVER.match(version)
    if match is None:
        return None
    major, minor, patch, prerelease = match.groups()
    return (int(major), int(minor or 0), int(patch or 0)), 0 if prerelease else 1


def _relative(raw: str, source: Path) -> str | None:
    text = raw.replace("\\", "/")
    prefix = source.as_posix().rstrip("/") + "/"
    return text[len(prefix):] if text.lower().startswith(prefix.lower()) else None


def _project_lockfiles(names: Iterable[str]) -> tuple[set[str], set[str]]:
    """Split snapshot lockfiles into readable ones and unreadable ones; installed packages are skipped."""
    readable: set[str] = set()
    unreadable: set[str] = set()
    for name in names:
        parts = name.split("/")
        # Lockfiles inside node_modules belong to installed packages, not to the project.
        if "node_modules" in parts[:-1]:
            continue
        if parts[-1] in _LOCKFILES:
            readable.add(name)
        elif parts[-1] in NODE_LOCKFILES:
            unreadable.add(name)
    covered = {
        name for name in unreadable
        if "/".join([*name.split("/")[:-1], _TEXT_EQUIVALENT.get(name.split("/")[-1], "")]) in readable
    }
    return readable, unreadable - covered


def _locks_nothing(context: ScanContext, lockfile: str) -> bool:
    folder = PurePosixPath(lockfile).parent
    manifest = read_manifest(context.source, str(folder / "package.json"))
    return dependency_free(manifest, folder, context.files) and not manifest.get("peerDependencies")


def _fixed_versions(vulnerability: dict, name: str, ecosystem: str) -> set[str]:
    """Collect fixed versions from the advisory's ranges for this exact package; other fields are ignored."""
    fixed: set[str] = set()
    affected = vulnerability.get("affected")
    for item in affected if isinstance(affected, list) else ():
        package = item.get("package") if isinstance(item, dict) else None
        if not isinstance(package, dict) or package.get("name") != name or package.get("ecosystem") != ecosystem:
            continue
        ranges = item.get("ranges")
        for interval in ranges if isinstance(ranges, list) else ():
            events = interval.get("events") if isinstance(interval, dict) else None
            for event in events if isinstance(events, list) else ():
                value = event.get("fixed") if isinstance(event, dict) else None
                if isinstance(value, str) and _VERSION_TEXT.match(value):
                    fixed.add(value)
    return fixed


def _exact(version: str) -> tuple[tuple[int, int, int], int] | None:
    """Like _semver, but only for plain versions that compare correctly; anything else is unknown."""
    return _semver(version) if _PLAIN_VERSION.match(version) else None


def _affects(vulnerability: dict, name: str, ecosystem: str, version: str) -> bool | None:
    """Whether the advisory's ranges for this package include the version; None if they cannot be read."""
    key = _exact(version)
    if key is None:
        return None
    unknown = False
    affected = vulnerability.get("affected")
    for item in affected if isinstance(affected, list) else ():
        package = item.get("package") if isinstance(item, dict) else None
        if not isinstance(package, dict) or package.get("name") != name or package.get("ecosystem") != ecosystem:
            continue
        listed = item.get("versions")
        if isinstance(listed, list) and version in listed:
            return True
        understood = isinstance(listed, list) and bool(listed)
        ranges = item.get("ranges")
        for interval in ranges if isinstance(ranges, list) else ():
            if not isinstance(interval, dict) or interval.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            understood = True
            events = interval.get("events")
            start: tuple[tuple[int, int, int], int] | None = None
            for event in events if isinstance(events, list) else ():
                if not isinstance(event, dict):
                    continue
                if "introduced" in event:
                    value = str(event["introduced"])
                    start = ((0, 0, 0), 0) if value == "0" else _exact(value)
                    unknown = unknown or start is None
                    continue
                for kind in ("fixed", "last_affected"):
                    if kind in event and start is not None:
                        end = _exact(str(event[kind]))
                        if end is None:
                            unknown = True
                        elif start <= key and (key < end if kind == "fixed" else key <= end):
                            return True
                        start = None
            if start is not None and start <= key:
                return True
        unknown = unknown or not understood
    return None if unknown else False


def _safe_release(name: str, ecosystem: str, version: str, known: Iterable[dict]) -> str | None:
    """The lowest fixed release that no known advisory for the package affects."""
    current = _exact(version)
    if current is None:
        return None
    known = list(known)
    candidates = sorted({
        (key, candidate)
        for vulnerability in known for candidate in _fixed_versions(vulnerability, name, ecosystem)
        # Pre-releases are not offered as upgrade targets.
        if (key := _exact(candidate)) is not None and key > current and key[1] == 1
    })
    for _, candidate in candidates:
        if all(_affects(vulnerability, name, ecosystem, candidate) is False for vulnerability in known):
            return candidate
    return None


def _remediation(
    name: str, version: str, fixed: set[str], malicious: bool, safe: str | None = None, others: bool = False
) -> str:
    if malicious:
        return (
            f"Remove {name} {version}; this version is known to be malicious. Treat systems "
            "where it was installed as compromised and rotate their credentials."
        )
    current = _semver(version)
    later = sorted(
        (key, candidate) for candidate in fixed
        if (key := _semver(candidate)) is not None and current is not None and key > current
    )
    if later:
        target = safe or later[0][1]
        if target == later[0][1]:
            text = f"Upgrade {name} to {target} or a later fixed release."
        else:
            text = (
                f"Upgrade {name} to {target} or later; earlier releases that fix this are still "
                "affected by another known advisory."
            )
        if safe is None and others:
            text += f" No release was found that fixes every known advisory for {name}."
        major = _semver(target)
        if current is not None and major is not None and major[0][0] > current[0][0]:
            text += " This is a new major version, so check its release notes for breaking changes."
        return text
    if fixed:
        return f"Upgrade {name} to a fixed release: {', '.join(sorted(fixed)[:3])}."
    return f"No fixed release of {name} is listed; remove or replace the dependency."


def _package_findings(
    info: dict, entry: dict, path: str | None, known: Iterable[dict] = ()
) -> list[RawFinding]:
    name, version, ecosystem = info["name"], info["version"], info["ecosystem"]
    vulnerabilities: dict[str, dict] = {}
    for vulnerability in _records(entry.get("vulnerabilities")):
        if not isinstance(vulnerability.get("id"), str):
            raise AdapterError("An OSV-Scanner vulnerability has no identifier.")
        vulnerabilities[vulnerability["id"]] = vulnerability
    # Every advisory the report lists for this package, at any version, so that the advice
    # never points to a release that another advisory affects.
    every = {**{v["id"]: v for v in known if isinstance(v.get("id"), str)}, **vulnerabilities}
    safe = _safe_release(name, ecosystem, version, every.values()) if version else None
    groups: list[tuple[list[str], list[str], object]] = []
    grouped: set[str] = set()
    for group in _records(entry.get("groups")):
        ids = _strings(group.get("ids"))
        if not ids:
            raise AdapterError("An OSV-Scanner vulnerability group is empty.")
        groups.append((ids, _strings(group.get("aliases")), group.get("max_severity")))
        grouped.update(ids)
    # A vulnerability the tool left ungrouped is still reported, with an unknown severity.
    for identifier, vulnerability in vulnerabilities.items():
        if identifier not in grouped:
            groups.append(([identifier], _strings(vulnerability.get("aliases")), None))
    findings = []
    for ids, aliases, score in groups:
        advisories = sorted(set(ids) | set(aliases), key=_rank)
        primary = advisories[0]
        malicious = any(advisory.startswith("MAL-") for advisory in advisories)
        fixed: set[str] = set()
        cwe: set[int] = set()
        for identifier in ids:
            vulnerability = vulnerabilities.get(identifier, {})
            fixed.update(_fixed_versions(vulnerability, name, ecosystem))
            specific = vulnerability.get("database_specific")
            if isinstance(specific, dict) and isinstance(specific.get("cwe_ids"), list):
                cwe.update(
                    int(match.group(1)) for value in specific["cwe_ids"]
                    if isinstance(value, str) and (match := _CWE.match(value))
                )
        label = f"{name} {version}" if version else name
        kind = "Malicious package" if malicious else "Vulnerable dependency"
        findings.append(RawFinding(
            rule_id=primary,
            severity=FindingSeverity.CRITICAL if malicious else severity(score),
            title=f"{kind} {label} ({primary})",
            path=path,
            ecosystem=ecosystem,
            package=name,
            package_version=version or None,
            advisories=tuple(advisories),
            cwe=tuple(sorted(cwe)),
            remediation=_remediation(name, version, fixed, malicious, safe, bool(set(every) - set(ids))),
            discriminator=primary,
        ))
    return findings


class OsvScannerAdapter(Adapter):
    tool = ToolId.OSV_SCANNER
    display_name = "OSV-Scanner"
    methods = {Method.OSV_SCANNER: Authorization.LOCAL}
    # OSV-Scanner 2.8.0 moved its offline database from osv-scanner/ to osv-scalibr/, a layout this
    # adapter does not read or verify, so the range stops before it.
    supported_versions = ((2, 3, 8), (2, 8, 0))
    requires_data_dir = True

    def normalize(self, request: RegistrationRequest) -> NormalizedRegistration:
        database = None if request.data_dir is None else request.data_dir / "osv-scanner" / "npm" / "all.zip"
        if database is None or not database.is_file():
            raise RegistrationError(
                "The OSV-Scanner data directory has no offline npm database "
                "(osv-scanner/npm/all.zip); download it with --download-offline-databases."
            )
        return super().normalize(request)

    def version_invocation(
        self, executable: Path, normalized: NormalizedRegistration, work: Path
    ) -> Invocation:
        return Invocation((str(executable), "--version"), work)

    def parse_version(self, stdout: bytes, stderr: bytes) -> str:
        match = re.search(rb"osv-scanner version: (\d+\.\d+\.\d+)\b", stdout)
        if match is None:
            raise RegistrationError("OSV-Scanner did not report a version.")
        return match.group(1).decode()

    def prepare(self, context: ScanContext, registration: ToolRegistration) -> Invocation:
        if registration.data_dir is None:
            raise AdapterError("OSV-Scanner has no offline database directory.")
        config = context.work / "leas-osv-scanner.toml"
        config.write_bytes(
            files("leas.scanners").joinpath("assets", "osv", "leas-osv-scanner.toml").read_bytes()
        )
        # Target-controlled suppressions must not apply: OSV-Scanner reads osv-scanner.toml from
        # the scanned directories, so the private copy drops them and --config overrides the rest.
        for name in context.files:
            if name.rsplit("/", 1)[-1].lower() == "osv-scanner.toml":
                context.source.joinpath(*name.split("/")).unlink(missing_ok=True)
        plugins = [argument for name in _EXTRACTORS for argument in ("--experimental-plugins", name)]
        return Invocation(
            (
                registration.executable, "scan", "source",
                "--recursive", "--no-ignore",
                "--offline", "--offline-vulnerabilities", "--no-resolve",
                "--no-call-analysis", "all",
                "--all-packages", "--all-vulns",
                "--experimental-no-default-plugins", *plugins,
                "--config", str(config),
                "--verbosity", "info",
                "--format", "json",
                "--output-file", str(context.work / _REPORT),
                str(context.source),
            ),
            context.work,
            {
                "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": registration.data_dir,
                "HTTP_PROXY": _NO_NETWORK,
                "HTTPS_PROXY": _NO_NETWORK,
            },
            _SUCCESS,
        )

    def interpret(
        self, context: ScanContext, registration: ToolRegistration, outcome: ProcessOutcome
    ) -> ScanResult:
        readable, unreadable = _project_lockfiles(context.files)
        binary = (
            "The snapshot has a binary bun.lockb lockfile that OSV-Scanner cannot read; "
            "commit the text bun.lock as well."
        )
        if unreadable and not readable:
            return ScanResult(False, (), 0, binary)
        if not readable:
            return ScanResult(
                False, (), 0,
                "No supported Node.js lockfile (package-lock.json, npm-shrinkwrap.json, yarn.lock, "
                "pnpm-lock.yaml or bun.lock) was found, so dependency versions cannot be checked.",
            )
        if outcome.exit_code == _NO_PACKAGES:
            return ScanResult(
                False, (), 0,
                "OSV-Scanner found no packages in the snapshot's Node.js lockfiles; "
                "they may be empty or unparsable.",
            )
        try:
            report = json.loads(runner.read_bounded(context.work / _REPORT))
        except (ValueError, RecursionError):
            raise AdapterError("The OSV-Scanner report is not valid JSON.") from None
        if not isinstance(report, dict):
            raise AdapterError("The OSV-Scanner report is not an object.")
        scanned: set[str] = set()
        ecosystems: set[str] = set()
        coverage = 0
        findings: list[RawFinding] = []
        entries: list[tuple[dict, dict, str | None]] = []
        known: dict[tuple[str, str], list[dict]] = {}
        for result in _records(report.get("results")):
            source = result.get("source")
            if not isinstance(source, dict) or not isinstance(source.get("path"), str):
                raise AdapterError("An OSV-Scanner result has no source path.")
            path = _relative(source["path"], context.source)
            for entry in _records(result.get("packages")):
                info = entry.get("package")
                if not isinstance(info, dict) or not all(
                    isinstance(info.get(key), str) for key in ("name", "version", "ecosystem")
                ):
                    raise AdapterError("An OSV-Scanner package is malformed.")
                # Workspace and file links carry no version and cannot be matched to advisories.
                if info["version"]:
                    coverage += 1
                    ecosystems.add(info["ecosystem"])
                    if path is not None:
                        scanned.add(path)
                entries.append((info, entry, path))
                known.setdefault((info["ecosystem"], info["name"]), []).extend(
                    _records(entry.get("vulnerabilities"))
                )
        for info, entry, path in entries:
            findings.extend(_package_findings(info, entry, path, known[(info["ecosystem"], info["name"])]))
        stderr = runner.read_bounded(outcome.stderr, runner.MAX_STREAM_BYTES)
        loaded = {name.decode("utf-8", "replace") for name in _LOADED.findall(stderr)}
        # From here on, what was found is real and is reported even when the scan is incomplete.
        # A database that fails to load leaves its packages silently unchecked.
        if not ecosystems <= loaded or b"could not load db" in stderr:
            return ScanResult(
                False, tuple(findings), 0,
                "OSV-Scanner could not load the offline vulnerability database for every scanned "
                "ecosystem; download it into the registered data directory.",
            )
        if unreadable:
            return ScanResult(False, tuple(findings), 0, binary)
        # A lockfile that could not be read is not an empty one: the tool must say that it read it.
        empty = {_relative(raw.decode("utf-8", "replace"), context.source) for raw in _EMPTY.findall(stderr)}
        missing = {
            name for name in readable - scanned if name not in empty or not _locks_nothing(context, name)
        }
        if missing:
            return ScanResult(
                False, tuple(findings), 0,
                f"OSV-Scanner read no versioned packages from {len(missing)} of {len(readable)} "
                "Node.js lockfiles; they may be empty, unparsable or skipped. "
                f"Affected: {describe_names(missing)}.",
            )
        if outcome.exit_code == 1 and not findings:
            raise AdapterError("OSV-Scanner reported vulnerabilities that LEAS could not read.")
        return ScanResult(True, tuple(findings), coverage)
