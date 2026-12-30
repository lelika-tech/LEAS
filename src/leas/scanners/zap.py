"""OWASP ZAP passive baseline and active scans against a registered environment.

ZAP runs headless (``-cmd``) on the registered Java runtime and executes a LEAS-authored
Automation Framework plan that is generated into the private work directory. Both the ZAP
installation directory and the Java runtime home are hash-pinned components.

Containment: the plan's single context includes exactly the environment origin and
excludes every other URL; ``-silent`` stops ZAP's unsolicited requests (update checks,
news, telemetry); add-on updates and downloads are disabled; ZAP's local proxy and OAST
callback listeners bind to 127.0.0.1 on ephemeral ports and no OAST service is used. The
traditional spider is used (no browser), the active scan's browser-driven DOM XSS rule is
turned off, and ``zap-baseline`` never submits POST forms.

Each configured path is requested explicitly, then crawled, then passively scanned;
``zap-active`` adds an active scan with ZAP's default policy less the browser-driven rule.
Every duration is derived from the scan timeout so ZAP stops on its own before LEAS
terminates it.

The result is incomplete when the plan reports errors or hits its time budget, when any
configured path did not answer with a status below 400, or when the active scan stopped
or skipped a scan rule for lack of time. Coverage is the number of distinct in-scope
requests (method and URL) in ZAP's sites tree that received a response. Findings are one
per alert reference, URL path, HTTP method and parameter name; alerts marked as false
positives are excluded. Titles and remediation come from rule metadata, never from
request, response, evidence or other-information fields.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import yaml

from ..discovery import is_link
from ..models import (
    Authorization,
    Environment,
    FindingSeverity,
    Method,
    ToolId,
    ToolRegistration,
)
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
    version_tuple,
)
from .execute import DETAIL_LIMIT

PLAN = "leas-zap-plan.yaml"
REPORT = "zap-report"
REPORT_FILE = f"{REPORT}.json"
SITES_TREE = "zap-sitestree.yaml"
HOME = "zap"
# GraalJS (Truffle) unpacks its attach library here; the default location under user.home
# is about 40 characters deeper, which matters where Windows long paths are disabled.
RESOURCE_CACHE = "g"
CONTEXT = "leas"
DEFAULT_HEAP_MB = 1024
HEAP_RANGE = (256, 65536)
# JVM start and add-on loading took about 25 s on the reference host; shutdown is quick.
STARTUP_RESERVE = 60
SHUTDOWN_RESERVE = 30
MIN_PLAN_SECONDS = 30
MAX_ALERTS_PER_RULE = 100
SPIDER_MAX_DEPTH = 5
SPIDER_MAX_CHILDREN = 50
# Active scan rules that drive a browser through ZAP's proxy; the browser's own background
# traffic would not stay within the environment. 40026: Cross Site Scripting (DOM Based).
BROWSER_RULES = (40026,)
# Add-ons that provide the plan's jobs and the scan rules.
REQUIRED_ADDONS = frozenset({
    "automation", "network", "spider", "pscan", "pscanrules", "ascanrules", "reports", "exim",
})
# The plan maxDuration in seconds was added in automation 0.61.0; 0.58.0 (bundled with ZAP 2.17.0)
# rejects it as an unrecognised parameter. alwaysRun and maxDuration were verified with 0.62.0,
# which ZAP 2.17.1 bundles.
MIN_AUTOMATION = (0, 62, 0)
# Known plan messages are explained in LEAS's own words; ZAP's free text is never copied.
MAX_PLAN_MESSAGES = 4
# The job types build_plan writes. ZAP names each job after its type, and only these names
# may be shown from a plan message.
PLAN_JOBS = frozenset({
    "passiveScan-config", "requestor", "spider", "passiveScan-wait", "activeScan", "export", "report",
})
NOT_LOGGED_IN = "ZAP did not log in, so pages behind a login were not tested."
MAX_REPORT_BYTES = 64 * 1024**2
MAX_TREE_BYTES = 32 * 1024**2
MAX_LOG_BYTES = 16 * 1024**2
MAX_STDOUT_BYTES = 8 * 1024**2
# ZAP rolls zap.log at 4 MB and keeps three older files.
LOG_FILES = ("zap.log", "zap.log.1", "zap.log.2", "zap.log.3")

_JAR = re.compile(r"^zap-(\d+\.\d+\.\d+)\.jar$")
_ADDON = re.compile(r"^([A-Za-z][A-Za-z0-9]*)-(?:release|beta|alpha)-([0-9][0-9.]*)\.zap$")
_VERSION_LINE = re.compile(rb"^\s*(\d+\.\d+\.\d+)\s*$", re.MULTILINE)
_HEAP = re.compile(r"^[1-9][0-9]{2,4}$")
_PLUGIN_ID = re.compile(r"^[0-9]{1,9}$")
_ALERT_REF = re.compile(r"^[0-9]{1,9}(?:-[0-9]{1,4})?$")
_CWE = re.compile(r"^-?[0-9]{1,9}$")
_METHOD = re.compile(r"^[A-Z]{1,20}$")
_TAG = re.compile(r"<[^>]*>")
# Exact English console messages of the automation add-on; the JVM locale is pinned.
_SUCCEEDED = re.compile(rb"^Automation plan succeeded!\s*$", re.MULTILINE)
_FAILED = re.compile(rb"^Automation plan failures:\s*$", re.MULTILINE)
_WARNED = re.compile(rb"^Automation plan warnings:\s*$", re.MULTILINE)
_OUT_OF_TIME = re.compile(rb"^\tPlan stopped after reaching maximum duration of \d+ second", re.MULTILINE)
# Plan messages, matched in full, from the English message templates of the automation,
# spider, pscan, exim and reports add-ons. Groups capture only a job name and numbers.
_JOB = rb"(?P<job>\S{1,64})"
_NUMBER = rb"\d{1,3}(?:,?\d{3}){0,3}"
_PLAN_LINES: tuple[tuple[str, re.Pattern[bytes]], ...] = tuple(
    (kind, re.compile(pattern)) for kind, pattern in (
        ("status", rb"Job " + _JOB + rb" error accessing URL .+ status code returned : "
                   rb"(?P<code>\d{1,3}) expected 200"),
        ("host", rb"Job " + _JOB + rb" failed to access URL .+ "
                 rb"(?:check that it is valid|your proxy chain may be wrong) : .*"),
        ("connect", rb"Job " + _JOB + rb" failed to access URL .*"),
        ("connect", rb"Error sending message .*? in job " + _JOB + rb" : .*"),
        ("address", rb"(?:Invalid URL for job " + _JOB + rb" :|Invalid URL:) '.*"),
        ("address", rb"Job " + _JOB + rb" has invalid URL .*"),
        ("address", rb"URL Does not Exist for job " + _JOB + rb" : .*"),
        ("time", rb"Plan stopped after reaching maximum duration of (?P<seconds>" + _NUMBER
                 + rb") second\(s\)"),
        ("few", rb"Job " + _JOB + rb" only found (?P<found>" + _NUMBER
                + rb") URLs, expected at least (?P<least>" + _NUMBER + rb")"),
        ("duration", rb"(?i:Unrecogni[sz]ed parameter for job environment : maxDuration)"),
        ("setting", rb"Unrecogni[sz]ed (?:parameter|element) for job " + _JOB + rb" : .*"),
        ("value", rb"Invalid value for job " + _JOB + rb" parameter .*"),
        ("value", rb"Invalid (?:strength|threshold|confidence|risk) for job " + _JOB + rb" : .*"),
        ("value", rb"Unrecogni[sz]ed active scan policy name for job " + _JOB + rb" : .*"),
        ("value", rb"Failed to (?:set .+ due to unsupported type: |invoke .+ : |access .+ methods for ).*"),
        ("rule", rb"Unrecogni[sz]ed (?P<scan>passive|active) scan rule ID for job " + _JOB
                 + rb" : (?:(?P<rule>\d{1,9})|.*)"),
        ("jobtype", rb"Unrecogni[sz]ed job type: (?:" + _JOB + rb"|.*)"),
        ("configs", rb"(?:Warning|Error)\(s\) logged when setting configs, "
                    rb"check the zap\.log file for details"),
        ("internal", rb"Job " + _JOB + rb" internal error: .*"),
        ("internal", rb"Unexpected error .*"),
        ("internal", rb"Failed to access passive scan options for job " + _JOB),
        ("internal", rb"Job " + _JOB + rb" error persisting seed message .*"),
        ("internal", rb"Failed to start a new session: .*"),
        ("export", rb"Job " + _JOB + rb" (?:Error: |Invalid type).*"),
        ("export", rb"Job " + _JOB + rb": No file specified, the export will be skipped\."),
        ("report", rb"Job " + _JOB + rb" (?:failed to generate report: |failed to create summary file: "
                   rb"|invalid (?:template: |section |site |confidence: |risk: |list for )"
                   rb"|parent directory of summaryFile does not exist |no write access to parent "
                   rb"directory of summaryFile ).*"),
        ("file", rb"Cannot (?:access|read|write to) (?:file|directory): .*"),
        ("file", rb"Cannot write (?:to non-file|file to (?:non-directory|nonexistent directory"
                 rb"|directory)): .*"),
        ("file", rb"Failed to (?:write to file|read from session): .*"),
    )
)
# Problems the user can fix at the website come first, then time, then ZAP's setup.
_PLAN_ORDER = (
    "status", "host", "connect", "address", "time", "few", "duration", "setting", "value", "rule",
    "jobtype", "configs", "internal", "export", "report", "file",
)
_UPDATE = "update ZAP and its add-ons, then register ZAP again."
_AGAIN = "check free disk space, then run the check again."
# HostProcess log lines (not localised) and the core's English skip reasons for time limits.
_LOG_LINE = rb"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} \[[^\]\r\n]*\] INFO  HostProcess - "
_RULE_DONE = re.compile(_LOG_LINE + rb"completed host/plugin ", re.MULTILINE)
_RULE_CUT = re.compile(
    _LOG_LINE + rb"(?:stopped host/plugin |skipped plugin "
    rb"\[(?:exceeded max rule time|exceeded max scan time|by user action)\] )",
    re.MULTILINE,
)
_SEVERITY = {
    "3": FindingSeverity.HIGH,
    "2": FindingSeverity.MEDIUM,
    "1": FindingSeverity.LOW,
    "0": FindingSeverity.INFO,
}
_CONFIDENCES = frozenset({"0", "1", "2", "3", "4"})
FALSE_POSITIVE = "0"
# -config overrides: no update checks or add-on changes, no telemetry, scope-limited
# dangerous actions, and local listeners only on the loopback interface.
_CONFIG = (
    ("start.checkForUpdates", "false"),
    ("start.checkAddonUpdates", "false"),
    ("start.installAddonUpdates", "false"),
    ("start.installScannerRules", "false"),
    ("start.downloadNewRelease", "false"),
    ("callhome.tel.enabled", "false"),
    ("view.mode", "protect"),
    ("network.localServers.mainProxy.address", "127.0.0.1"),
    ("network.localServers.mainProxy.port", "0"),
    ("oast.callback.localaddr", "127.0.0.1"),
    ("oast.callback.remoteaddr", "127.0.0.1"),
)
# Selenium Manager is only consulted for browser profiles; keep it offline.
_ENV = {"SE_OFFLINE": "true", "SE_AVOID_STATS": "true"}


class _NoAliasLoader(yaml.SafeLoader):
    """Safe YAML loader that refuses anchors and aliases, so output cannot expand."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise AdapterError("The ZAP sites tree uses YAML aliases.")
        return super().compose_node(parent, index)


class Scope:
    """The environment origin as ZAP sees it, and a regex that matches only that origin."""

    def __init__(self, base_url: str) -> None:
        try:
            parts = urlsplit(base_url)
            port = parts.port
        except ValueError:
            raise AdapterError("The environment URL is not valid.") from None
        host = parts.hostname
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https") or not host or parts.path not in ("", "/"):
            raise AdapterError("The environment URL is not valid.")
        default = 80 if scheme == "http" else 443
        shown = f"[{host}]" if ":" in host else host.lower()
        self.scheme = scheme
        self.host = host.lower()
        self.port = default if port is None else port
        self.origin = f"{scheme}://{shown}" + ("" if self.port == default else f":{self.port}")
        prefix = re.escape(f"{scheme}://{shown}")
        port_part = f"(?::{default})?" if self.port == default else re.escape(f":{self.port}")
        # Python's re.escape output is valid Java regex syntax for these characters.
        self.body = f"{prefix}{port_part}(?:/.*)?"
        self.include = f"^{self.body}$"
        self.exclude = f"^(?!{self.body}$).*"

    def url(self, path: str) -> str:
        return self.origin + path

    def contains(self, url: str) -> bool:
        return re.fullmatch(self.body, url) is not None


def _environment(context: ScanContext) -> Environment:
    environment = context.environment
    if environment is None:
        raise AdapterError("ZAP scans need a registered environment.")
    if context.method not in ZapAdapter.methods:
        raise AdapterError("The method does not belong to the ZAP adapter.")
    if context.method == Method.ZAP_ACTIVE and environment.isolated is not True:
        raise AdapterError("Active ZAP scans are restricted to isolated environments.")
    return environment


# An active scan of a small shop took 22 minutes; the scan ends as soon as its rules are done.
ACTIVE_SECONDS = 3600.0


def budget(method: Method, timeout: float) -> dict[str, int]:
    """Split the scan timeout so ZAP finishes its plan before LEAS kills the process."""
    plan_seconds = max(MIN_PLAN_SECONDS, int(timeout) - STARTUP_RESERVE - SHUTDOWN_RESERVE)
    minutes = max(1, plan_seconds // 60)
    if method == Method.ZAP_ACTIVE:
        spider = max(1, minutes // 4)
        active = max(1, minutes - spider - 1)
        return {"plan_seconds": plan_seconds, "spider_minutes": spider, "active_minutes": active}
    return {"plan_seconds": plan_seconds, "spider_minutes": max(1, minutes // 2)}


def build_plan(environment: Environment, method: Method, work: Path, timeout: float) -> dict[str, Any]:
    """Return the Automation Framework plan for one scan."""
    if method not in ZapAdapter.methods:
        raise AdapterError("The method does not belong to the ZAP adapter.")
    scope = Scope(environment.base_url)
    for path in environment.paths:
        # The automation framework expands ${...} variables, including environment values.
        if "${" in path:
            raise AdapterError("ZAP cannot request environment paths that contain '${'.")
    urls = [scope.url(path) for path in environment.paths]
    limits = budget(method, timeout)
    active = method == Method.ZAP_ACTIVE
    jobs: list[dict[str, Any]] = [
        {"type": "passiveScan-config", "parameters": {
            "maxAlertsPerRule": MAX_ALERTS_PER_RULE, "scanOnlyInScope": True,
            # The attack scan reports only what its attack rules find; the passive website
            # check reports header and cookie problems, so they are not counted twice.
            **({"disableAllRules": True} if active else {}),
        }},
        {"type": "requestor", "requests": [{"url": url, "method": "GET"} for url in urls]},
        {"type": "spider", "parameters": {
            "context": CONTEXT, "url": urls[0],
            "maxDuration": limits["spider_minutes"],
            "maxDepth": SPIDER_MAX_DEPTH, "maxChildren": SPIDER_MAX_CHILDREN,
            "postForm": active,
        }},
        # No own limit: a passive scan cut short here would go unreported; the plan
        # maxDuration stops it with a warning instead.
        {"type": "passiveScan-wait", "parameters": {}},
    ]
    if active:
        jobs.append({
            "type": "activeScan",
            "parameters": {
                "context": CONTEXT,
                "maxScanDurationInMins": limits["active_minutes"],
                "maxRuleDurationInMins": limits["active_minutes"],
            },
            # ZAP's default policy without the browser-driven rules.
            "policyDefinition": {
                "defaultStrength": "medium", "defaultThreshold": "medium",
                "rules": [{"id": rule, "threshold": "off"} for rule in BROWSER_RULES],
            },
        })
    jobs.append({"type": "export", "alwaysRun": True, "parameters": {
        "context": CONTEXT, "type": "yaml", "source": "sitestree",
        "fileName": str(work / SITES_TREE),
    }})
    jobs.append({"type": "report", "alwaysRun": True, "parameters": {
        "template": "traditional-json", "reportDir": str(work), "reportFile": REPORT,
        "displayReport": False,
    }})
    return {
        "env": {
            "contexts": [{
                "name": CONTEXT, "urls": urls,
                "includePaths": [scope.include], "excludePaths": [scope.exclude],
            }],
            "parameters": {
                "failOnError": True, "failOnWarning": False, "continueOnFailure": False,
                "progressToStdout": True, "maxDuration": limits["plan_seconds"],
            },
        },
        "jobs": jobs,
    }


def _directory(path: Path, name: str) -> Path:
    try:
        resolved = path.resolve(strict=True)
        info = resolved.lstat()
    except (OSError, RuntimeError):
        raise RegistrationError(f"The ZAP {name} component directory does not exist.") from None
    if is_link(info) or not stat.S_ISDIR(info.st_mode):
        raise RegistrationError(f"The ZAP {name} component must be a directory, not a link.")
    return resolved


def _jar(zap: Path, error: type[Exception]) -> tuple[Path, str]:
    try:
        jars = [(entry, match.group(1)) for entry in zap.iterdir() if (match := _JAR.match(entry.name))]
        if len(jars) != 1:
            raise error("The ZAP directory must contain exactly one zap-<version>.jar.")
        jar, version = jars[0]
        info = jar.lstat()
    except OSError:
        raise error("The ZAP directory cannot be read.") from None
    if is_link(info) or not stat.S_ISREG(info.st_mode):
        raise error("The ZAP jar must be a regular file, not a link.")
    return jar, version


def _addons(zap: Path) -> None:
    try:
        names = [entry.name for entry in (zap / "plugin").iterdir()]
    except OSError:
        raise RegistrationError("The ZAP directory has no readable plugin directory.") from None
    found: dict[str, list[str]] = {}
    for name in names:
        match = _ADDON.match(name)
        if match:
            found.setdefault(match.group(1), []).append(match.group(2))
    missing = sorted(REQUIRED_ADDONS - set(found))
    if missing:
        raise RegistrationError(f"The ZAP installation lacks required add-ons: {', '.join(missing)}.")
    try:
        # ZAP loads the newest copy when several versions of an add-on are present.
        automation = max(version_tuple(version) for version in found["automation"])
    except RegistrationError:
        raise RegistrationError("The ZAP automation add-on version is not recognised.") from None
    if automation < MIN_AUTOMATION:
        raise RegistrationError(
            f"The ZAP automation add-on is too old ({'.'.join(map(str, automation))}); "
            f"{'.'.join(map(str, MIN_AUTOMATION))} or later is required. Install ZAP 2.17.1 or "
            "later, or put a newer automation add-on in the plugin folder of the ZAP installation."
        )


def _java_name() -> str:
    return "java.exe" if sys.platform == "win32" else "java"


def _same_path(left: Path | str, right: Path | str) -> bool:
    return os.path.normcase(os.path.normpath(str(left))) == os.path.normcase(os.path.normpath(str(right)))


def _command(executable: str, zap: Path, jar: Path, work: Path, heap_mb: str,
             tail: tuple[str, ...]) -> tuple[str, ...]:
    configs: list[str] = []
    for key, value in _CONFIG:
        configs += ["-config", f"{key}={value}"]
    return (
        executable,
        f"-Xmx{heap_mb}m", "-XX:-UsePerfData", "-XX:+DisableAttachMechanism",
        "-Djava.awt.headless=true", "-Dfile.encoding=UTF-8",
        "-Duser.language=en", "-Duser.country=GB",
        f"-Duser.home={work / 'home'}", f"-Djava.io.tmpdir={work / 'tmp'}",
        f"-Dpolyglot.engine.userResourceCache={work / RESOURCE_CACHE}",
        "-jar", str(jar),
        "-cmd", "-silent", "-installdir", str(zap), "-dir", str(work / HOME),
        *configs, *tail,
    )


def _read_yaml(path: Path) -> Any:
    data = runner.read_bounded(path, MAX_TREE_BYTES)
    try:
        return yaml.load(data, Loader=_NoAliasLoader)  # noqa: S506 - safe loader subclass
    except yaml.YAMLError:
        raise AdapterError("The ZAP sites tree is not valid YAML.") from None


def _normal_url(url: str) -> str | None:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc:
        return None
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path or '/'}{query}"


def sites_tree(path: Path, scope: Scope) -> tuple[set[tuple[str, str]], dict[str, list[int]]]:
    """Return responded (method, URL) pairs in scope and the GET status codes per URL path."""
    document = _read_yaml(path)
    if not isinstance(document, list):
        raise AdapterError("The ZAP sites tree is not a list.")
    responded: set[tuple[str, str]] = set()
    statuses: dict[str, list[int]] = {}
    pending = list(document)
    while pending:
        node = pending.pop()
        if not isinstance(node, dict):
            raise AdapterError("A ZAP sites tree node is malformed.")
        children = node.get("children", [])
        if children is None:
            children = []
        if not isinstance(children, list):
            raise AdapterError("A ZAP sites tree node has malformed children.")
        pending.extend(children)
        if len(pending) > 1_000_000:
            raise AdapterError("The ZAP sites tree is too large.")
        url, method, status = node.get("url"), node.get("method"), node.get("statusCode")
        if url is None and status is None:
            continue
        if not isinstance(url, str) or not isinstance(method, str):
            raise AdapterError("A ZAP sites tree node is malformed.")
        if status is None:
            continue
        if not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 999:
            raise AdapterError("A ZAP sites tree node has an invalid status code.")
        normal = _normal_url(url)
        if normal is None or not scope.contains(url):
            continue
        responded.add((method.upper(), normal))
        if method.upper() == "GET":
            statuses.setdefault(unquote(urlsplit(normal).path), []).append(status)
    return responded, statuses


def unanswered(environment: Environment, statuses: dict[str, list[int]]) -> list[str]:
    """Configured paths without a GET response whose status is below 400."""
    return [
        path for path in environment.paths
        if not any(code < 400 for code in statuses.get(unquote(path), []))
    ]


def _strip_html(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = html.unescape(_TAG.sub(" ", value))
    return " ".join(text.split()) or None


def _text(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise AdapterError(f"A ZAP alert has a malformed {field}.")
    return value


def findings(report: object, scope: Scope, version: str) -> tuple[RawFinding, ...]:
    """Map a traditional-json report to raw findings; evidence fields are never read."""
    if not isinstance(report, dict) or not isinstance(report.get("site"), list):
        raise AdapterError("The ZAP report has an unexpected structure.")
    if report.get("@version") != version:
        raise AdapterError("The ZAP report was produced by a different ZAP version.")
    results: dict[tuple[str, str, str, str], RawFinding] = {}
    for site in report["site"]:
        if not isinstance(site, dict) or not isinstance(site.get("alerts"), list):
            raise AdapterError("A ZAP report site is malformed.")
        for alert in site["alerts"]:
            if not isinstance(alert, dict) or not isinstance(alert.get("instances"), list):
                raise AdapterError("A ZAP alert is malformed.")
            plugin = _text(alert.get("pluginid"), "plugin id")
            reference = alert.get("alertRef", plugin)
            risk = _text(alert.get("riskcode"), "risk code")
            confidence = _text(alert.get("confidence"), "confidence")
            name = _text(alert.get("name", alert.get("alert")), "name")
            cwe = _text(alert.get("cweid", "-1"), "CWE id")
            if (
                not _PLUGIN_ID.match(plugin) or not isinstance(reference, str)
                or not _ALERT_REF.match(reference) or risk not in _SEVERITY
                or confidence not in _CONFIDENCES or not _CWE.match(cwe)
            ):
                raise AdapterError("A ZAP alert has invalid metadata.")
            if confidence == FALSE_POSITIVE:
                continue
            remediation = _strip_html(alert.get("solution"))
            for instance in alert["instances"]:
                if not isinstance(instance, dict):
                    raise AdapterError("A ZAP alert instance is malformed.")
                uri = instance.get("uri")
                method = instance.get("method")
                param = instance.get("param", "")
                if not isinstance(uri, str) or not isinstance(method, str) or not isinstance(param, str):
                    raise AdapterError("A ZAP alert instance is malformed.")
                method = method.upper()
                if not _METHOD.match(method):
                    raise AdapterError("A ZAP alert instance has an invalid method.")
                normal = _normal_url(uri)
                if normal is None or not scope.contains(uri):
                    continue
                url_path = urlsplit(normal).path
                # Parameter names come from the target; only their hash enters the fingerprint.
                discriminator = hashlib.sha256(f"{method}\0{param}".encode()).hexdigest()[:32]
                key = (reference, url_path, method, discriminator)
                results.setdefault(key, RawFinding(
                    rule_id=f"zap-{reference}",
                    severity=_SEVERITY[risk],
                    title=name,
                    url_path=url_path,
                    cwe=(int(cwe),) if int(cwe) > 0 else (),
                    remediation=remediation,
                    discriminator=discriminator,
                ))
    return tuple(results[key] for key in sorted(results))


def _explain(kind: str, match: re.Match[bytes]) -> str:
    """LEAS's sentence for a recognized plan message: what happened and what to do.

    Only a job name from LEAS's own plan and numbers parsed from the message are used.
    """
    groups = match.groupdict()
    raw = groups.get("job")
    # The name shown is LEAS's constant, never ZAP's bytes.
    job = next((name for name in sorted(PLAN_JOBS) if raw == name.encode()), None)
    of_job = f" of its {job} job" if job else " in LEAS's plan"

    def number(name: str) -> int:
        return int(groups[name].replace(b",", b""))

    if kind == "status":
        code = number("code")
        if 300 <= code < 400:
            what, advice = " (a redirect)", "configure the address it redirects to"
        elif code in (401, 403):
            what, advice = " (login needed or access denied)", "configure pages that open without login"
        elif code in (404, 410):
            what, advice = " (not found)", "check the configured page paths"
        elif 500 <= code < 600:
            what, advice = " (server error)", "check that the website works"
        else:
            what, advice = "", "check that the page opens normally in a browser"
        return f"ZAP got status {code}{what} instead of 200 from a configured page; {advice}."
    if kind == "time":
        return (
            f"ZAP stopped at its time limit of {number('seconds')} seconds before the scan "
            "finished; raise the scan timeout."
        )
    if kind == "few":
        found = number("found")
        return (
            f"{f'The {job} job' if job else 'ZAP'} found only {found} URL{'' if found == 1 else 's'}, "
            f"fewer than the {number('least')} expected; check that the configured pages link to "
            "the rest of the website."
        )
    if kind == "setting":
        return f"ZAP did not recognize a setting{of_job}; {_UPDATE}"
    if kind == "value":
        return f"ZAP rejected a setting value{of_job}; {_UPDATE}"
    if kind == "rule":
        scan = "passive" if groups["scan"] == b"passive" else "active"
        rule = f"{scan} scan rule {number('rule')}" if groups["rule"] else f"a {scan} scan rule"
        return f"ZAP does not have {rule} that LEAS's plan names; {_UPDATE}"
    if kind == "jobtype":
        return f"ZAP does not have {f'the {job} job' if job else 'a job'} that LEAS's plan uses; {_UPDATE}"
    if kind == "internal":
        return (
            f"ZAP had an internal error{f' in its {job} job' if job else ''}; run the check again, "
            "and update ZAP if it happens again."
        )
    return {
        "host": "ZAP could not find the website's host name; check the environment address and "
                "this computer's network.",
        "connect": "ZAP could not connect to a configured page; check that the website is running "
                   "and reachable from this computer.",
        "address": "ZAP rejected the address of a configured page; check the environment address "
                   "and page paths.",
        "duration": "ZAP's automation add-on is too old to know the maxDuration setting; install "
                    "ZAP 2.17.1 or later and register it again.",
        "configs": f"ZAP reported problems while applying its settings; {_UPDATE}",
        "export": f"ZAP could not save the list of pages it tested; {_AGAIN}",
        "report": f"ZAP could not write its report; {_AGAIN}",
        "file": f"ZAP could not read or write one of its files; {_AGAIN}",
    }[kind]


def _hidden(count: int, unknown: int) -> str:
    one = count == 1
    if unknown == count:
        why = f"because {'it' if one else 'they'} may contain private information"
    elif unknown == 0:
        why = "to keep this text short"
    else:
        why = "to keep this text short and private"
    return f"{count} other ZAP {'message was' if one else 'messages were'} hidden {why}."


def plan_messages(stdout: bytes, header: re.Pattern[bytes], room: int = DETAIL_LIMIT) -> str:
    """Explain the plan messages under the header in at most room characters.

    ZAP's text can hold addresses, paths and names, so it is never copied: recognized
    messages become LEAS's own sentences, most useful first and each once, and the rest are
    only counted.
    """
    start = header.search(stdout)
    if start is None:
        return ""
    known: dict[str, tuple[int, int]] = {}
    unknown = 0
    for line in stdout[start.end():start.end() + 64 * 1024].splitlines()[1:]:
        if not line.startswith(b"\t"):
            break
        text = line[1:].rstrip()
        found = next(((kind, match) for kind, pattern in _PLAN_LINES
                      if (match := pattern.fullmatch(text))), None)
        if found is None:
            unknown += 1
            continue
        known.setdefault(_explain(*found), (_PLAN_ORDER.index(found[0]), len(known)))
    ranked = sorted(known, key=known.__getitem__)
    shown = min(len(ranked), MAX_PLAN_MESSAGES)
    while True:
        parts = ranked[:shown]
        if unknown + len(ranked) > shown:
            parts.append(_hidden(unknown + len(ranked) - shown, unknown))
        detail = "".join(f" {part}" for part in parts)
        # The first explanation stays even when it does not fit; the caller's limit cuts it.
        if shown <= 1 or len(detail) <= room:
            return detail
        shown -= 1


def plan_status(stdout: bytes, exit_code: int) -> str:
    """Return succeeded, warnings or failed from ZAP's exit status and its plan summary."""
    if exit_code == 1 and _FAILED.search(stdout):
        return "failed"
    if exit_code == 2 and _WARNED.search(stdout) and not _FAILED.search(stdout):
        return "warnings"
    if exit_code == 0 and _SUCCEEDED.search(stdout) and not _FAILED.search(stdout):
        return "succeeded"
    raise AdapterError("ZAP did not report a consistent automation plan result.")


def active_scan_cut(work: Path) -> bool | None:
    """True when a rule was stopped or skipped for time, None when no rule completed."""
    logs = [work / HOME / name for name in LOG_FILES if (work / HOME / name).is_file()]
    if not logs:
        raise AdapterError("ZAP did not write its log file.")
    completed = False
    for log in logs:
        data = runner.read_bounded(log, MAX_LOG_BYTES)
        if _RULE_CUT.search(data):
            return True
        completed = completed or _RULE_DONE.search(data) is not None
    return None if not completed else False


class ZapAdapter(Adapter):
    tool = ToolId.ZAP
    display_name = "ZAP"
    methods = {Method.ZAP_BASELINE: Authorization.PASSIVE, Method.ZAP_ACTIVE: Authorization.ACTIVE}
    supported_versions = ((2, 17, 0), (3, 0, 0))

    def time_needed(self, method: Method, files: frozenset[str]) -> float:
        return ACTIVE_SECONDS if method == Method.ZAP_ACTIVE else 0.0

    def normalize(self, request: RegistrationRequest) -> NormalizedRegistration:
        if request.data_dir is not None:
            raise RegistrationError("ZAP takes no data directory.")
        if set(request.components) != {"zap", "jdk"}:
            raise RegistrationError(
                "ZAP requires exactly two components: zap, the ZAP installation directory, "
                "and jdk, the Java runtime home that contains the registered java executable."
            )
        unknown = set(request.settings) - {"heap-mb"}
        if unknown:
            raise RegistrationError("ZAP accepts only the heap-mb setting.")
        heap = request.settings.get("heap-mb", str(DEFAULT_HEAP_MB))
        if not _HEAP.match(heap) or not HEAP_RANGE[0] <= int(heap) <= HEAP_RANGE[1]:
            raise RegistrationError(
                f"The heap-mb setting must be a whole number from {HEAP_RANGE[0]} to {HEAP_RANGE[1]}."
            )
        jdk = _directory(request.components["jdk"], "jdk")
        if not _same_path(request.executable, jdk / "bin" / _java_name()):
            raise RegistrationError(
                f"The registered executable must be bin/{_java_name()} inside the jdk component."
            )
        zap = _directory(request.components["zap"], "zap")
        _jar(zap, RegistrationError)
        _addons(zap)
        return NormalizedRegistration({"jdk": jdk, "zap": zap}, {"heap-mb": heap})

    def version_invocation(
        self, executable: Path, normalized: NormalizedRegistration, work: Path
    ) -> Invocation:
        zap = normalized.components["zap"]
        jar, _ = _jar(zap, RegistrationError)
        heap = normalized.settings.get("heap-mb", str(DEFAULT_HEAP_MB))
        return Invocation(_command(str(executable), zap, jar, work, heap, ("-version",)), work, env=_ENV)

    def parse_version(self, stdout: bytes, stderr: bytes) -> str:
        versions = _VERSION_LINE.findall(stdout)
        if not versions:
            raise RegistrationError("ZAP did not report a version.")
        return versions[-1].decode()

    def _components(self, registration: ToolRegistration) -> tuple[Path, Path]:
        paths = {c.name: Path(c.path) for c in registration.components}
        if set(paths) != {"zap", "jdk"}:
            raise AdapterError("The ZAP registration is incomplete.")
        if not _same_path(registration.executable, paths["jdk"] / "bin" / _java_name()):
            raise AdapterError("The registered executable is not the jdk component's java.")
        return paths["zap"], paths["jdk"]

    def prepare(self, context: ScanContext, registration: ToolRegistration) -> Invocation:
        environment = _environment(context)
        zap, _ = self._components(registration)
        jar, version = _jar(zap, AdapterError)
        if version != registration.version:
            raise AdapterError("The ZAP jar does not match the registered version.")
        heap = registration.setting("heap-mb") or str(DEFAULT_HEAP_MB)
        if not _HEAP.match(heap):
            raise AdapterError("The ZAP registration has an invalid heap setting.")
        plan = build_plan(environment, context.method, context.work, context.timeout)
        (context.work / PLAN).write_text(
            yaml.safe_dump(plan, sort_keys=False, default_flow_style=False, width=1_000_000),
            encoding="utf-8",
        )
        return Invocation(
            _command(registration.executable, zap, jar, context.work, heap,
                     ("-autorun", str(context.work / PLAN))),
            context.work,
            env=_ENV,
            # 0: plan succeeded, 1: plan errors, 2: plan warnings; interpret decides.
            success_codes=frozenset({0, 1, 2}),
        )

    def interpret(
        self, context: ScanContext, registration: ToolRegistration, outcome: ProcessOutcome
    ) -> ScanResult:
        environment = _environment(context)
        scope = Scope(environment.base_url)
        stdout = runner.read_bounded(outcome.stdout, MAX_STDOUT_BYTES)
        status = plan_status(stdout, outcome.exit_code)
        # Export and report always run, so the sites tree exists even after plan errors.
        responded, statuses = sites_tree(context.work / SITES_TREE, scope)
        missing = len(unanswered(environment, statuses))
        if missing:
            return ScanResult(False, (), 0, (
                f"ZAP received no successful response from {missing} of "
                f"{len(environment.paths)} configured environment paths."
            ))
        if status == "failed":
            head = "The ZAP automation plan reported errors."
            return ScanResult(False, (), 0, head + plan_messages(stdout, _FAILED, DETAIL_LIMIT - len(head)))
        if _OUT_OF_TIME.search(stdout):
            return ScanResult(False, (), 0, (
                "ZAP reached its time budget before the scan finished; raise the scan timeout."
            ))
        if status == "warnings":
            head = "The ZAP automation plan reported warnings, so the scan may not have run as planned."
            return ScanResult(False, (), 0, head + plan_messages(stdout, _WARNED, DETAIL_LIMIT - len(head)))
        if context.method == Method.ZAP_ACTIVE:
            cut = active_scan_cut(context.work)
            if cut is None:
                return ScanResult(False, (), 0, "The ZAP active scan did not run any scan rule.")
            if cut:
                return ScanResult(False, (), 0, (
                    "The ZAP active scan stopped before every scan rule finished; "
                    "raise the scan timeout."
                ))
        try:
            report = json.loads(runner.read_bounded(context.work / REPORT_FILE, MAX_REPORT_BYTES))
        except ValueError:
            raise AdapterError("The ZAP report is not valid JSON.") from None
        return ScanResult(
            True, findings(report, scope, registration.version), len(responded), note=NOT_LOGGED_IN
        )
