"""Playwright page checks and axe-core accessibility checks against a registered environment.

Both methods run a LEAS-authored Node.js script (``assets/playwright/leas-browser.mjs``)
with the registered Node.js executable and a hash-pinned toolchain directory that holds
``playwright-core`` and ``axe-core``. The browser is an installed Chromium-based browser
selected by channel; it is not part of the toolchain and is not hash-pinned, so its version
is reported by the script and recorded in the result artifact.

A page that fails to load is a finding for ``playwright``. When no configured page can be
reached at all, nothing was verified and the result is incomplete. For ``axe-core`` every
configured page must load with a status below 400 and be analysed, else the result is
incomplete: an unreachable or broken page can never pass an accessibility check.
"""

from __future__ import annotations

import json
import re
import stat
from importlib.resources import files
from pathlib import Path
from typing import Any

from ..discovery import is_link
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
    version_tuple,
)

CHANNELS = ("msedge", "chrome")
DEFAULT_CHANNEL = "msedge"
AXE_TAGS = ("wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa")
# axe-core 4.8 is the first release whose WCAG 2.2 rules are stable under the wcag22aa tag.
AXE_VERSIONS = ((4, 8, 0), (5, 0, 0))
CONFIG_FORMAT = "leas-browser-config/1"
RESULTS_FORMAT = "leas-browser-results/1"
SCRIPT = "leas-browser.mjs"
CONFIG = "leas-browser.json"
RESULTS = "leas-browser-results.json"
MAX_RESULTS_BYTES = 4 * 1024**2
# Files the runner script loads from the toolchain; their absence makes a registration useless.
_REQUIRED = (
    ("playwright-core", "package.json"),
    ("playwright-core", "index.mjs"),
    ("axe-core", "package.json"),
    ("axe-core", "axe.min.js"),
)
# Side-effect free: reads two package manifests and prints their versions.
_VERSION_SCRIPT = (
    "const fs=require('fs'),path=require('path');const root=process.argv[1];"
    "for(const name of ['playwright-core','axe-core']){"
    "const p=JSON.parse(fs.readFileSync(path.join(root,'node_modules',name,'package.json'),'utf8'));"
    "process.stdout.write(name+' '+String(p.version)+'\\n');}"
)
_PLAYWRIGHT_VERSION = re.compile(rb"^playwright-core (\d+\.\d+\.\d+)\r?$", re.MULTILINE)
_AXE_VERSION = re.compile(rb"^axe-core (\d+\.\d+\.\d+)\r?$", re.MULTILINE)
_SEMVER = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,6}$")
_BROWSER_VERSION = re.compile(r"^\d{1,4}(\.\d{1,6}){1,3}$")
_RULE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_HELP_URL = re.compile(r"^https://dequeuniversity\.com/rules/axe/\d{1,3}\.\d{1,3}/([a-z0-9-]{1,64})$")
_PAGE_KEYS = frozenset({
    "path", "navigation", "failure", "status", "page_errors", "console_errors",
    "blocked_requests", "axe",
})
_RESULT_KEYS = frozenset({
    "format", "status", "method", "channel", "browser_version", "playwright_version",
    "axe_version", "sink_connections", "pages",
})
NAVIGATION_FAILURES = frozenset({
    "connection-refused", "connection-reset", "unreachable", "name-not-resolved", "timeout",
    "empty-response", "invalid-response", "redirect-loop", "blocked-origin", "aborted",
    "network-error", "no-response", "invalid-path", "other",
})
ERROR_CATEGORIES = frozenset({
    "Error", "TypeError", "ReferenceError", "SyntaxError", "RangeError", "URIError",
    "EvalError", "AggregateError", "DOMException", "other",
})
IMPACT_SEVERITY = {
    "critical": FindingSeverity.CRITICAL,
    "serious": FindingSeverity.HIGH,
    "moderate": FindingSeverity.MEDIUM,
    "minor": FindingSeverity.LOW,
    None: FindingSeverity.MEDIUM,
}
_MAX_COUNT = 10**6


def _count(value: object, low: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= _MAX_COUNT:
        raise AdapterError("The browser results contain an invalid count.")
    return value


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _toolchain(path: Path) -> Path:
    try:
        resolved = path.resolve(strict=True)
        info = resolved.lstat()
    except (OSError, RuntimeError):
        raise RegistrationError("The Playwright toolchain directory does not exist.") from None
    if is_link(info) or not stat.S_ISDIR(info.st_mode):
        raise RegistrationError("The Playwright toolchain must be a directory, not a link.")
    for package, name in _REQUIRED:
        candidate = resolved / "node_modules" / package / name
        try:
            entry = candidate.lstat()
        except OSError:
            raise RegistrationError(
                "The Playwright toolchain must contain node_modules/playwright-core and "
                "node_modules/axe-core."
            ) from None
        if is_link(entry) or not stat.S_ISREG(entry.st_mode):
            raise RegistrationError("The Playwright toolchain contains a linked or unusual file.")
    return resolved


class PlaywrightAdapter(Adapter):
    tool = ToolId.PLAYWRIGHT
    display_name = "Playwright"
    methods = {Method.PLAYWRIGHT: Authorization.PASSIVE, Method.AXE_CORE: Authorization.PASSIVE}
    supported_versions = ((1, 40, 0), (2, 0, 0))

    def normalize(self, request: RegistrationRequest) -> NormalizedRegistration:
        if request.data_dir is not None:
            raise RegistrationError("Playwright takes no data directory.")
        if set(request.components) != {"toolchain"}:
            raise RegistrationError(
                "Playwright requires exactly one component: toolchain, the directory that "
                "holds node_modules/playwright-core and node_modules/axe-core."
            )
        unknown = set(request.settings) - {"channel"}
        if unknown:
            raise RegistrationError("Playwright accepts only the channel setting.")
        channel = request.settings.get("channel", DEFAULT_CHANNEL)
        if channel not in CHANNELS:
            raise RegistrationError("The Playwright channel must be msedge or chrome.")
        return NormalizedRegistration(
            {"toolchain": _toolchain(request.components["toolchain"])}, {"channel": channel}
        )

    def version_invocation(
        self, executable: Path, normalized: NormalizedRegistration, work: Path
    ) -> Invocation:
        return Invocation(
            (str(executable), "-e", _VERSION_SCRIPT, str(normalized.components["toolchain"])), work
        )

    def parse_version(self, stdout: bytes, stderr: bytes) -> str:
        playwright = _PLAYWRIGHT_VERSION.search(stdout)
        axe = _AXE_VERSION.search(stdout)
        if playwright is None or axe is None:
            raise RegistrationError("The toolchain did not report playwright-core and axe-core versions.")
        low, high = AXE_VERSIONS
        if not low <= version_tuple(axe.group(1).decode()) < high:
            raise RegistrationError(
                f"axe-core {axe.group(1).decode()} is outside the supported range "
                f"{'.'.join(map(str, low))} to below {'.'.join(map(str, high))}."
            )
        return playwright.group(1).decode()

    def prepare(self, context: ScanContext, registration: ToolRegistration) -> Invocation:
        environment = context.environment
        if environment is None:
            raise AdapterError("Browser checks need a registered environment.")
        if context.method not in self.methods:
            raise AdapterError("The method does not belong to the Playwright adapter.")
        toolchain = next((c.path for c in registration.components if c.name == "toolchain"), None)
        channel = registration.setting("channel")
        if toolchain is None or channel not in CHANNELS:
            raise AdapterError("The Playwright registration is incomplete.")
        script = context.work / SCRIPT
        script.write_bytes(
            files("leas.scanners").joinpath("assets", "playwright", SCRIPT).read_bytes()
        )
        pages = len(environment.paths)
        # Each page gets a navigation and, for axe-core, an analysis within the run timeout.
        page_seconds = min(60.0, max(5.0, (context.timeout - 30.0) / (2 * pages)))
        launch_seconds = min(60.0, max(10.0, context.timeout / 4))
        config = {
            "format": CONFIG_FORMAT,
            "base_url": environment.base_url,
            "paths": list(environment.paths),
            "method": context.method.value,
            "channel": channel,
            "toolchain": toolchain,
            "axe_tags": list(AXE_TAGS),
            "page_timeout_ms": int(page_seconds * 1000),
            "launch_timeout_ms": int(launch_seconds * 1000),
            "results": str(context.work / RESULTS),
        }
        (context.work / CONFIG).write_text(json.dumps(config), encoding="utf-8")
        return Invocation(
            (registration.executable, str(script), str(context.work / CONFIG)),
            context.work,
            env={
                "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD": "1",
                "PLAYWRIGHT_BROWSERS_PATH": str(context.work / "none"),
            },
        )

    def interpret(
        self, context: ScanContext, registration: ToolRegistration, outcome: ProcessOutcome
    ) -> ScanResult:
        environment = context.environment
        if environment is None:
            raise AdapterError("Browser checks need a registered environment.")
        try:
            report = json.loads(runner.read_bounded(context.work / RESULTS, MAX_RESULTS_BYTES))
        except ValueError:
            raise AdapterError("The browser results are not valid JSON.") from None
        pages = self._validate(report, context, registration, tuple(environment.paths))
        if report["status"] == "browser-unavailable":
            return ScanResult(False, (), 0, "The registered browser channel could not be started.")
        artifact = self._artifact(report, pages)
        if context.method == Method.PLAYWRIGHT:
            return self._page_findings(pages, artifact)
        return self._axe_findings(pages, artifact)

    def _validate(
        self, report: object, context: ScanContext, registration: ToolRegistration,
        paths: tuple[str, ...],
    ) -> list[dict[str, Any]]:
        if not isinstance(report, dict) or set(report) != _RESULT_KEYS:
            raise AdapterError("The browser results have an unexpected structure.")
        if (
            report["format"] != RESULTS_FORMAT
            or report["method"] != context.method.value
            or report["channel"] != registration.setting("channel")
            or report["status"] not in ("completed", "browser-unavailable")
        ):
            raise AdapterError("The browser results do not match the requested run.")
        # The toolchain that ran must be the one whose version was registered.
        if report["playwright_version"] != registration.version:
            raise AdapterError("The browser results come from an unregistered Playwright version.")
        axe = report["axe_version"]
        if not isinstance(axe, str) or not _SEMVER.match(axe):
            raise AdapterError("The browser results report an invalid axe-core version.")
        low, high = AXE_VERSIONS
        if not low <= version_tuple(axe) < high:
            raise AdapterError("The browser results report an unsupported axe-core version.")
        _count(report["sink_connections"])
        pages = report["pages"]
        if not isinstance(pages, list):
            raise AdapterError("The browser results have no page list.")
        if report["status"] == "browser-unavailable":
            if pages or report["browser_version"] is not None:
                raise AdapterError("The browser results are inconsistent.")
            return []
        browser = report["browser_version"]
        if not isinstance(browser, str) or not _BROWSER_VERSION.match(browser):
            raise AdapterError("The browser results report an invalid browser version.")
        if len(pages) != len(paths):
            raise AdapterError("The browser results do not cover every configured page.")
        for page, path in zip(pages, paths, strict=True):
            self._validate_page(page, path, context.method)
        return pages

    def _validate_page(self, page: object, path: str, method: Method) -> None:
        if not isinstance(page, dict) or set(page) != _PAGE_KEYS or page["path"] != path:
            raise AdapterError("A browser page result is malformed.")
        errors = page["page_errors"]
        if not isinstance(errors, dict) or not errors.keys() <= ERROR_CATEGORIES:
            raise AdapterError("A browser page result has malformed script errors.")
        for value in errors.values():
            _count(value, 1)
        _count(page["console_errors"])
        _count(page["blocked_requests"])
        status = page["status"]
        if page["navigation"] == "ok":
            if page["failure"] is not None or not (
                isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599
            ):
                raise AdapterError("A browser page result has an invalid status.")
        elif page["navigation"] == "failed":
            if page["failure"] not in NAVIGATION_FAILURES or status is not None or page["axe"] is not None:
                raise AdapterError("A browser page result has an invalid failure.")
        else:
            raise AdapterError("A browser page result has an invalid navigation state.")
        axe = page["axe"]
        analysed = method == Method.AXE_CORE and page["navigation"] == "ok" and status < 400
        if not analysed:
            if axe is not None:
                raise AdapterError("A browser page result has unexpected accessibility data.")
            return
        if not isinstance(axe, dict) or set(axe) != {"status", "violations"}:
            raise AdapterError("A browser page result has malformed accessibility data.")
        violations = axe["violations"]
        if axe["status"] not in ("ok", "failed") or not isinstance(violations, list):
            raise AdapterError("A browser page result has malformed accessibility data.")
        if axe["status"] == "failed" and violations:
            raise AdapterError("A failed accessibility analysis reported violations.")
        seen: set[str] = set()
        for violation in violations:
            if not isinstance(violation, dict) or set(violation) != {"id", "impact", "nodes", "help_url"}:
                raise AdapterError("An accessibility violation is malformed.")
            rule = violation["id"]
            if not isinstance(rule, str) or not _RULE.match(rule) or rule in seen:
                raise AdapterError("An accessibility violation has an invalid rule.")
            seen.add(rule)
            if violation["impact"] not in IMPACT_SEVERITY:
                raise AdapterError("An accessibility violation has an invalid impact.")
            _count(violation["nodes"], 1)
            help_url = violation["help_url"]
            if help_url is not None:
                match = _HELP_URL.match(help_url) if isinstance(help_url, str) else None
                if match is None or match.group(1) != rule:
                    raise AdapterError("An accessibility violation has an invalid help link.")

    @staticmethod
    def _artifact(report: dict[str, Any], pages: list[dict[str, Any]]) -> bytes:
        # Rebuilt from validated fields only, so it carries no page content.
        summary = {
            "format": "leas-browser-summary/1",
            "method": report["method"],
            "channel": report["channel"],
            "browser_version": report["browser_version"],
            "playwright_version": report["playwright_version"],
            "axe_version": report["axe_version"],
            "blocked_connections": report["sink_connections"],
            "pages": [
                {
                    "path": page["path"],
                    "navigation": page["navigation"],
                    "failure": page["failure"],
                    "status": page["status"],
                    "page_errors": dict(sorted(page["page_errors"].items())),
                    "console_errors": page["console_errors"],
                    "blocked_requests": page["blocked_requests"],
                    "axe": None if page["axe"] is None else {
                        "status": page["axe"]["status"],
                        "violations": [
                            {"id": v["id"], "impact": v["impact"], "nodes": v["nodes"]}
                            for v in page["axe"]["violations"]
                        ],
                    },
                }
                for page in pages
            ],
        }
        return json.dumps(summary, sort_keys=True, separators=(",", ":")).encode()

    @staticmethod
    def _page_findings(pages: list[dict[str, Any]], artifact: bytes) -> ScanResult:
        reached = [page for page in pages if page["navigation"] == "ok"]
        if not reached:
            return ScanResult(False, (), 0, "No configured page of the environment could be loaded.")
        findings = []
        for page in pages:
            path = page["path"]
            if page["navigation"] == "failed":
                findings.append(RawFinding(
                    rule_id="pw-navigation-failed", severity=FindingSeverity.HIGH,
                    title=f"Page could not be loaded ({page['failure']})", url_path=path,
                    remediation="Make the page reachable from the configured environment origin.",
                    discriminator=path,
                ))
                continue
            status = page["status"]
            if status >= 400:
                findings.append(RawFinding(
                    rule_id="pw-http-status",
                    severity=FindingSeverity.HIGH if status >= 500 else FindingSeverity.MEDIUM,
                    title=f"Page returned HTTP status {status}", url_path=path,
                    remediation="Serve the page successfully or remove it from the environment paths.",
                    discriminator=path,
                ))
            errors = sum(page["page_errors"].values())
            if errors:
                kinds = ", ".join(sorted(page["page_errors"]))
                findings.append(RawFinding(
                    rule_id="pw-page-error", severity=FindingSeverity.MEDIUM,
                    title=f"Page raised {_plural(errors, 'uncaught script error')} ({kinds})",
                    url_path=path,
                    remediation="Fix the uncaught exceptions reported in the browser console.",
                    discriminator=path,
                ))
            if page["console_errors"]:
                findings.append(RawFinding(
                    rule_id="pw-console-error", severity=FindingSeverity.LOW,
                    title=f"Page logged {_plural(page['console_errors'], 'console error')}",
                    url_path=path,
                    remediation="Resolve the errors the page writes to the browser console.",
                    discriminator=path,
                ))
        return ScanResult(
            True, tuple(findings), len(reached),
            artifact=artifact, artifact_media_type="application/json",
        )

    @staticmethod
    def _axe_findings(pages: list[dict[str, Any]], artifact: bytes) -> ScanResult:
        analysed = [
            page for page in pages if page["axe"] is not None and page["axe"]["status"] == "ok"
        ]
        if len(analysed) != len(pages):
            missing = len(pages) - len(analysed)
            return ScanResult(
                False, (), len(analysed),
                f"{missing} of {len(pages)} configured pages could not be loaded and analysed "
                "for accessibility.",
            )
        findings = []
        for page in analysed:
            path = page["path"]
            for violation in page["axe"]["violations"]:
                rule = violation["id"]
                help_url = violation["help_url"]
                findings.append(RawFinding(
                    rule_id=f"axe-{rule}",
                    severity=IMPACT_SEVERITY[violation["impact"]],
                    title=f"Accessibility violation {rule} ({_plural(violation['nodes'], 'element')})",
                    url_path=path,
                    remediation=None if help_url is None else f"See {help_url}",
                    discriminator=path,
                ))
        return ScanResult(
            True, tuple(findings), len(analysed),
            artifact=artifact, artifact_media_type="application/json",
        )
