"""Playwright adapter: page checks (playwright) and accessibility checks (axe-core).

Live tests drive a real browser through the registered toolchain. They run when both
variables are set and are skipped otherwise:

  LEAS_TEST_NODE                 path to node.exe (Node.js 20 or later)
  LEAS_TEST_BROWSER_TOOLCHAIN    directory holding node_modules/playwright-core and
                                 node_modules/axe-core, installed with
                                 ``npm install --ignore-scripts --no-bin-links``

The browser itself is the installed Microsoft Edge (channel msedge); Playwright browser
downloads are never used. The pages under test are served by an in-process HTTP server on
127.0.0.1, and a second server stands in for a third-party origin that must never be
contacted. Non-live tests interpret results files captured from real runs of the LEAS
browser script (tests/fixtures/playwright/*.json).
"""

from __future__ import annotations

import copy
import json
import shutil
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from scanner_support import PRINCIPAL, live_tool, register, run_method

from leas.models import (
    Environment,
    FindingSeverity,
    LeasError,
    Method,
    Observation,
    ToolComponent,
    ToolId,
    ToolRegistration,
)
from leas.scanners import registry
from leas.scanners.base import (
    AdapterError,
    ProcessOutcome,
    RegistrationError,
    RegistrationRequest,
    ScanContext,
)
from leas.scanners.execute import ScanOutcome
from leas.scanners.playwright import RESULTS, PlaywrightAdapter

FIXTURES = Path(__file__).parent / "fixtures" / "playwright"
SITE = FIXTURES / "site"
CANARY = "LEAS-CANARY"
SITE_PAGES = {
    "/accessible": "accessible.html",
    "/inaccessible": "inaccessible.html",
    "/script-error": "script-error.html",
    "/third-party": "third-party.html",
}
SERVER_ERROR = (
    b'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Error</title>'
    b'<link rel="icon" href="data:,"></head><body><main><h1>Internal error</h1></main></body></html>'
)
STRICT_POLICY = (
    "default-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'none'; "
    "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)
PLAYWRIGHT_PATHS = (
    "/accessible", "/inaccessible", "/script-error", "/server-error", "/missing", "/third-party",
    "/redirect-away",
)
AXE_PATHS = ("/accessible", "/inaccessible", "/script-error", "/third-party")
EXPECTED_AXE_RULES = {"image-alt", "label", "html-has-lang", "document-title", "color-contrast"}
EXPECTED_PAGE_FINDINGS = {
    "/script-error": {
        ("pw-page-error", FindingSeverity.MEDIUM), ("pw-console-error", FindingSeverity.LOW),
    },
    "/server-error": {("pw-http-status", FindingSeverity.HIGH)},
    "/missing": {("pw-http-status", FindingSeverity.MEDIUM)},
    "/redirect-away": {("pw-navigation-failed", FindingSeverity.HIGH)},
}


# --- Fixture servers -----------------------------------------------------------------------


class _CountingServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, handler: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(("127.0.0.1", 0), handler)
        self.connections = 0
        self.requests: list[str] = []
        self.third_party = ""

    def get_request(self):  # type: ignore[no-untyped-def]
        # Counts accepted TCP connections, including ones that never send a request.
        accepted = super().get_request()
        self.connections += 1
        return accepted


class _SiteHandler(BaseHTTPRequestHandler):
    server: _CountingServer

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        self.server.requests.append(path)
        if path == "/server-error":
            self._send(500, SERVER_ERROR)
        elif path == "/redirect-away":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.third_party}/landing")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path in SITE_PAGES:
            port = self.server.third_party
            body = (SITE / SITE_PAGES[path]).read_text(encoding="utf-8")
            body = (
                body.replace("{{THIRD_PARTY_SOCKET}}", f"ws://127.0.0.1:{port}")
                .replace("{{THIRD_PARTY_NAME}}", f"http://localhost:{port}")
                .replace("{{THIRD_PARTY}}", f"http://127.0.0.1:{port}")
            )
            # A strict policy on the accessible page shows that analysis does not need inline script.
            policy = STRICT_POLICY if path == "/accessible" else None
            self._send(200, body.encode(), policy)
        else:
            self._send(404, b"<!DOCTYPE html><title>Not found</title>")

    def _send(self, status: int, body: bytes, policy: str | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if policy is not None:
            self.send_header("Content-Security-Policy", policy)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass


class _ThirdPartyHandler(BaseHTTPRequestHandler):
    server: _CountingServer

    def do_GET(self) -> None:  # noqa: N802
        self.server.requests.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_POST = do_GET  # noqa: N815

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass


class FixtureSite:
    def __init__(self) -> None:
        self.site = _CountingServer(_SiteHandler)
        self.third_party = _CountingServer(_ThirdPartyHandler)
        self.site.third_party = str(self.third_party.server_address[1])
        self.threads = [
            threading.Thread(target=server.serve_forever, daemon=True)
            for server in (self.site, self.third_party)
        ]

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.site.server_address[1]}"

    def start(self) -> FixtureSite:
        for thread in self.threads:
            thread.start()
        return self

    def stop(self) -> None:
        for server in (self.site, self.third_party):
            server.shutdown()
            server.server_close()


@contextmanager
def fixture_site() -> Iterator[FixtureSite]:
    site = FixtureSite().start()
    try:
        yield site
    finally:
        site.stop()


def closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def environment(base_url: str, paths: tuple[str, ...]) -> Environment:
    return Environment(
        name="fixture", base_url=base_url, paths=paths, isolated=True,
        addresses=("127.0.0.1",), registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
    )


def outcome_text(outcome: ScanOutcome) -> str:
    parts = [outcome.evidence.model_dump_json()]
    parts += [finding.model_dump_json() for finding in outcome.findings or ()]
    if outcome.artifact is not None:
        parts.append(outcome.artifact.decode("utf-8"))
    return "\n".join(parts)


def by_page(outcome: ScanOutcome) -> dict[str, set[tuple[str, FindingSeverity]]]:
    pages: dict[str, set[tuple[str, FindingSeverity]]] = {}
    for finding in outcome.findings or ():
        assert finding.location is not None and finding.location.url_path is not None
        pages.setdefault(finding.location.url_path, set()).add((finding.rule_id, finding.severity))
    return pages


# --- Non-live: interpretation of captured results ------------------------------------------


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def registration_for(report: dict, toolchain: str = r"C:\leas\toolchain") -> ToolRegistration:
    # A registration record only; interpretation never runs the executable or toolchain.
    return ToolRegistration(
        tool=ToolId.PLAYWRIGHT, executable=r"C:\leas\node.exe", executable_sha256="0" * 64,
        version=report["playwright_version"],
        components=(ToolComponent(name="toolchain", path=toolchain, sha256="0" * 64),),
        settings=(("channel", report["channel"]),),
        registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
    )


def interpret(tmp_path: Path, report: dict | bytes, paths: tuple[str, ...], channel: str = "msedge"):
    method = Method(report["method"]) if isinstance(report, dict) else Method.PLAYWRIGHT
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    data = report if isinstance(report, bytes) else json.dumps(report).encode()
    (work / RESULTS).write_bytes(data)
    context = ScanContext(
        method=method, requirement_id="LEAS-TEST-001", source=tmp_path, files=frozenset(),
        technologies=(), work=work, environment=environment("http://127.0.0.1:8080", paths),
        timeout=300,
    )
    # The registration that produced the captured runs, independent of any mutation.
    registered = dict(load_fixture("playwright-site.json"), channel=channel)
    outcome = ProcessOutcome(0, 1, work / "stdout.bin", work / "stderr.bin")
    return PlaywrightAdapter().interpret(context, registration_for(registered), outcome)


def findings_by_page(result) -> dict[str, set[tuple[str, FindingSeverity]]]:
    pages: dict[str, set[tuple[str, FindingSeverity]]] = {}
    for finding in result.findings:
        pages.setdefault(finding.url_path, set()).add((finding.rule_id, finding.severity))
    return pages


def test_captured_playwright_results(tmp_path: Path) -> None:
    result = interpret(tmp_path, load_fixture("playwright-site.json"), PLAYWRIGHT_PATHS)
    # The redirect to another origin is refused, so that page never produced a response.
    assert result.complete and result.coverage == len(PLAYWRIGHT_PATHS) - 1
    assert findings_by_page(result) == EXPECTED_PAGE_FINDINGS
    error = next(f for f in result.findings if f.rule_id == "pw-page-error")
    assert error.title == "Page raised 1 uncaught script error (TypeError)"
    away = next(f for f in result.findings if f.rule_id == "pw-navigation-failed")
    assert away.title == "Page could not be loaded (blocked-origin)"
    assert all(f.discriminator == f.url_path for f in result.findings)
    summary = json.loads(result.artifact)
    assert summary["browser_version"] and summary["playwright_version"]
    assert next(p for p in summary["pages"] if p["path"] == "/third-party")["blocked_requests"] > 0


def test_captured_axe_results(tmp_path: Path) -> None:
    result = interpret(tmp_path, load_fixture("axe-site.json"), AXE_PATHS)
    assert result.complete and result.coverage == len(AXE_PATHS)
    pages = findings_by_page(result)
    assert "/accessible" not in pages
    assert {rule for rule, _ in pages["/inaccessible"]} >= {f"axe-{r}" for r in EXPECTED_AXE_RULES}
    for finding in result.findings:
        assert finding.cwe == ()
        assert finding.remediation is None or finding.remediation.startswith(
            "See https://dequeuniversity.com/rules/axe/"
        )
        assert finding.title.startswith("Accessibility violation ")


def test_page_failures_make_axe_incomplete(tmp_path: Path) -> None:
    result = interpret(tmp_path, load_fixture("axe-server-error.json"), ("/accessible", "/server-error"))
    assert not result.complete and result.findings == ()
    assert result.detail == "1 of 2 configured pages could not be loaded and analysed for accessibility."


def test_unreachable_environment_is_incomplete(tmp_path: Path) -> None:
    report = load_fixture("playwright-closed-port.json")
    assert {page["failure"] for page in report["pages"]} == {"connection-refused"}
    result = interpret(tmp_path, report, ("/accessible", "/inaccessible"))
    assert not result.complete and result.findings == ()


def test_one_unreachable_page_is_a_high_finding(tmp_path: Path) -> None:
    report = load_fixture("playwright-site.json")
    report["pages"][0] = copy.deepcopy(load_fixture("playwright-closed-port.json")["pages"][0])
    result = interpret(tmp_path, report, PLAYWRIGHT_PATHS)
    assert result.complete
    failed = next(f for f in result.findings if f.url_path == "/accessible")
    assert (failed.rule_id, failed.severity) == ("pw-navigation-failed", FindingSeverity.HIGH)
    assert failed.title == "Page could not be loaded (connection-refused)"


def test_browser_unavailable_is_incomplete(tmp_path: Path) -> None:
    report = load_fixture("browser-unavailable.json")
    result = interpret(tmp_path, report, ("/accessible",), channel="chrome")
    assert not result.complete
    assert result.detail == "The registered browser channel could not be started."


@pytest.mark.parametrize(
    ("impact", "severity"),
    [
        ("critical", FindingSeverity.CRITICAL),
        ("serious", FindingSeverity.HIGH),
        ("moderate", FindingSeverity.MEDIUM),
        ("minor", FindingSeverity.LOW),
        (None, FindingSeverity.MEDIUM),
    ],
)
def test_axe_impact_mapping(tmp_path: Path, impact: str | None, severity: FindingSeverity) -> None:
    report = load_fixture("axe-site.json")
    page = next(p for p in report["pages"] if p["path"] == "/inaccessible")
    page["axe"]["violations"] = [dict(page["axe"]["violations"][0], impact=impact)]
    result = interpret(tmp_path, report, AXE_PATHS)
    assert [f.severity for f in result.findings] == [severity]


def test_axe_help_link_only_from_deque(tmp_path: Path) -> None:
    report = load_fixture("axe-site.json")
    page = next(p for p in report["pages"] if p["path"] == "/inaccessible")
    first = page["axe"]["violations"][0]
    page["axe"]["violations"] = [dict(first, help_url=None)]
    result = interpret(tmp_path, report, AXE_PATHS)
    assert result.findings[0].remediation is None
    page["axe"]["violations"] = [dict(first, help_url="https://example.com/rules/" + first["id"])]
    with pytest.raises(AdapterError):
        interpret(tmp_path, report, AXE_PATHS)


def _drop_key(report: dict) -> None:
    del report["pages"][0]["console_errors"]


def _extra_key(report: dict) -> None:
    report["pages"][0]["html"] = "<p>"


def _reorder(report: dict) -> None:
    report["pages"].reverse()


def _missing_page(report: dict) -> None:
    report["pages"].pop()


def _bad_status(report: dict) -> None:
    report["pages"][0]["status"] = "200"


def _bool_count(report: dict) -> None:
    report["pages"][0]["blocked_requests"] = True


def _bad_category(report: dict) -> None:
    report["pages"][2]["page_errors"] = {"LEAS secret message": 1}


def _wrong_method(report: dict) -> None:
    report["method"] = "axe-core"


def _wrong_version(report: dict) -> None:
    report["playwright_version"] = "1.39.0"


def _wrong_channel(report: dict) -> None:
    report["channel"] = "chrome"


def _missing_browser_version(report: dict) -> None:
    report["browser_version"] = None


def _wrong_format(report: dict) -> None:
    report["format"] = "leas-browser-results/2"


def _axe_on_playwright(report: dict) -> None:
    report["pages"][0]["axe"] = {"status": "ok", "violations": []}


def _bad_failure(report: dict) -> None:
    report["pages"][0].update(navigation="failed", status=None, failure="net::ERR_SECRET")


@pytest.mark.parametrize(
    "mutate",
    [
        _drop_key, _extra_key, _reorder, _missing_page, _bad_status, _bool_count, _bad_category,
        _wrong_method, _wrong_version, _wrong_channel, _missing_browser_version, _wrong_format,
        _axe_on_playwright, _bad_failure,
    ],
)
def test_malformed_playwright_results(tmp_path: Path, mutate) -> None:
    report = load_fixture("playwright-site.json")
    mutate(report)
    with pytest.raises(AdapterError):
        interpret(tmp_path, report, PLAYWRIGHT_PATHS)


def _duplicate_rule(page: dict) -> None:
    page["axe"]["violations"].append(dict(page["axe"]["violations"][0]))


def _bad_rule(page: dict) -> None:
    page["axe"]["violations"][0]["id"] = "<img src=x>"


def _zero_nodes(page: dict) -> None:
    page["axe"]["violations"][0]["nodes"] = 0


def _bad_impact(page: dict) -> None:
    page["axe"]["violations"][0]["impact"] = "severe"


def _node_html(page: dict) -> None:
    page["axe"]["violations"][0]["html"] = "<input value=secret>"


def _failed_with_violations(page: dict) -> None:
    page["axe"]["status"] = "failed"


@pytest.mark.parametrize(
    "mutate", [_duplicate_rule, _bad_rule, _zero_nodes, _bad_impact, _node_html, _failed_with_violations]
)
def test_malformed_axe_results(tmp_path: Path, mutate) -> None:
    report = load_fixture("axe-site.json")
    mutate(next(p for p in report["pages"] if p["path"] == "/inaccessible"))
    with pytest.raises(AdapterError):
        interpret(tmp_path, report, AXE_PATHS)


@pytest.mark.parametrize("data", [b"", b"{", b"[]", b"\xff\xfe", b"null"])
def test_unparseable_results(tmp_path: Path, data: bytes) -> None:
    with pytest.raises(AdapterError):
        interpret(tmp_path, data, PLAYWRIGHT_PATHS)


def test_missing_results_file(tmp_path: Path) -> None:
    report = load_fixture("playwright-site.json")
    work = tmp_path / "work"
    work.mkdir()
    context = ScanContext(
        method=Method.PLAYWRIGHT, requirement_id="LEAS-TEST-001", source=tmp_path,
        files=frozenset(), technologies=(), work=work,
        environment=environment("http://127.0.0.1:8080", PLAYWRIGHT_PATHS), timeout=300,
    )
    outcome = ProcessOutcome(0, 1, work / "stdout.bin", work / "stderr.bin")
    with pytest.raises(AdapterError):
        PlaywrightAdapter().interpret(context, registration_for(report), outcome)


def test_parse_captured_version_output() -> None:
    stdout = (FIXTURES / "version-stdout.txt").read_bytes()
    assert PlaywrightAdapter().parse_version(stdout, b"") == load_fixture("playwright-site.json")[
        "playwright_version"
    ]
    with pytest.raises(RegistrationError):
        PlaywrightAdapter().parse_version(stdout.replace(b"axe-core 4.", b"axe-core 3."), b"")
    with pytest.raises(RegistrationError):
        PlaywrightAdapter().parse_version(stdout.split(b"\n", 1)[1], b"")


def _toolchain_layout(root: Path) -> Path:
    # Directory structure only, for path validation; nothing in it is executed.
    for package, name in (
        ("playwright-core", "package.json"), ("playwright-core", "index.mjs"),
        ("axe-core", "package.json"), ("axe-core", "axe.min.js"),
    ):
        target = root / "node_modules" / package / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"")
    return root


def _request(toolchain: Path, settings: dict[str, str] | None = None, **extra) -> RegistrationRequest:
    components = extra.pop("components", {"toolchain": toolchain})
    return RegistrationRequest(
        Path("node.exe"), extra.pop("data_dir", None), components, settings or {}
    )


def test_settings_default_and_validation(tmp_path: Path) -> None:
    toolchain = _toolchain_layout(tmp_path / "toolchain")
    adapter = PlaywrightAdapter()
    normalized = adapter.normalize(_request(toolchain))
    assert dict(normalized.settings) == {"channel": "msedge"}
    assert dict(normalized.components) == {"toolchain": toolchain.resolve()}
    assert dict(adapter.normalize(_request(toolchain, {"channel": "chrome"})).settings) == {
        "channel": "chrome"
    }
    rejected = [
        _request(toolchain, {"channel": "firefox"}),
        _request(toolchain, {"channel": "msedge", "headless": "false"}),
        _request(toolchain, components={}),
        _request(toolchain, components={"toolchain": toolchain, "extra": toolchain}),
        _request(toolchain, components={"browser": toolchain}),
        _request(toolchain, data_dir=tmp_path),
        _request(tmp_path / "missing"),
        _request(_toolchain_layout(tmp_path / "file-only") / "node_modules" / "axe-core" / "axe.min.js"),
    ]
    (tmp_path / "incomplete" / "node_modules" / "playwright-core").mkdir(parents=True)
    rejected.append(_request(tmp_path / "incomplete"))
    for request in rejected:
        with pytest.raises(RegistrationError):
            adapter.normalize(request)


def test_prepare_refuses_without_environment(tmp_path: Path) -> None:
    context = ScanContext(
        method=Method.PLAYWRIGHT, requirement_id="LEAS-TEST-001", source=tmp_path,
        files=frozenset(), technologies=(), work=tmp_path, environment=None, timeout=300,
    )
    registration = registration_for(load_fixture("playwright-site.json"))
    with pytest.raises(AdapterError):
        PlaywrightAdapter().prepare(context, registration)


@pytest.mark.parametrize("method", [Method.PLAYWRIGHT, Method.AXE_CORE])
def test_core_refuses_scan_without_environment(tmp_path: Path, method: Method) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "index.html").write_text("<!DOCTYPE html>", encoding="utf-8")
    registration = registration_for(load_fixture("playwright-site.json"))
    with pytest.raises(LeasError):
        run_method(method, project, registration, tmp_path, environment=None)


def test_adapter_matches_core_registration() -> None:
    assert isinstance(registry.adapter(ToolId.PLAYWRIGHT), PlaywrightAdapter)


# --- Live: real browser through the registered toolchain -----------------------------------


@pytest.fixture(scope="module")
def node() -> Path:
    return live_tool("LEAS_TEST_NODE")


@pytest.fixture(scope="module")
def toolchain() -> Path:
    return live_tool("LEAS_TEST_BROWSER_TOOLCHAIN")


@pytest.fixture(scope="module")
def live_registration(node: Path, toolchain: Path, tmp_path_factory) -> ToolRegistration:
    return register(
        ToolId.PLAYWRIGHT, node, tmp_path_factory.mktemp("register"),
        components={"toolchain": toolchain},
    )


@pytest.fixture(scope="module")
def site() -> Iterator[FixtureSite]:
    with fixture_site() as running:
        yield running
    # Nothing the browser did may reach the stand-in third-party origin.
    assert running.third_party.connections == 0, running.third_party.requests


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "index.html").write_text("<!DOCTYPE html><title>Project</title>", encoding="utf-8")
    return root


def test_live_registration(live_registration: ToolRegistration, toolchain: Path) -> None:
    assert live_registration.tool == ToolId.PLAYWRIGHT
    assert live_registration.version == json.loads(
        (toolchain / "node_modules" / "playwright-core" / "package.json").read_text("utf-8")
    )["version"]
    assert [c.name for c in live_registration.components] == ["toolchain"]
    assert live_registration.components[0].path == str(toolchain.resolve())
    assert live_registration.setting("channel") == "msedge"


def test_live_playwright_page_findings(
    live_registration: ToolRegistration, site: FixtureSite, project: Path, tmp_path: Path
) -> None:
    outcome = run_method(
        Method.PLAYWRIGHT, project, live_registration, tmp_path,
        environment=environment(site.base_url, PLAYWRIGHT_PATHS), timeout=600,
    )
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED, outcome.evidence.detail
    assert outcome.evidence.findings is not None
    assert outcome.evidence.findings.coverage == len(PLAYWRIGHT_PATHS) - 1
    assert by_page(outcome) == EXPECTED_PAGE_FINDINGS
    text = outcome_text(outcome)
    assert CANARY not in text and "<img" not in text and "<input" not in text
    summary = json.loads(outcome.artifact)
    assert summary["browser_version"]
    third = next(p for p in summary["pages"] if p["path"] == "/third-party")
    assert third["blocked_requests"] > 0 and third["status"] == 200
    assert next(p for p in summary["pages"] if p["path"] == "/redirect-away")["failure"] == (
        "blocked-origin"
    )
    assert site.third_party.connections == 0, site.third_party.requests
    assert set(site.site.requests) >= set(PLAYWRIGHT_PATHS)


def test_live_axe_findings(
    live_registration: ToolRegistration, site: FixtureSite, project: Path, tmp_path: Path
) -> None:
    outcome = run_method(
        Method.AXE_CORE, project, live_registration, tmp_path,
        environment=environment(site.base_url, AXE_PATHS), timeout=600,
    )
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED, outcome.evidence.detail
    assert outcome.evidence.findings is not None
    assert outcome.evidence.findings.coverage == len(AXE_PATHS)
    pages = by_page(outcome)
    assert "/accessible" not in pages
    assert {rule for rule, _ in pages["/inaccessible"]} >= {f"axe-{r}" for r in EXPECTED_AXE_RULES}
    for finding in outcome.findings or ():
        assert finding.rule_id.startswith("axe-") and finding.cwe == ()
        assert finding.remediation is None or finding.remediation.startswith(
            "See https://dequeuniversity.com/rules/axe/"
        )
    text = outcome_text(outcome)
    assert CANARY not in text and "<img" not in text and "<input" not in text
    assert site.third_party.connections == 0, site.third_party.requests


@pytest.mark.parametrize("method", [Method.PLAYWRIGHT, Method.AXE_CORE])
def test_live_dead_service_never_passes(
    live_registration: ToolRegistration, project: Path, tmp_path: Path, method: Method
) -> None:
    base_url = f"http://127.0.0.1:{closed_port()}"
    outcome = run_method(
        method, project, live_registration, tmp_path,
        environment=environment(base_url, ("/accessible", "/inaccessible")), timeout=300,
    )
    assert outcome.evidence.observation == Observation.INCOMPLETE
    assert outcome.findings is None


def test_live_axe_needs_every_page(
    live_registration: ToolRegistration, site: FixtureSite, project: Path, tmp_path: Path
) -> None:
    outcome = run_method(
        Method.AXE_CORE, project, live_registration, tmp_path,
        environment=environment(site.base_url, ("/accessible", "/server-error")), timeout=300,
    )
    assert outcome.evidence.observation == Observation.INCOMPLETE
    assert outcome.findings is None


def test_live_tampered_toolchain_is_unavailable(
    node: Path, toolchain: Path, site: FixtureSite, project: Path, tmp_path: Path
) -> None:
    copied = tmp_path / "toolchain"
    shutil.copytree(toolchain, copied)
    registration = register(
        ToolId.PLAYWRIGHT, node, tmp_path / "register", components={"toolchain": copied}
    )
    axe = copied / "node_modules" / "axe-core" / "axe.min.js"
    axe.write_bytes(axe.read_bytes() + b"\n;window.leasTampered = true;\n")
    outcome = run_method(
        Method.AXE_CORE, project, registration, tmp_path,
        environment=environment(site.base_url, ("/accessible",)), timeout=300,
    )
    assert outcome.evidence.observation == Observation.TOOL_UNAVAILABLE
    assert outcome.findings is None


def test_live_missing_browser_channel_is_incomplete(
    node: Path, toolchain: Path, site: FixtureSite, project: Path, tmp_path: Path
) -> None:
    chrome = [
        Path(root) / "Google" / "Chrome" / "Application" / "chrome.exe"
        for root in (r"C:\Program Files", r"C:\Program Files (x86)")
    ]
    if any(path.exists() for path in chrome):
        pytest.skip("Google Chrome is installed; the missing-channel case cannot be observed.")
    registration = register(
        ToolId.PLAYWRIGHT, node, tmp_path / "register",
        components={"toolchain": toolchain}, settings={"channel": "chrome"},
    )
    outcome = run_method(
        Method.PLAYWRIGHT, project, registration, tmp_path,
        environment=environment(site.base_url, ("/accessible",)), timeout=300,
    )
    assert outcome.evidence.observation == Observation.INCOMPLETE
    assert outcome.evidence.detail == "The registered browser channel could not be started."
