"""ZAP adapter tests.

Live tests run real OWASP ZAP against in-process HTTP fixture servers on 127.0.0.1 and
are skipped only when one of these variables is absent:

* ``LEAS_TEST_ZAP_JAVA``: the java executable inside the JDK home (``<jdk>\\bin\\java.exe``)
* ``LEAS_TEST_ZAP_JDK``: the JDK home directory (registered as component ``jdk``)
* ``LEAS_TEST_ZAP_HOME``: the ZAP installation directory holding ``zap-<version>.jar``
  (registered as component ``zap``)

ZAP writes files up to 112 characters below its work directory. Where Windows long paths
are disabled, keep ``--basetemp`` at most 106 characters long; the live tests fail early
otherwise.

The files under ``tests/fixtures/zap/<case>/`` are outputs of live runs of this adapter's
plan and command line (ZAP 2.17.1 with automation add-on 0.62.0 on Microsoft Build of
OpenJDK 21.0.13.1) against the fixture servers below: ``stdout.txt`` (ZAP console
output), ``zap-report.json``, ``zap-sitestree.yaml``, ``zap.log`` (active scans only) and
``case.json`` (method, timeout, exit code and the environment that was scanned).
``version-stdout.txt`` is the version probe's output. Their only edit is the removal of
machine details: the capture directory is replaced by ``C:\\leas-capture`` (in each
spelling the tools used) and the host name and address in Selenium's diagnostics by
``capture-host`` and ``192.0.2.1``. The ``baseline-false-positive`` case added a ZAP
``alertFilter`` job marking rule 10021 as a false positive and asked the report to
include false positives, which ZAP otherwise omits. The ``active-out-of-time`` case
scanned a deliberately slow server with a 150 second timeout.
"""

from __future__ import annotations

import ctypes
import dataclasses
import http.server
import json
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote_plus

import pytest
import yaml
from scanner_support import PRINCIPAL, live_tool, register, requirement, run_method

from leas.discovery import collect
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
from leas.scanners import registry, zap
from leas.scanners.base import (
    AdapterError,
    ProcessOutcome,
    RegistrationError,
    RegistrationRequest,
    ScanContext,
    ScanResult,
    version_tuple,
)
from leas.scanners.execute import DETAIL_LIMIT, ScanOutcome, clean_text, scan
from leas.scanners.zap import ZapAdapter

FIXTURES = Path(__file__).parent / "fixtures" / "zap"
# Values the fixture servers send; none may reach LEAS results.
COOKIE_VALUE = "Zq8Kp2LmCookie"
BODY_MARKER = "LEAS-FIXTURE-BODY-5d1c"
COMMENT = "debug admin password"
SECRETS = (COOKIE_VALUE, BODY_MARKER, COMMENT, "BaseHTTP", "Python/")
# Passive alerts the insecure server reliably triggers (ZAP alert references).
INSECURE_PASSIVE = frozenset({
    "zap-10038-1",  # Content Security Policy header not set
    "zap-10021",  # X-Content-Type-Options header missing
    "zap-10010",  # cookie without HttpOnly
    "zap-10054-1",  # cookie without SameSite
    "zap-10036-2",  # server version disclosed in the Server header
    "zap-10202",  # form without anti-CSRF token
    "zap-10027",  # suspicious comment (informational)
})
RISK = {
    "3": FindingSeverity.HIGH, "2": FindingSeverity.MEDIUM,
    "1": FindingSeverity.LOW, "0": FindingSeverity.INFO,
}


# ---------------------------------------------------------------------------------------
# Fixture servers
# ---------------------------------------------------------------------------------------

INSECURE_PAGES = {
    "/": (
        "text/html; charset=utf-8",
        f"<!doctype html><html><head><title>Fixture</title></head><body><p>{BODY_MARKER}</p>"
        '<a href="/login">login</a> <a href="/about">about</a> '
        '<a href="/search?q=hello">search</a><script src="/static/app.js"></script>'
        "</body></html>",
    ),
    "/login": (
        "text/html; charset=utf-8",
        "<!doctype html><html><head><title>Login</title></head><body>"
        '<form method="post" action="/login"><input name="user">'
        '<input type="password" name="password"><input type="submit" value="Sign in">'
        "</form></body></html>",
    ),
    "/about": ("text/html; charset=utf-8", f"<html><body>About {BODY_MARKER}</body></html>"),
    "/static/app.js": (
        "application/javascript",
        f"// TODO: remove the {COMMENT} check before release\nconsole.log('ok');",
    ),
}

HARDENED_PAGES = {
    "/": (
        "text/html; charset=utf-8",
        f"<!doctype html><html><head><title>Hardened</title></head><body><p>{BODY_MARKER}</p>"
        '<a href="/login">login</a> <a href="/about">about</a></body></html>',
    ),
    "/login": (
        "text/html; charset=utf-8",
        "<!doctype html><html><head><title>Login</title></head><body>"
        '<form method="post" action="/login"><input type="hidden" name="csrf_token" '
        'value="f1e2d3c4"><input name="user"><input type="password" name="password">'
        '<input type="submit" value="Sign in"></form></body></html>',
    ),
    "/about": ("text/html; charset=utf-8", "<html><body>About</body></html>"),
}

HARDENED_HEADERS = (
    ("Content-Security-Policy",
     "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
     "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Cache-Control", "no-store"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "geolocation=(), camera=(), microphone=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Embedder-Policy", "require-corp"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
)


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        pass

    def _drain_body(self) -> None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        self.rfile.read(max(0, min(length, 1 << 20)))


class InsecureHandler(_Handler):
    """Pages without security headers, a session cookie without flags, a reflected parameter."""

    delay = 0.0

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        if self.delay:
            time.sleep(self.delay)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Set-Cookie", f"session={COOKIE_VALUE}; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path, _, query = self.path.partition("?")
        if path == "/search":
            term = unquote_plus(query.partition("q=")[2])
            self._send(200, "text/html; charset=utf-8",
                       f"<html><body>Results for {term}</body></html>".encode())
            return
        page = INSECURE_PAGES.get(path)
        if page is None:
            self._send(404, "text/plain", b"not found")
        else:
            self._send(200, page[0], page[1].encode())

    def do_POST(self) -> None:
        self._drain_body()
        self._send(200, "text/html; charset=utf-8", b"<html><body>posted</body></html>")


class SlowInsecureHandler(InsecureHandler):
    delay = 0.3


class HardenedHandler(_Handler):
    """Pages with the usual security headers and a strict session cookie."""

    def version_string(self) -> str:
        return "fixture"

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in HARDENED_HEADERS:
            self.send_header(name, value)
        self.send_header("Set-Cookie", f"session={COOKIE_VALUE}; Path=/; HttpOnly; SameSite=Strict")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        page = HARDENED_PAGES.get(self.path.partition("?")[0])
        if page is None:
            self._send(404, "text/plain; charset=utf-8", b"not found")
        else:
            self._send(200, page[0], page[1].encode())

    def do_POST(self) -> None:
        self._drain_body()
        self._send(303, "text/plain; charset=utf-8", b"see other")


@contextmanager
def serve(handler: type[http.server.BaseHTTPRequestHandler]) -> Iterator[str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)


def closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def environment(base_url: str, *, isolated: bool = True,
                paths: tuple[str, ...] = ("/", "/login")) -> Environment:
    return Environment(
        name="test", base_url=base_url, paths=paths, isolated=isolated,
        addresses=("127.0.0.1",), registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
    )


# ---------------------------------------------------------------------------------------
# Captured fixtures
# ---------------------------------------------------------------------------------------

REGISTRATION = ToolRegistration(
    tool=ToolId.ZAP, executable=r"C:\jdk\bin\java.exe", executable_sha256="0" * 64,
    version="2.17.1", registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
)


def load_case(name: str, work: Path) -> tuple[ScanContext, ProcessOutcome]:
    """Place a captured run's files where the adapter expects them."""
    source = FIXTURES / name
    case = json.loads((source / "case.json").read_text(encoding="utf-8"))
    work.mkdir(parents=True)
    for file in (zap.REPORT_FILE, zap.SITES_TREE):
        shutil.copyfile(source / file, work / file)
    if (source / "zap.log").exists():
        (work / zap.HOME).mkdir()
        shutil.copyfile(source / "zap.log", work / zap.HOME / "zap.log")
    stdout, stderr = work / "stdout.bin", work / "stderr.bin"
    shutil.copyfile(source / "stdout.txt", stdout)
    stderr.write_bytes(b"")
    context = ScanContext(
        method=Method(case["method"]), requirement_id="LEAS-TEST-001", source=work,
        files=frozenset(), technologies=(), work=work,
        environment=environment(case["base_url"], paths=tuple(case["paths"])),
        timeout=float(case["timeout"]),
    )
    return context, ProcessOutcome(int(case["exit_code"]), 0, stdout, stderr)


def interpret_case(name: str, work: Path, mutate: Callable[[Path], None] | None = None,
                   exit_code: int | None = None) -> ScanResult:
    context, outcome = load_case(name, work)
    if mutate is not None:
        mutate(work)
    if exit_code is not None:
        outcome = ProcessOutcome(exit_code, 0, outcome.stdout, outcome.stderr)
    return ZapAdapter().interpret(context, REGISTRATION, outcome)


def captured_report(name: str) -> dict:
    return json.loads((FIXTURES / name / zap.REPORT_FILE).read_text(encoding="utf-8"))


def rules(result: ScanResult) -> set[str]:
    return {finding.rule_id for finding in result.findings}


def edit_report(change: Callable[[dict], None]) -> Callable[[Path], None]:
    def mutate(work: Path) -> None:
        report = json.loads((work / zap.REPORT_FILE).read_text(encoding="utf-8"))
        change(report)
        (work / zap.REPORT_FILE).write_text(json.dumps(report), encoding="utf-8")
    return mutate


def alert(report: dict, reference: str) -> dict:
    return next(a for site in report["site"] for a in site["alerts"] if a["alertRef"] == reference)


# ---------------------------------------------------------------------------------------
# Plan generation, registration and refusals
# ---------------------------------------------------------------------------------------

def test_adapter_matches_core_registration() -> None:
    assert isinstance(registry.adapter(ToolId.ZAP), ZapAdapter)


def test_scope_matches_only_the_environment_origin(tmp_path: Path) -> None:
    plan = zap.build_plan(environment("http://127.0.0.1:8080"), Method.ZAP_BASELINE, tmp_path, 900)
    context = plan["env"]["contexts"][0]
    assert context["urls"] == ["http://127.0.0.1:8080/", "http://127.0.0.1:8080/login"]
    assert context["includePaths"] == [r"^http://127\.0\.0\.1:8080(?:/.*)?$"]
    include = re.compile(context["includePaths"][0])
    exclude = re.compile(context["excludePaths"][0])
    for url in ("http://127.0.0.1:8080", "http://127.0.0.1:8080/", "http://127.0.0.1:8080/a?b=c"):
        assert include.match(url) and not exclude.match(url)
    for url in ("http://127x0x0x1:8080/", "http://127.0.0.1:80801/", "https://127.0.0.1:8080/",
                "http://127.0.0.1:8080.evil.example/", "http://127.0.0.1:8080@evil.example/",
                "http://127.0.0.1/", "http://example.com/"):
        assert not include.match(url) and exclude.match(url)


def test_scope_handles_default_ports_and_ipv6() -> None:
    default = zap.Scope("http://localhost:80")
    assert default.url("/") == "http://localhost/"
    assert default.contains("http://localhost/x") and default.contains("http://localhost:80/")
    assert not default.contains("http://localhost:8080/")
    ipv6 = zap.Scope("http://[::1]:8080")
    assert ipv6.url("/") == "http://[::1]:8080/"
    assert ipv6.contains("http://[::1]:8080/a") and not ipv6.contains("http://[::2]:8080/")


def test_only_active_scans_attack_or_post_forms(tmp_path: Path) -> None:
    env = environment("http://127.0.0.1:8080", paths=("/", "/login", "/about"))
    baseline = zap.build_plan(env, Method.ZAP_BASELINE, tmp_path, 900)
    active = zap.build_plan(env, Method.ZAP_ACTIVE, tmp_path, 900)
    common = ["passiveScan-config", "requestor", "spider", "passiveScan-wait"]
    assert [job["type"] for job in baseline["jobs"]] == [*common, "export", "report"]
    assert [job["type"] for job in active["jobs"]] == [*common, "activeScan", "export", "report"]
    for plan, posts in ((baseline, False), (active, True)):
        jobs = {job["type"]: job for job in plan["jobs"]}
        assert jobs["requestor"]["requests"] == [
            {"url": f"http://127.0.0.1:8080{path}", "method": "GET"} for path in env.paths
        ]
        assert jobs["spider"]["parameters"]["postForm"] is posts
        assert jobs["passiveScan-config"]["parameters"]["scanOnlyInScope"] is True
        # Header and cookie problems belong to the passive website check, not the attack scan.
        assert jobs["passiveScan-config"]["parameters"].get("disableAllRules", False) is posts
        assert jobs["export"]["alwaysRun"] is True and jobs["report"]["alwaysRun"] is True
    policy = {job["type"]: job for job in active["jobs"]}["activeScan"]["policyDefinition"]
    assert {"id": 40026, "threshold": "off"} in policy["rules"]


@pytest.mark.parametrize("timeout", [300, 900, 3600])
def test_plan_durations_fit_inside_the_scan_timeout(tmp_path: Path, timeout: int) -> None:
    for method in (Method.ZAP_BASELINE, Method.ZAP_ACTIVE):
        plan = zap.build_plan(environment("http://127.0.0.1:8080"), method, tmp_path, timeout)
        jobs = {job["type"]: job for job in plan["jobs"]}
        seconds = plan["env"]["parameters"]["maxDuration"]
        assert 0 < seconds <= timeout - zap.STARTUP_RESERVE - zap.SHUTDOWN_RESERVE
        crawl = jobs["spider"]["parameters"]["maxDuration"] * 60
        attack = jobs.get("activeScan", {}).get("parameters", {}).get("maxScanDurationInMins", 0) * 60
        assert crawl > 0 and crawl + attack <= seconds
        assert (attack > 0) == (method == Method.ZAP_ACTIVE)


def test_plan_refuses_paths_that_zap_would_expand(tmp_path: Path) -> None:
    with pytest.raises(AdapterError):
        zap.build_plan(environment("http://127.0.0.1:8080", paths=("/${HOME}",)),
                       Method.ZAP_BASELINE, tmp_path, 900)


def test_prepare_refuses_missing_and_non_isolated_environments(tmp_path: Path) -> None:
    def context(method: Method, env: Environment | None) -> ScanContext:
        return ScanContext(method=method, requirement_id="LEAS-TEST-001", source=tmp_path,
                           files=frozenset(), technologies=(), work=tmp_path,
                           environment=env, timeout=900)

    adapter = ZapAdapter()
    with pytest.raises(AdapterError, match="environment"):
        adapter.prepare(context(Method.ZAP_BASELINE, None), REGISTRATION)
    non_isolated = environment("http://127.0.0.1:8080", isolated=False)
    with pytest.raises(AdapterError, match="isolated"):
        adapter.prepare(context(Method.ZAP_ACTIVE, non_isolated), REGISTRATION)
    assert not (tmp_path / zap.PLAN).exists()


def test_prepare_writes_the_plan_and_an_offline_command(tmp_path: Path) -> None:
    jdk, home, work = tmp_path / "jdk", tmp_path / "ZAP_2.17.1", tmp_path / "work"
    for directory in (jdk / "bin", home, work):
        directory.mkdir(parents=True)
    jar = home / "zap-2.17.1.jar"
    jar.write_bytes(b"")
    java = jdk / "bin" / ("java.exe" if sys.platform == "win32" else "java")
    registration = REGISTRATION.model_copy(update={
        "executable": str(java),
        "components": (ToolComponent(name="jdk", path=str(jdk), sha256="0" * 64),
                       ToolComponent(name="zap", path=str(home), sha256="0" * 64)),
        "settings": (("heap-mb", "512"),),
    })
    env = environment("http://127.0.0.1:8080")
    context = ScanContext(method=Method.ZAP_ACTIVE, requirement_id="LEAS-TEST-001", source=work,
                          files=frozenset(), technologies=(), work=work, environment=env,
                          timeout=600)
    invocation = ZapAdapter().prepare(context, registration)
    argv = invocation.argv
    assert argv[0] == str(java) and "-Xmx512m" in argv
    assert argv[argv.index("-jar") + 1] == str(jar)
    assert {"-cmd", "-silent"} <= set(argv)
    assert argv[argv.index("-dir") + 1] == str(work / zap.HOME)
    assert argv[-2:] == ("-autorun", str(work / zap.PLAN))
    assert not any(arg.lower().startswith(("-addoninstall", "-addonupdate", "-host", "-port"))
                   for arg in argv)
    configs = {argv[i + 1] for i, arg in enumerate(argv) if arg == "-config"}
    assert {"start.checkForUpdates=false", "start.checkAddonUpdates=false",
            "start.installAddonUpdates=false", "callhome.tel.enabled=false",
            "network.localServers.mainProxy.address=127.0.0.1"} <= configs
    for flag in ("-Duser.home=", "-Djava.io.tmpdir=", "-Dpolyglot.engine.userResourceCache="):
        value = next(arg for arg in argv if arg.startswith(flag)).removeprefix(flag)
        assert Path(value).parent == work
    assert invocation.env["SE_OFFLINE"] == "true"
    assert invocation.success_codes == frozenset({0, 1, 2})
    written = yaml.safe_load((work / zap.PLAN).read_text(encoding="utf-8"))
    assert written == zap.build_plan(env, Method.ZAP_ACTIVE, work, 600)


@pytest.mark.parametrize(("method", "env", "message"), [
    (Method.ZAP_ACTIVE, environment("http://127.0.0.1:8080", isolated=False), "isolated"),
    (Method.ZAP_BASELINE, None, "environment"),
    (Method.ZAP_ACTIVE, None, "environment"),
])
def test_core_refuses_unauthorized_scans(
    tmp_path: Path, method: Method, env: Environment | None, message: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "README.md").write_text("fixture\n", encoding="utf-8")
    with pytest.raises(LeasError, match=message):
        run_method(method, project, REGISTRATION, tmp_path, environment=env)
    assert not (tmp_path / "runs").exists()


def test_normalize_rejects_unsupported_registrations(tmp_path: Path) -> None:
    jdk = tmp_path / "jdk"
    (jdk / "bin").mkdir(parents=True)
    java = (jdk / "bin" / ("java.exe" if sys.platform == "win32" else "java")).resolve()
    java.write_bytes(b"")
    empty = tmp_path / "empty"
    empty.mkdir()
    no_addons = tmp_path / "no-addons"
    no_addons.mkdir()
    (no_addons / "zap-2.17.1.jar").write_bytes(b"")
    (no_addons / "plugin").mkdir()
    old = tmp_path / "old"
    (old / "plugin").mkdir(parents=True)
    (old / "zap-2.17.1.jar").write_bytes(b"")
    for addon in sorted(zap.REQUIRED_ADDONS - {"automation"}):
        (old / "plugin" / f"{addon}-release-1.0.0.zap").write_bytes(b"")
    (old / "plugin" / "automation-beta-0.58.0.zap").write_bytes(b"")
    newer = tmp_path / "newer"
    shutil.copytree(old, newer)
    (newer / "plugin" / "automation-release-0.62.0.zap").write_bytes(b"")
    adapter = ZapAdapter()

    def request(components: dict[str, Path], settings: dict[str, str] | None = None,
                data_dir: Path | None = None) -> RegistrationRequest:
        return RegistrationRequest(java, data_dir, components, settings or {})

    cases = [
        (request({"zap": empty}), "exactly two components"),
        (request({"zap": empty, "jdk": jdk, "browser": jdk}), "exactly two components"),
        (request({"zap": empty, "jdk": jdk}, {"proxy": "127.0.0.1:8080"}), "only the heap-mb"),
        (request({"zap": empty, "jdk": jdk}, {"heap-mb": "64"}), "heap-mb setting must"),
        (request({"zap": empty, "jdk": jdk}, {"heap-mb": "1g"}), "heap-mb setting must"),
        (request({"zap": empty, "jdk": tmp_path}), "inside the jdk component"),
        (request({"zap": tmp_path / "missing", "jdk": jdk}), "does not exist"),
        (request({"zap": empty, "jdk": jdk}), "exactly one zap-"),
        (request({"zap": no_addons, "jdk": jdk}), "lacks required add-ons"),
        (request({"zap": old, "jdk": jdk}), r"automation add-on is too old \(0\.58\.0\); 0\.62\.0"),
        (request({"zap": empty, "jdk": jdk}, data_dir=tmp_path), "no data directory"),
    ]
    for item, message in cases:
        with pytest.raises(RegistrationError, match=message):
            adapter.normalize(item)
    # ZAP 2.17.0 ships automation 0.58.0, which rejects the plan's maxDuration; when a newer
    # copy sits next to it, ZAP loads the newer one.
    assert adapter.normalize(request({"zap": newer, "jdk": jdk})).components["zap"] == newer.resolve()


def test_parse_version_reads_the_captured_probe_output() -> None:
    adapter = ZapAdapter()
    assert adapter.parse_version((FIXTURES / "version-stdout.txt").read_bytes(), b"") == "2.17.1"
    with pytest.raises(RegistrationError):
        adapter.parse_version(b"Error: Unable to access jarfile zap.jar\n", b"")


# ---------------------------------------------------------------------------------------
# Interpretation of captured real outputs
# ---------------------------------------------------------------------------------------

def test_captured_baseline_reports_passive_alerts_without_content(tmp_path: Path) -> None:
    result = interpret_case("baseline-insecure", tmp_path / "w")
    assert result.complete and result.detail is None
    assert result.note == "ZAP did not log in, so pages behind a login were not tested."
    assert INSECURE_PASSIVE <= rules(result)
    assert "zap-40012" not in rules(result)
    # Distinct responded requests in scope: at least the configured paths.
    assert result.coverage >= 2
    by_rule: dict[str, set[str | None]] = {}
    for finding in result.findings:
        by_rule.setdefault(finding.rule_id, set()).add(finding.url_path)
        assert finding.url_path and finding.url_path.startswith("/")
        assert finding.remediation and "<" not in finding.remediation
        assert finding.title and finding.title == finding.title.strip()
    assert "/" in by_rule["zap-10038-1"] and by_rule["zap-10202"] == {"/login"}
    assert by_rule["zap-10027"] == {"/static/app.js"}
    assert next(f for f in result.findings if f.rule_id == "zap-10038-1").cwe == (693,)
    # The report carries response evidence; findings must not.
    raw = (FIXTURES / "baseline-insecure" / zap.REPORT_FILE).read_text(encoding="utf-8")
    assert "BaseHTTP" in raw and COMMENT in raw
    text = json.dumps([[f.title, f.remediation, f.discriminator, f.url_path] for f in result.findings])
    for secret in SECRETS:
        assert secret not in text


def test_captured_severities_follow_zap_risk_codes(tmp_path: Path) -> None:
    seen = set()
    for index, case in enumerate(("baseline-insecure", "active-insecure")):
        risks = {a["alertRef"]: a["riskcode"] for site in captured_report(case)["site"]
                 for a in site["alerts"]}
        for finding in interpret_case(case, tmp_path / str(index)).findings:
            risk = risks[finding.rule_id.removeprefix("zap-")]
            assert finding.severity == RISK[risk]
            seen.add(risk)
    assert seen == set(RISK)


def test_captured_hardened_site_has_no_header_findings(tmp_path: Path) -> None:
    result = interpret_case("baseline-hardened", tmp_path / "w")
    assert result.complete
    assert not rules(result) & INSECURE_PASSIVE


def test_captured_unreachable_environment_is_incomplete(tmp_path: Path) -> None:
    result = interpret_case("baseline-unreachable", tmp_path / "w")
    assert not result.complete and result.findings == ()
    assert result.detail == "ZAP received no successful response from 2 of 2 configured environment paths."


def test_plan_messages_are_shown_without_addresses(tmp_path: Path) -> None:
    stdout = (FIXTURES / "baseline-unreachable" / "stdout.txt").read_bytes()
    failures = zap.plan_messages(stdout, zap._FAILED)
    # Both spider lines name a page; they become one sentence without the address.
    assert failures == (
        " ZAP could not connect to a configured page; check that the website is running and "
        "reachable from this computer."
    )

    def warned(work: Path) -> None:
        (work / "stdout.bin").write_bytes(
            b"Automation plan warnings:\r\n"
            b"\tUnrecognised parameter for job Environment : maxDuration\r\n"
            b"\tsecond <b>warning</b> at D:\\zap work\\plan.yaml\r\n"
        )

    result = interpret_case("baseline-insecure", tmp_path / "w", warned, exit_code=2)
    assert not result.complete
    assert result.detail == (
        "The ZAP automation plan reported warnings, so the scan may not have run as planned. "
        "ZAP's automation add-on is too old to know the maxDuration setting; install ZAP 2.17.1 "
        "or later and register it again. "
        "1 other ZAP message was hidden because it may contain private information."
    )


# Free text in the template lines below; none of it may reach LEAS's explanation.
PRIVATE = ("intranet.example.com", "secretParam", "Private Org", "token=", "8443", "Private-Name")


@pytest.mark.parametrize(("line", "shown"), [
    (b"Job spider error accessing URL https://intranet.example.com:8443/a?token=x status code "
     b"returned : 302 expected 200", "status 302 (a redirect) instead of 200"),
    (b"Job spider error accessing URL https://intranet.example.com/account status code returned : "
     b"403 expected 200", "status 403 (login needed or access denied)"),
    (b"Job spider failed to access URL https://intranet.example.com/ check that it is valid : "
     b"intranet.example.com", "could not find the website's host name"),
    (b"Error sending message  in job requestor : org.apache.hc.client5.http.HttpHostConnectException: "
     b"Connect to https://intranet.example.com:8443 failed: Connection refused",
     "could not connect to a configured page"),
    (b"Unrecognised parameter for job spider : secretParam", "a setting of its spider job"),
    (b"Invalid value for job passiveScan-config parameter secretParam - Private Org should be an "
     b"integer", "a setting value of its passiveScan-config job"),
    (b"Job spider only found 1 URLs, expected at least 1,250", "found only 1 URL, fewer than the 1250"),
    (b"Unrecognised passive scan rule ID for job passiveScan-config : 10021", "passive scan rule 10021"),
    (b"Plan stopped after reaching maximum duration of 1,260 second(s)", "time limit of 1260 seconds"),
    (b"Job export Error: Cannot write to file: D:\\Private Org\\zap-sitestree.yaml",
     "could not save the list of pages it tested"),
    (b"Job report failed to generate report: D:\\Private Org\\zap-report.json denied",
     "could not write its report"),
    # A job name that is not one of LEAS's plan jobs is not shown either.
    (b"Job Private-Name internal error: D:\\Private Org\\x", "ZAP had an internal error; run"),
])
def test_plan_messages_explain_known_zap_messages(line: bytes, shown: str) -> None:
    detail = zap.plan_messages(b"Automation plan warnings:\r\n\t" + line + b"\r\n", zap._WARNED)
    assert shown in detail and "hidden" not in detail
    for private in PRIVATE:
        assert private not in detail


def test_plan_messages_put_the_most_useful_first_within_the_detail_limit(tmp_path: Path) -> None:
    def warned(work: Path) -> None:
        (work / "stdout.bin").write_bytes(
            b"Automation plan warnings:\r\n"
            b"\tUnrecognised parameter for job spider : secretParam\r\n"
            b"\tJob spider error accessing URL https://intranet.example.com/ status code returned : "
            b"401 expected 200\r\n"
            b"\tJob spider error accessing URL https://intranet.example.com/a?token=x status code "
            b"returned : 401 expected 200\r\n"
            b"\tsecret server note for Private Org\r\n"
        )

    result = interpret_case("baseline-insecure", tmp_path / "w", warned, exit_code=2)
    detail = result.detail or ""
    assert not result.complete
    # The page problem comes before the setup problem that ZAP printed first, and once.
    assert detail.startswith(
        "The ZAP automation plan reported warnings, so the scan may not have run as planned. "
        "ZAP got status 401 (login needed or access denied) instead of 200"
    )
    assert detail.count("status 401") == 1
    # What does not fit is counted instead of being cut off mid-sentence.
    assert len(detail) <= DETAIL_LIMIT and clean_text(detail) == detail
    assert detail.endswith("2 other ZAP messages were hidden to keep this text short and private.")
    for private in PRIVATE:
        assert private not in detail


@pytest.mark.parametrize("line", [
    # A path with spaces: everything after its start is hidden.
    b"Job report failed: D:\\scans\\Private Org (1)\\zap\\report.html",
    b"Could not write /srv/some one/private org/report.html now",
    b"Could not read file:///C:/Private%20Org/plan.yaml",
    # A path glued to other text.
    b"Job x: jar:file:/D:/scans/Private Org (1)/zap/a.zap!/x",
    b"Job x: reportDir=D:/scans/Private Org (1)/work invalid",
    b"Job x: {key=/srv/some one/My Projects/plan.yaml}",
    b"Job x: share //files/Private Org/plan.yaml",
    b"Job x: </srv/Private Org/work done",
    b"Job x: </srv/Private Org/work> done",
    b"Job spider: java.net.UnknownHostException: staging.example.test 192.0.2.10:8443",
    b"Connect to [fe80::1] or 2001:db8::1 as someone@client failed",
    b"Cannot resolve INTRANET-SHOP for job spider",
    b"Job spider cannot resolve secretserver",
    b"Job spider failed for user PrivateName",
    b"Job report failed: reportDir=Private Folder/report.html",
])
def test_plan_messages_hide_paths_hosts_and_users(line: bytes) -> None:
    stdout = b"Automation plan failures:\r\n\t" + line + b"\r\n"
    assert zap.plan_messages(stdout, zap._FAILED) == (
        " 1 other ZAP message was hidden because it may contain private information."
    )


def test_one_unanswered_path_makes_the_scan_incomplete(tmp_path: Path) -> None:
    context, outcome = load_case("baseline-insecure", tmp_path / "w")
    env = context.environment
    assert env is not None
    missing = environment(env.base_url, paths=(*env.paths, "/admin"))
    context = dataclasses.replace(context, environment=missing)
    result = ZapAdapter().interpret(context, REGISTRATION, outcome)
    assert not result.complete
    assert result.detail == "ZAP received no successful response from 1 of 3 configured environment paths."


def test_captured_false_positives_are_excluded(tmp_path: Path) -> None:
    report = captured_report("baseline-false-positive")
    assert alert(report, "10021")["confidence"] == "0"
    result = interpret_case("baseline-false-positive", tmp_path / "w")
    assert result.complete
    assert "zap-10021" not in rules(result)
    assert INSECURE_PASSIVE - {"zap-10021"} <= rules(result)


def test_captured_active_scan_adds_attack_findings(tmp_path: Path) -> None:
    result = interpret_case("active-insecure", tmp_path / "w")
    assert result.complete, result.detail
    xss = [f for f in result.findings if f.rule_id == "zap-40012"]
    assert xss and {f.url_path for f in xss} == {"/search"}
    assert all(f.severity == FindingSeverity.HIGH and f.cwe == (79,) for f in xss)
    assert INSECURE_PASSIVE <= rules(result)
    assert zap.active_scan_cut(tmp_path / "w") is False
    # The browser-driven DOM XSS rule never ran.
    log = (FIXTURES / "active-insecure" / "zap.log").read_bytes()
    assert b"HostProcess - completed host/plugin" in log and b"DomXssScanRule" not in log


def test_captured_active_scan_out_of_time_is_incomplete(tmp_path: Path) -> None:
    result = interpret_case("active-out-of-time", tmp_path / "w")
    assert not result.complete and result.findings == ()
    assert result.detail is not None and "raise the scan timeout" in result.detail


def test_active_scan_without_completed_rules_is_incomplete(tmp_path: Path) -> None:
    def no_rules(work: Path) -> None:
        log = work / zap.HOME / "zap.log"
        kept = [line for line in log.read_bytes().splitlines(keepends=True)
                if b"HostProcess - completed host/plugin" not in line]
        log.write_bytes(b"".join(kept))

    result = interpret_case("active-insecure", tmp_path / "w", no_rules)
    assert not result.complete and result.detail == "The ZAP active scan did not run any scan rule."


def test_findings_outside_the_environment_origin_are_dropped(tmp_path: Path) -> None:
    def elsewhere(report: dict) -> None:
        for instance in alert(report, "10202")["instances"]:
            instance["uri"] = instance["uri"].replace("127.0.0.1", "127.0.0.2")

    result = interpret_case("baseline-insecure", tmp_path / "w", edit_report(elsewhere))
    assert result.complete and "zap-10202" not in rules(result)


def _set_risk(report: dict) -> None:
    alert(report, "10021")["riskcode"] = "7"


def _set_method(report: dict) -> None:
    alert(report, "10021")["instances"][0]["method"] = "G ET"


def _set_version(report: dict) -> None:
    report["@version"] = "2.16.0"


def _drop_sites(report: dict) -> None:
    del report["site"]


def _write(name: str, data: bytes) -> Callable[[Path], None]:
    return lambda work: (work / name).write_bytes(data)


def _delete(name: str) -> Callable[[Path], None]:
    return lambda work: (work / name).unlink()


@pytest.mark.parametrize("mutate", [
    _write(zap.REPORT_FILE, b'{"site": ['),
    _delete(zap.REPORT_FILE),
    edit_report(_set_risk),
    edit_report(_set_method),
    edit_report(_set_version),
    edit_report(_drop_sites),
    _write(zap.SITES_TREE, b"- &node {node: Sites, children: []}\n- *node\n"),
    _write(zap.SITES_TREE, b"- node: Sites\n  children: {}\n"),
    _delete(zap.SITES_TREE),
    _write("stdout.bin", b"Job report finished\n"),
])
def test_malformed_output_is_an_adapter_error(tmp_path: Path, mutate: Callable[[Path], None]) -> None:
    with pytest.raises(AdapterError):
        interpret_case("baseline-insecure", tmp_path / "w", mutate)


@pytest.mark.parametrize("exit_code", [1, 2, 3, -1])
def test_exit_status_must_match_the_plan_summary(tmp_path: Path, exit_code: int) -> None:
    with pytest.raises(AdapterError):
        interpret_case("baseline-insecure", tmp_path / "w", exit_code=exit_code)


# ---------------------------------------------------------------------------------------
# Live runs (Windows process and socket observation)
# ---------------------------------------------------------------------------------------

# Deepest file ZAP writes below the work directory (GraalJS's unpacked attach library).
DEEPEST_RELATIVE = 112
RUN_DIR_SUFFIX = len("\\" + "0" * 32 + "\\work\\")


def _image_path(pid: int) -> str | None:
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = (
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
    )
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(buffer))
        if kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
            return buffer.value
        return None
    finally:
        kernel32.CloseHandle(handle)


def _java_pids(java: Path) -> set[int]:
    listing = subprocess.run(
        ["tasklist", "/FI", f"IMAGENAME eq {java.name}", "/FO", "CSV", "/NH"],
        capture_output=True, text=True, check=False,
    ).stdout
    pids = set()
    for line in listing.splitlines():
        fields = line.strip().strip('"').split('","')
        if len(fields) > 1 and fields[1].isdigit():
            image = _image_path(int(fields[1]))
            if image and Path(image).resolve() == java.resolve():
                pids.add(int(fields[1]))
    return pids


def _alive(pid: int) -> bool:
    listing = subprocess.run(
        ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
        capture_output=True, text=True, check=False,
    ).stdout
    return f'"{pid}"' in listing


class JavaWatch:
    """Record the registered java's processes and their sockets while a scan runs."""

    def __init__(self, java: Path) -> None:
        self.java = java
        self.pids: set[int] = set()
        self.sockets: set[tuple[str, str, str, str]] = set()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._poll, daemon=True)

    def __enter__(self) -> JavaWatch:
        self.before = _java_pids(self.java)
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        self._thread.join(30)

    def _poll(self) -> None:
        while not self._stop.is_set():
            current = _java_pids(self.java) - self.before
            self.pids |= current
            if current:
                table = subprocess.run(
                    ["netstat", "-ano"], capture_output=True, text=True, check=False
                ).stdout
                for row in table.splitlines():
                    parts = row.split()
                    if (len(parts) >= 4 and parts[0] in ("TCP", "UDP")
                            and parts[-1].isdigit() and int(parts[-1]) in current):
                        state = parts[3] if parts[0] == "TCP" and len(parts) == 5 else ""
                        self.sockets.add((parts[0], parts[1], parts[2], state))
            time.sleep(0.2)

    def survivors(self) -> set[int]:
        return {pid for pid in self.pids if _alive(pid)}

    def assert_loopback_only(self) -> None:
        assert self.sockets, "no sockets of the ZAP process were observed"
        for protocol, local, remote, state in self.sockets:
            assert local.rpartition(":")[0] in ("127.0.0.1", "[::1]"), (protocol, local, remote)
            if protocol == "TCP" and state != "LISTENING":
                assert remote.rpartition(":")[0] in ("127.0.0.1", "[::1]"), (protocol, local, remote)


live_windows = pytest.mark.skipif(sys.platform != "win32", reason="process checks use Windows APIs")


@pytest.fixture(scope="module")
def java() -> Path:
    return live_tool("LEAS_TEST_ZAP_JAVA")


@pytest.fixture(scope="module")
def live_registration(java: Path, tmp_path_factory: pytest.TempPathFactory) -> ToolRegistration:
    return register(
        ToolId.ZAP, java, tmp_path_factory.mktemp("register"),
        components={"zap": live_tool("LEAS_TEST_ZAP_HOME"), "jdk": live_tool("LEAS_TEST_ZAP_JDK")},
    )


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory) -> Path:
    # LEAS removes run directories with ordinary Win32 paths, so keep them short.
    runs = tmp_path_factory.getbasetemp() / "r"
    longest = len(str(runs)) + RUN_DIR_SUFFIX + DEEPEST_RELATIVE
    if sys.platform == "win32" and longest > 259:
        pytest.fail(f"--basetemp is too deep: ZAP's files would need {longest} character paths.")
    return runs


@pytest.fixture(scope="module")
def project(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("project")
    (root / "README.md").write_text("ZAP fixture project\n", encoding="utf-8")
    return root


def live_scan(method: Method, registration: ToolRegistration, env: Environment, runs: Path,
              project: Path, timeout: float = 300) -> ScanOutcome:
    # scanner_support.run_method with a shorter runs directory.
    key = secrets.token_bytes(32)
    snapshot = collect(project.resolve(), key, 120)
    env = env.model_copy(update={"application_version": snapshot.version})
    outcome = scan(
        requirement=requirement(method), policy_fingerprint="0" * 64, root=project.resolve(),
        snapshot=snapshot, key=key, registration=registration, environment=env, runs=runs,
        timeout=timeout, stage_timeout=120,
    )
    assert not any(runs.iterdir()), "LEAS left a run directory behind"
    return outcome


def outcome_text(outcome: ScanOutcome) -> str:
    parts = [outcome.evidence.model_dump_json()]
    parts += [finding.model_dump_json() for finding in outcome.findings or ()]
    return "\n".join(parts)


def url_paths(outcome: ScanOutcome, rule: str) -> set[str | None]:
    return {f.location.url_path if f.location else None
            for f in outcome.findings or () if f.rule_id == rule}


def test_live_registration(live_registration: ToolRegistration) -> None:
    assert zap.ZapAdapter.supported_versions[0] <= version_tuple(live_registration.version)
    assert version_tuple(live_registration.version) < zap.ZapAdapter.supported_versions[1]
    assert {component.name for component in live_registration.components} == {"jdk", "zap"}
    assert live_registration.setting("heap-mb") == "1024"


@live_windows
def test_live_baseline_finds_passive_alerts_and_stays_local(
    live_registration: ToolRegistration, java: Path, runs: Path, project: Path
) -> None:
    with serve(InsecureHandler) as base_url, JavaWatch(java) as watch:
        outcome = live_scan(Method.ZAP_BASELINE, live_registration, environment(base_url), runs, project)
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED, outcome.evidence.detail
    found = {f.rule_id for f in outcome.findings or ()}
    assert INSECURE_PASSIVE <= found and "zap-40012" not in found
    assert url_paths(outcome, "zap-10202") == {"/login"}
    assert "/" in url_paths(outcome, "zap-10038-1")
    assert all(f.location and f.location.url_path for f in outcome.findings or ())
    text = outcome_text(outcome)
    for secret in SECRETS:
        assert secret not in text
    watch.assert_loopback_only()
    assert watch.pids and not watch.survivors()


def test_live_hardened_site_has_no_header_findings(
    live_registration: ToolRegistration, runs: Path, project: Path
) -> None:
    with serve(HardenedHandler) as base_url:
        outcome = live_scan(Method.ZAP_BASELINE, live_registration, environment(base_url), runs, project)
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED, outcome.evidence.detail
    assert not {f.rule_id for f in outcome.findings or ()} & INSECURE_PASSIVE


def test_live_unreachable_environment_is_incomplete(
    live_registration: ToolRegistration, runs: Path, project: Path
) -> None:
    env = environment(f"http://127.0.0.1:{closed_port()}")
    outcome = live_scan(Method.ZAP_BASELINE, live_registration, env, runs, project)
    assert outcome.evidence.observation == Observation.INCOMPLETE
    assert outcome.findings is None
    assert "no successful response from 2 of 2" in (outcome.evidence.detail or "")


@live_windows
def test_live_active_scan_of_isolated_environment(
    live_registration: ToolRegistration, java: Path, runs: Path, project: Path
) -> None:
    with serve(InsecureHandler) as base_url, JavaWatch(java) as watch:
        outcome = live_scan(Method.ZAP_ACTIVE, live_registration, environment(base_url), runs, project)
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED, outcome.evidence.detail
    found = {f.rule_id for f in outcome.findings or ()}
    assert INSECURE_PASSIVE <= found
    assert url_paths(outcome, "zap-40012") == {"/search"}
    xss = next(f for f in outcome.findings or () if f.rule_id == "zap-40012")
    assert xss.severity == FindingSeverity.HIGH and xss.cwe == (79,)
    text = outcome_text(outcome)
    for secret in SECRETS:
        assert secret not in text
    watch.assert_loopback_only()
    assert watch.pids and not watch.survivors()


@live_windows
def test_live_timeout_terminates_the_java_process_tree(
    live_registration: ToolRegistration, java: Path, runs: Path, project: Path
) -> None:
    with serve(InsecureHandler) as base_url, JavaWatch(java) as watch:
        outcome = live_scan(Method.ZAP_BASELINE, live_registration, environment(base_url), runs,
                            project, timeout=8)
    assert outcome.evidence.observation == Observation.TOOL_FAILED
    assert outcome.evidence.detail == (
        "The tool exceeded the scan timeout and was terminated. Allow more time with "
        "--scan-timeout SECONDS."
    )
    assert watch.pids, "the java process was never observed"
    assert not watch.survivors()
