"""Finding the website checkers for guided setup: OWASP ZAP, Playwright with axe-core, and k6.

Every place LEAS looks points into tmp_path, so no program installed on the test machine leaks in.
The fake programs are empty files: the finder never runs, hashes or changes anything.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from leas import cli, engine, quickstart, websetup
from leas.discovery import collect
from leas.models import Environment, LeasError, State, ToolId, ToolRegistration
from leas.scanners import registry
from leas.scanners.base import RegistrationRequest
from leas.scanners.k6 import K6Adapter
from leas.scanners.playwright import PlaywrightAdapter
from leas.scanners.zap import REQUIRED_ADDONS, ZapAdapter
from leas.store import open_store
from scanner_support import PRINCIPAL

EXE = ".exe" if sys.platform == "win32" else ""


@pytest.fixture(autouse=True)
def tools(tmp_path, monkeypatch):
    monkeypatch.delenv("JAVA_HOME", raising=False)
    (tmp_path / "tools").mkdir()
    monkeypatch.setenv("LEAS_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("LEAS_TOOLS", str(tmp_path / "tools"))
    monkeypatch.setenv("PATH", str(tmp_path / "no-programs-here"))
    for name in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        monkeypatch.setenv(name, str(tmp_path / "system" / name))
    monkeypatch.setattr(websetup, "POSIX_JAVA_ROOTS", (tmp_path / "system" / "jvm",))
    monkeypatch.setattr(websetup, "POSIX_ZAP_HOMES", (tmp_path / "system" / "zaproxy",))
    monkeypatch.setattr(websetup, "POSIX_BROWSERS", (
        ("chrome", tmp_path / "system" / "chrome"), ("msedge", tmp_path / "system" / "msedge"),
    ))
    return (tmp_path / "tools").resolve()


@pytest.fixture
def app(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    return root.resolve()


def fake_program(directory: Path, name: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / (name + EXE)
    path.write_bytes(b"")
    path.chmod(0o755)
    return path


def fake_jdk(home: Path, version: str | None) -> Path:
    java = fake_program(home / "bin", "java")
    if version is not None:
        (home / "release").write_text(f'IMPLEMENTOR="Example"\nJAVA_VERSION="{version}"\n', encoding="utf-8")
    return java


def fake_zap(home: Path, version: str = "2.17.1") -> Path:
    (home / "plugin").mkdir(parents=True)
    (home / f"zap-{version}.jar").write_bytes(b"")
    for name in REQUIRED_ADDONS:
        (home / "plugin" / f"{name}-release-{'0.62.0' if name == 'automation' else '1.0.0'}.zap").write_bytes(b"")
    return home


def fake_toolchain(folder: Path) -> Path:
    for package, name in websetup.TOOLCHAIN_FILES:
        (folder / "node_modules" / package).mkdir(parents=True, exist_ok=True)
        (folder / "node_modules" / package / name).write_bytes(b"{}")
    return folder


def install_browser(tmp_path: Path, channel: str) -> None:
    if sys.platform == "win32":
        prefix, vendor, product = {
            "msedge": ("ProgramFiles(x86)", "Microsoft", "Edge"), "chrome": ("LOCALAPPDATA", "Google", "Chrome"),
        }[channel]
        path = tmp_path / "system" / prefix / vendor / product / "Application" / f"{channel}.exe"
    else:
        path = tmp_path / "system" / channel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"")


def found(root: Path, extra: tuple[Path, ...] = ()) -> dict[ToolId, websetup.WebToolStatus]:
    return {status.tool: status for status in websetup.find_web_tools(root, extra)}


def test_nothing_installed_gives_three_missing_entries_in_order(app, tmp_path):
    statuses = websetup.find_web_tools(app)
    assert [s.tool for s in statuses] == [ToolId.ZAP, ToolId.PLAYWRIGHT, ToolId.K6]
    assert [s.label for s in statuses] == ["OWASP ZAP", "Playwright with axe-core", "k6"]
    assert all(s.state == "missing" and s.candidate is None for s in statuses)
    zap, playwright, k6 = (s.detail for s in statuses)
    # The hints name the private LEAS tools folder.
    private = tmp_path / "home" / "tools"
    assert "OWASP ZAP and Java 17 or later were not found" in zap and str(private / "jdk") in zap
    assert "Node.js and the browser toolchain were not found" in playwright and websetup.NPM_INSTALL in playwright
    assert k6.startswith("k6 was not found.") and str(private) in k6


def test_the_documented_layout_is_found_and_accepted_by_the_adapters(app, tools, tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("the finder must not start a program")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    java = fake_jdk(tools / "jdk", "21.0.5")
    fake_zap(tools / "zap")
    node = fake_program(tools / "node", "node")
    fake_toolchain(tools / "browser-toolchain")
    k6 = fake_program(tools, "k6")
    install_browser(tmp_path, "msedge")
    statuses = found(app)
    assert {s.state for s in statuses.values()} == {"found"}

    zap = statuses[ToolId.ZAP].candidate
    assert zap == websetup.WebCandidate(
        ToolId.ZAP, "OWASP ZAP", java, {"jdk": tools / "jdk", "zap": tools / "zap"}, {},
    )
    assert "ZAP 2.17.1" in statuses[ToolId.ZAP].detail and "Java 21" in statuses[ToolId.ZAP].detail
    playwright = statuses[ToolId.PLAYWRIGHT].candidate
    assert playwright.executable == node and playwright.components == {"toolchain": tools / "browser-toolchain"}
    assert playwright.settings == {"channel": "msedge"}
    assert statuses[ToolId.K6].candidate == websetup.WebCandidate(ToolId.K6, "k6", k6, {}, {})

    adapters = {ToolId.ZAP: ZapAdapter(), ToolId.PLAYWRIGHT: PlaywrightAdapter(), ToolId.K6: K6Adapter()}
    for tool, adapter in adapters.items():
        candidate = statuses[tool].candidate
        adapter.normalize(RegistrationRequest(candidate.executable, None, candidate.components, candidate.settings))


def test_the_highest_java_17_or_later_is_chosen_and_older_java_never(app, tools, tmp_path, monkeypatch):
    fake_zap(tools / "zap")
    fake_jdk(tools / "jdk-11.0.2", "11.0.2")
    fake_jdk(tools / "jdk", "17.0.12")
    # No release file: the version comes from the folder name.
    java_home = tmp_path / "elsewhere" / "jdk-21.0.5"
    newest = fake_jdk(java_home, None)
    monkeypatch.setenv("JAVA_HOME", str(java_home))
    assert found(app)[ToolId.ZAP].candidate.executable == newest.resolve()
    monkeypatch.delenv("JAVA_HOME")
    status = found(app)[ToolId.ZAP]
    assert status.candidate.components["jdk"] == tools / "jdk" and "Java 17" in status.detail

    shutil.rmtree(tools / "jdk")
    status = found(app)[ToolId.ZAP]
    assert status.state == "missing" and status.candidate is None
    assert "Java 11 in" in status.detail and "too old" in status.detail and "ZAP 2.17.1 is in" in status.detail
    fake_jdk(tools / "jdk", "1.8.0_392")
    assert "Java 8 in" in found(app)[ToolId.ZAP].detail


def test_java_and_zap_from_their_usual_install_places(app, tmp_path):
    if sys.platform == "win32":
        java = fake_jdk(tmp_path / "system" / "ProgramFiles" / "Microsoft" / "jdk-21.0.5.11-hotspot", None)
        zap = fake_zap(tmp_path / "system" / "ProgramFiles" / "ZAP" / "Zed Attack Proxy")
    else:
        java = fake_jdk(tmp_path / "system" / "jvm" / "java-21-openjdk-amd64", "21.0.5")
        zap = fake_zap(tmp_path / "system" / "zaproxy")
    candidate = found(app)[ToolId.ZAP].candidate
    assert candidate.executable == java.resolve() and candidate.components["zap"] == zap.resolve()


def test_the_first_match_in_search_order_wins(app, tools, tmp_path):
    extra = tmp_path / "extra"
    first = fake_program(extra / "k6-v2.4.0-windows-amd64", "k6")
    fake_program(tools, "k6")
    fake_zap(tools / "ZAP_2.17.1")
    if sys.platform == "win32":
        fake_zap(tmp_path / "system" / "ProgramFiles" / "ZAP" / "Zed Attack Proxy", "2.17.2")
    else:
        fake_zap(tmp_path / "system" / "zaproxy", "2.17.2")
    fake_jdk(tools / "jdk", "21")
    statuses = found(app, (extra,))
    assert statuses[ToolId.K6].candidate.executable == first.resolve()
    assert statuses[ToolId.ZAP].candidate.components["zap"] == tools / "ZAP_2.17.1"


def test_an_unsupported_zap_is_not_offered(app, tools):
    fake_jdk(tools / "jdk", "21")
    fake_zap(tools / "zap", "2.16.0")
    status = found(app)[ToolId.ZAP]
    assert status.state == "missing" and "ZAP 2.16.0 in" in status.detail and "not supported" in status.detail


def test_programs_inside_the_project_are_refused(app, tools, monkeypatch):
    inside = app / "tools"
    fake_jdk(inside / "jdk", "21")
    fake_zap(inside / "zap")
    fake_program(inside / "node", "node")
    fake_toolchain(inside / "browser-toolchain")
    fake_program(inside, "k6")
    fake_zap(tools / "zap")
    monkeypatch.setenv("LEAS_TOOLS", os.pathsep.join((str(inside), str(tools))))
    monkeypatch.setenv("PATH", str(inside))
    monkeypatch.setenv("JAVA_HOME", str(inside / "jdk"))
    monkeypatch.setenv("ProgramFiles", str(inside))
    monkeypatch.setattr(websetup, "POSIX_JAVA_ROOTS", (inside,))
    statuses = websetup.find_web_tools(app, (inside,))
    assert [s.state for s in statuses] == ["missing"] * 3
    assert "Java 17 or later was not found" in statuses[0].detail and str(app) not in statuses[0].detail


def test_links_that_resolve_into_the_project_are_refused(app, tools, tmp_path):
    vendor = app / "vendor"
    fake_jdk(vendor / "jdk", "21")
    fake_zap(vendor / "zap")
    fake_program(vendor / "node", "node")
    fake_toolchain(vendor / "browser-toolchain")
    fake_program(vendor, "k6")
    outside = fake_program(tmp_path / "outside", "k6")
    try:
        for name in ("jdk", "zap", "node", "browser-toolchain"):
            (tools / name).symlink_to(vendor / name, target_is_directory=True)
        (tools / ("k6" + EXE)).symlink_to(vendor / ("k6" + EXE))
        (tmp_path / "extra").mkdir()
        (tmp_path / "extra" / ("k6" + EXE)).symlink_to(outside)
    except OSError:
        pytest.skip("Creating symbolic links is not permitted here.")
    assert [s.state for s in websetup.find_web_tools(app)] == ["missing"] * 3
    # A link outside the project is followed to the program it points to.
    assert found(app, (tmp_path / "extra",))[ToolId.K6].candidate.executable == outside.resolve()


def test_a_toolchain_with_links_is_not_offered(app, tools, tmp_path):
    fake_program(tools / "node", "node")
    toolchain = fake_toolchain(tools / "browser-toolchain")
    try:
        (toolchain / "node_modules" / ".bin").symlink_to(tmp_path, target_is_directory=True)
    except OSError:
        pytest.skip("Creating symbolic links is not permitted here.")
    status = found(app)[ToolId.PLAYWRIGHT]
    assert status.state == "missing" and "contains links" in status.detail


def test_the_browser_channel_follows_the_installed_browser(app, tools, tmp_path):
    fake_program(tools / "node", "node")
    fake_toolchain(tools / "browser-toolchain")
    status = found(app)[ToolId.PLAYWRIGHT]
    assert status.state == "found" and status.candidate.settings == {}
    assert "No Microsoft Edge or Google Chrome was found" in status.detail
    install_browser(tmp_path, "chrome")
    status = found(app)[ToolId.PLAYWRIGHT]
    assert status.candidate.settings == {"channel": "chrome"} and "Google Chrome" in status.detail
    install_browser(tmp_path, "msedge")
    # Windows prefers Edge, which ships with it; elsewhere Chrome is the documented choice.
    expected = "msedge" if sys.platform == "win32" else "chrome"
    assert found(app)[ToolId.PLAYWRIGHT].candidate.settings == {"channel": expected}


def site_project(tmp_path: Path, monkeypatch) -> Path:
    """A project 'leas scan' has checked; its folder name needs quoting in a shell."""
    monkeypatch.delenv("LEAS_AGENT", raising=False)
    root = tmp_path / "it's my shop"
    root.mkdir()
    (root / "CHANGELOG.md").write_bytes(b"notes")
    (root / "next.config.js").write_bytes(b"module.exports = {};\n")
    result = invoke(monkeypatch, "scan", str(root), "--no-open")
    assert result.exit_code == 0, result.output
    # The scan summary of a website points to the setup of its checks.
    assert "NOT CHECKED: THE RUNNING WEBSITE" in result.stdout
    assert "run 'leas test-site' to set them up" in result.stdout
    return root.resolve()


def invoke(monkeypatch, *args: str, interactive: bool = False):
    monkeypatch.setattr(cli, "_stdin_is_interactive", lambda: interactive)
    return CliRunner().invoke(cli.app, list(args))


def install_all(tools: Path, tmp_path: Path) -> dict[ToolId, Path]:
    java = fake_jdk(tools / "jdk", "21.0.5")
    fake_zap(tools / "zap")
    node = fake_program(tools / "node", "node")
    fake_toolchain(tools / "browser-toolchain")
    install_browser(tmp_path, "chrome")
    return {ToolId.ZAP: java, ToolId.PLAYWRIGHT: node, ToolId.K6: fake_program(tools, "k6")}


def test_test_site_needs_a_scanned_project(app, monkeypatch):
    monkeypatch.delenv("LEAS_AGENT", raising=False)
    result = invoke(monkeypatch, "test-site", str(app))
    assert isinstance(result.exception, LeasError) and "Run 'leas scan'" in str(result.exception)


def test_test_site_registers_the_approved_checkers_and_shows_ready_commands(tools, tmp_path, monkeypatch):
    root = site_project(tmp_path, monkeypatch)
    programs = install_all(tools, tmp_path)
    pinned = []

    def pin(store, target, tool, request, shown, timeout):
        pinned.append((tool, request, shown))
        if tool == ToolId.K6:
            raise LeasError("The version could not be read.")
        return SimpleNamespace(version="9.9.9")

    monkeypatch.setattr(cli, "_typed", lambda prompt, *a, **k: "yes" if prompt.startswith("Type yes to trust") else "")
    monkeypatch.setattr(cli, "_pin_tool", pin)
    result = invoke(monkeypatch, "test-site", str(root), interactive=True)
    assert result.exit_code == 0, result.output
    assert [tool for tool, _, _ in pinned] == [ToolId.ZAP, ToolId.PLAYWRIGHT, ToolId.K6]
    for tool, request, shown in pinned:
        # The digest shown to the person is the one the registration must match.
        assert request.executable == programs[tool].resolve()
        assert shown == registry.digest_path(programs[tool].resolve())
    zap, playwright = pinned[0][1], pinned[1][1]
    assert zap.components == {"jdk": tools / "jdk", "zap": tools / "zap"} and zap.data_dir is None
    assert playwright.components == {"toolchain": tools / "browser-toolchain"}
    assert playwright.settings == {"channel": "chrome"}
    assert f"with jdk: {tools / 'jdk'}" in result.stderr
    assert "approved: OWASP ZAP 9.9.9" in result.stderr and "k6 was found but cannot be used" in result.stderr

    steps = result.stdout
    state = quickstart.project_state(root)
    quote = websetup.shell_word
    leas = f"leas --root {quote(str(root))} --state {quote(str(state))} --timeout 900"
    assert f"{leas} env add local --url http://127.0.0.1:3000 --path / --build-root {quote(str(root))}" in steps
    reading, active = steps.split("  4. ")
    for check in ("LEAS-DAST-001", "LEAS-E2E-001", "LEAS-A11Y-001"):
        assert f"{leas} verify {check} --env local" in reading
    for check in ("LEAS-DAST-002", "LEAS-PERF-001"):
        assert f"{leas} verify {check} --env local" in active
    assert f"leas scan {quote(str(root))} --resume" in steps
    assert "Not ready yet: k6." in steps


def test_test_site_never_registers_without_a_typed_yes(tools, tmp_path, monkeypatch):
    root = site_project(tmp_path, monkeypatch)
    install_all(tools, tmp_path)
    monkeypatch.setattr(cli, "_pin_tool", lambda *a, **k: pytest.fail("a checker was registered"))
    monkeypatch.setattr(cli, "_typed", lambda *a, **k: "")
    skipped = invoke(monkeypatch, "test-site", str(root), interactive=True)
    assert skipped.exit_code == 0, skipped.output
    assert "Skipped. Nothing was approved." in skipped.stderr
    assert "Not ready yet: OWASP ZAP, Playwright with axe-core, k6." in skipped.stdout

    monkeypatch.setattr(cli, "_typed", lambda *a, **k: pytest.fail("a script was asked to approve"))
    script = invoke(monkeypatch, "test-site", str(root))
    assert script.exit_code == 0, script.output
    assert "Not approved: OWASP ZAP, Playwright with axe-core, k6. Run 'leas test-site' in a terminal" in script.stderr


def test_copied_commands_keep_folder_names_intact():
    name = "C:\\it's here" if sys.platform == "win32" else "/srv/it's $HOME here"
    quoted = websetup.shell_word(name)
    if sys.platform == "win32":
        # Double quotes work in Command Prompt and in PowerShell alike.
        assert quoted == "\"C:\\it's here\""
        assert websetup.shell_word("C:\\John\u2019s") == "\"C:\\John\u2019s\""
    else:
        assert shlex.split(quoted) == [name]


def test_windows_commands_protect_special_characters_without_changing_ordinary_input(monkeypatch):
    monkeypatch.setattr(websetup.sys, "platform", "win32")
    for name in ("C:\\it's a (test) & Åsa", "D:\\日本語\\shop [1] {x} @#!;,=", "C:\\%OS%~0025", "/a%20b%20c"):
        quoted = websetup.shell_word(name)
        assert quoted.startswith('"') and quoted.endswith('"') and "%" not in quoted and "&" not in quoted
        assert websetup.read_word(quoted[1:-1]) == name
        assert websetup.read_word(name) == name
    with pytest.raises(ValueError):
        websetup.read_word(":win:broken~0000")
    plain = websetup.next_steps(Path("C:\\shop (new)"), Path("C:\\state"), [], {}, managed=True)
    special = websetup.next_steps(Path("C:\\%OS%"), Path("C:\\state"), [], {}, managed=True)
    assert ":win:" not in plain and "Copy the commands as shown" in special
    assert "%OS%" not in special and "not in Command Prompt" not in special
    monkeypatch.setattr(websetup.sys, "platform", "linux")
    assert websetup.read_word(":win:~0025") == ":win:~0025"
    assert shlex.split(websetup.shell_word("/a/%OS%/it's here")) == ["/a/%OS%/it's here"]


def test_a_check_result_reads_as_one_plain_line():
    findings = SimpleNamespace(critical=0, high=1, medium=2, low=0, info=0)
    assert websetup.result_line(SimpleNamespace(state=State.PASSED)) == "passed"
    failed = SimpleNamespace(state=State.FAILED, evidence=SimpleNamespace(findings=findings), reason=None)
    assert websetup.result_line(failed) == "failed with 3 findings (1 high, 2 medium)"
    missing = SimpleNamespace(state=State.NOT_TESTED, evidence=None, reason="The site did not answer.")
    assert websetup.result_line(missing) == "not checked: The site did not answer."


def approve_checkers(root: Path, tmp_path: Path, *sites: Environment) -> list[str]:
    """Save the website checkers and test sites as earlier approvals would; return the journal kinds."""
    with open_store(quickstart.project_state(root), root, writable=True) as store:
        with store.transaction(write=True):
            for tool in websetup.WEB_TOOLS:
                program = fake_program(tmp_path / "approved", tool.value)
                store.save_tool(ToolRegistration(
                    tool=tool, executable=str(program), executable_sha256=registry.digest_path(program),
                    version="1.0.0", registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
                ))
            for site in sites:
                store.save_environment(site)
        return [entry["kind"] for entry in store.journal()]


def saved_site(name: str, port: int, *, isolated: bool = False, version: str | None = None) -> Environment:
    return Environment(
        name=name, base_url=f"http://127.0.0.1:{port}", paths=("/", "/shop"), isolated=isolated,
        addresses=("127.0.0.1",), registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
        application_version=version,
    )


def current_version(root: Path) -> str:
    with open_store(quickstart.project_state(root), root) as store:
        return collect(root, store.key, 60, store.excludes).version


def test_test_site_reuses_a_saved_test_site_and_registers_it_again_only_after_code_changes(tmp_path, monkeypatch):
    root = site_project(tmp_path, monkeypatch)
    approve_checkers(
        root, tmp_path, saved_site("lab", 3001, version=current_version(root)),
        saved_site("other", 3002, isolated=True, version="0" * 64),
    )
    monkeypatch.setattr(cli.typer, "prompt", lambda *a, **k: pytest.fail("a script was asked a question"))
    folder = websetup.shell_word(str(root))
    leas = f"leas --root {folder} --state {websetup.shell_word(str(quickstart.project_state(root)))} --timeout 900"

    # Without --env, the only saved site, else 'local', else the first by name; it is registered for this code.
    bound = invoke(monkeypatch, "test-site", str(root))
    assert bound.exit_code == 0, bound.output
    assert "Using the saved test site lab at http://127.0.0.1:3001 (not isolated)." in bound.stdout
    assert "Also saved: other. To use another one, add --env NAME to 'leas test-site'." in bound.stdout
    assert "env add" not in bound.stdout and "--env local" not in bound.stdout
    assert f"{leas} verify LEAS-DAST-001 --env lab" in bound.stdout
    assert "need an isolated test copy; lab is not one" in bound.stdout
    assert "verify LEAS-DAST-002" not in bound.stdout

    stale = invoke(monkeypatch, "test-site", str(root), "--env", "other")
    assert stale.exit_code == 0, stale.output
    assert "Register it again, because the code changed since it was registered:" in stale.stdout
    assert (
        f"{leas} env add other --url http://127.0.0.1:3002 --path / --path /shop --isolated --build-root {folder}"
    ) in stale.stdout
    assert f"{leas} verify LEAS-DAST-002 --env other" in stale.stdout and "asks you to type other" in stale.stdout

    unknown = invoke(monkeypatch, "test-site", str(root), "--env", "shop")
    assert isinstance(unknown.exception, LeasError)
    assert "No test site called shop is saved (saved: lab, other)" in str(unknown.exception)


def scripted(monkeypatch, *answers: tuple[str, str]) -> list[tuple[str, str]]:
    """Answer each question in turn; every one must be the expected question. Returns the unanswered."""
    left = list(answers)

    def prompt(text, **options):
        assert left, f"unexpected question: {text}"
        expected, answer = left.pop(0)
        assert expected in text, (expected, text)
        return answer

    monkeypatch.setattr(cli.typer, "prompt", prompt)
    return left


def record_runs(monkeypatch) -> list[tuple[str, str]]:
    ran: list[tuple[str, str]] = []

    def run(*args, progress=None, fit=False):
        assert progress is not None and fit
        ran.append((args[4].id, args[6].name))

    monkeypatch.setattr(cli, "_run_scan", run)
    return ran


def test_running_the_steps_still_asks_every_approval_and_stops_at_a_wrong_name(tmp_path, monkeypatch):
    root = site_project(tmp_path, monkeypatch)
    before = approve_checkers(root, tmp_path)
    reading, active = (
        [item.id for item in checks] for checks in websetup.site_checks(engine.load_policy().requirements)
    )
    ran = record_runs(monkeypatch)
    monkeypatch.setattr(cli, "scan", lambda *a, **k: pytest.fail("the report ran after a refused step"))
    left = scripted(
        monkeypatch,
        ("Type yes to run these steps now, one at a time", "yes"),
        ("Press Enter when it is running", ""),
        ("Address of the test copy (press Enter for http://127.0.0.1:3000)", ""),
        ("Type yes if this is an isolated test copy", "yes"),
        ("Type local to confirm", "local"),
        ("Type yes to also run the attack and load tests", "yes"),
        ("Active testing sends attack or load traffic to http://127.0.0.1:3000. Type local to approve", "local"),
        ("Type local to approve", "lab"),
    )
    result = invoke(monkeypatch, "test-site", str(root), interactive=True)
    assert not left
    assert isinstance(result.exception, LeasError)
    assert "Active testing was not confirmed; nothing was recorded." in str(result.exception)
    assert ran == [(check, "local") for check in [*reading, active[0]]]
    assert f"{websetup.check_label(engine.load_policy().select(reading[0])[0])}: not checked" in result.stderr
    with open_store(quickstart.project_state(root), root) as store:
        site = store.environments()["local"]
        journal = store.journal()[len(before):]
    assert site.isolated and site.application_version == current_version(root)
    approvals = [entry["subject"] for entry in journal if entry["kind"] == "active_scan_approved"]
    assert approvals == [active[0]]


def test_running_the_steps_uses_a_current_saved_site_and_ends_with_the_report(tmp_path, monkeypatch):
    root = site_project(tmp_path, monkeypatch)
    approve_checkers(root, tmp_path, saved_site("local", 3001, version=current_version(root)))
    reading, _ = websetup.site_checks(engine.load_policy().requirements)
    ran = record_runs(monkeypatch)
    reports: list[dict] = []
    monkeypatch.setattr(cli, "scan", lambda ctx, **options: reports.append(options))

    # Without a person at a terminal, the steps are only printed.
    monkeypatch.setattr(cli.typer, "prompt", lambda *a, **k: pytest.fail("a script was asked a question"))
    printed = invoke(monkeypatch, "test-site", str(root))
    assert printed.exit_code == 0, printed.output
    assert "verify LEAS-DAST-001 --env local" in printed.stdout and not ran and not reports

    left = scripted(
        monkeypatch,
        ("Type yes to run these steps now", "yes"),
        ("Press Enter when it is running", ""),
        ("Address of the test copy (press Enter for http://127.0.0.1:3001)", ""),
    )
    result = invoke(monkeypatch, "test-site", str(root), interactive=True)
    assert result.exit_code == 0, result.output
    assert not left
    assert ran == [(item.id, "local") for item in reading]
    assert "Using the saved test site local; it was registered for the code as it is now." in result.stderr
    assert "The attack and load tests need an isolated test copy; local is not one" in result.stderr
    assert reports == [dict(
        path=root, tools=None, exclude=None, scan_timeout=cli.DEFAULT_SCAN_TIMEOUT, output=None,
        open_report=True, as_json=False, enforce=False, resume=True,
    )]
