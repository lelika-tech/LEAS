import base64
import hashlib
import html as html_module
import http.client
import json
import multiprocessing
import os
import re
import socket
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import pytest

HARNESS = Path(__file__).with_name("builtin_policy.py")


@pytest.fixture(autouse=True)
def builtin_checks(monkeypatch):
    """These tests cover built-in check semantics; scanner requirements are tested separately."""
    from builtin_policy import builtin_policy

    from leas import engine

    policy = builtin_policy()
    monkeypatch.setattr(engine, "load_policy", lambda: policy)


def run(*args: str, code: int = 0, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [sys.executable, str(HARNESS), *args],
        capture_output=True,
        input="",
        encoding="utf-8",
        timeout=15,
        check=False,
        env=env,
    )
    assert result.returncode == code, result.stdout + result.stderr
    return result


@pytest.fixture
def project(tmp_path: Path):
    root = tmp_path / "target"
    root.mkdir()
    state = tmp_path / "external state"

    def cli(*args: str, code: int = 0) -> subprocess.CompletedProcess[str]:
        return run("--root", str(root), "--state", str(state), *args, code=code)

    cli("init")
    return root, state, cli


def states(result: subprocess.CompletedProcess[str]) -> dict[str, str]:
    return {
        item["requirement"]["id"]: item["state"]
        for item in json.loads(result.stdout)["requirements"]
    }


def test_gate_requires_current_evidence(project):
    root, _, cli = project
    (root / "CHANGELOG.md").write_text("Initial release.", encoding="utf-8")
    assert json.loads(cli("gate", code=1).stdout)["blockers"] == ["LEAS-REL-001"]

    evidence = json.loads(cli("verify", "LEAS-REL-001").stdout)
    assert evidence["result"]["evidence"]["application_version"] == evidence["application_version"]
    assert evidence["result"]["evidence"]["policy_fingerprint"] == evidence["policy_fingerprint"]
    assert json.loads(cli("gate").stdout)["allowed"] is True

    (root / ".hidden").write_bytes(b"application change")
    assert states(cli("status"))["LEAS-REL-001"] == "stale"
    denied = json.loads(cli("gate", code=1).stdout)
    assert denied["application_version"] != evidence["application_version"]
    assert denied["allowed"] is False
    cli("audit")
    cli("gate")
    (root / ".hidden").rename(root / ".renamed")
    assert states(cli("status"))["LEAS-REL-001"] == "stale"


def test_audit_next_and_missing_evidence(project):
    root, _, cli = project
    (root / "CHANGELOG.md").write_text("Initial release.", encoding="utf-8")
    (root / "package.json").write_text("{}", encoding="utf-8")
    (root / ".dockerignore").write_text("node_modules", encoding="utf-8")
    (root / "pnpm-lock.yaml").touch()

    assessment = states(cli("audit"))
    assert assessment == {
        "LEAS-REL-001": "passed",
        "LEAS-DEP-001": "failed",
        "LEAS-CTR-001": "failed",
        "LEAS-OPS-001": "blocked",
    }
    pending = json.loads(cli("next").stdout)["next"]
    assert pending["requirement"]["id"] == "LEAS-DEP-001"
    assert pending["requirement"]["acceptance_criteria"]
    assert pending["requirement"]["required_evidence"]
    assert pending["verification_methods"] == [{"id": "node-lockfile", "available": True}]

    (root / "pnpm-lock.yaml").write_bytes(b"lockfile")
    (root / "compose.yaml").write_bytes(b"container definition")
    cli("verify", "LEAS-DEP-001")
    assert states(cli("status"))["LEAS-CTR-001"] == "stale"
    cli("audit")
    cli("gate")
    pending = json.loads(cli("next").stdout)["next"]
    assert pending["state"] == "blocked"
    assert pending["evidence"] is None
    assert pending["verification_methods"] == [{"id": "deployed-identity", "available": False}]


def test_disappearing_technology_signal_is_not_gate_bypass(project):
    root, _, cli = project
    (root / "CHANGELOG.md").write_bytes(b"notes")
    manifest = root / "package.json"
    manifest.write_bytes(b"{}")
    cli("audit")
    manifest.unlink()
    assert states(cli("audit"))["LEAS-DEP-001"] == "blocked"
    assert json.loads(cli("gate", code=1).stdout)["blockers"] == ["LEAS-DEP-001"]


def test_discovery_and_reports_do_not_export_target_data(project):
    root, state, cli = project
    marker = "LEAS_TEST_SECRET_MARKER"
    manifest = {
        "dependencies": dict.fromkeys(("next", "react", "payload", "mongodb", "pg", marker), marker),
        "scripts": {"test": marker},
    }
    (root / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    (root / "os-release").write_bytes(b"Linux marker")
    (root / "Dockerfile").write_bytes(b"container marker")
    (root / f"{marker}.txt").write_text(marker, encoding="utf-8")
    discovery = run("--root", str(root), "discover").stdout
    assert set(json.loads(discovery)["technologies"]) == {
        "Next.js", "React", "Payload CMS", "Node.js", "MongoDB", "PostgreSQL", "Linux", "Docker",
    }
    cli("audit")
    db_path = state / "observations.sqlite3"
    before = db_path.read_bytes()
    html = cli("report", "--format", "html").stdout
    assert html.startswith("<!doctype html>")
    assert "This is not production authorization." in html
    assert "LEAS-DEP-001" in html
    assert "LEAS-DEP-001" in cli("status", "--human").stdout
    for output in (discovery, cli("report").stdout, html):
        assert marker not in output
        assert str(root) not in output
    assert before == db_path.read_bytes()


def test_malformed_inputs_fail_without_echoing_them(project):
    root, _, cli = project
    (root / "package.json").write_bytes(b"not json LEAS_TEST_SECRET_MARKER")
    result = cli("audit", code=3)
    assert not result.stdout
    assert "supported JSON manifest" in json.loads(result.stderr)["error"]
    assert "LEAS_TEST_SECRET_MARKER" not in result.stderr


def test_state_cannot_be_initialized_under_target(tmp_path):
    root = tmp_path / "target"
    root.mkdir()
    state = root / "state"
    result = run("--root", str(root), "--state", str(state), "init", code=3)
    assert "must not overlap" in json.loads(result.stderr)["error"]
    assert not state.exists()


def test_state_is_bound_to_the_initialized_target(project, tmp_path):
    _, state, _ = project
    other = tmp_path / "other"
    other.mkdir()
    result = run("--root", str(other), "--state", str(state), "gate", code=3)
    assert "different target" in json.loads(result.stderr)["error"]


def test_hard_links_are_rejected(project, tmp_path):
    root, _, cli = project
    unpublished = tmp_path / "private.txt"
    unpublished.write_bytes(b"unpublished content")
    os.link(unpublished, root / "indirect.txt")
    error = cli("audit", code=3)
    assert "hard-linked" in json.loads(error.stderr)["error"]
    # The entry inside the project is named so that it can be found; what it points to is not.
    assert "'indirect.txt'" in error.stderr and "private.txt" not in error.stderr


def test_symbolic_links_are_rejected(project, tmp_path):
    root, _, cli = project
    unpublished = tmp_path / "private"
    unpublished.mkdir()
    try:
        (root / "indirect").symlink_to(unpublished, target_is_directory=True)
    except OSError as exc:
        if getattr(exc, "winerror", None) != 1314:
            raise
        pytest.skip("Windows account cannot create symbolic links.")
    assert "link or reparse point" in json.loads(cli("audit", code=3).stderr)["error"]


def test_invalid_evidence_cannot_pass_gate(project):
    root, state, cli = project
    (root / "CHANGELOG.md").touch()
    cli("audit")
    with closing(sqlite3.connect(state / "observations.sqlite3")) as db, db:
        (payload,) = db.execute(
            "SELECT payload FROM evidence WHERE id = ?", ("LEAS-REL-001",)
        ).fetchone()
        forged = json.loads(payload)
        forged["observation"] = "nonempty_input_present"
        db.execute(
            "UPDATE evidence SET payload = ? WHERE id = ?",
            (json.dumps(forged), "LEAS-REL-001"),
        )
    assert "inconsistent" in json.loads(cli("gate", code=3).stderr)["error"]


def test_policy_fingerprint_change_stales_evidence(project):
    root, state, cli = project
    (root / "CHANGELOG.md").write_bytes(b"notes")
    cli("audit")
    with closing(sqlite3.connect(state / "observations.sqlite3")) as db, db:
        (payload,) = db.execute(
            "SELECT payload FROM evidence WHERE id = ?", ("LEAS-REL-001",)
        ).fetchone()
        previous = json.loads(payload)
        previous["policy_fingerprint"] = "0" * 64
        db.execute(
            "UPDATE evidence SET payload = ? WHERE id = ?",
            (json.dumps(previous), "LEAS-REL-001"),
        )
    assert states(cli("status"))["LEAS-REL-001"] == "stale"
    cli("gate", code=1)


def test_html_report_styles_are_hash_pinned_and_scriptless(project):
    _, _, cli = project
    html = cli("report", "--format", "html").stdout
    css = re.search(r"<style>(.*?)</style>", html, re.S).group(1)
    digest = base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode()
    policy = html_module.unescape(re.search(r'http-equiv="Content-Security-Policy" content="([^"]*)"', html).group(1))
    assert policy.startswith(f"default-src 'none'; style-src 'sha256-{digest}';")
    assert "<script" not in html.lower() and " style=" not in html
    assert "Release gate: DENIED" in html and "LEAS-REL-001" in html


def test_dashboard_is_live_read_only_and_bound_to_its_token(project):
    root, state, cli = project
    (root / "CHANGELOG.md").write_bytes(b"notes")
    cli("audit")
    database = state / "observations.sqlite3"
    before = database.read_bytes()
    server = subprocess.Popen(
        [sys.executable, str(HARNESS), "--root", str(root), "--state", str(state), "ui", "--no-open"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, encoding="utf-8",
    )
    try:
        banner = json.loads(server.stdout.readline())
        assert banner["read_only"] is True
        url = urlsplit(banner["url"])
        assert url.hostname == "127.0.0.1"

        def request(method: str, path: str, host: str = url.netloc) -> tuple[int, dict[str, str], str]:
            connection = http.client.HTTPConnection(url.hostname, url.port, timeout=30)
            try:
                connection.putrequest(method, path, skip_host=True)
                connection.putheader("Host", host)
                connection.endheaders()
                response = connection.getresponse()
                return response.status, dict(response.getheaders()), response.read().decode("utf-8")
            finally:
                connection.close()

        status, headers, page = request("GET", url.path)
        assert status == 200 and "Release gate: ALLOWED" in page and "Live view" in page
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
        assert headers["Cache-Control"] == "no-store"
        assert json.loads(request("GET", url.path + "report.json")[2])["requirements"]
        assert request("GET", "/")[0] == 404
        assert request("GET", "/" + "A" * 43 + "/")[0] == 404
        assert request("GET", url.path, host=f"rebound.example:{url.port}")[0] == 421
        assert request("POST", url.path)[0] == 405

        (root / "added.txt").write_bytes(b"application change")
        assert "Release gate: DENIED" in request("GET", url.path)[2]
        assert database.read_bytes() == before

        # No other local socket may share the port and receive the tokenized requests.
        with closing(socket.socket()) as hijacker:
            hijacker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with pytest.raises(OSError):
                hijacker.bind(("127.0.0.1", url.port))
        busy = cli("ui", "--no-open", "--port", str(url.port), code=3)
        assert "port" in json.loads(busy.stderr)["error"]
    finally:
        server.kill()
        server.communicate(timeout=15)


def test_discover_timeout_does_not_emit_success(tmp_path):
    result = run("--root", str(tmp_path), "--timeout", "0.000000001", "discover", code=3)
    assert not result.stdout
    assert "exceeded its timeout" in json.loads(result.stderr)["error"]


def _directory_link(link: Path, target: Path) -> None:
    if sys.platform == "win32":
        import _winapi

        # Junctions, unlike symbolic links, need no privilege; pnpm workspaces create them.
        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def test_exclusions_are_fixed_reported_and_bound_to_evidence(tmp_path):
    root = tmp_path / "target"
    for directory in ("node_modules/pkg", "apps/mobile", "apps/web/node_modules"):
        (root / directory).mkdir(parents=True)
    (root / "CHANGELOG.md").write_bytes(b"notes")
    outside = tmp_path / "workspace-package"
    outside.mkdir()
    _directory_link(root / "node_modules" / "linked", outside)
    state = tmp_path / "state"

    def cli(*args: str, code: int = 0) -> subprocess.CompletedProcess[str]:
        return run("--root", str(root), "--state", str(state), *args, code=code)

    refused = json.loads(run("--root", str(root), "discover", code=3).stderr)["error"]
    assert "link or reparse point" in refused and "'node_modules/linked'" in refused and "--exclude" in refused
    assert "workspace-package" not in refused
    discovered = json.loads(run("--root", str(root), "discover", "--exclude", "node_modules").stdout)
    assert discovered["files_scanned"] == 1 and discovered["excluded"] == ["node_modules"]

    cli("init", "--exclude", "node_modules", "--exclude", "apps/mobile")
    cli("audit")
    decision = json.loads(cli("gate").stdout)
    assert decision["allowed"] and decision["excluded"] == ["apps/mobile", "node_modules"]
    assert json.loads(cli("report").stdout)["excluded"] == ["apps/mobile", "node_modules"]
    assert "apps/mobile" in cli("report", "--format", "html").stdout

    # Names match at any depth and paths only from the root; neither is covered by evidence.
    (root / "apps" / "mobile" / "App.tsx").write_bytes(b"change")
    (root / "apps" / "web" / "node_modules" / "index.js").write_bytes(b"change")
    cli("gate")
    (root / "apps" / "web" / "mobile").mkdir()
    (root / "apps" / "web" / "mobile" / "App.tsx").write_bytes(b"change")
    assert states(cli("status"))["LEAS-REL-001"] == "stale"
    cli("gate", code=1)


@pytest.mark.parametrize("value", ["..", "a/../b", "/abs", "a//b", "a\\b", "*.js", " x", "", "C:x"])
def test_invalid_exclusions_are_rejected_before_state_exists(tmp_path, value):
    root = tmp_path / "target"
    root.mkdir()
    state = tmp_path / "state"
    error = run("--root", str(root), "--state", str(state), "init", "--exclude", value, code=3).stderr
    assert "exclusion" in json.loads(error)["error"] and not state.exists()


def test_snapshot_version_binds_the_exclusions(tmp_path):
    from leas.discovery import collect

    (tmp_path / "file.txt").write_bytes(b"content")
    root, key = tmp_path.resolve(), b"k" * 32
    assert collect(root, key, 30).version != collect(root, key, 30, ("unused",)).version


def test_executable_extensions_do_not_look_like_changes(project):
    root, _, cli = project
    # Windows reports execute bits for .bat by path but not by handle.
    (root / "setup.bat").write_bytes(b"@echo off\n")
    (root / "tool.exe").write_bytes(b"MZ")
    cli("audit")


def test_change_time_is_compared_only_where_it_is_reliable(tmp_path, monkeypatch):
    from leas import discovery
    from leas.models import LeasError

    (tmp_path / "file.txt").write_bytes(b"content")
    real = os.fstat
    calls = []

    def advancing(fd: int) -> os.stat_result:
        # NTFS in OneDrive trees can advance the change time while a file is only read.
        info = real(fd)
        calls.append(fd)
        hidden = ("st_atime", "st_mtime", "st_ctime", "st_atime_ns", "st_mtime_ns", "st_ctime_ns")
        extra = {name: getattr(info, name) for name in hidden}
        extra["st_ctime_ns"] += len(calls)
        return os.stat_result(tuple(info), extra)

    monkeypatch.setattr(discovery.os, "fstat", advancing)
    monkeypatch.setattr(discovery, "CHANGE_RETRY_PAUSE", 0)
    if sys.platform == "win32":
        discovery.collect(tmp_path.resolve(), b"k" * 32, 30)
        assert len(calls) == 2
    else:
        with pytest.raises(LeasError, match="changed during collection: its change time changed"):
            discovery.collect(tmp_path.resolve(), b"k" * 32, 30)
        assert len(calls) == 2 * (discovery.CHANGE_RETRIES + 1)


def _change_while_reading(monkeypatch, action, at: int, every_attempt: bool = False) -> None:
    """Run action at the at-th file handle check of a collect attempt (two checks per file read)."""
    from leas import discovery

    real_fstat, real_once = os.fstat, discovery._collect_once
    state = {"calls": 0, "attempts": 0}

    def once(*args, **kwargs):
        state["attempts"] += 1
        state["calls"] = 0
        return real_once(*args, **kwargs)

    def fstat(fd: int) -> os.stat_result:
        state["calls"] += 1
        if state["calls"] == at and (every_attempt or state["attempts"] == 1):
            action(state["attempts"])
        return real_fstat(fd)

    monkeypatch.setattr(discovery, "_collect_once", once)
    monkeypatch.setattr(discovery.os, "fstat", fstat)
    monkeypatch.setattr(discovery, "CHANGE_RETRY_PAUSE", 0)


@pytest.fixture
def small_tree(tmp_path):
    # The walk lists the root, reads a.txt and b.txt, lists sub, then reads sub/c.txt.
    for name in ("a.txt", "b.txt", "sub/c.txt"):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_bytes(b"same content")
    return tmp_path.resolve()


def test_a_folder_touched_during_collection_is_still_accepted(small_tree, monkeypatch):
    from leas.discovery import collect

    def touch(_: int) -> None:
        # A build writes into an excluded folder and a sync client touches folder times.
        (small_tree / "build").mkdir()
        (small_tree / "build" / "out.js").write_bytes(b"x")
        for folder in (small_tree, small_tree / "sub"):
            os.utime(folder, ns=(10**9, 10**9))

    seen: list[str] = []
    _change_while_reading(monkeypatch, touch, at=5)
    snapshot = collect(small_tree, b"k" * 32, 30, ("build",), notice=seen.append)
    assert seen == []
    assert sorted(snapshot.sizes) == ["a.txt", "b.txt", "sub/c.txt"]


def test_a_file_touched_without_new_content_is_still_accepted(small_tree, monkeypatch):
    from leas.discovery import collect

    expected = collect(small_tree, b"k" * 32, 30).version
    seen: list[str] = []
    _change_while_reading(monkeypatch, lambda _: os.utime(small_tree / "a.txt", ns=(10**9, 10**9)), at=3)
    assert collect(small_tree, b"k" * 32, 30, notice=seen.append).version == expected
    assert seen == []


def _rewrite(path: Path, content: bytes) -> None:
    path.write_bytes(content)
    # Pin a new time: a same-size rewrite within one clock tick could otherwise keep the old one.
    os.utime(path, ns=(2 * 10**9, 2 * 10**9))


@pytest.mark.parametrize(("change", "at", "detail"), [
    (lambda root: (root / "new.txt").write_bytes(b"new"), 3, ("entries were added, removed or renamed in it: the project folder itself",)),
    (lambda root: (root / "a.txt").unlink(), 3, ("entries were added, removed or renamed in it: the project folder itself",)),
    (lambda root: (root / "sub" / "d.txt").write_bytes(b"d"), 5, ("entries were added, removed or renamed in it: 'sub'",)),
    (lambda root: _rewrite(root / "a.txt", b"other content"), 3, ("its size", "modification time")),
    (lambda root: _rewrite(root / "a.txt", b"SAME CONTENT"), 3, ("its content changed: 'a.txt'",)),
    (lambda root: (root / "b.txt").unlink(), 1, ("it disappeared: 'b.txt'",)),
])
def test_a_real_change_during_collection_makes_a_fresh_read(small_tree, monkeypatch, change, at, detail):
    from leas.discovery import collect

    seen: list[str] = []
    _change_while_reading(monkeypatch, lambda _: change(small_tree), at=at)
    snapshot = collect(small_tree, b"k" * 32, 30, notice=seen.append)
    assert len(seen) == 1 and all(part in seen[0] for part in detail) and "try 2 of 3" in seen[0]
    # The fresh read describes the project as it is now, never a mix of both versions.
    monkeypatch.undo()
    assert snapshot.version == collect(small_tree, b"k" * 32, 30).version


def test_a_file_that_keeps_changing_is_refused_after_three_reads(small_tree, monkeypatch):
    from leas import discovery
    from leas.models import LeasError

    seen: list[str] = []
    _change_while_reading(
        monkeypatch, lambda attempt: _rewrite(small_tree / "a.txt", b"x" * (20 + attempt)), at=3, every_attempt=True,
    )
    with pytest.raises(LeasError, match="changed during collection: its size") as caught:
        discovery.collect(small_tree, b"k" * 32, 30, notice=seen.append)
    assert len(seen) == discovery.CHANGE_RETRIES
    assert "It is 'a.txt'" in str(caught.value) and "read the project 3 times" in str(caught.value)


def test_a_change_is_not_retried_past_the_time_limit(small_tree, monkeypatch):
    from leas import discovery
    from leas.models import LeasError

    seen: list[str] = []
    _change_while_reading(monkeypatch, lambda _: (small_tree / "new.txt").write_bytes(b"n"), at=3)
    monkeypatch.setattr(discovery, "CHANGE_RETRY_PAUSE", 60)
    with pytest.raises(LeasError, match="changed during collection") as caught:
        discovery.collect(small_tree, b"k" * 32, 30, notice=seen.append)
    assert seen == [] and "read the project" not in str(caught.value)


def test_an_entry_that_is_there_but_cannot_be_opened_is_not_read_again(small_tree, monkeypatch):
    from leas import discovery
    from leas.models import LeasError

    real_open = Path.open

    def not_found(self, *args, **kwargs):
        # Windows says "not found" for a path that is too long, though the file is still there.
        if self.name == "c.txt":
            raise FileNotFoundError(3, "The system cannot find the path specified")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", not_found)
    seen: list[str] = []
    with pytest.raises(LeasError, match="could not be read; no snapshot was accepted. It is 'sub/c.txt'") as caught:
        discovery.collect(small_tree, b"k" * 32, 30, notice=seen.append)
    assert seen == [] and "changed during collection" not in str(caught.value)


def test_doctor_reports_every_integration_with_core_authorization():
    report = json.loads(run("doctor").stdout)
    scanners = {item["name"]: item for item in report["scanner_integrations"]}
    assert set(scanners) == {
        "Semgrep", "OWASP ZAP", "Gitleaks", "OSV-Scanner", "Trivy", "Syft",
        "Playwright", "k6", "axe-core",
    }
    assert all(item["status"] == "implemented" for item in scanners.values())
    assert all("registered" not in item for item in scanners.values())
    assert scanners["OWASP ZAP"]["methods"] == [
        {"id": "zap-baseline", "authorization": "passive"},
        {"id": "zap-active", "authorization": "active"},
    ]
    assert scanners["k6"]["methods"] == [{"id": "k6", "authorization": "active"}]
    assert scanners["Gitleaks"]["methods"] == [{"id": "gitleaks", "authorization": "local"}]
    assert report["planned_methods"] == ["deployed-identity"]


ACCEPT = (
    "risk", "accept", "LEAS-REL-001", "--approver", "Release Owner",
    "--justification", "Release notes are tracked in the ticketing system.", "--days", "7",
)


def test_risk_acceptance_cannot_be_granted_non_interactively(project):
    _, _, cli = project
    cli("verify", "LEAS-REL-001")
    error = cli(*ACCEPT, code=3)
    assert "interactive confirmation" in json.loads(error.stderr)["error"]
    assert not error.stdout
    agent_env = {**os.environ, "LEAS_AGENT": "1"}
    root, state, _ = project
    refused = run("--root", str(root), "--state", str(state), *ACCEPT, code=3, env=agent_env)
    assert "LEAS_AGENT" in json.loads(refused.stderr)["error"]
    assert json.loads(cli("gate", code=1).stdout)["blockers"] == ["LEAS-REL-001"]
    assert all(e["kind"] != "risk_accepted" for e in json.loads(cli("journal").stdout)["entries"])


@pytest.fixture
def operator(project, monkeypatch):
    from typer.testing import CliRunner

    from leas import cli as cli_module

    root, state, _ = project
    monkeypatch.setattr(cli_module, "_stdin_is_interactive", lambda: True)
    monkeypatch.delenv("LEAS_AGENT", raising=False)
    runner = CliRunner()

    def approve(*args: str, confirm: str = "LEAS-REL-001"):
        return runner.invoke(
            cli_module.app, ["--root", str(root), "--state", str(state), *args],
            input=f"{confirm}\n",
        )

    return approve


def test_html_report_escapes_operator_supplied_text(project, operator):
    _, _, cli = project
    cli("verify", "LEAS-REL-001")
    hostile = "<script>alert(1)</script>"
    accepted = operator(
        "risk", "accept", "LEAS-REL-001", "--approver", f"Owner {hostile}",
        "--justification", f"Tracked elsewhere {hostile}", "--days", "7",
    )
    assert accepted.exit_code == 0, accepted.output
    html = cli("report", "--format", "html").stdout
    assert "<script" not in html.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_risk_acceptance_flow(project, operator):
    from leas.models import LeasError

    root, _, cli = project
    cli("verify", "LEAS-REL-001")
    wrong = operator(*ACCEPT, confirm="yes")
    assert isinstance(wrong.exception, LeasError)
    cli("gate", code=1)

    accepted = operator(*ACCEPT)
    assert accepted.exit_code == 0, accepted.output
    decision = json.loads(cli("gate").stdout)
    assert decision["allowed"] is True
    assert decision["accepted_risks"] == ["LEAS-REL-001"]
    report = json.loads(cli("report").stdout)
    result = next(r for r in report["requirements"] if r["requirement"]["id"] == "LEAS-REL-001")
    assert result["state"] == "risk_accepted"
    assert result["evidence"]["observation"] == "nonempty_input_missing"
    assert result["risk_acceptance"]["approver"] == "Release Owner"
    assert json.loads(cli("next").stdout)["next"]["requirement"]["id"] == "LEAS-OPS-001"
    assert "Justification" in cli("report", "--format", "html").stdout

    # An application change invalidates both the evidence and the acceptance.
    (root / "new.txt").write_bytes(b"change")
    assert json.loads(cli("gate", code=1).stdout)["accepted_risks"] == []
    cli("verify", "LEAS-REL-001")
    listing = json.loads(cli("risk", "list").stdout)["risk_acceptances"]
    assert listing[0]["applies"] is False
    cli("gate", code=1)

    assert operator("risk", "revoke", "LEAS-REL-001").exit_code == 0
    kinds = [e["kind"] for e in json.loads(cli("journal").stdout)["entries"]]
    assert kinds.count("risk_accepted") == 1 and kinds[-1] == "risk_revoked"


def test_risk_acceptance_respects_policy_and_evidence(project, operator):
    from leas.models import LeasError

    root, _, cli = project
    untested = operator(*ACCEPT)
    assert "run verify first" in str(untested.exception)

    cli("verify", "LEAS-REL-001")
    too_long = operator(*ACCEPT[:-1], "31")
    assert "1 to 30 days" in str(too_long.exception)
    vague = operator(*ACCEPT[:5], "--justification", "ok", "--days", "7")
    assert "20-1000" in str(vague.exception)

    (root / "package.json").write_bytes(b"{}")
    cli("verify", "LEAS-DEP-001")
    prohibited = operator(
        "risk", "accept", "LEAS-DEP-001", "--approver", "Owner",
        "--justification", "Lockfile is generated during deployment.", "--days", "1",
        confirm="LEAS-DEP-001",
    )
    assert isinstance(prohibited.exception, LeasError)
    assert "prohibits" in str(prohibited.exception)
    cli("gate", code=1)


def test_tampered_or_expired_risk_acceptance_does_not_bypass_gate(project, operator):
    _, state, cli = project
    cli("verify", "LEAS-REL-001")
    assert operator(*ACCEPT).exit_code == 0
    with closing(sqlite3.connect(state / "observations.sqlite3")) as db, db:
        (payload,) = db.execute("SELECT payload FROM risk").fetchone()
        record = json.loads(payload)
        record["approved_at"] = "2020-01-01T00:00:00Z"
        record["expires_at"] = "2020-01-08T00:00:00Z"
        db.execute("UPDATE risk SET payload = ?", (json.dumps(record),))
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            db.execute("DELETE FROM journal")
    assert json.loads(cli("gate", code=1).stdout)["accepted_risks"] == []
    with closing(sqlite3.connect(state / "observations.sqlite3")) as db, db:
        record["expires_at"] = "2099-01-01T00:00:00Z"
        db.execute("UPDATE risk SET payload = ?", (json.dumps(record),))
    # Exceeding the policy ceiling is rejected even if the record is edited directly.
    cli("gate", code=1)


def test_lost_scope_and_unsupported_method_cannot_be_waived(project, operator):
    from leas.models import LeasError

    root, _, cli = project
    (root / "CHANGELOG.md").write_bytes(b"notes")
    definition = root / "Dockerfile"
    definition.touch()
    cli("audit")
    container = "LEAS-CTR-001"
    assert operator("risk", "accept", container, *ACCEPT[3:], confirm=container).exit_code == 0
    assert json.loads(cli("gate").stdout)["accepted_risks"] == [container]

    definition.unlink()
    cli("audit")
    pending = json.loads(cli("next").stdout)["next"]
    assert pending["state"] == "blocked" and pending["reason_code"] == "scope_lost"
    assert pending["evidence"] is None and pending["risk_acceptance"] is None
    assert not pending["verification_methods"][0]["available"]
    refused = operator("risk", "accept", container, *ACCEPT[3:], confirm=container)
    assert isinstance(refused.exception, LeasError)
    gate = json.loads(cli("gate", code=1).stdout)
    assert gate["blockers"] == [container] and gate["accepted_risks"] == []

    definition.write_bytes(b"FROM scratch")
    cli("audit")
    ops = "LEAS-OPS-001"
    refused = operator("risk", "accept", ops, *ACCEPT[3:], confirm=ops)
    assert isinstance(refused.exception, LeasError)
    pending = json.loads(cli("next").stdout)["next"]
    assert pending["requirement"]["id"] == ops
    assert pending["reason_code"] == "missing_evaluator" and pending["evidence"] is None
    assert json.loads(cli("gate").stdout)["accepted_risks"] == []


def test_incomplete_coverage_cannot_issue_or_reuse_an_exception():
    from leas import engine
    from leas.discovery import Snapshot
    from leas.models import LeasError

    policy = engine.load_policy()
    snapshot = Snapshot("1" * 64, {}, (), {})
    rid = "LEAS-REL-001"
    records = engine.evaluate(policy, snapshot)
    args = dict(approver="Owner", justification="Release notes are recorded separately.", days=1)
    decision = engine.accept_risk(policy, engine.assess(policy, snapshot, records), rid, **args)
    incomplete = json.loads(records[rid])
    incomplete["observation"] = "incomplete_coverage"
    records[rid] = json.dumps(incomplete)
    assessment = engine.assess(policy, snapshot, records, {rid: decision.model_dump_json()})
    pending = engine.next_requirement(assessment).next
    assert pending and pending.state == "blocked" and pending.reason_code == "missing_coverage"
    assert pending.risk_acceptance is None and not engine.gate(assessment).allowed
    with pytest.raises(LeasError, match="complete evidence"):
        engine.accept_risk(policy, assessment, rid, **args)


def _pending_review(root, state, waiting, resume, outcome, days):
    import typer
    from builtin_policy import builtin_policy
    from typer.testing import CliRunner

    from leas import cli, engine
    from leas.models import LeasError

    prompt = typer.prompt
    policy = builtin_policy()

    def wait_for_other_operator(*args, **kwargs):
        waiting.set()
        assert resume.wait(60)
        return prompt(*args, **kwargs)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(engine, "load_policy", lambda: policy)
        patch.delenv("LEAS_AGENT", raising=False)
        patch.setattr(cli, "_stdin_is_interactive", lambda: True)
        patch.setattr(typer, "prompt", wait_for_other_operator)
        result = CliRunner().invoke(
            cli.app,
            ["--root", str(root), "--state", str(state), *ACCEPT[:-1], days],
            input="LEAS-REL-001\n",
        )
        outcome.put((result.exit_code, isinstance(result.exception, LeasError)))


@pytest.mark.parametrize("first,second,revoke", [("1", "7", False), ("7", "1", False), ("1", "7", True)])
def test_overlapping_approvals_require_new_review(project, operator, first, second, revoke):
    from leas import engine
    from leas.discovery import collect
    from leas.store import open_store

    root, state, cli = project
    cli("audit")
    ctx = multiprocessing.get_context("spawn")
    waiting, resume, outcome = ctx.Event(), ctx.Event(), ctx.Queue()
    peer = ctx.Process(target=_pending_review, args=(root, state, waiting, resume, outcome, second))
    peer.start()
    try:
        assert waiting.wait(30)
        assert operator(*ACCEPT[:-1], first).exit_code == 0
        if revoke:
            assert json.loads(cli("risk", "revoke", "LEAS-REL-001").stdout)["revoked"]
    finally:
        resume.set()
        peer.join(30)
        if peer.is_alive():
            peer.terminate()
            peer.join()
    assert peer.exitcode == 0
    code, refused = outcome.get(timeout=5)
    assert code != 0 and refused
    events = [e["kind"] for e in json.loads(cli("journal").stdout)["entries"]]
    assert events.count("risk_accepted") == 1
    if revoke:
        assert events[-1] == "risk_revoked"
        assert json.loads(cli("gate", code=1).stdout)["accepted_risks"] == []
        return

    with open_store(state, root) as store:
        snapshot = collect(root, store.key, 30)
        policy = engine.load_policy()
        records, risks = store.read(), store.read_risks()
        decision = json.loads(risks["LEAS-REL-001"])
        start = datetime.fromisoformat(decision["approved_at"])
        end = datetime.fromisoformat(decision["expires_at"])
        assert end - start == timedelta(days=int(first))
        tick = timedelta(microseconds=1)
        assert not engine.gate(engine.assess(policy, snapshot, records, risks, start - tick)).allowed
        assert engine.gate(engine.assess(policy, snapshot, records, risks, start)).allowed
        assert engine.gate(engine.assess(policy, snapshot, records, risks, end - tick)).allowed
        assert not engine.gate(engine.assess(policy, snapshot, records, risks, end)).allowed


@pytest.mark.parametrize("change", ["evidence", "source", "policy"])
def test_changed_review_inputs_do_not_commit(project, operator, monkeypatch, change):
    from dataclasses import replace

    import typer

    from leas import engine
    from leas.models import LeasError

    root, _, cli = project
    cli("audit")
    prompt = typer.prompt

    def change_while_reviewing(*args, **kwargs):
        if change == "evidence":
            cli("verify", "LEAS-REL-001")
        elif change == "source":
            (root / "new.txt").write_bytes(b"changed")
        else:
            policy = replace(engine.load_policy(), fingerprint="2" * 64)
            monkeypatch.setattr(engine, "load_policy", lambda: policy)
        return prompt(*args, **kwargs)

    monkeypatch.setattr(typer, "prompt", change_while_reviewing)
    result = operator(*ACCEPT)
    assert isinstance(result.exception, LeasError) and "changed during review" in str(result.exception)
    assert not json.loads(cli("risk", "list").stdout)["risk_acceptances"]
    assert not json.loads(cli("gate", code=1).stdout)["allowed"]


def test_live_approval_timestamp_and_concurrent_revocation(project, operator, monkeypatch):
    import typer

    _, _, cli = project
    cli("audit")
    prompt = typer.prompt
    confirmed = []

    def confirm(*args, **kwargs):
        answer = prompt(*args, **kwargs)
        confirmed.append(datetime.now(UTC))
        return answer

    monkeypatch.setattr(typer, "prompt", confirm)
    assert operator(*ACCEPT).exit_code == 0
    active = json.loads(cli("status").stdout)["requirements"]
    record = next(r["risk_acceptance"] for r in active if r["state"] == "risk_accepted")
    assert datetime.fromisoformat(record["approved_at"]) >= confirmed[0]
    assert json.loads(cli("gate").stdout)["allowed"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [pool.submit(cli, "risk", "revoke", "LEAS-REL-001") for _ in range(2)]
        assert sorted(json.loads(job.result().stdout)["revoked"] for job in jobs) == [False, True]
    assert not json.loads(cli("gate", code=1).stdout)["allowed"]
    events = [e["kind"] for e in json.loads(cli("journal").stdout)["entries"]]
    assert events == ["evidence_recorded", "risk_accepted", "risk_revoked"]


def test_journal_failure_rolls_back_paired_approval(project, operator, monkeypatch):
    from leas.models import LeasError
    from leas.store import Store

    _, _, cli = project
    cli("audit")
    before = cli("journal").stdout

    def failed_append(*_):
        raise sqlite3.IntegrityError("test write failure")

    monkeypatch.setattr(Store, "_journal", failed_append)
    result = operator(*ACCEPT)
    assert isinstance(result.exception, LeasError)
    assert cli("journal").stdout == before
    assert not json.loads(cli("gate", code=1).stdout)["allowed"]
    assert not json.loads(cli("risk", "list").stdout)["risk_acceptances"]


def test_read_assessment_keeps_one_revision_during_revocation(project, operator, monkeypatch):
    from leas.store import Store

    _, state, cli = project
    cli("audit")
    assert operator(*ACCEPT).exit_code == 0
    # WAL allows the competing writer to commit between this reader's two SELECTs.
    with closing(sqlite3.connect(state / "observations.sqlite3")) as db:
        assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
    read = Store.read

    def interleave(store):
        evidence = read(store)
        assert json.loads(cli("risk", "revoke", "LEAS-REL-001").stdout)["revoked"]
        return evidence

    monkeypatch.setattr(Store, "read", interleave)
    before = operator("gate")
    assert before.exit_code == 0 and json.loads(before.stdout)["accepted_risks"] == ["LEAS-REL-001"]
    assert json.loads(cli("gate", code=1).stdout)["accepted_risks"] == []


@pytest.mark.parametrize("marker", ["", "0", "1"])
def test_agent_is_read_only_even_at_an_interactive_prompt(project, operator, monkeypatch, marker):
    import typer

    from leas.models import LeasError

    _, state, cli = project
    cli("audit")
    database = state / "observations.sqlite3"
    before = database.read_bytes()
    monkeypatch.setenv("LEAS_AGENT", marker)
    monkeypatch.setattr(typer, "prompt", lambda *a, **kw: pytest.fail("Unexpected approval prompt"))
    for args in (("init",), ("audit",), ("verify", "LEAS-REL-001"), ACCEPT,
                 ("risk", "revoke", "LEAS-REL-001"), ("test-site",)):
        refused = operator(*args)
        assert isinstance(refused.exception, LeasError) and "LEAS_AGENT" in str(refused.exception)
    assert json.loads(cli("next").stdout)["next"]["reason_code"] == "check_failed"
    assert not json.loads(cli("gate", code=1).stdout)["allowed"]
    assert database.read_bytes() == before


def test_state_and_approval_use_native_owner_not_environment(project, operator, monkeypatch):
    import stat

    _, state, cli = project
    database = state / "observations.sqlite3"
    for name in ("USER", "USERNAME", "LOGNAME", "LNAME"):
        monkeypatch.setenv(name, "not-the-operator")
    if sys.platform == "win32":
        import win32api
        import win32con
        import win32security as security

        token = security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        try:
            user = security.GetTokenInformation(token, security.TokenUser)[0]
        finally:
            token.Close()
        expected = "sid:" + security.ConvertSidToStringSid(user)
        system = security.ConvertStringSidToSid("S-1-5-18")
        for path in (state, database):
            sd = security.GetNamedSecurityInfo(
                str(path), security.SE_FILE_OBJECT,
                security.OWNER_SECURITY_INFORMATION | security.DACL_SECURITY_INFORMATION,
            )
            assert sd.GetSecurityDescriptorOwner() == user
            assert sd.GetSecurityDescriptorControl()[0] & security.SE_DACL_PROTECTED
            acl = sd.GetSecurityDescriptorDacl()
            assert acl.GetAceCount() > 0
            assert all(acl.GetAce(i)[2] in (user, system) for i in range(acl.GetAceCount()))
    else:
        expected = f"uid:{os.geteuid()}"
        assert stat.S_IMODE(state.stat().st_mode) == 0o700
        assert stat.S_IMODE(database.stat().st_mode) == 0o600
    cli("audit")
    assert operator(*ACCEPT).exit_code == 0
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("SELECT owner FROM metadata").fetchone() == (expected,)
        risk = json.loads(db.execute("SELECT payload FROM risk").fetchone()[0])
    assert risk["os_account"] == expected
    assert risk in [r["risk_acceptance"] for r in json.loads(cli("status").stdout)["requirements"]]


def test_foreign_or_legacy_state_and_absent_state_are_not_usable(project, tmp_path):
    root, state, cli = project
    (root / "CHANGELOG.md").write_bytes(b"notes")
    cli("audit")
    assert json.loads(cli("gate").stdout)["allowed"]
    database = state / "observations.sqlite3"
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE metadata SET owner = 'uid:99999999'")
    assert "different operator" in json.loads(cli("gate", code=3).stderr)["error"]
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE metadata SET version = 2")
        db.execute("ALTER TABLE metadata DROP COLUMN owner")
    assert "earlier LEAS release" in json.loads(cli("gate", code=3).stderr)["error"]
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE metadata SET version = 99")
    assert "unsupported" in json.loads(cli("gate", code=3).stderr)["error"]
    missing = run("--root", str(root), "--state", str(tmp_path / "none"), "gate", code=3)
    assert not missing.stdout and "run leas init" in json.loads(missing.stderr)["error"]


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="Unprivileged POSIX permission checks")
def test_unreadable_directories_are_operational_errors_without_paths(project):
    root, state, cli = project
    for directory in (root, state):
        mode = directory.stat().st_mode
        try:
            directory.chmod(0)
            assert not os.access(directory, os.R_OK)
            denied = cli("gate", code=3)
            assert not denied.stdout and json.loads(denied.stderr)["error"]
            assert str(directory) not in denied.stderr
        finally:
            directory.chmod(mode)


@pytest.mark.parametrize("encoding", ["cp1252", "utf-8"])
def test_redirected_unicode_output_and_escaping(project, operator, monkeypatch, encoding):
    _, _, cli = project
    cli("audit")
    label, note = "Reviewer \u5c71", "External release history reviewed <QA> & filed."
    result = operator(*ACCEPT[:4], label, "--justification", note, "--days", "1")
    assert result.exit_code == 0 and json.loads(result.stdout)["risk_acceptance"]["approver"] == label
    assert "Type LEAS-REL-001" in result.stderr
    monkeypatch.setenv("PYTHONIOENCODING", encoding)
    for command in ("audit", "status", "report"):
        output = cli(command)
        assert not output.stderr
        risks = [r["risk_acceptance"] for r in json.loads(output.stdout)["requirements"]]
        assert any(r and r["approver"] == label and r["justification"] == note for r in risks)
    html = cli("report", "--format", "html").stdout
    assert label in html and "&lt;QA&gt; &amp;" in html and "<QA>" not in html
    assert json.loads(cli("next").stdout)["next"]["reason_code"] == "missing_evaluator"
    assert json.loads(cli("risk", "list").stdout)["risk_acceptances"][0]["applies"]
    assert json.loads(cli("gate").stdout)["accepted_risks"] == ["LEAS-REL-001"]
    assert [e["kind"] for e in json.loads(cli("journal").stdout)["entries"]] == [
        "evidence_recorded", "risk_accepted", "evidence_recorded",
    ]


@pytest.mark.parametrize("interrupt", [EOFError, KeyboardInterrupt])
def test_interrupted_confirmation_is_an_operational_error(project, monkeypatch, capsys, interrupt):
    import typer

    from leas import cli as module

    root, state, cli = project
    cli("audit")
    before = cli("journal").stdout

    def cancel(*args, **kwargs):
        raise interrupt

    monkeypatch.setattr(module, "_stdin_is_interactive", lambda: True)
    monkeypatch.setattr(typer, "prompt", cancel)
    monkeypatch.setattr(sys, "argv", ["leas", "--root", str(root), "--state", str(state), *ACCEPT])
    with pytest.raises(SystemExit) as exc:
        module.main()
    captured = capsys.readouterr()
    assert exc.value.code == 3 and not captured.out
    assert "interrupted" in json.loads(captured.err)["error"]
    assert before == cli("journal").stdout
    assert not json.loads(cli("risk", "list").stdout)["risk_acceptances"]


def test_null_input_and_closed_output_are_operational_errors(project):
    root, state, cli = project
    cmd = [sys.executable, str(HARNESS), "--root", str(root), "--state", str(state)]
    read_end, write_end = os.pipe()
    os.close(read_end)
    with os.fdopen(write_end, "wb") as output:
        failed = subprocess.run([*cmd, "audit"], stdout=output, stderr=subprocess.PIPE, timeout=15)
    assert failed.returncode == 3 and "after committing state" in json.loads(failed.stderr)["error"]
    refused = subprocess.run([*cmd, *ACCEPT], stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    assert refused.returncode == 3 and not refused.stdout
    assert "interactive confirmation" in json.loads(refused.stderr)["error"]
    assert [e["kind"] for e in json.loads(cli("journal").stdout)["entries"]] == ["evidence_recorded"]
    assert not json.loads(cli("gate", code=1).stdout)["allowed"]


@pytest.mark.parametrize("name", ["asset.", "asset ", "CON.txt"])
def test_native_names_are_distinct_or_refused_before_snapshot(project, name):
    root, _, cli = project
    (root / "CHANGELOG.md").write_bytes(b"notes")
    regular = root / "asset"
    regular.write_bytes(b"original")
    cli("audit")
    assert json.loads(cli("gate").stdout)["allowed"]
    native = root / name
    if sys.platform == "win32":
        native = Path("\\\\?\\" + str(native))
    try:
        native.write_bytes(b"first")
        assert not os.path.samefile(regular, native)
        assert native.read_bytes() == b"first" and regular.read_bytes() == b"original"
        if sys.platform == "win32":
            assert "ambiguous" in json.loads(cli("audit", code=3).stderr)["error"]
        else:
            previous = json.loads(cli("audit").stdout)["application_version"]
            assert json.loads(cli("gate").stdout)["allowed"]
        native.write_bytes(b"other")
        assert native.read_bytes() == b"other" and regular.read_bytes() == b"original"
        if sys.platform == "win32":
            result = cli("gate", code=3)
            assert not result.stdout and "ambiguous" in json.loads(result.stderr)["error"]
        else:
            result = json.loads(cli("gate", code=1).stdout)
            assert not result["allowed"] and result["application_version"] != previous
    finally:
        native.unlink(missing_ok=True)


@pytest.mark.skipif(sys.platform != "win32", reason="NTFS data streams")
def test_rejects_secondary_streams_on_files_and_directories(project):
    root, _, cli = project
    notes = root / "CHANGELOG.md"
    notes.write_bytes(b"notes")
    cli("audit")
    assert json.loads(cli("gate").stdout)["allowed"]
    for path in (root, notes):
        stream = Path(str(path) + ":secondary")
        try:
            stream.write_bytes(b"additional input")
            assert stream.read_bytes() == b"additional input"
            denied = cli("gate", code=3)
            assert not denied.stdout and "data streams" in json.loads(denied.stderr)["error"]
        finally:
            stream.unlink(missing_ok=True)


@pytest.mark.skipif(sys.platform != "win32", reason="NTFS data streams")
def test_a_file_downloaded_with_a_browser_can_be_checked(project):
    root, _, cli = project
    notes = root / "CHANGELOG.md"
    notes.write_bytes(b"notes")
    Path(f"{notes}:Zone.Identifier").write_bytes(b"[ZoneTransfer]\r\nZoneId=3\r\n")
    cli("audit")
    assert json.loads(cli("gate").stdout)["allowed"]
    Path(f"{notes}:hidden").write_bytes(b"more")
    denied = json.loads(cli("gate", code=3).stderr)["error"]
    assert "data streams" in denied and "'CHANGELOG.md'" in denied


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions and FIFO")
def test_public_state_or_special_file_cannot_produce_a_gate(project):
    root, state, cli = project
    (root / "CHANGELOG.md").write_bytes(b"notes")
    cli("audit")
    assert json.loads(cli("gate").stdout)["allowed"]
    for path in (state, state / "observations.sqlite3"):
        mode = path.stat().st_mode
        try:
            path.chmod(mode | 0o040)
            assert "private" in json.loads(cli("gate", code=3).stderr)["error"]
        finally:
            path.chmod(mode)
    os.mkfifo(root / "unexpected")
    denied = cli("gate", code=3)
    assert not denied.stdout and "non-regular" in json.loads(denied.stderr)["error"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")
def test_state_directory_does_not_inherit_setgid(tmp_path):
    from leas import authority

    parent = tmp_path / "home"
    parent.mkdir()
    os.chmod(parent, 0o2755)
    state = parent / "state"
    authority.create_private_state(state, state / "observations.sqlite3", f"uid:{os.geteuid()}")
    assert state.stat().st_mode & 0o7777 == 0o700
    assert (state / "observations.sqlite3").stat().st_mode & 0o7777 == 0o600
