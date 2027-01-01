"""Scanner core: process control, staging, registration pinning, normalization and authorization.

These tests run real child processes (the test interpreter) instead of scanners, so they
need no external tool. Nothing here fabricates scanner results.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
import time
import unicodedata
from datetime import UTC, datetime
from pathlib import Path

import pytest

from leas import environments
from leas.discovery import Snapshot, collect
from leas.models import (
    Environment,
    FindingSeverity,
    LeasError,
    Method,
    Observation,
    ToolId,
    ToolRegistration,
)
from leas.scanners import execute, registry, runner, staging
from leas.scanners.base import (
    AdapterError,
    FollowUp,
    Invocation,
    RawFinding,
    RegistrationError,
    RegistrationRequest,
    ScanContext,
    ScanResult,
    Steps,
)
from scanner_support import PRINCIPAL, requirement

PYTHON = Path(sys.executable)
# LEAS refuses to pin a linked tool, and a virtual environment's interpreter is a symbolic link on POSIX.
PINNABLE_PYTHON = Path(os.path.realpath(sys.executable))

def _invoke(tmp_path: Path, code: str, **env: str) -> Invocation:
    return Invocation((str(PYTHON), "-c", code), tmp_path, env)


def _work(tmp_path: Path) -> Path:
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    return work


# Runner


def test_runner_preserves_exit_status_and_captures_output(tmp_path):
    work = _work(tmp_path)
    code = "import sys; print('out'); print('err', file=sys.stderr); sys.exit(7)"
    outcome = runner.run(_invoke(work, code), timeout=60, work=work, executable=PYTHON)
    assert outcome.exit_code == 7
    assert outcome.stdout.read_bytes().strip() == b"out"
    assert outcome.stderr.read_bytes().strip() == b"err"


def test_runner_refuses_a_program_other_than_the_registered_one(tmp_path):
    work = _work(tmp_path)
    other = Invocation(("C:\\Windows\\System32\\cmd.exe" if sys.platform == "win32" else "/bin/sh",), work)
    with pytest.raises(AdapterError, match="unregistered program"):
        runner.run(other, timeout=10, work=work, executable=PYTHON)


def test_runner_environment_excludes_operator_secrets_and_proxies(tmp_path, monkeypatch):
    monkeypatch.setenv("LEAS_PROBE_TOKEN", "operator-secret-value")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:8080")
    monkeypatch.setenv("NODE_OPTIONS", "--require=/tmp/inject.js")
    work = _work(tmp_path)
    code = "import json, os; print(json.dumps(dict(os.environ)))"
    outcome = runner.run(
        _invoke(work, code, LEAS_ADAPTER_SETTING="chosen"), timeout=60, work=work, executable=PYTHON
    )
    seen = json.loads(outcome.stdout.read_bytes())
    assert "LEAS_PROBE_TOKEN" not in seen and "HTTPS_PROXY" not in seen and "NODE_OPTIONS" not in seen
    assert "operator-secret-value" not in json.dumps(seen)
    assert seen["LEAS_ADAPTER_SETTING"] == "chosen"
    home = seen["USERPROFILE"] if sys.platform == "win32" else seen["HOME"]
    assert Path(home).resolve().is_relative_to(work.resolve())


def test_runner_rejects_invalid_adapter_environment(tmp_path):
    work = _work(tmp_path)
    with pytest.raises(AdapterError, match="invalid environment"):
        runner.run(_invoke(work, "pass", BAD="a\0b"), timeout=10, work=work, executable=PYTHON)


def test_timeout_terminates_the_whole_process_tree(tmp_path):
    work = _work(tmp_path)
    marker = tmp_path / "grandchild-survived"
    grandchild = f"import time, pathlib; time.sleep(4); pathlib.Path({str(marker)!r}).write_text('x')"
    code = (
        "import subprocess, sys, time; "
        f"subprocess.Popen([sys.executable, '-c', {grandchild!r}]); time.sleep(60)"
    )
    started = time.monotonic()
    with pytest.raises(runner.ToolTimeout):
        runner.run(_invoke(work, code), timeout=2, work=work, executable=PYTHON)
    assert time.monotonic() - started < 30
    time.sleep(6)
    assert not marker.exists()


def test_descendants_do_not_outlive_a_tool_that_exits(tmp_path):
    work = _work(tmp_path)
    marker = tmp_path / "orphan-survived"
    orphan = f"import time, pathlib; time.sleep(4); pathlib.Path({str(marker)!r}).write_text('x')"
    code = f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', {orphan!r}]); time.sleep(1)"
    outcome = runner.run(_invoke(work, code), timeout=60, work=work, executable=PYTHON)
    assert outcome.exit_code == 0
    time.sleep(6)
    assert not marker.exists()


def test_console_output_beyond_the_limit_is_a_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "MAX_STREAM_BYTES", 1000)
    work = _work(tmp_path)
    with pytest.raises(AdapterError, match="size limit"):
        runner.run(_invoke(work, "print('x' * 5000)"), timeout=60, work=work, executable=PYTHON)


def test_result_files_are_read_with_a_bound(tmp_path):
    result = tmp_path / "result.json"
    result.write_bytes(b"x" * 101)
    assert runner.read_bounded(result, 101) == b"x" * 101
    with pytest.raises(AdapterError, match="size limit"):
        runner.read_bounded(result, 100)
    with pytest.raises(AdapterError, match="could not be read"):
        runner.read_bounded(tmp_path / "absent.json")


# Staging


@pytest.fixture
def snapshot_project(tmp_path):
    root = tmp_path / "app"
    (root / "src").mkdir(parents=True)
    (root / "src" / "index.js").write_bytes(b"console.log('one');\n")
    (root / "README.md").write_bytes(b"readme")
    key = secrets.token_bytes(32)
    return root, collect(root, key, 30)


def test_staging_copies_exactly_the_snapshot(snapshot_project, tmp_path):
    root, snapshot = snapshot_project
    staging.stage(root, snapshot, tmp_path / "copy", 30)
    assert (tmp_path / "copy" / "src" / "index.js").read_bytes() == b"console.log('one');\n"
    assert sorted(p.relative_to(tmp_path / "copy").as_posix() for p in (tmp_path / "copy").rglob("*")
                  if p.is_file()) == sorted(snapshot.digests)


@pytest.mark.parametrize("change", ["same-size", "grown", "shrunk", "removed"])
def test_staging_refuses_a_target_changed_after_its_snapshot(snapshot_project, tmp_path, change):
    root, snapshot = snapshot_project
    path = root / "src" / "index.js"
    if change == "same-size":
        path.write_bytes(b"console.log('two');\n")
    elif change == "grown":
        path.write_bytes(path.read_bytes() + b"// more\n")
    elif change == "shrunk":
        path.write_bytes(b"x")
    else:
        path.unlink()
    with pytest.raises(LeasError):
        staging.stage(root, snapshot, tmp_path / "copy", 30)


def test_staging_refuses_unsafe_snapshot_paths(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    (tmp_path / "outside").write_bytes(b"x")
    forged = Snapshot("1" * 64, {"../outside": 1}, (), {"../outside": b"\0" * 32})
    with pytest.raises(LeasError, match="safe relative path"):
        staging.stage(root, forged, tmp_path / "copy", 30)


def test_staging_refuses_an_existing_destination(snapshot_project, tmp_path):
    root, snapshot = snapshot_project
    (tmp_path / "copy").mkdir()
    with pytest.raises(LeasError):
        staging.stage(root, snapshot, tmp_path / "copy", 30)


def test_staging_timeout(snapshot_project, tmp_path):
    root, snapshot = snapshot_project
    with pytest.raises(LeasError, match="timeout"):
        staging.stage(root, snapshot, tmp_path / "copy", 0)


def test_staging_reports_how_many_files_it_has_copied(snapshot_project, tmp_path, monkeypatch):
    root, snapshot = snapshot_project
    monkeypatch.setattr(staging, "PROGRESS_SECONDS", 0.0)
    seen: list[tuple[int, int]] = []
    staging.stage(root, snapshot, tmp_path / "copy", 30, lambda done, total: seen.append((done, total)))
    assert seen and all(total == 2 and 0 <= done < 2 for done, total in seen)


# Registration pinning


def _registration(tool: ToolId, executable: Path, version: str) -> ToolRegistration:
    return ToolRegistration(
        tool=tool, executable=str(executable), executable_sha256=registry.digest_path(executable),
        version=version, registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
    )


def test_tree_digest_covers_names_and_content(tmp_path):
    tree = tmp_path / "toolchain"
    (tree / "lib").mkdir(parents=True)
    (tree / "lib" / "a.js").write_bytes(b"a")
    first = registry.digest_path(tree)
    (tree / "lib" / "a.js").write_bytes(b"b")
    second = registry.digest_path(tree)
    (tree / "lib" / "a.js").rename(tree / "lib" / "c.js")
    third = registry.digest_path(tree)
    assert len({first, second, third}) == 3


def test_tree_digest_refuses_links(tmp_path):
    tree = tmp_path / "toolchain"
    tree.mkdir()
    (tmp_path / "elsewhere.js").write_bytes(b"x")
    try:
        (tree / "linked.js").symlink_to(tmp_path / "elsewhere.js")
    except OSError:
        pytest.skip("This account cannot create symbolic links.")
    with pytest.raises(RegistrationError, match="link"):
        registry.digest_path(tree)


def test_verify_refuses_changed_executable_or_component(tmp_path):
    executable = tmp_path / "gitleaks.exe"
    executable.write_bytes(b"pinned bytes")
    registration = _registration(ToolId.GITLEAKS, executable, "8.30.1")
    registry.verify(registration)
    executable.write_bytes(b"pinned bytes, then modified")
    with pytest.raises(RegistrationError, match="executable changed"):
        registry.verify(registration)
    executable.unlink()
    with pytest.raises(RegistrationError):
        registry.verify(registration)


def test_verify_refuses_an_unsupported_recorded_version(tmp_path):
    executable = tmp_path / "gitleaks.exe"
    executable.write_bytes(b"pinned")
    with pytest.raises(RegistrationError, match="outside the supported range"):
        registry.verify(_registration(ToolId.GITLEAKS, executable, "7.0.0"))


def test_registration_digest_ignores_only_who_and_when(tmp_path):
    executable = tmp_path / "gitleaks.exe"
    executable.write_bytes(b"pinned")
    base = _registration(ToolId.GITLEAKS, executable, "8.30.1")
    later = base.model_copy(update={"registered_by": "uid:1", "registered_at": datetime(2030, 1, 1, tzinfo=UTC)})
    changed = base.model_copy(update={"version": "8.30.2"})
    assert registry.registration_digest(base) == registry.registration_digest(later)
    assert registry.registration_digest(base) != registry.registration_digest(changed)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows command interpreter scripts")
@pytest.mark.parametrize("name", ["gitleaks.bat", "gitleaks.cmd", "gitleaks.ps1"])
def test_windows_registration_refuses_scripts(tmp_path, name):
    script = tmp_path / name
    script.write_bytes(b"@echo 8.30.1")
    with pytest.raises(RegistrationError, match="native .exe"):
        registry.register(
            ToolId.GITLEAKS, RegistrationRequest(script, None, {}, {}),
            work=tmp_path, principal=PRINCIPAL, timeout=10,
        )


def test_registration_refuses_components_the_adapter_does_not_take(tmp_path):
    executable = tmp_path / ("gitleaks.exe" if sys.platform == "win32" else "gitleaks")
    executable.write_bytes(b"x")
    with pytest.raises(RegistrationError, match="takes no components"):
        registry.register(
            ToolId.GITLEAKS, RegistrationRequest(executable, None, {"x": executable}, {}),
            work=tmp_path, principal=PRINCIPAL, timeout=10,
        )


class MismatchedAdapter:
    tool = ToolId.GITLEAKS
    methods = {Method.GITLEAKS: "passive"}


def test_adapter_lookup_fails_closed(monkeypatch):
    monkeypatch.setattr(registry, "_cache", {})
    monkeypatch.setitem(registry._ADAPTERS, ToolId.GITLEAKS, "leas.scanners.absent:Missing")
    with pytest.raises(RegistrationError, match="not installed"):
        registry.adapter(ToolId.GITLEAKS)
    monkeypatch.setitem(registry._ADAPTERS, ToolId.GITLEAKS, f"{__name__}:MismatchedAdapter")
    with pytest.raises(RegistrationError, match="does not match"):
        registry.adapter(ToolId.GITLEAKS)


def test_every_adapter_matches_core_authorization():
    for tool in ToolId:
        instance = registry.adapter(tool)
        assert instance.tool == tool
        assert dict(instance.methods) == {
            method: registry.authorization(method)
            for method, owner in registry.METHOD_TOOLS.items() if owner == tool
        }


# Normalization


def _context(tmp_path: Path, files: set[str]) -> ScanContext:
    return ScanContext(
        method=Method.GITLEAKS, requirement_id="LEAS-TEST-001", source=tmp_path / "src",
        files=frozenset(files), technologies=(), work=tmp_path / "work", environment=None, timeout=60,
    )


def _normalize(tmp_path, findings, key=b"k" * 32):
    executable = tmp_path / "gitleaks.exe"
    executable.write_bytes(b"x")
    return execute.normalize(
        key, requirement(Method.GITLEAKS), _registration(ToolId.GITLEAKS, executable, "8.30.1"),
        _context(tmp_path, {"app/a.js"}), ScanResult(True, tuple(findings), 1),
    )


def test_normalization_maps_only_snapshot_paths(tmp_path):
    source = (tmp_path / "src").as_posix()
    findings = _normalize(tmp_path, [
        RawFinding("r1", FindingSeverity.HIGH, "t", path=f"{source}/app/a.js", line=3),
        RawFinding("r2", FindingSeverity.HIGH, "t", path="../app/a.js"),
        RawFinding("r3", FindingSeverity.HIGH, "t", path="app/unknown.js"),
        RawFinding("r4", FindingSeverity.HIGH, "t", path="C:\\Windows\\win.ini"),
    ])
    locations = {f.rule_id: f.location for f in findings}
    assert locations["r1"].path == "app/a.js" and locations["r1"].line == 3
    assert locations["r2"] is None and locations["r3"] is None and locations["r4"] is None


def test_normalization_redacts_token_like_text_and_strips_queries(tmp_path):
    token = "AKIA" + "Q" * 36
    findings = _normalize(tmp_path, [RawFinding(
        "rule\u202e", FindingSeverity.MEDIUM, f"Leaked {token}\x1b[31m here",
        url_path=f"http://app.invalid/login?token={token}#frag", remediation=f"Rotate {token}",
    )])
    (finding,) = findings
    dumped = finding.model_dump_json()
    assert token not in dumped and "[REDACTED]" in finding.title and "\x1b" not in finding.title
    assert finding.location.url_path == "/login"
    assert finding.rule_id.isascii()


HIDDEN_CHARACTERS = {
    "arabic-letter-mark": "\u061c", "soft-hyphen": "\u00ad", "mongolian-vowel-separator": "\u180e",
    "bidi-isolate": "\u2066", "paragraph-separator": "\u2029", "interlinear-annotation": "\ufff9",
    "tag-letter": "\U000e0041", "c1-control": "\x85", "lone-surrogate": "\udc80",
    # Invisible characters outside the control and format categories. The Hangul fillers are
    # strong left-to-right letters that change how the text around them is displayed.
    "grapheme-joiner": "\u034f", "hangul-choseong-filler": "\u115f", "hangul-jungseong-filler": "\u1160",
    "khmer-inherent-vowel": "\u17b4", "mongolian-selector": "\u180b", "reserved-ignorable": "\u2065",
    "braille-blank": "\u2800", "hangul-filler": "\u3164", "variation-selector": "\ufe0f",
    "halfwidth-hangul-filler": "\uffa0", "reserved-specials": "\ufff0", "ideographic-selector": "\U000e0100",
    "reserved-tag-range": "\U000e0fff",
    # Named blank or filler, rendered as nothing, and not default-ignorable.
    "hieroglyph-full-blank": "\U00013441", "hieroglyph-half-blank": "\U00013442",
    "khitan-filler": "\U00016fe4", "null-notehead": "\U0001d159",
}


@pytest.mark.parametrize("hidden", HIDDEN_CHARACTERS.values(), ids=HIDDEN_CHARACTERS)
def test_clean_text_removes_characters_that_hide_or_reorder_text(hidden):
    assert execute.clean_text(f"src{hidden}app") == "src app"


def test_every_character_named_blank_or_filler_is_removed_unless_it_has_a_visible_glyph():
    # A new Unicode version that adds such a character fails here until it is classified. Gap
    # fillers and punctuation fillers are punctuation with a visible mark, and U+2422 is a symbol
    # drawn as "b" with a stroke.
    visible = {0x2422}
    survivors = []
    for code in range(0x110000):
        char = chr(code)
        name = unicodedata.name(char, "")
        if not re.search(r"\b(?:BLANK|FILLER)\b", name) or unicodedata.category(char) == "Po":
            continue
        if code not in visible and execute.clean_text(f"a{char}b") != "a b":
            survivors.append(f"U+{code:04X} {name}")
    assert survivors == []


def test_clean_text_keeps_ordinary_non_ascii_text():
    text = "Ünïcödé – naïve 日本語 مرحبا שלום 한국어 नमस्ते สวัสดี 🙂 e\u0301"
    assert execute.clean_text(text) == text


def test_long_text_is_cut_between_words_and_names_between_names():
    from leas.scanners.base import describe_names

    paths = [f"apps/shop-{letter}/src/components/checkout/payment/summary/panel-{letter}.tsx" for letter in "abcde"]
    text = execute.clean_text("Affected: " + ", ".join(paths) + ".")
    assert text is not None and len(text) <= execute.DETAIL_LIMIT and text.endswith("...")
    assert text.removesuffix("...").split(", ")[-1] in paths[1:]
    names = [f"apps/{letter * 70}/index.ts" for letter in "abcde"]
    assert describe_names(names) == f"{names[0]} and 4 more"
    assert describe_names(names, 400) == f"{names[0]}, {names[1]} and 3 more"
    # A single name longer than the room keeps its end, where the file name is.
    assert describe_names(names, 40) == "..." + names[0][-37:] + " and 4 more"
    assert describe_names(names, 10) == "5 file(s)"
    assert describe_names(["src/a.ts"]) == "src/a.ts"


@pytest.mark.parametrize(("raw", "expected"), [
    ("/login", "/login"),
    ("http://app.invalid/login?token=x#frag", "/login"),
    ("http://app.invalid", "/"),
    ("/a%20b", "/a%20b"),
    ("/" + "a" * 2047, "/" + "a" * 2047),
    ("/\u00e5\u00e4\u00f6/\u65e5\u672c", "/\u00e5\u00e4\u00f6/\u65e5\u672c"),
    ("/a\\b", None), ("login", None), ("", None), (None, None),
    ("/lo\u061cgin", None), ("/lo\u202egin", None), ("/lo\u1160gin", None), ("/lo\u2800gin", None),
    ("/a\u2028b", None), ("/a b", None), ("/a\tb", None), ("/a\nb", None),
    ("/a\u00a0b", None), ("/a\u3000b", None), ("http://app.invalid/a b/c", None),
    # Nothing is trimmed or cut: a path that cannot be kept as reported has no location.
    ("  /login\r\n", None), ("/a ", None), (" /a", None), ("/a\n", None), ("http://app.invalid/a\n", None),
    ("/" + "a" * 2048, None), ("http://app.invalid/" + "a" * 5000, None),
])
def test_url_paths_are_kept_whole_or_dropped(raw, expected):
    assert execute._url_path(raw) == expected


def test_url_paths_that_cannot_be_recorded_never_merge_with_each_other_or_with_a_path(tmp_path):
    reported = ["/a\u2028b", "/a b", "/a\u061cb", "/a ", "/" + "x" * 2048, "/" + "y" * 2048, "/a", "/ab"]
    findings = _normalize(tmp_path, [
        RawFinding("rule", FindingSeverity.HIGH, "t", url_path=url) for url in reported
    ])
    assert len(findings) == len(reported)
    shown = [f.location.url_path if f.location else None for f in findings]
    assert sorted(path for path in shown if path) == ["/a", "/ab"]
    assert shown.count(None) == 6
    assert "\u2028" not in "".join(f.model_dump_json() for f in findings)


def test_a_url_path_that_cannot_be_recorded_keeps_the_same_identity_on_every_run(tmp_path):
    item = RawFinding("rule", FindingSeverity.HIGH, "t", url_path="http://app.invalid/a b?token=1")
    again = RawFinding("rule", FindingSeverity.HIGH, "t", url_path="http://app.invalid/a b?token=2")
    other = RawFinding("rule", FindingSeverity.HIGH, "t", url_path="http://app.invalid/a c")
    first = _normalize(tmp_path, [item])[0].fingerprint
    assert _normalize(tmp_path, [again])[0].fingerprint == first
    assert _normalize(tmp_path, [other])[0].fingerprint != first


# Computed with the code before locations were kept apart: a finding whose location is recorded,
# or that reports none, must keep the identity it had.
ORDINARY_FINGERPRINTS = {
    "file": (
        RawFinding("r", FindingSeverity.HIGH, "t", path="app/a.js", line=1),
        "f0d8f0df65624417be9090710affc46b4ed0833c46e7ba979b749c10a02db05d",
    ),
    "file-discriminator": (
        RawFinding("r", FindingSeverity.HIGH, "t", path="app/a.js", line=1, discriminator="7"),
        "e134ca1e16644c462ed75ce224893fa30d148e68b8908e872a7531eece884a47",
    ),
    "url": (
        RawFinding("r", FindingSeverity.HIGH, "t", url_path="http://x.invalid/login?q=1"),
        "f094f43702cf1010a36c906b27220532903e451ca79d2f2d58fefa9393e93546",
    ),
    "no-location": (
        RawFinding("r", FindingSeverity.HIGH, "t"),
        "a0656ef6da2310d69dc365722b4f3973ab61fa50bc8acdcb9b8165ea27e80568",
    ),
}


@pytest.mark.parametrize(("item", "fingerprint"), ORDINARY_FINGERPRINTS.values(), ids=ORDINARY_FINGERPRINTS)
def test_findings_with_a_recorded_or_no_location_keep_their_identity(item, fingerprint, tmp_path):
    assert _normalize(tmp_path, [item], key=b"a" * 32)[0].fingerprint == fingerprint


def test_duplicate_findings_keep_the_highest_severity(tmp_path):
    findings = _normalize(tmp_path, [
        RawFinding("same", FindingSeverity.LOW, "t", path="app/a.js", line=1),
        RawFinding("same", FindingSeverity.CRITICAL, "t", path="app/a.js", line=1),
        RawFinding("same", FindingSeverity.MEDIUM, "t", path="app/a.js", line=1),
    ])
    assert [f.severity for f in findings] == [FindingSeverity.CRITICAL]


def test_fingerprints_are_keyed_per_state(tmp_path):
    item = RawFinding("r", FindingSeverity.HIGH, "t", path="app/a.js", line=1)
    first = _normalize(tmp_path, [item], key=b"a" * 32)[0].fingerprint
    again = _normalize(tmp_path, [item], key=b"a" * 32)[0].fingerprint
    other = _normalize(tmp_path, [item], key=b"b" * 32)[0].fingerprint
    assert first == again != other


def test_finding_count_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(execute, "MAX_FINDINGS", 2)
    with pytest.raises(AdapterError, match="more findings"):
        _normalize(tmp_path, [RawFinding(f"r{i}", FindingSeverity.LOW, "t") for i in range(3)])


def test_findings_digest_is_order_independent():
    assert execute.findings_digest(["b", "a"]) == execute.findings_digest(["a", "b"])
    assert execute.findings_digest(["a"]) != execute.findings_digest(["a", "b"])


# Central scan authorization (checked before any tool runs)


def _environment(url: str, *, isolated: bool) -> Environment:
    return Environment(
        name="target", base_url=url, paths=("/",), isolated=isolated, addresses=("127.0.0.1",),
        registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
    )


def _scan(tmp_path, method, environment, registration=None, timeout=10, progress=None):
    tool = registry.METHOD_TOOLS[method]
    if registration is None:
        executable = tmp_path / f"{tool.value}.exe"
        executable.write_bytes(b"x")
        registration = ToolRegistration(
            tool=tool, executable=str(executable), executable_sha256="0" * 64, version="1.0.0",
            registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
        )
    return execute.scan(
        requirement=requirement(method), policy_fingerprint="0" * 64, root=tmp_path,
        snapshot=Snapshot("1" * 64, {}, (), {}), key=b"k" * 32, registration=registration,
        environment=environment, runs=tmp_path / "runs", timeout=timeout, stage_timeout=10,
        progress=progress,
    )


@pytest.mark.parametrize("method,environment,message", [
    (Method.GITLEAKS, _environment("http://127.0.0.1:3000", isolated=True), "local methods take none"),
    (Method.ZAP_BASELINE, None, "need a registered environment"),
    (Method.PLAYWRIGHT, _environment("http://127.0.0.1:3000", isolated=False), "build"),
    (Method.ZAP_ACTIVE, _environment("http://127.0.0.1:3000", isolated=False), "isolated environments"),
    (Method.K6, _environment("https://staging.example.com", isolated=False), "isolated environments"),
    (Method.K6, _environment("https://staging.example.com", isolated=True), "loopback or private"),
    (Method.ZAP_ACTIVE, _environment("http://169.254.169.254", isolated=True), "loopback or private"),
])
def test_scan_authorization_is_enforced_by_the_core(tmp_path, method, environment, message):
    with pytest.raises(LeasError, match=message):
        _scan(tmp_path, method, environment)
    assert not (tmp_path / "runs").exists()


def test_scan_with_a_changed_tool_records_unavailable_without_running(tmp_path):
    executable = tmp_path / "gitleaks.exe"
    executable.write_bytes(b"pinned")
    registration = _registration(ToolId.GITLEAKS, executable, "8.30.1")
    executable.write_bytes(b"replaced")
    outcome = _scan(tmp_path, Method.GITLEAKS, None, registration)
    assert outcome.findings is None and outcome.artifact is None
    assert outcome.evidence.observation == Observation.TOOL_UNAVAILABLE
    assert outcome.evidence.findings is None
    assert not (tmp_path / "runs").exists()


def test_scan_of_a_tool_the_os_cannot_start_is_unavailable(tmp_path):
    executable = tmp_path / "gitleaks.exe"
    executable.write_bytes(b"this is not an executable image")
    outcome = _scan(tmp_path, Method.GITLEAKS, None, _registration(ToolId.GITLEAKS, executable, "8.30.1"))
    assert outcome.evidence.observation == Observation.TOOL_UNAVAILABLE and outcome.findings is None
    assert not any((tmp_path / "runs").iterdir())


def test_scan_preparation_failure_is_reported_with_the_adapter_message(tmp_path, monkeypatch):
    from leas.scanners.base import AdapterError

    executable = tmp_path / "gitleaks.exe"
    executable.write_bytes(b"pinned")
    registration = _registration(ToolId.GITLEAKS, executable, "8.30.1")
    adapter = registry.adapter(ToolId.GITLEAKS)

    def refuse(context, registration):
        raise AdapterError("The LEAS run directory path is too long for this tool.")

    monkeypatch.setattr(adapter, "prepare", refuse)
    outcome = _scan(tmp_path, Method.GITLEAKS, None, registration)
    assert outcome.evidence.observation == Observation.TOOL_FAILED and outcome.findings is None
    assert outcome.evidence.detail == "The LEAS run directory path is too long for this tool."
    assert not any((tmp_path / "runs").iterdir())


@pytest.mark.parametrize("timed_out", [False, True])
def test_osv_failure_retains_stderr_without_printing_it(tmp_path, monkeypatch, capsys, timed_out):
    adapter = registry.adapter(ToolId.OSV_SCANNER)
    code = "import sys, time; print('sensitive-diagnostic', file=sys.stderr, flush=True); "
    code += "time.sleep(60)" if timed_out else "sys.exit(127)"
    monkeypatch.setattr(
        adapter, "prepare",
        lambda context, registration: Invocation((str(PINNABLE_PYTHON), "-c", code), context.work),
    )
    registration = _registration(ToolId.OSV_SCANNER, PINNABLE_PYTHON, "2.3.8")
    outcome = _scan(tmp_path, Method.OSV_SCANNER, None, registration, timeout=2)
    assert outcome.evidence.observation == Observation.TOOL_FAILED
    assert outcome.artifact is not None
    assert outcome.artifact.splitlines() == [b"sensitive-diagnostic"]
    assert outcome.evidence.tool_run.artifact_media_type == "application/vnd.leas.osv-stderr"
    assert "sensitive-diagnostic" not in outcome.evidence.detail
    assert "sensitive-diagnostic" not in capsys.readouterr().err
    assert not any((tmp_path / "runs").iterdir())


def test_osv_output_limit_retains_bounded_stderr(tmp_path, monkeypatch):
    adapter = registry.adapter(ToolId.OSV_SCANNER)
    code = "import sys; sys.stderr.write('diagnostic'); sys.stdout.write('x' * 1024)"
    monkeypatch.setattr(runner, "MAX_STREAM_BYTES", 128)
    monkeypatch.setattr(
        adapter, "prepare",
        lambda context, registration: Invocation((str(PINNABLE_PYTHON), "-c", code), context.work),
    )
    registration = _registration(ToolId.OSV_SCANNER, PINNABLE_PYTHON, "2.3.8")
    outcome = _scan(tmp_path, Method.OSV_SCANNER, None, registration, timeout=5)
    assert outcome.evidence.observation == Observation.TOOL_FAILED
    assert outcome.artifact == b"diagnostic"
    assert "may be truncated" in outcome.evidence.detail


@pytest.mark.parametrize("error", [
    TypeError("unhashable type: 'list'"), KeyError("results"), IndexError("list index out of range"),
    AttributeError("'list' object has no attribute 'get'"), ZeroDivisionError("division by zero"),
    OverflowError("cannot convert float infinity to integer"),
], ids=lambda error: type(error).__name__)
def test_unanticipated_report_structure_is_recorded_as_a_failed_run(tmp_path, monkeypatch, error):
    adapter = registry.adapter(ToolId.GITLEAKS)
    monkeypatch.setattr(
        adapter, "prepare",
        lambda context, registration: Invocation((str(PINNABLE_PYTHON), "-c", "pass"), context.work),
    )

    def misread(context, registration, outcome):
        raise error

    monkeypatch.setattr(adapter, "interpret", misread)
    registration = _registration(ToolId.GITLEAKS, PINNABLE_PYTHON, "8.30.1")
    outcome = _scan(tmp_path, Method.GITLEAKS, None, registration)
    # Recorded as evidence, so a later audit replaces earlier evidence instead of aborting.
    assert outcome.evidence.observation == Observation.TOOL_FAILED and outcome.findings is None
    assert outcome.evidence.detail == "The tool output could not be interpreted."
    assert not any((tmp_path / "runs").iterdir())


# Steps: one scan run as several commands that share the scan timeout.

_WRITE = "import sys; open(sys.argv[1], 'w').close()"
_SLEEP = "import time; time.sleep(60)"


def _stepped(tmp_path, monkeypatch, codes, result=None, timeout=10, progress=None):
    """Scan with steps that run the test interpreter; returns the outcome and what interpret saw."""
    adapter = registry.adapter(ToolId.GITLEAKS)
    monkeypatch.setattr(adapter, "prepare", lambda context, registration: Steps(tuple(
        Invocation((str(PINNABLE_PYTHON), "-c", code, f"step-{number}"), context.work)
        for number, code in enumerate(codes, 1)
    )))
    seen = []

    def interpret(context, registration, outcome):
        seen.append((outcome, sorted(
            path.name for pattern in ("step-*", "retry-*") for path in context.work.glob(pattern)
        )))
        return result or ScanResult(False, (), 1, "Some batches were not analyzed.")

    monkeypatch.setattr(adapter, "interpret", interpret)
    registration = _registration(ToolId.GITLEAKS, PINNABLE_PYTHON, "8.30.1")
    return _scan(tmp_path, Method.GITLEAKS, None, registration, timeout, progress), seen


def test_a_long_scan_says_what_it_is_doing(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "HEARTBEAT_SECONDS", 0.3)
    lines: list[str] = []
    outcome, _ = _stepped(tmp_path, monkeypatch, [_WRITE, "import time; time.sleep(1.5)"], progress=lines.append)
    assert outcome.evidence.observation == Observation.INCOMPLETE
    assert lines[:2] == ["checking that the approved program is unchanged", "preparing a private copy of 0 project files"]
    assert "part 1 of 2" in lines and "part 2 of 2" in lines
    running = [line for line in lines if line.startswith("still running, ")]
    assert running and all(line.endswith(" s so far") for line in running)
    assert lines.index("part 2 of 2") < lines.index(running[-1])


def test_a_failing_progress_line_never_stops_the_tool(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "HEARTBEAT_SECONDS", 0.2)
    calls: list[float] = []

    def broken(seconds: float) -> None:
        calls.append(seconds)
        raise RuntimeError("the console is gone")

    work = _work(tmp_path)
    outcome = runner.run(
        _invoke(work, "import time; time.sleep(1); print('done')"), timeout=60, work=work,
        executable=PYTHON, heartbeat=broken,
    )
    assert outcome.exit_code == 0 and outcome.stdout.read_bytes().strip() == b"done"
    assert len(calls) == 1


@pytest.mark.parametrize(("seconds", "text"), [(0, "0 s"), (59.4, "59 s"), (61, "1 min 01 s"), (3725, "62 min 05 s")])
def test_progress_times_are_easy_to_read(seconds, text):
    assert execute.elapsed(seconds) == text


def test_every_step_runs_and_the_outcome_counts_them(tmp_path, monkeypatch):
    outcome, seen = _stepped(tmp_path, monkeypatch, [_WRITE, _WRITE, _WRITE])
    assert outcome.evidence.observation == Observation.INCOMPLETE
    (process, files), = seen
    assert (process.finished, process.steps, process.exit_code) == (3, 3, 0)
    assert files == ["step-1", "step-2", "step-3"]


def test_when_time_runs_out_the_finished_steps_are_still_interpreted(tmp_path, monkeypatch):
    started = time.monotonic()
    outcome, seen = _stepped(tmp_path, monkeypatch, [_WRITE, _SLEEP, _WRITE], timeout=4)
    # The steps share the one timeout: the second is stopped and the third never starts.
    assert time.monotonic() - started < 30
    (process, files), = seen
    assert (process.finished, process.steps) == (1, 3)
    assert files == ["step-1"]
    assert outcome.evidence.observation == Observation.INCOMPLETE
    assert outcome.evidence.detail == "Some batches were not analyzed."
    assert not any((tmp_path / "runs").iterdir())


def test_a_scan_whose_time_ran_out_can_never_be_complete(tmp_path, monkeypatch):
    outcome, seen = _stepped(
        tmp_path, monkeypatch, [_WRITE, _SLEEP], ScanResult(True, (), 1), timeout=4
    )
    assert len(seen) == 1
    assert outcome.evidence.observation == Observation.TOOL_FAILED and outcome.findings is None
    assert outcome.evidence.detail == "The tool output could not be interpreted."


def test_time_running_out_in_the_first_step_names_the_option(tmp_path, monkeypatch):
    outcome, seen = _stepped(tmp_path, monkeypatch, [_SLEEP, _WRITE], timeout=2)
    assert seen == []
    assert outcome.evidence.observation == Observation.TOOL_FAILED and outcome.findings is None
    assert "--scan-timeout" in (outcome.evidence.detail or "")


def _followed(tmp_path, monkeypatch, codes, retry, timeout=10, progress=None):
    """Like _stepped, with a follow-up of the given retry steps; also returns when it was asked for."""
    asked = []

    def follow_up(context, registration, outcome):
        asked.append(outcome.finished)
        return FollowUp(tuple(
            Invocation((str(PINNABLE_PYTHON), "-c", code, f"retry-{number}"), context.work)
            for number, code in enumerate(retry, 1)
        ), "retrying 2 files that ran out of time")

    monkeypatch.setattr(registry.adapter(ToolId.GITLEAKS), "follow_up", follow_up)
    outcome, seen = _stepped(tmp_path, monkeypatch, codes, timeout=timeout, progress=progress)
    return outcome, seen, asked


def test_a_follow_up_runs_after_every_step_and_is_counted(tmp_path, monkeypatch):
    lines: list[str] = []
    _, seen, asked = _followed(tmp_path, monkeypatch, [_WRITE, _WRITE], [_WRITE, _WRITE], progress=lines.append)
    (process, files), = seen
    assert asked == [2] and (process.finished, process.steps, process.retried) == (2, 2, 2)
    assert files == ["retry-1", "retry-2", "step-1", "step-2"]
    assert lines.index("retrying 2 files that ran out of time") < lines.index("retry part 1 of 2")
    assert "retry part 2 of 2" in lines


@pytest.mark.parametrize("failing", [
    pytest.param("import sys; sys.exit(3)", id="unexpected-exit-code"),
    pytest.param(_SLEEP, id="out-of-time"),
])
def test_a_follow_up_step_that_fails_ends_the_follow_up_and_the_first_pass_stands(tmp_path, monkeypatch, failing):
    _, seen, _ = _followed(tmp_path, monkeypatch, [_WRITE], [_WRITE, failing, _WRITE], timeout=6)
    (process, files), = seen
    # Only the first retry counts; the adapter keeps the first try's result for the others.
    assert (process.finished, process.steps, process.retried) == (1, 1, 1)
    assert "retry-3" not in files


def test_no_follow_up_when_a_step_did_not_finish(tmp_path, monkeypatch):
    _, seen, asked = _followed(tmp_path, monkeypatch, [_WRITE, _SLEEP], [_WRITE], timeout=4)
    (process, files), = seen
    assert asked == [] and process.retried == 0 and files == ["step-1"]


def test_a_failing_step_stops_the_run(tmp_path, monkeypatch):
    outcome, seen = _stepped(tmp_path, monkeypatch, [_WRITE, "raise SystemExit(3)", _WRITE])
    assert seen == []
    assert outcome.evidence.observation == Observation.TOOL_FAILED
    assert outcome.evidence.tool_run is not None and outcome.evidence.tool_run.exit_code == 3


# Environments


@pytest.mark.parametrize("url,origin", [
    ("http://127.0.0.1:3000", "http://127.0.0.1:3000"),
    ("https://LOCALHOST/", "https://localhost"),
    ("http://[::1]:8080", "http://[::1]:8080"),
    ("https://staging.example.com", "https://staging.example.com"),
])
def test_environment_urls_are_normalized_origins(url, origin):
    assert environments.parse_base_url(url)[0] == origin


@pytest.mark.parametrize("url", [
    "ftp://127.0.0.1", "http://user:pass@127.0.0.1", "http://127.0.0.1/app", "http://127.0.0.1?q=1",
    "http://127.0.0.1#x", "http://127.0.0.1\\@evil.example", "http://127.0.0.1 ", "http://",
    "http://127.0.0.1:99999", "http://exa_mple.com", "javascript:alert(1)", "http://-bad.example",
    "http://" + "a" * 300,
])
def test_environment_urls_reject_ambiguous_forms(url):
    with pytest.raises(LeasError):
        environments.parse_base_url(url)


@pytest.mark.parametrize("host,isolated", [
    ("localhost", True), ("127.0.0.1", True), ("10.1.2.3", True), ("192.168.0.5", True),
    ("172.16.0.1", True), ("::1", True), ("fd00::1", True), ("::ffff:127.0.0.1", True),
    ("169.254.169.254", False), ("::ffff:169.254.169.254", False), ("fe80::1", False),
    ("0.0.0.0", False), ("224.0.0.1", False), ("8.8.8.8", False), ("100.64.0.1", False),
    ("staging.internal", False), ("127.0.0.1.nip.io", False),
])
def test_isolated_hosts_are_literal_loopback_or_private(host, isolated):
    assert environments.is_isolated_host(host) is isolated


def test_remove_tree_handles_paths_beyond_max_path(tmp_path: Path) -> None:
    root = tmp_path / "run"
    deep = staging._extended_path(root)
    for index in range(30):
        deep = deep + "\\" if sys.platform == "win32" else deep + "/"
        deep += f"segment-{index:02d}"
    import os

    os.makedirs(deep)
    with open(os.path.join(deep, "result.json"), "w", encoding="utf-8") as handle:
        handle.write("{}")
    assert len(deep) > 300
    staging.remove_tree(root)
    assert not root.exists()


def test_only_abandoned_run_directories_are_removed(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    active = staging.RunDirectory(runs)
    active.create()
    abandoned = runs / ("a" * 32)
    (abandoned / "src").mkdir(parents=True)
    (abandoned / "src" / ".env").write_text("KEY=synthetic", encoding="utf-8")
    unrelated = runs / "notes"
    unrelated.mkdir()
    staging.remove_abandoned(runs)
    assert active.path.is_dir() and unrelated.is_dir() and not abandoned.exists()
    active.remove()
    assert [entry.name for entry in runs.iterdir()] == ["notes"]


def test_the_project_copy_of_a_killed_run_is_removed_by_the_next_run(tmp_path: Path) -> None:
    import subprocess
    import sys

    runs = tmp_path / "runs"
    script = (
        "import sys; from pathlib import Path; from leas.scanners import staging\n"
        "run = staging.RunDirectory(Path(sys.argv[1])); run.create()\n"
        "(run.path / '.env').write_text('KEY=synthetic'); print('ready', flush=True); sys.stdin.read()\n"
    )
    process = subprocess.Popen(
        [sys.executable, "-c", script, str(runs)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    )
    try:
        assert process.stdout.readline().strip() == b"ready"
        staging.remove_abandoned(runs)
        assert list(runs.glob("*/.env")), "a run that is still going must keep its files"
    finally:
        process.kill()
        process.communicate(timeout=15)
    following = staging.RunDirectory(runs)
    following.create()
    assert not list(runs.glob("*/.env"))
    following.remove()
    assert not any(runs.iterdir())
