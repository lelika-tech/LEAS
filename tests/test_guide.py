"""The fix plan groups findings without losing, hiding or excusing any of them."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from leas import engine, quickstart
from leas.gitindex import GitIndex
from leas.guide import build_plan, git_marks, secret_kind
from leas.models import (
    Finding, FindingLocation, FindingSeverity, PackageRef, ReportedFinding, Report, RequirementResult,
    ScannerCoverage, State, ToolId,
)
from leas.report import render_html

SEEN = datetime(2026, 1, 1, tzinfo=UTC)


def record(number, requirement, tool, *, rule="rule", title="Title", severity=FindingSeverity.HIGH, path=None,
           package=None, fix=None, current=True):
    finding = Finding(
        fingerprint=f"{number:064x}", requirement_id=requirement, tool=tool, rule_id=rule, severity=severity,
        title=title, location=FindingLocation(path=path, line=1) if path else None, package=package,
        remediation=fix,
    )
    return ReportedFinding(
        finding=finding, first_seen=SEEN, last_seen=SEEN, first_version="a" * 64, last_version="a" * 64,
        status="open", current_evidence=current,
    )


def advisory(number, name, version, fixed, severity=FindingSeverity.HIGH):
    fix = f"Upgrade {name} to {fixed} or a later fixed release." if fixed else f"No fixed release of {name} is listed."
    return record(number, "LEAS-SCA-001", ToolId.OSV_SCANNER, severity=severity, fix=fix, path="pnpm-lock.yaml",
                  package=PackageRef(ecosystem="npm", name=name, version=version))


def report(*findings):
    policy = engine.load_policy()
    names = {f.finding.requirement_id for f in findings}
    return Report(
        application_version="a" * 64, policy_fingerprint="b" * 64, technologies=(),
        scanner_coverage=ScannerCoverage(completed=tuple(sorted(names)), pending=()),
        requirements=tuple(
            RequirementResult(requirement=r, state=State.FAILED, verification_methods=())
            for r in policy.requirements if r.id in names
        ),
        findings=findings,
    )


@pytest.mark.parametrize(("path", "rule", "kind"), [
    (".env", "k", "env"), ("apps/mobile/.env.local", "k", "env"), (".env.example", "k", "code"),
    ("src/config.ts", "k", "code"), ("scripts/setup.ps1", "k", "code"), ("src/__tests__/a.ts", "k", "test"),
    ("src/login.test.ts", "k", "test"), ("vitest.setup.ts", "k", "test"), ("logs/run.log", "k", "document"),
    ("README.md", "k", "document"), ("android/google-services.json", "k", "client"),
    ("app.config.js", "gcp-api-key", "client"), ("src/latest/config.ts", "k", "code"),
])
def test_the_place_of_a_secret_decides_the_advice(path, rule, kind):
    assert secret_kind(path, rule) == kind


def test_real_places_come_first_test_files_last_and_nothing_is_lost():
    findings = (
        record(1, "LEAS-SEC-001", ToolId.GITLEAKS, path="src/a.test.ts"),
        record(2, "LEAS-CTR-002", ToolId.TRIVY, path="Dockerfile"),
        advisory(3, "lib", "1.0.0", "1.0.1"),
        record(4, "LEAS-SAST-001", ToolId.SEMGREP, path="src/b.ts"),
        record(5, "LEAS-SEC-001", ToolId.GITLEAKS, path="src/key.ts"),
        record(6, "LEAS-SEC-001", ToolId.GITLEAKS, path="old.ts", current=False),
    )
    plan = build_plan(report(*findings))
    assert [a.requirement_id for a in plan] == [
        "LEAS-SEC-001", "LEAS-SAST-001", "LEAS-SCA-001", "LEAS-CTR-002", "LEAS-SEC-001",
    ]
    assert "src/key.ts:1" in plan[0].items[0].where and "test" in plan[-1].title
    assert sum(a.records for a in plan) == 5 == sum(i.records for a in plan for i in a.items)


def test_application_code_is_separate_from_tests_and_scripts():
    plan = build_plan(report(
        record(1, "LEAS-SAST-001", ToolId.SEMGREP, path="scripts/deploy.js"),
        record(2, "LEAS-SAST-001", ToolId.SEMGREP, path="apps/web/src/route.ts"),
        record(3, "LEAS-SAST-001", ToolId.SEMGREP, path="src/__tests__/a.ts"),
        record(4, "LEAS-SEC-001", ToolId.GITLEAKS, rule="anthropic-api-key", path=".env"),
        record(5, "LEAS-SAST-001", ToolId.SEMGREP, path="src/view.tsx", severity=FindingSeverity.MEDIUM),
    ))
    assert [(a.items[0].what, a.records) for a in plan] == [
        ("Possible Anthropic API key", 1), ("Title", 1), ("Title", 2), ("Title", 1),
    ]
    assert "application" in plan[1].title and "helper scripts" in plan[2].title
    # What LEAS is not sure about says so, and does not claim to block the release.
    assert "Worth a look" in plan[3].title and plan[1].required and not plan[3].required


def test_one_noisy_file_does_not_push_real_keys_down_and_is_still_listed():
    noise = [record(n, "LEAS-SEC-001", ToolId.GITLEAKS, rule="generic-api-key", path="logs/dump.json")
             for n in range(1, 26)]
    exact = record(90, "LEAS-SEC-001", ToolId.GITLEAKS, rule="anthropic-api-key", path="logs/dump.json")
    real = record(91, "LEAS-SEC-001", ToolId.GITLEAKS, rule="generic-api-key", path="src/key.ts")
    plan = build_plan(report(*noise, exact, real))
    assert [a.records for a in plan] == [2, 25] and "very many" in plan[1].title
    assert {i.where[0] for i in plan[0].items} == {"logs/dump.json:1", "src/key.ts:1"}


def test_one_package_becomes_one_upgrade_to_the_highest_fixed_version():
    plan, = build_plan(report(
        advisory(1, "minimatch", "9.0.9", "9.0.10", FindingSeverity.MEDIUM), advisory(2, "minimatch", "9.0.9", "11.0.8"),
        advisory(3, "xlsx", "0.20.3", None), advisory(4, "xlsx", "0.20.3", "0.21.0"),
    ))
    items = {item.what: item for item in plan.items}
    assert items["minimatch 9.0.9"].fix == "Update to 11.0.8 or later" and items["minimatch 9.0.9"].records == 2
    assert items["minimatch 9.0.9"].severity == FindingSeverity.HIGH
    # One advisory without a fix means that upgrading does not clear the package.
    assert "No fixed release" in items["xlsx 0.20.3"].fix
    assert any("pnpm why" in step for step in plan.steps)
    for versions in (("1.2.0-beta.2", "1.2.0-beta.10"), ("1.2.0-rc.1", "1.2.0"), ("1.9.0", "1.10.0")):
        for order in (versions, versions[::-1]):
            only, = build_plan(report(*(advisory(n, "lib", "1.0.0", v) for n, v in enumerate(order, 1))))
            assert only.items[0].fix == f"Update to {versions[1]} or later"


def test_the_page_opens_with_the_plan_and_escapes_what_scanners_say():
    page = render_html(report(record(1, "LEAS-SAST-001", ToolId.SEMGREP, title="<script>x</script>", path="src/b.ts")))
    order = [page.index(f"<h2>{title}") for title in ("What to fix", "What was checked", "What was found?")]
    assert order == sorted(order)
    assert "How to fix it" in page and "src/b.ts:1" in page
    assert "<script" not in page and "&lt;script&gt;" in page


def _shown(built, git):
    args = dict(root=Path("app"), seconds=1, report_path=None, excluded=(), git=git)
    decision = engine.gate(built)
    return (
        quickstart.summary_text(built, decision, (), **args),
        quickstart.summary_data(built, decision, (), **args),
        render_html(built, git=git),
    )


def test_findings_in_files_git_does_not_track_are_marked_and_still_listed():
    built = report(
        record(1, "LEAS-SEC-001", ToolId.GITLEAKS, rule="anthropic-api-key", path=".env"),
        record(2, "LEAS-SEC-001", ToolId.GITLEAKS, rule="generic-api-key", path="src/key.ts"),
        *(record(n, "LEAS-SAST-001", ToolId.SEMGREP, path=f"src/{name}.ts") for n, name in ((3, "a"), (4, "b"), (5, "c"))),
        record(6, "LEAS-SEC-001", ToolId.GITLEAKS, path="old.ts", current=False),
    )
    git = git_marks(built, GitIndex("read", frozenset({"src/key.ts", "src/a.ts"})))
    assert git.places == {".env:1", "src/b.ts:1", "src/c.ts:1"} and git.files == 3
    text, data, page = _shown(built, git)
    assert "[.env:1 (not in Git)]" in text and "[src/key.ts:1]" in text
    assert "[src/a.ts:1 and 2 more, 2 not in Git]" in text
    assert "3 files with findings are not tracked by Git" in text and "Fix them too." in text
    items = {item["where"][0]: item["not_in_git"] for action in data["plan"] for item in action["items"]}
    assert items == {".env:1": [".env:1"], "src/key.ts:1": [], "src/a.ts:1": ["src/b.ts:1", "src/c.ts:1"]}
    assert data["git_index"] == {"state": "read", "reason": None, "files_not_in_git": 3}
    assert page.count('<span class="badge">not in Git</span>') == 3 and "3 files with findings" in page
    # Advice only: the same findings, counts and result as without the marks.
    plain_text, plain_data, _ = _shown(built, None)
    stripped = text.replace(" (not in Git)", "").replace(", 2 not in Git", "")
    assert [line for line in stripped.splitlines() if "not tracked by Git" not in line] == plain_text.splitlines()
    assert {k: v for k, v in data.items() if k not in ("plan", "git_index")} == {
        k: v for k, v in plain_data.items() if k not in ("plan", "git_index")
    }
    assert plain_data["git_index"] is None and "not in Git" not in plain_text
    assert '<span class="badge">not in Git</span>' not in render_html(built)


@pytest.mark.parametrize(("index", "note"), [
    (GitIndex("unknown", frozenset(), "The Git index could not be read."), True),
    (GitIndex("absent", frozenset()), False),
])
def test_an_unreadable_or_missing_index_marks_nothing(index, note):
    built = report(record(1, "LEAS-SEC-001", ToolId.GITLEAKS, path=".env"))
    git = git_marks(built, index)
    text, data, page = _shown(built, git)
    assert "(not in Git)" not in text and '<span class="badge">not in Git</span>' not in page
    assert data["plan"][0]["items"][0]["not_in_git"] == []
    explained = "Git: The Git index could not be read. So LEAS cannot mark which files are not in Git."
    assert (explained in text) is note and (explained in page) is note
