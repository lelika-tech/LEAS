import time
from pathlib import Path

import pytest

from leas.models import Method
from leas.scanners import semantic_detectors, semantic_rules
from leas.scanners.base import ScanContext, ScanResult

FIXTURES = Path(__file__).parent / "fixtures"
CLASSES = {
    "identity-linking": "A1", "cookie-security-state": "A4", "one-time-token": "A5", "client-ip-spoofing": "A6",
    "rate-limit-bypass": "A7", "csp-and-matcher": "A8", "html-email-injection": "A9", "crypto-failure-modes": "A10",
    "session-lifecycle": "A11", "role-hierarchy": "A12", "privileged-route-authn-only": "A14",
    "tenant-filter-fail-open": "A15", "insecure-config-switches": "A16", "feature-flag-write-access": "A17",
    "graphql-limits": "V3", "jwt-decode-without-verify": "V6", "public-cache-authenticated": "V8b",
    "display-name-control-chars": "V9", "insecure-random": "V12", "account-enumeration-and-compare": "V13",
    "prototype-pollution-merge": "V15", "svg-without-sandbox": "V17", "db-client-tls": "PG7",
    "migration-privilege-swallow": "PG8", "override-access-with-user": "PG13", "backup-script-exposure": "PG11",
}
# A hardcoded fallback secret is both a crypto-key (A10) and an insecure-configuration (A16) shape.
OVERLAP = {"A16": {"A10"}}


def _cases(kind):
    for directory, cls in CLASSES.items():
        for case in sorted((FIXTURES / directory / kind).iterdir()):
            yield pytest.param(cls, case, id=f"{cls}-{case.name}")


def _hits(case: Path):
    base = case.parent if case.is_file() else case
    files = [case] if case.is_file() else [p for p in case.rglob("*") if p.is_file()]
    names = {p.relative_to(base).as_posix(): p for p in files}
    hits, skipped = semantic_rules.analyze(names, lambda n: names[n].read_bytes() if n in names else None)
    return hits, skipped


@pytest.mark.parametrize(("cls", "case"), list(_cases("vulnerable")))
def test_vulnerable_fixture_is_detected_with_flow(cls, case):
    hits, skipped = _hits(case)
    own = [h for h in hits if h.cls == cls or h.cls in OVERLAP.get(cls, ())]
    assert own, f"no {cls} finding"
    assert not skipped
    for hit in own:
        assert hit.source and hit.sink
        assert hit.origin in ("public", "authenticated", "admin", "operator", "dev")


@pytest.mark.parametrize(("cls", "case"), list(_cases("safe")))
def test_safe_fixture_has_no_findings(cls, case):
    hits, skipped = _hits(case)
    assert hits == []
    assert not skipped


def test_supplement_emits_class_findings_with_flow_and_reports_text_files(tmp_path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "backup.sh").write_text(
        "#!/bin/sh\ntar czf /tmp/b.tgz .env app\nrclone copy /tmp/b.tgz plain:backups\n", encoding="utf-8")
    (tmp_path / "rand.ts").write_text(
        "export function newResetToken() { return Math.random().toString(36).slice(2); }\n", encoding="utf-8")
    context = ScanContext(
        method=Method.SEMGREP, requirement_id="LEAS-SAST-001", source=tmp_path,
        files=frozenset({"scripts/backup.sh", "rand.ts"}), technologies=(), work=tmp_path, environment=None, timeout=30,
    )
    result = semantic_detectors.supplement(context, ScanResult(True, (), 1), time.monotonic() + 30)
    by_rule = {f.rule_id: f for f in result.findings}
    assert {"leas-backup-script-exposure", "leas-insecure-random-security"} <= set(by_rule)
    for finding in by_rule.values():
        assert finding.flow is not None and finding.column
    assert result.complete
