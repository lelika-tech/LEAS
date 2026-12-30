"""Trivy misconfiguration adapter tests (method trivy-config).

Live tests run the real trivy binary over small projects with Dockerfiles, Terraform
and a packaged Helm chart; nothing is built or executed and only the checks embedded
in the binary are used, with a new private cache per scan. They are skipped unless
LEAS_TEST_TRIVY names the trivy executable (0.77.x).

The parser tests replay results captured from real trivy 0.77.0 runs of the projects
below through this adapter's own command line (tests/fixtures/trivy/<case>/: trivy.json,
stdout.txt and stderr.txt as written by the tool, plus context.json naming the scanned
directory, snapshot files and exit code; version.json is ``trivy version --format json``).
"""

from __future__ import annotations

import gzip
import io
import json
import shutil
import socket
import tarfile
import threading
import tracemalloc
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from scanner_support import PRINCIPAL, live_tool, register, run_method

from leas.models import FindingSeverity, Method, Observation, ToolId, ToolRegistration
from leas.scanners import registry, runner
from leas.scanners import trivy as trivy_adapter
from leas.scanners.base import (
    AdapterError,
    ProcessOutcome,
    RegistrationError,
    RegistrationRequest,
    ScanContext,
)

FIXTURES = Path(__file__).parent / "fixtures" / "trivy"
ADAPTER = registry.adapter(ToolId.TRIVY)
REGISTRATION = ToolRegistration(
    tool=ToolId.TRIVY, executable=str(Path("trivy.exe").absolute()),
    executable_sha256="0" * 64, version="0.77.0",
    registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
)

# Every check below would be suppressed by the target's own comments or ignore files.
VULNERABLE_DOCKERFILE = (
    "# trivy:ignore:DS-0001\n"
    "FROM node:latest\n"
    "WORKDIR /app\n"
    "ADD app.sh /app/app.sh\n"
    "ADD https://example.com/tool.tar.gz /opt/tool.tar.gz\n"
    "#trivy:ignore:DS-0002\n"
    "USER root\n"
    'CMD ["node", "server.js"]\n'
)
WORKER_DOCKERFILE = "FROM alpine:3.20\nRUN apk add curl\nHEALTHCHECK CMD true\n"
S3_BUCKET = (
    "# trivy:ignore:AWS-0086\n"
    "// tfsec:ignore:aws-s3-block-public-policy\n"
    "/* trivy:exp:2099-01-01:ignore:AWS-0089 */\n"
    'resource "aws_s3_bucket" "data" {\n'
    '  bucket = "leas-test-data"\n'
    "}\n"
)
TARGET_IGNOREFILE = "DS-0005\nDS-0025\nAWS-0090\n"
TARGET_IGNOREFILE_YAML = "misconfigurations:\n  - id: DS-0026\n  - id: AWS-0091\n"
TARGET_CONFIG = "severity:\n  - CRITICAL\nscan:\n  skip-dirs:\n    - infra\n    - services\n"
CLEAN_DOCKERFILE = (
    "FROM node:20.11.1-alpine3.19\n"
    "WORKDIR /app\n"
    "COPY package.json package-lock.json ./\n"
    "RUN npm ci --omit=dev\n"
    "COPY src ./src\n"
    "USER node\n"
    "HEALTHCHECK --interval=30s CMD wget -qO- http://127.0.0.1:3000/health || exit 1\n"
    'CMD ["node", "src/server.js"]\n'
)
PACKAGE_JSON = json.dumps({"name": "shop", "version": "1.0.0", "private": True}) + "\n"
PRIVILEGED_POD = (
    "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n"
    "    - name: app\n      image: nginx:1.27\n      securityContext:\n        privileged: true\n"
)


def helm_archive() -> bytes:
    """A packaged chart, as `helm package` writes it, holding a privileged pod."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, text in (
            ("demo/Chart.yaml", "apiVersion: v2\nname: demo\nversion: 0.1.0\n"),
            ("demo/templates/pod.yaml", PRIVILEGED_POD),
        ):
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return gzip.compress(buffer.getvalue(), mtime=0)


PROJECTS: dict[str, dict[str, str | bytes]] = {
    "vulnerable": {
        "Dockerfile": VULNERABLE_DOCKERFILE,
        "app.sh": "#!/bin/sh\nexec node server.js\n",
        "services/worker/dockerfile": WORKER_DOCKERFILE,
        "infra/main.tf": S3_BUCKET,
        ".trivyignore": TARGET_IGNOREFILE,
        ".trivyignore.yaml": TARGET_IGNOREFILE_YAML,
        "trivy.yaml": TARGET_CONFIG,
    },
    "clean": {
        "Dockerfile": CLEAN_DOCKERFILE,
        "Dockerfile.dockerignore": "node_modules\n",
        ".dockerignore": "node_modules\n.git\n",
        "compose.yaml": "services:\n  web:\n    build: .\n    ports:\n      - '3000:3000'\n",
        "package.json": PACKAGE_JSON,
        "tsconfig.json": json.dumps({"compilerOptions": {"strict": True}}) + "\n",
        ".github/workflows/ci.yml": "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                                    "    steps:\n      - run: npm test\n",
        "src/server.js": "require('http').createServer((q, r) => r.end('ok')).listen(3000);\n",
        "node_modules/left-pad/package.json": json.dumps({"name": "left-pad", "version": "1.3.0"}) + "\n",
    },
    "broken-dockerfile": {"Dockerfile": "FROM node:20.11.1-alpine3.19\nRUNN echo hello\n"},
    "broken-terraform": {
        "Dockerfile": CLEAN_DOCKERFILE,
        "infra/main.tf": 'resource "aws_s3_bucket" "data" {\n  bucket = \n',
    },
    "compose-only": {
        "compose.yaml": "services:\n  web:\n    image: nginx:1.27\n",
        "package.json": PACKAGE_JSON,
    },
    "helm-archive": {"charts/demo-0.1.0.tgz": helm_archive()},
    "dev-folder": {"Dockerfile": CLEAN_DOCKERFILE, "dev/Dockerfile": CLEAN_DOCKERFILE},
    "dev-folder-lowercase": {"Dockerfile": CLEAN_DOCKERFILE, "dev/dockerfile.prod": CLEAN_DOCKERFILE},
    # Files such as monaco's vendored dockerfile.js are parsed as Dockerfiles because of their name.
    "dockerfile-lookalikes": {
        "Dockerfile": CLEAN_DOCKERFILE,
        "vendor/dockerfile/dockerfile.js": "/*!------\n * vendored editor grammar\n *-----*/\nexport const x = 1\n",
        "vendor/dockerfile/dockerfile.md": "- not a Dockerfile\n",
    },
    "remote-module": {
        "infra/main.tf": (
            'module "bucket" {\n  source  = "terraform-aws-modules/s3-bucket/aws"\n'
            '  version = "4.1.0"\n}\n'
        ),
    },
}


def write_project(root: Path, files: dict[str, str | bytes]) -> Path:
    for name, content in files.items():
        path = root.joinpath(*name.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8", newline="\n")
    return root


def replay(
    case: str, tmp_path: Path, *, files: set[str] | None = None, stderr: bytes | None = None,
    report: bytes | None = None, registration: ToolRegistration = REGISTRATION,
):  # type: ignore[no-untyped-def]
    """Interpret a captured real run; returns the ScanResult."""
    folder = FIXTURES / case
    meta = json.loads((folder / "context.json").read_text("utf-8"))
    work = tmp_path / "work"
    work.mkdir()
    if report is not None:
        (work / "trivy.json").write_bytes(report)
    else:
        shutil.copyfile(folder / "trivy.json", work / "trivy.json")
    stderr_path = folder / "stderr.txt"
    if stderr is not None:
        stderr_path = tmp_path / "stderr.txt"
        stderr_path.write_bytes(stderr)
    context = ScanContext(
        method=Method.TRIVY_CONFIG, requirement_id="LEAS-TEST-001", source=Path(meta["source"]),
        files=frozenset(meta["files"] if files is None else files), technologies=(), work=work,
        environment=None, timeout=600,
    )
    outcome = ProcessOutcome(meta["exit_code"], 0, folder / "stdout.txt", stderr_path)
    return ADAPTER.interpret(context, registration, outcome)


def located(findings) -> set[tuple[str, str | None, int | None]]:  # type: ignore[no-untyped-def]
    return {(f.rule_id, f.path, f.line) for f in findings}


# Every failed check in the vulnerable project; target comments and ignore files suppress none.
# Trivy 0.77 has no check for ADD of a remote URL (Dockerfile line 5), so none is expected.
VULNERABLE_FINDINGS = {
    ("DS-0001", "Dockerfile", 2),
    ("DS-0002", "Dockerfile", 7),
    ("DS-0005", "Dockerfile", 4),
    ("DS-0026", "Dockerfile", None),
    ("DS-0002", "services/worker/dockerfile", None),
    ("DS-0025", "services/worker/dockerfile", 2),
}
S3_FINDINGS = {"AWS-0086", "AWS-0087", "AWS-0089", "AWS-0090", "AWS-0091", "AWS-0093", "AWS-0094", "AWS-0132"}


# Parser tests over captured real output -----------------------------------------------------------


def test_vulnerable_capture_reports_every_failed_check(tmp_path: Path) -> None:
    result = replay("vulnerable", tmp_path)
    assert result.complete and result.coverage == 3
    dockerfiles = {item for item in located(result.findings) if item[1] != "infra/main.tf"}
    assert dockerfiles == VULNERABLE_FINDINGS
    terraform = [f for f in result.findings if f.path == "infra/main.tf"]
    assert {f.rule_id for f in terraform} == S3_FINDINGS
    by_rule = {(f.rule_id, f.path): f for f in result.findings}
    assert by_rule[("DS-0001", "Dockerfile")].severity == FindingSeverity.MEDIUM
    assert by_rule[("DS-0002", "Dockerfile")].severity == FindingSeverity.HIGH
    assert by_rule[("DS-0026", "Dockerfile")].severity == FindingSeverity.LOW
    assert by_rule[("DS-0002", "Dockerfile")].remediation
    assert by_rule[("DS-0026", "Dockerfile")].discriminator  # no line: a hash of the message
    assert len({(f.rule_id, f.path, f.discriminator) for f in result.findings}) == len(result.findings)


def test_clean_capture_is_complete_without_findings(tmp_path: Path) -> None:
    result = replay("clean", tmp_path)
    assert result.complete and result.coverage == 1 and result.findings == ()


@pytest.mark.parametrize(("case", "detail"), [
    ("broken-dockerfile", "1 error(s) while loading or evaluating configuration files and "
                          "could not fully check Dockerfile."),
    ("broken-terraform", "2 error(s) while loading or evaluating configuration files and "
                         "could not fully check infra/main.tf."),
])
def test_files_trivy_could_not_parse_make_the_scan_incomplete(case: str, detail: str, tmp_path: Path) -> None:
    result = replay(case, tmp_path)
    # The captured error lines quote the broken source (err=, cause=); none of it is repeated.
    assert not result.complete and result.detail == f"Trivy reported {detail}"


def test_snapshot_without_supported_files_is_incomplete(tmp_path: Path) -> None:
    result = replay("compose-only", tmp_path)
    assert not result.complete and "no Dockerfile or infrastructure-as-code" in result.detail


def test_chart_archive_findings_point_at_the_archive(tmp_path: Path) -> None:
    result = replay("helm-archive", tmp_path)
    assert result.complete and result.coverage == 1
    assert {f.path for f in result.findings} == {"charts/demo-0.1.0.tgz"}
    assert {f.line for f in result.findings} == {None}
    assert "KSV-0017" in {f.rule_id for f in result.findings}


@pytest.mark.parametrize(("extra", "detail"), [
    ("dev/Dockerfile", "top-level proc, sys and dev"),
    ("dev/dockerfile.prod", "top-level proc, sys and dev"),
    ("app/Containerfile", "Dockerfile(s), for example app/Containerfile."),
    ("deploy/api.dockerfile", "for example deploy/api.dockerfile"),
    ("deploy/dockerfile", "for example deploy/dockerfile"),
    ("deploy/DOCKERFILE.PROD", "for example deploy/DOCKERFILE.PROD"),
    ("docs/Dockerfile.template", "for example docs/Dockerfile.template"),
    ("other/main.tf", "Terraform module containing 1 file(s), for example other/main.tf."),
])
def test_supported_files_trivy_did_not_evaluate_are_incomplete(extra: str, detail: str, tmp_path: Path) -> None:
    meta = json.loads((FIXTURES / "vulnerable" / "context.json").read_text("utf-8"))
    result = replay("vulnerable", tmp_path, files={*meta["files"], extra})
    assert not result.complete and detail in result.detail
    # What Trivy did find in the other files is reported all the same.
    (tmp_path / "again").mkdir()
    assert result.findings == replay("vulnerable", tmp_path / "again").findings != ()


@pytest.mark.parametrize("extra", [
    "infra/modules/child/main.tf", "app/Dockerfile.dockerignore", "docs/readme.dockerfile.md", "dev/Dockerfile.prod.bak",
])
def test_files_inside_evaluated_modules_or_not_dockerfiles_are_covered(extra: str, tmp_path: Path) -> None:
    meta = json.loads((FIXTURES / "vulnerable" / "context.json").read_text("utf-8"))
    assert replay("vulnerable", tmp_path, files={*meta["files"], extra}).complete


def test_embedded_checks_must_be_confirmed(tmp_path: Path) -> None:
    stderr = (FIXTURES / "clean" / "stderr.txt").read_bytes()
    kept = b"".join(line for line in stderr.splitlines(keepends=True) if b"embedded checks" not in line)
    assert kept != stderr
    result = replay("clean", tmp_path, stderr=kept)
    assert not result.complete and "embedded" in result.detail


def test_any_other_error_line_makes_the_scan_incomplete(tmp_path: Path) -> None:
    stderr = (FIXTURES / "clean" / "stderr.txt").read_bytes()
    extra = b"2026-01-01T00:00:00Z\tERROR\t[dockerfile scanner] Failed to evaluate\n"
    result = replay("clean", tmp_path, stderr=stderr + extra)
    assert not result.complete and "1 error(s)" in result.detail


@pytest.mark.parametrize("line", [
    b"t ERROR parse failed\n",
    b"2026-01-01T00:00:00Z ERROR [dockerfile scanner] Failed to parse file\n",
    b"2026-01-01T00:00:00Z\terror\t[dockerfile scanner] Failed to parse file\n",
    b"panic: runtime error: index out of range\n",
    b"Fatal: cannot evaluate configuration\n",
    b"2 errors occurred while scanning\n",
    b"2026-01-01T00:00:00Z\tERR\terror parsing file\n",
    b"2026-01-01T00:00:00Z\tPANIC\tscan aborted\n",
    b"2026-01-01T00:00:00Z\tCRITICAL\tconfiguration could not be loaded\n",
    b"2026-01-01T00:00:00Z\tERROR2\tconfiguration could not be loaded\n",
    b"2026-01-01T00:00:00Z\tWARNING\tconfiguration could not be loaded\n",
    # Not in the form "<RFC 3339 time><tab><LEVEL><tab><message>", whatever the words or the level.
    b"error:\tINFO\tFailed to evaluate\n",
    b"2026-01-01 00:00:00\tINFO\tFailed to evaluate\n",
    b"2026-01-01T00:00:00\tINFO\tFailed to evaluate\n",
    b"\tINFO\tFailed to evaluate\n",
    b"2026-01-01T00:00:00Z\tINFO\n",
    b"2026-01-01T00:00:00Z\tINFO \tFailed to evaluate\n",
    b" 2026-01-01T00:00:00Z\tINFO\tFailed to evaluate\n",
    b'[dockerfile scanner] Failed to parse file\tfile_path="Dockerfile" err="unknown instruction"\n',
    b"something Trivy has never printed\n",
    b"  indented continuation of an earlier message\n",
], ids=[
    "short", "spaces-not-tabs", "lowercase-level", "panic", "fatal-without-log-format", "plural-without-log-format",
    "level-err", "level-panic", "level-critical", "level-with-digit", "level-warning",
    "word-in-place-of-the-time", "time-without-t", "time-without-zone", "empty-time", "no-message",
    "level-with-space", "indented", "failure-without-words-or-format", "unknown-text", "continuation",
])
def test_error_output_in_an_unrecognised_form_is_never_ignored(line: bytes, tmp_path: Path) -> None:
    # The expected embedded-checks line is present, and the report is a valid one without findings.
    stderr = (FIXTURES / "clean" / "stderr.txt").read_bytes().rstrip(b"\r\n") + b"\n" + line
    result = replay("clean", tmp_path, stderr=stderr)
    assert not result.complete and "1 error(s)" in result.detail


@pytest.mark.parametrize("level", ["DEBUG", "INFO", "WARN"])
def test_routine_log_lines_that_mention_errors_do_not_make_the_scan_incomplete(level: str, tmp_path: Path) -> None:
    stderr = (FIXTURES / "clean" / "stderr.txt").read_bytes().rstrip(b"\r\n")
    stderr += f"\n2026-01-01T00:00:00Z\t{level}\tNo error was found in the cache, 0 errors\n".encode()
    assert replay("clean", tmp_path, stderr=stderr).complete


LOG_VARIATIONS = {
    "crlf": lambda text: text.replace("\n", "\r\n"),
    "byte-order-mark": lambda text: "\ufeff" + text,
    "blank-lines": lambda text: "\n  \n" + text + "\n\n \t \n",
    "fractional-seconds": lambda text: text.replace("+01:00\tINFO", ".123456+01:00\tINFO"),
    "utc-time": lambda text: text.replace("+01:00\tINFO", "Z\tINFO"),
    # Only a line feed ends a record, so these inside a quoted file name do not split the line.
    "separators-in-a-file-name": lambda text: (
        text.rstrip("\r\n") + '\n2026-01-01T00:00:00Z\tINFO\t[terraform scanner] Scanning\t'
        'file_path="a\u2028b\x85c\x0cd\x1ce"\n'
    ),
}


@pytest.mark.parametrize("vary", LOG_VARIATIONS.values(), ids=LOG_VARIATIONS)
def test_harmless_variations_of_the_log_format_stay_routine(vary, tmp_path: Path) -> None:
    text = (FIXTURES / "clean" / "stderr.txt").read_bytes().decode("utf-8").replace("\r\n", "\n")
    assert vary(text) != text
    assert replay("clean", tmp_path, stderr=vary(text).encode("utf-8")).complete


MALFORMED_NOTICES = {
    "other-attribute-first": '\tfile_path="Dockerfile" err="parse error"',
    "other-attribute-after": '\terr="cache missing" file_path="Dockerfile"',
    "other-attribute-tab-separated": '\terr="cache missing"\tmodule="root"',
    "more-words": ' and more\terr="cache missing"',
    "no-attribute": "",
    "unquoted-value": "\terr=cache",
    "unterminated-value": '\terr="unterminated',
}


@pytest.mark.parametrize("tail", MALFORMED_NOTICES.values(), ids=MALFORMED_NOTICES)
def test_the_embedded_checks_notice_is_exempt_only_in_the_form_trivy_logs_it(tail: str, tmp_path: Path) -> None:
    stderr = (FIXTURES / "clean" / "stderr.txt").read_bytes().rstrip(b"\r\n") + b"\n"
    stderr += f"2026-01-01T00:00:00Z\tERROR\t[misconfig] Falling back to embedded checks{tail}\n".encode()
    result = replay("clean", tmp_path, stderr=stderr)
    assert not result.complete and "1 error(s)" in result.detail


@pytest.mark.parametrize("tail", MALFORMED_NOTICES.values(), ids=MALFORMED_NOTICES)
def test_a_malformed_embedded_checks_notice_does_not_confirm_the_embedded_checks(tail: str, tmp_path: Path) -> None:
    stderr = (FIXTURES / "clean" / "stderr.txt").read_bytes().decode("utf-8")
    real = [line for line in stderr.splitlines() if "embedded checks" in line]
    assert len(real) == 1
    bad = f"2026-01-01T00:00:00Z\tERROR\t[misconfig] Falling back to embedded checks{tail}"
    result = replay("clean", tmp_path, stderr=stderr.replace(real[0], bad).encode("utf-8"))
    assert not result.complete and "embedded" in result.detail


def test_the_embedded_checks_notice_is_matched_in_constant_memory_however_long_its_value(tmp_path: Path) -> None:
    text = (FIXTURES / "clean" / "stderr.txt").read_bytes().decode("utf-8")
    real = [line for line in text.splitlines() if "embedded checks" in line]
    assert len(real) == 1
    message = '[misconfig] Falling back to embedded checks\terr="' + "x" * 1_048_576 + '"'
    long_line = f"2026-01-01T00:00:00Z\tERROR\t{message}"
    assert replay("clean", tmp_path, stderr=text.replace(real[0], long_line).encode("utf-8")).complete
    # A matcher that keeps state for every character of the value would need about 150 MiB here.
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        assert trivy_adapter._EMBEDDED_CHECKS.match(message)
        peak = tracemalloc.get_traced_memory()[1] - before
    finally:
        tracemalloc.stop()
    assert peak < 1024**2


@pytest.mark.parametrize("level", ["INFO", "WARN", "FATAL", "ERR"])
def test_the_embedded_checks_confirmation_counts_only_at_the_level_trivy_logs_it(level: str, tmp_path: Path) -> None:
    stderr = (FIXTURES / "clean" / "stderr.txt").read_bytes().decode("utf-8")
    assert "\tERROR\t[misconfig] Falling back to embedded checks" in stderr
    moved = stderr.replace("\tERROR\t[misconfig] Falling back", f"\t{level}\t[misconfig] Falling back")
    result = replay("clean", tmp_path, stderr=moved.encode("utf-8"))
    assert not result.complete and "embedded" in result.detail


def test_warnings_that_mention_errors_do_not_make_the_scan_incomplete(tmp_path: Path) -> None:
    stderr = (FIXTURES / "clean" / "stderr.txt").read_bytes().rstrip(b"\r\n")
    stderr += b"\n2026-01-01T00:00:00Z\tWARN\tNo error was found in the cache\n"
    assert replay("clean", tmp_path, stderr=stderr).complete


def parse_error(path: str, err: str = "parse dockerfile instruction: unknown instruction: -") -> bytes:
    """An error line in the form captured from trivy 0.77.0."""
    return (
        "2026-01-01T00:00:00+01:00\tERROR\t[dockerfile scanner] Failed to parse file\t"
        f'file_path="{path}" err="{err}"\n'
    ).encode()


def test_error_lines_name_the_snapshot_files_they_are_about(tmp_path: Path) -> None:
    meta = json.loads((FIXTURES / "clean" / "context.json").read_text("utf-8"))
    # Vendored editor grammars such as monaco's dockerfile.js are parsed as Dockerfiles by name.
    names = ["a/dockerfile.js", "b/dockerfile.md", "c/dockerfile.txt"]
    stderr = (FIXTURES / "clean" / "stderr.txt").read_bytes()
    stderr += b"".join(parse_error(name) for name in (*names, names[0]))
    result = replay("clean", tmp_path, files={*meta["files"], *names}, stderr=stderr)
    assert not result.complete and result.detail == (
        "Trivy reported 4 error(s) while loading or evaluating configuration files and could "
        "not fully check a/dockerfile.js, b/dockerfile.md and 1 more."
    )


@pytest.mark.parametrize("path", [
    "not/in/the/snapshot", "../../etc/passwd", "/etc/passwd", "C:/Windows/win.ini", "Dockerfile/..",
])
def test_error_lines_never_name_files_outside_the_snapshot(path: str, tmp_path: Path) -> None:
    stderr = (FIXTURES / "clean" / "stderr.txt").read_bytes() + parse_error(path)
    result = replay("clean", tmp_path, stderr=stderr)
    assert not result.complete and "1 error(s)" in result.detail
    assert "could not fully check" not in result.detail and path not in result.detail


def test_error_lines_name_only_the_snapshot_files_among_others(tmp_path: Path) -> None:
    meta = json.loads((FIXTURES / "clean" / "context.json").read_text("utf-8"))
    stderr = (FIXTURES / "clean" / "stderr.txt").read_bytes().rstrip(b"\r\n") + b"\n"
    stderr += parse_error("not/in/the/snapshot") + parse_error("vendor/dockerfile.js")
    result = replay("clean", tmp_path, files={*meta["files"], "vendor/dockerfile.js"}, stderr=stderr)
    assert not result.complete and result.detail == (
        "Trivy reported 2 error(s) while loading or evaluating configuration files and could "
        "not fully check vendor/dockerfile.js."
    )


def test_file_names_echoed_inside_error_text_are_not_trusted(tmp_path: Path) -> None:
    # Trivy quotes text it echoes from a file, so the embedded quotes are escaped.
    echoed = b'\terr="parse: file_path=\\"Dockerfile\\" and more"\n'
    stderr = (FIXTURES / "clean" / "stderr.txt").read_bytes()
    stderr += b"2026-01-01T00:00:00+01:00\tERROR\t[dockerfile scanner] Failed to parse file" + echoed
    result = replay("clean", tmp_path, stderr=stderr)
    assert not result.complete and "1 error(s)" in result.detail
    assert "could not fully check" not in result.detail and "Dockerfile" not in result.detail


def test_operator_data_directory_is_refused(tmp_path: Path) -> None:
    """A shared cache could hold a downloaded checks bundle that replaces the embedded checks."""
    cache = tmp_path / "cache"
    (cache / "policy" / "content").mkdir(parents=True)
    with pytest.raises(RegistrationError, match="no data directory"):
        ADAPTER.normalize(RegistrationRequest(tmp_path / "trivy.exe", cache, {}, {}))
    assert not ADAPTER.requires_data_dir


def _report(result: dict) -> bytes:
    return json.dumps({"SchemaVersion": 2, "Results": [result]}).encode()


_RESULT = {"Target": "Dockerfile", "Class": "config", "Type": "dockerfile",
           "MisconfSummary": {"Successes": 1, "Failures": 1}}
_FAIL = {"ID": "DS-0001", "Title": "t", "Severity": "HIGH", "Status": "FAIL"}


@pytest.mark.parametrize("report", [
    b"not json",
    b"[]",
    b'{"SchemaVersion": 1, "Results": []}',
    b'{"SchemaVersion": 2, "Results": {}}',
    b'{"SchemaVersion": 2, "Results": [{"Class": "config"}]}',
    _report({**_RESULT, "MisconfSummary": None}),
    _report({**_RESULT, "MisconfSummary": {"Successes": -1, "Failures": 0}}),
    _report({**_RESULT, "Misconfigurations": {}}),
    _report({**_RESULT, "Misconfigurations": [{**_FAIL, "Severity": "SEVERE"}]}),
    _report({**_RESULT, "Misconfigurations": [{**_FAIL, "ID": None}]}),
])
def test_malformed_report_is_an_adapter_error(report: bytes, tmp_path: Path) -> None:
    with pytest.raises((AdapterError, ValueError)):
        replay("clean", tmp_path, report=report)


def test_missing_report_is_an_adapter_error(tmp_path: Path) -> None:
    folder = FIXTURES / "clean"
    context = ScanContext(
        method=Method.TRIVY_CONFIG, requirement_id="LEAS-TEST-001", source=tmp_path,
        files=frozenset({"Dockerfile"}), technologies=(), work=tmp_path, environment=None, timeout=60,
    )
    outcome = ProcessOutcome(0, 0, folder / "stdout.txt", folder / "stderr.txt")
    with pytest.raises(AdapterError):
        ADAPTER.interpret(context, REGISTRATION, outcome)


@pytest.mark.parametrize(("severity", "expected"), [
    ("CRITICAL", FindingSeverity.CRITICAL), ("HIGH", FindingSeverity.HIGH),
    ("MEDIUM", FindingSeverity.MEDIUM), ("LOW", FindingSeverity.LOW),
    ("UNKNOWN", FindingSeverity.HIGH),
])
def test_severity_mapping_never_lowers_unknown(severity: str, expected: FindingSeverity, tmp_path: Path) -> None:
    report = _report({**_RESULT, "Misconfigurations": [{**_FAIL, "Severity": severity},
                                                      {**_FAIL, "ID": "DS-0002", "Status": "PASS"}]})
    stderr = (FIXTURES / "clean" / "stderr.txt").read_bytes()
    result = replay("clean", tmp_path, report=report, stderr=stderr)
    assert [(f.rule_id, f.severity) for f in result.findings] == [("DS-0001", expected)]


def test_parse_version_reads_the_captured_output() -> None:
    assert ADAPTER.parse_version((FIXTURES / "version.json").read_bytes(), b"") == "0.77.0"
    for stdout in (b"", b"Version: 0.77.0", b"[]", b'{"Version": "dev"}'):
        with pytest.raises(RegistrationError):
            ADAPTER.parse_version(stdout, b"")


@pytest.mark.parametrize(("version", "supported"), [
    ("0.76.2", False), ("0.77.0", True), ("0.77.9", True), ("0.78.0", False),
])
def test_supported_version_range(version: str, supported: bool) -> None:
    if supported:
        ADAPTER.check_version(version)
    else:
        with pytest.raises(RegistrationError):
            ADAPTER.check_version(version)


# Checked against trivy 0.77.0 with this adapter's command line; test_live_dockerfile_names
# repeats the check on the registered binary, so a change in Trivy's rules is caught.
DOCKERFILE_NAMES = [
    ("Dockerfile", True), ("dockerfile", True), ("DOCKERFILE", True), ("Containerfile", True),
    ("CONTAINERFILE", True), ("Dockerfile.prod", True), ("dockerfile.prod", True), ("DOCKERFILE.PROD", True),
    ("Dockerfile.bak", True),
    ("dockerfile.md", True), ("dockerfile.js", True), ("DockerFile.md", True), ("Containerfile.dev", True),
    ("containerfile.dev", True), ("api.Dockerfile", True), ("api.dockerfile", True), ("api.DOCKERFILE", True),
    (".dockerfile", True), ("a.containerfile", True), ("A.CONTAINERFILE", True), ("Containerfile.CONTAINERFILE", True),
    ("docker-compose.dockerfile", True), ("Dockerfile.x.dockerfile", True),
    # Only the lowercase *.dockerignore extension is skipped: the skip pattern is case-sensitive.
    ("Dockerfile.DOCKERIGNORE", True), ("dockerfile.DockerIgnore", True),
    ("Dockerfile.dockerignore", False), ("x.dockerignore", False), (".dockerignore", False),
    ("Dockerfile.prod.bak", False), ("x.dockerfile.bak", False), ("readme.dockerfile.md", False),
    ("docker-compose.yml", False), ("Dockerfiles", False),
]


@pytest.mark.parametrize(("name", "dockerfile"), DOCKERFILE_NAMES)
def test_dockerfile_names_follow_trivy(name: str, dockerfile: bool) -> None:
    assert trivy_adapter.is_dockerfile(name) is dockerfile
    assert trivy_adapter.is_dockerfile(f"app/services/{name}") is dockerfile


@pytest.mark.parametrize("path", ["Dockerfiles/readme.txt", "Dockerfile/readme.txt", "dockerfile.d/main.tf"])
def test_only_the_file_name_decides_whether_a_path_is_a_dockerfile(path: str) -> None:
    assert trivy_adapter.is_dockerfile(path) is False


@pytest.mark.parametrize(("name", "skipped"), [
    ("dockerfile.js", True), ("Dockerfile.MD", True), ("vendor/dockerfile.txt", True),
    ("Dockerfile.prod", False), ("Dockerfile.bak", False), ("api.dockerfile", False),
    # YAML and JSON may be infrastructure as code, so they are still required.
    ("Dockerfile.yaml", False), ("Dockerfile.json", False),
])
def test_only_names_of_another_file_type_are_skipped(name: str, skipped: bool, tmp_path: Path) -> None:
    assert trivy_adapter.is_other_type(name) is skipped
    files = {"Dockerfile": CLEAN_DOCKERFILE, name: "not a Dockerfile\n"}
    source = write_project(tmp_path / "src", files)
    work = tmp_path / "work"
    work.mkdir()
    context = ScanContext(
        method=Method.TRIVY_CONFIG, requirement_id="LEAS-TEST-001", source=source,
        files=frozenset(files), technologies=(), work=work, environment=None, timeout=600,
    )
    ADAPTER.prepare(context, REGISTRATION)
    assert (source / name).exists() is not skipped
    # Trivy checked only the real Dockerfile: a skipped name completes, a required one does not.
    (work / "trivy.json").write_text(json.dumps({"SchemaVersion": 2, "Results": [{
        "Target": "Dockerfile", "Class": "config", "Type": "dockerfile",
        "MisconfSummary": {"Successes": 20, "Failures": 0},
    }]}), encoding="utf-8")
    log = tmp_path / "stderr.txt"
    log.write_text('2026-01-01T00:00:00Z\tERROR\t[misconfig] Falling back to embedded checks\terr="x"\n',
                   encoding="utf-8")
    result = ADAPTER.interpret(context, REGISTRATION, ProcessOutcome(0, 0, tmp_path / "stdout.txt", log))
    assert result.complete is skipped
    if skipped:
        assert result.note == f"1 file(s) named like a Dockerfile but of another type were not checked: {name}."
    elif trivy_adapter.is_dockerfile(name):
        assert f"for example {name}" in result.detail


@pytest.mark.parametrize(("text", "expected"), [
    (b"# trivy:ignore:DS-0002\n", b"# trivy_ignore:DS-0002\n"),
    (b"USER root #trivy:ignore:*\r\n", b"USER root #trivy_ignore:*\r\n"),
    (b"// tfsec:ignore:aws-s3-block-public-policy", b"// tfsec_ignore:aws-s3-block-public-policy"),
    (b"/* trivy:exp:2099-01-01:ignore:AWS-0089 */", b"/* trivy_exp:2099-01-01:ignore:AWS-0089 */"),
    (b"#trivy:ignore:A,trivy:ignore:B", b"#trivy_ignore:A,trivy_ignore:B"),
    (b"FROM aquasec/trivy:0.50.0\n# ignore lint here\n", b"FROM aquasec/trivy:0.50.0\n# ignore lint here\n"),
    (b"image: trivy:latest ignore", b"image: trivy:latest ignore"),
])
def test_inline_ignores_are_broken_without_moving_lines(text: bytes, expected: bytes) -> None:
    view = bytearray(text)
    trivy_adapter._neutralize(view)
    assert bytes(view) == expected


def test_prepare_drops_target_suppressions_and_stays_offline(tmp_path: Path) -> None:
    source = write_project(tmp_path / "src", PROJECTS["vulnerable"])
    (source / "empty.txt").write_bytes(b"")
    work = tmp_path / "work"
    work.mkdir()
    context = ScanContext(
        method=Method.TRIVY_CONFIG, requirement_id="LEAS-TEST-001", source=source,
        files=frozenset({*PROJECTS["vulnerable"], "empty.txt"}), technologies=(), work=work,
        environment=None, timeout=600.2,
    )
    invocation = ADAPTER.prepare(context, REGISTRATION)
    argv = invocation.argv
    assert argv[:2] == (REGISTRATION.executable, "config") and argv[-1] == str(source)
    for flag in ("--skip-check-update", "--disable-telemetry", "--skip-version-check", "--config="):
        assert flag in argv
    cache = Path(argv[argv.index("--cache-dir") + 1])
    assert cache.parent == work and cache.is_dir() and not any(cache.iterdir())
    assert argv[argv.index("--severity") + 1] == "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL"
    assert argv[argv.index("--timeout") + 1] == "601s"
    assert Path(argv[argv.index("--ignorefile") + 1]).read_bytes() == b""
    assert invocation.cwd == work
    assert invocation.env["HTTPS_PROXY"] == "http://127.0.0.1:9" and invocation.env["NO_PROXY"] == ""
    assert not (source / ".trivyignore").exists() and not (source / ".trivyignore.yaml").exists()
    dockerfile = (source / "Dockerfile").read_text("utf-8")
    assert "trivy:ignore" not in dockerfile and len(dockerfile) == len(VULNERABLE_DOCKERFILE)
    assert "tfsec:" not in (source / "infra" / "main.tf").read_text("utf-8")


# Live tests against the real trivy binary ---------------------------------------------------------


@pytest.fixture(scope="module")
def live_registration(tmp_path_factory: pytest.TempPathFactory) -> ToolRegistration:
    executable = live_tool("LEAS_TEST_TRIVY")
    registration = register(ToolId.TRIVY, executable, tmp_path_factory.mktemp("register"))
    assert registration.version.startswith("0.77.")
    return registration


def scan_project(case: str, registration: ToolRegistration, tmp_path: Path):  # type: ignore[no-untyped-def]
    project = write_project(tmp_path / "project", PROJECTS[case])
    return run_method(Method.TRIVY_CONFIG, project, registration, tmp_path)


def test_live_target_suppressions_do_not_apply(live_registration: ToolRegistration, tmp_path: Path) -> None:
    outcome = scan_project("vulnerable", live_registration, tmp_path)
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED
    assert outcome.evidence.findings.coverage == 3
    found = {(f.rule_id, f.location.path, f.location.line) for f in outcome.findings}
    assert VULNERABLE_FINDINGS <= found
    assert {rule for rule, path, _ in found if path == "infra/main.tf"} == S3_FINDINGS
    assert not any(line == 5 for _, path, line in found if path == "Dockerfile")
    assert outcome.evidence.findings.high >= 3 and outcome.evidence.findings.low >= 1


def test_live_control_target_suppressions_are_effective_without_leas(
    live_registration: ToolRegistration, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same project scanned with its comments and .trivyignore honoured loses those findings."""
    source = write_project(tmp_path / "src", PROJECTS["vulnerable"])
    work = tmp_path / "work"
    work.mkdir()
    context = ScanContext(
        method=Method.TRIVY_CONFIG, requirement_id="LEAS-TEST-001", source=source,
        files=frozenset(PROJECTS["vulnerable"]), technologies=(), work=work, environment=None, timeout=600,
    )
    monkeypatch.setattr(trivy_adapter, "neutralize_inline_ignores", lambda root, files: None)
    invocation = ADAPTER.prepare(context, live_registration)
    target_ignores = tmp_path / "target.trivyignore"
    target_ignores.write_text(TARGET_IGNOREFILE, encoding="utf-8")
    argv = list(invocation.argv)
    argv[argv.index("--ignorefile") + 1] = str(target_ignores)
    outcome = runner.run(replace(invocation, argv=tuple(argv)), timeout=600, work=work,
                         executable=Path(live_registration.executable))
    result = ADAPTER.interpret(context, live_registration, outcome)
    assert result.complete
    found = {(f.rule_id, f.path) for f in result.findings}
    suppressed = {("DS-0001", "Dockerfile"), ("DS-0002", "Dockerfile"), ("DS-0005", "Dockerfile"),
                  ("DS-0025", "services/worker/dockerfile"), ("AWS-0086", "infra/main.tf"),
                  ("AWS-0087", "infra/main.tf"), ("AWS-0089", "infra/main.tf"), ("AWS-0090", "infra/main.tf")}
    assert not found & suppressed
    assert ("DS-0026", "Dockerfile") in found and ("AWS-0091", "infra/main.tf") in found


def test_live_clean_project(live_registration: ToolRegistration, tmp_path: Path) -> None:
    outcome = scan_project("clean", live_registration, tmp_path)
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED
    assert outcome.findings == () and outcome.evidence.findings.coverage == 1


def test_live_chart_archive(live_registration: ToolRegistration, tmp_path: Path) -> None:
    outcome = scan_project("helm-archive", live_registration, tmp_path)
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED
    assert {f.location.path for f in outcome.findings} == {"charts/demo-0.1.0.tgz"}
    assert "KSV-0017" in {f.rule_id for f in outcome.findings}


@pytest.mark.parametrize(("case", "reason"), [
    ("broken-dockerfile", "could not fully check Dockerfile."),
    ("broken-terraform", "could not fully check infra/main.tf."),
    ("remote-module", "error(s)"),
    ("compose-only", "no Dockerfile or infrastructure-as-code"),
    ("dev-folder", "top-level proc, sys and dev"),
    ("dev-folder-lowercase", "for example dev/dockerfile.prod. Trivy never scans"),
])
def test_live_unscannable_projects_are_incomplete(
    case: str, reason: str, live_registration: ToolRegistration, tmp_path: Path
) -> None:
    outcome = scan_project(case, live_registration, tmp_path)
    assert outcome.evidence.observation == Observation.INCOMPLETE
    assert reason in outcome.evidence.detail and outcome.findings is None


def test_live_files_of_another_type_named_like_dockerfiles_are_skipped(
    live_registration: ToolRegistration, tmp_path: Path
) -> None:
    outcome = scan_project("dockerfile-lookalikes", live_registration, tmp_path)
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED
    assert outcome.evidence.findings.coverage == 1
    assert outcome.evidence.detail == (
        "2 file(s) named like a Dockerfile but of another type were not checked: "
        "vendor/dockerfile/dockerfile.js, vendor/dockerfile/dockerfile.md."
    )


def test_live_dockerfile_names(live_registration: ToolRegistration, tmp_path: Path) -> None:
    """Trivy evaluates as a Dockerfile exactly the names is_dockerfile requires coverage for."""
    files = {f"n{index:02d}/{name}": CLEAN_DOCKERFILE for index, (name, _) in enumerate(DOCKERFILE_NAMES)}
    source = write_project(tmp_path / "src", files)
    work = tmp_path / "work"
    work.mkdir()
    context = ScanContext(
        method=Method.TRIVY_CONFIG, requirement_id="LEAS-TEST-001", source=source,
        files=frozenset(files), technologies=(), work=work, environment=None, timeout=600,
    )
    invocation = ADAPTER.prepare(context, live_registration)
    outcome = runner.run(invocation, timeout=600, work=work, executable=Path(live_registration.executable))
    report = json.loads((work / "trivy.json").read_text("utf-8"))
    evaluated = {
        result["Target"] for result in report["Results"]
        if result.get("Type") == "dockerfile"
        and result["MisconfSummary"]["Successes"] + result["MisconfSummary"]["Failures"] > 0
    }
    expected = {
        path for path in files if trivy_adapter.is_dockerfile(path) and not trivy_adapter.is_other_type(path)
    }
    assert evaluated == expected
    assert expected == {
        f"n{i:02d}/{name}" for i, (name, dockerfile) in enumerate(DOCKERFILE_NAMES)
        if dockerfile and not name.lower().endswith((".md", ".js"))
    }
    result = ADAPTER.interpret(context, live_registration, outcome)
    assert result.complete and result.coverage == len(expected)


def test_live_registration_refuses_a_data_directory(tmp_path: Path) -> None:
    executable = live_tool("LEAS_TEST_TRIVY")
    cache = tmp_path / "cache"
    cache.mkdir()
    with pytest.raises(RegistrationError, match="no data directory"):
        register(ToolId.TRIVY, executable, tmp_path / "register", data_dir=cache)


def test_live_scan_makes_no_network_connections(live_registration: ToolRegistration, tmp_path: Path) -> None:
    """Route the tool's HTTP(S) through a local listener and require that nothing connects to it."""
    source = write_project(tmp_path / "source", PROJECTS["vulnerable"])
    work = tmp_path / "work"
    work.mkdir()
    context = ScanContext(
        method=Method.TRIVY_CONFIG, requirement_id="LEAS-TEST-001", source=source,
        files=frozenset(PROJECTS["vulnerable"]), technologies=(), work=work, environment=None, timeout=600,
    )
    invocation = ADAPTER.prepare(context, live_registration)
    connections: list[bytes] = []
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(0.2)
        stop = threading.Event()

        def accept() -> None:
            while not stop.is_set():
                try:
                    connection, _ = listener.accept()
                except OSError:
                    continue
                with connection:
                    connections.append(b"connected")

        watcher = threading.Thread(target=accept, daemon=True)
        watcher.start()
        proxy = f"http://127.0.0.1:{listener.getsockname()[1]}"
        env = {**invocation.env, "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy}
        outcome = runner.run(replace(invocation, env=env), timeout=600, work=work,
                             executable=Path(live_registration.executable))
        stop.set()
        watcher.join(5)
    assert connections == []
    result = ADAPTER.interpret(context, live_registration, outcome)
    assert result.complete and result.findings


SAFE_CONTAINER = """
          securityContext:
            runAsNonRoot: true
            runAsUser: 1000
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}"""


@pytest.mark.parametrize(("containers", "severity"), [
    pytest.param([SAFE_CONTAINER], FindingSeverity.LOW, id="container-forbids-root"),
    pytest.param([""], FindingSeverity.HIGH, id="no-settings-at-all"),
    pytest.param([SAFE_CONTAINER.replace("runAsNonRoot: true", "privileged: false")], FindingSeverity.HIGH,
                 id="may-run-as-root"),
    pytest.param([SAFE_CONTAINER.replace("allowPrivilegeEscalation: false", "privileged: false")],
                 FindingSeverity.HIGH, id="may-gain-privileges"),
    pytest.param([SAFE_CONTAINER, ""], FindingSeverity.HIGH, id="one-of-two-containers"),
])
def test_live_pod_defaults_are_high_only_when_a_container_can_be_root(
    containers: list[str], severity: FindingSeverity, live_registration: ToolRegistration, tmp_path: Path
) -> None:
    manifest = (
        "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, namespace: web}\nspec:\n"
        "  selector: {matchLabels: {app: web}}\n  template:\n    metadata: {labels: {app: web}}\n"
        "    spec:\n      containers:\n"
    ) + "".join(
        f"        - name: c{index}\n          image: example/web:1.0{settings}\n"
        for index, settings in enumerate(containers)
    )
    project = write_project(tmp_path / "project", {"deployment.yaml": manifest})
    outcome = run_method(Method.TRIVY_CONFIG, project, live_registration, tmp_path)
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED, outcome.evidence.detail
    found = [finding for finding in outcome.findings if finding.rule_id == "KSV-0118"]
    assert found and {finding.severity for finding in found} == {severity}
