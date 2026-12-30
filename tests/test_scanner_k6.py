"""k6 adapter: bounded load check (method k6) against an isolated environment.

Live tests run the real k6 against an in-process HTTP server on 127.0.0.1. They run when

  LEAS_TEST_K6    path to the k6 executable (k6 2.x; verified with 2.4.0 windows/amd64)

is set and are skipped otherwise. Each live load run lasts about five seconds; the stepped
one lasts about 80, because its second step starts only after the first step's graceful
stop. Non-live tests interpret summaries exported by real k6 2.4.0 runs of the LEAS load
script (tests/fixtures/k6/<case>/summary.json, with the run facts in case.json).
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import socket
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from itertools import pairwise
from pathlib import Path

import pytest
from scanner_support import PRINCIPAL, live_tool, register, run_method

from leas.models import (
    Environment,
    FindingSeverity,
    LeasError,
    Method,
    Observation,
    ToolId,
    ToolRegistration,
)
from leas.scanners import registry, runner
from leas.scanners.base import (
    AdapterError,
    ProcessOutcome,
    RawFinding,
    RegistrationError,
    RegistrationRequest,
    ScanContext,
)
from leas.scanners.execute import ScanOutcome
from leas.scanners.k6 import CONFIG, SUMMARY, K6Adapter

FIXTURES = Path(__file__).parent / "fixtures" / "k6"
LIVE_SETTINGS = {"vus": "2", "duration_seconds": "5", "p95_ms": "250"}
DEFAULTS = {
    "vus": "5", "duration_seconds": "30", "p95_ms": "1000", "think_ms": "0",
    "max_error_rate": "0.01",
}
# duration_seconds 5 + graceful stop (60 s request timeout + 10) + 30 s start-up allowance.
LIVE_REQUIRED_TIMEOUT = 105
STEPPED_SETTINGS = {"steps": "1,3", "duration_seconds": "5", "p95_ms": "250"}
# Two steps of 5 s load and 70 s graceful stop each, + 30 s start-up allowance.
STEPPED_REQUIRED_TIMEOUT = 180


# --- Helpers ---------------------------------------------------------------------------------


def environment(base_url: str, paths: tuple[str, ...] | list[str], *, isolated: bool = True) -> Environment:
    host = base_url.split("://", 1)[1].rsplit(":", 1)[0]
    return Environment(
        name="fixture", base_url=base_url, paths=tuple(paths), isolated=isolated,
        addresses=(host,), registered_by=PRINCIPAL, registered_at=datetime.now(UTC),
    )


def registration_for(settings: dict[str, str]) -> ToolRegistration:
    return ToolRegistration(
        tool=ToolId.K6, executable=r"C:\Tools\k6\k6.exe", executable_sha256="0" * 64,
        version="2.4.0", settings=tuple(sorted(settings.items())), registered_by=PRINCIPAL,
        registered_at=datetime.now(UTC),
    )


def context_for(
    work: Path, env: Environment | None, *, timeout: float = 300
) -> ScanContext:
    return ScanContext(
        method=Method.K6, requirement_id="LEAS-TEST-001", source=work, files=frozenset(),
        technologies=(), work=work, environment=env, timeout=timeout,
    )


def load_case(name: str) -> dict:
    return json.loads((FIXTURES / name / "case.json").read_text("utf-8"))


def load_summary(name: str) -> dict:
    return json.loads((FIXTURES / name / "summary.json").read_text("utf-8"))


def interpret(
    work: Path, name: str, *, summary: dict | bytes | None = None, exit_code: int | None = None,
    duration_ms: int | None = None, settings: dict[str, str] | None = None,
    paths: list[str] | None = None,
):
    case = load_case(name)
    if summary is None:
        data = (FIXTURES / name / "summary.json").read_bytes()
    elif isinstance(summary, bytes):
        data = summary
    else:
        data = json.dumps(summary).encode()
    (work / SUMMARY).write_bytes(data)
    outcome = ProcessOutcome(
        case["exit_code"] if exit_code is None else exit_code,
        case["duration_ms"] if duration_ms is None else duration_ms,
        work / "stdout.txt", work / "stderr.txt",
    )
    return K6Adapter().interpret(
        context_for(work, environment("http://127.0.0.1:8080", paths or case["paths"])),
        registration_for(case["settings"] if settings is None else settings), outcome,
    )


def metric(report: dict, name: str) -> dict:
    return next(m for m in report["results"]["metrics"] if m["name"] == name)


def answers(report: dict, path: str, counts: dict[str, int]) -> None:
    for name, count in counts.items():
        metric(report, f"leas_responses{{leas_path:{path},leas_class:{name}}}")["values"]["count"] = count


def measurements(result) -> dict:
    assert result.artifact_media_type == "application/json"
    return json.loads(result.artifact)


def stepped_summary(*names: str) -> dict:
    """The summary of a stepped run, built from captured runs over as many paths, one per step.

    The LEAS script names each step's submetrics like a constant run's, with the step's
    scenario after the path tag; test_live_stepped_load checks that against real k6.
    """
    report = load_summary(names[0])
    kept = [m for m in report["results"]["metrics"] if "leas_path:" not in m["name"]]
    requests = 0
    for step, name in enumerate(names):
        for item in load_summary(name)["results"]["metrics"]:
            if "leas_path:" in item["name"]:
                item["name"] = re.sub(r"(leas_path:p[0-9]+)", rf"\1,scenario:s{step}", item["name"])
                kept.append(item)
                if item["name"].startswith("http_reqs{"):
                    requests += item["values"]["count"]
    report["results"]["metrics"] = kept
    metric(report, "http_reqs")["values"]["count"] = requests
    # Every step but the last waits out its graceful stop: 5 s load + 70 s.
    report["config"]["duration"] = (len(names) - 1) * 75 + 5.1
    return report


def interpret_stepped(
    work: Path, report: dict, *, exit_code: int, steps: str = "1,3", name: str = "clean",
    duration_ms: int | None = None,
):
    seconds = steps.count(",") * 75 + 5
    return interpret(
        work, name, summary=report, exit_code=exit_code,
        duration_ms=seconds * 1000 + 200 if duration_ms is None else duration_ms,
        settings=dict(STEPPED_SETTINGS, steps=steps),
    )


def request(settings: dict[str, str], **overrides) -> RegistrationRequest:
    fields = {"executable": Path(r"C:\Tools\k6\k6.exe"), "data_dir": None, "components": {}}
    fields.update(overrides)
    return RegistrationRequest(settings=settings, **fields)


def findings_by_path(outcome: ScanOutcome) -> set[tuple[str, str, FindingSeverity]]:
    assert outcome.findings is not None
    return {
        (f.rule_id, f.location.url_path, f.severity)
        for f in outcome.findings if f.location is not None and f.location.url_path
    }


def path_set(*paths: str) -> str:
    """The discriminator of a finding that covers exactly these paths."""
    return "paths:" + hashlib.sha256("\0".join(sorted(paths)).encode()).hexdigest()[:32]


def set_p95(report: dict, path: str, p95: float) -> None:
    metric(report, f"http_req_duration{{leas_path:{path}}}")["values"]["p95"] = p95


def set_server_errors(report: dict, path: str, count: int) -> None:
    """Let a path answer that many of its requests with 5xx and the others with 2xx."""
    answered = metric(report, f"leas_responses{{leas_path:{path}}}")["values"]["count"]
    answers(report, path, {"2xx": answered - count, "5xx": count})
    metric(report, f"http_req_failed{{leas_path:{path}}}")["values"]["matches"] = count


# --- Non-live: real captured summaries -------------------------------------------------------


def test_interpret_mixed_run(tmp_path: Path) -> None:
    result = interpret(tmp_path, "mixed")
    assert result.complete and result.detail is None
    assert result.coverage == 51
    findings = {(f.rule_id, f.url_path): f for f in result.findings}
    assert set(findings) == {("k6-latency-p95", "/slow"), ("k6-error-rate", "/error")}
    latency = findings["k6-latency-p95", "/slow"]
    assert latency.title == (
        "Under load, 1 of 3 paths responded too slowly: worst 95th percentile 602 ms, "
        "the limit is 250 ms"
    )
    errors = findings["k6-error-rate", "/error"]
    assert errors.title == (
        "Under load, too many requests failed on 1 of 3 paths (5xx: 16): worst error rate 100%, "
        "the limit is 1%"
    )
    for finding in result.findings:
        assert finding.severity == FindingSeverity.MEDIUM
        assert finding.discriminator == path_set(finding.url_path)
        assert finding.path is None and finding.remediation
        assert finding.remediation.endswith(
            "Numbers per path: leas artifact LEAS-TEST-001 --output FILE."
        )
        assert len(finding.remediation) <= 300
    assert result.note == (
        "2 virtual users, no pause, 5 s: 51 requests (9.4 per second); slowest path: median "
        "601 ms, 95th percentile 602 ms. Numbers per path: leas artifact LEAS-TEST-001 --output FILE."
    )
    report = measurements(result)
    assert report["requests"] == 51 and report["settings"]["think_ms"] == 0
    assert [(p["path"], p["requests"], p["failed"]) for p in report["paths"]] == [
        ("/fast", 17, 0), ("/slow", 18, 0), ("/error", 16, 16),
    ]
    assert report["paths"][2]["answers"] == {
        "2xx": 0, "3xx": 0, "4xx": 0, "429": 0, "5xx": 16, "other": 0, "no_answer": 0,
    }
    assert report["paths"][1]["median_ms"] == 600.8 and report["paths"][1]["p95_ms"] == 601.7


def test_interpret_clean_run(tmp_path: Path) -> None:
    result = interpret(tmp_path, "clean")
    assert load_case("clean")["exit_code"] == 0
    assert result.complete and result.findings == ()
    assert result.coverage == 42038
    assert result.note is not None and result.note.startswith(
        "2 virtual users, no pause, 5 s: 42,038 requests ("
    )


def test_interpret_dead_service_is_incomplete(tmp_path: Path) -> None:
    result = interpret(tmp_path, "dead")
    assert not result.complete and result.findings == ()
    assert result.coverage == 100
    assert result.detail == (
        "2 of 2 environment paths returned no HTTP response; the service may be down or "
        "slower than the 60 second request timeout."
    )
    assert [p["answers"]["no_answer"] for p in measurements(result)["paths"]] == [50, 50]


def test_interpret_unrequested_path_is_incomplete(tmp_path: Path) -> None:
    result = interpret(tmp_path, "unrequested")
    assert not result.complete and result.coverage == 1
    assert result.detail == (
        "2 of 3 environment paths received no request during the load window; "
        "increase duration_seconds or vus."
    )
    paced = interpret(
        tmp_path, "unrequested", settings=dict(load_case("unrequested")["settings"], think_ms="500")
    )
    assert paced.detail == (
        "2 of 3 environment paths received no request during the load window; "
        "increase duration_seconds or vus, or lower think_ms."
    )


def test_interpret_rate_limited_run_is_incomplete_not_failed(tmp_path: Path) -> None:
    # The fixture server lets five requests to /limited through and answers 429 after that.
    result = interpret(tmp_path, "limited")
    assert load_case("limited")["exit_code"] == 99
    assert not result.complete and result.findings == ()
    assert result.coverage == 42276
    assert result.detail == (
        "21,133 of 42,276 requests were answered with 429 (too many requests): a rate limiter "
        "blocked the load, so this run did not measure the site. Let the load check through "
        "the limiter in the test environment, or lower vus or raise think_ms."
    )
    limited = measurements(result)["paths"][1]
    assert limited["path"] == "/limited" and limited["failed"] == 21133
    assert limited["answers"]["2xx"] == 5 and limited["answers"]["429"] == 21133


def test_interpret_one_rate_limited_answer_is_enough(tmp_path: Path) -> None:
    report = load_summary("clean")
    answers(report, "p0", {"2xx": 21018, "429": 1})
    failed = metric(report, "http_req_failed{leas_path:p0}")["values"]
    failed.update(matches=1, rate=1 / 21019)
    result = interpret(tmp_path, "clean", summary=report)
    assert not result.complete and result.findings == ()
    assert result.detail is not None and result.detail.startswith("1 of 42,038 requests")


def test_interpret_paced_run(tmp_path: Path) -> None:
    result = interpret(tmp_path, "paced")
    assert load_case("paced")["settings"]["think_ms"] == "500"
    # 2 users for 5 s with a 500 ms pause after each page view.
    assert result.complete and result.findings == () and result.coverage == 20
    assert result.note is not None and result.note.startswith(
        "2 virtual users, a 500 ms pause between pages, 5 s: 20 requests (4.0 per second);"
    )
    assert measurements(result)["settings"]["think_ms"] == 500


@pytest.mark.parametrize("name", ["clean", "mixed", "dead", "unrequested", "limited", "paced"])
def test_interpret_always_keeps_the_measurements(tmp_path: Path, name: str) -> None:
    result = interpret(tmp_path, name)
    report = measurements(result)
    assert report["format"] == "leas-k6-measurements/1"
    assert report["requests"] == result.coverage == sum(p["requests"] for p in report["paths"])
    assert [p["path"] for p in report["paths"]] == load_case(name)["paths"]
    for path in report["paths"]:
        assert sum(path["answers"].values()) == path["requests"]
    # Only the paths are kept, never the address of the environment.
    assert b"127.0.0.1" not in result.artifact


def test_interpret_failure_title_names_the_answer_classes(tmp_path: Path) -> None:
    report = load_summary("mixed")
    answers(report, "p2", {"4xx": 9, "5xx": 5})
    metric(report, "leas_responses{leas_path:p2}")["values"]["count"] = 14
    set_server_errors(report, "p0", 1)
    result = interpret(tmp_path, "mixed", summary=report)
    errors = [f for f in result.findings if f.rule_id == "k6-error-rate"]
    # One finding for both failing paths, placed at the first of them; the answer classes
    # add up over both, and the title names the worst path.
    assert [(f.url_path, f.title, f.discriminator) for f in errors] == [(
        "/fast",
        "Under load, too many requests failed on 2 of 3 paths (4xx: 9, 5xx: 6, no answer: 2): "
        "worst error rate 100% on /error, the limit is 1%",
        path_set("/fast", "/error"),
    )]


def test_interpret_finding_identity_does_not_follow_the_worst_path(tmp_path: Path) -> None:
    def latency(*p95: float) -> RawFinding:
        report = load_summary("mixed")
        for index, value in enumerate(p95):
            set_p95(report, f"p{index}", value)
        result = interpret(tmp_path, "mixed", summary=report)
        (finding,) = [f for f in result.findings if f.rule_id == "k6-latency-p95"]
        return finding

    slow = latency(300.2, 601.7, 450.0)
    error = latency(300.2, 400.0, 700.4)
    # The same three paths were too slow and only the worst of them changed: the same
    # location and discriminator, so the same fingerprint.
    assert replace(slow, title="") == replace(error, title="")
    assert (slow.url_path, slow.discriminator) == ("/fast", path_set("/fast", "/slow", "/error"))
    assert slow.title == (
        "Under load, 3 of 3 paths responded too slowly: worst 95th percentile 602 ms on /slow, "
        "the limit is 250 ms"
    )
    assert error.title == (
        "Under load, 3 of 3 paths responded too slowly: worst 95th percentile 701 ms on /error, "
        "the limit is 250 ms"
    )


# The longest path a title names: 60 characters.
LONG_PATH = "/" + "a/" * 29 + "b"


@pytest.mark.parametrize(("worst", "flood", "named"), [
    (LONG_PATH, False, True),
    (LONG_PATH + "c", False, False),
    # The output redaction would take a run of 32 letters for a token and change the path.
    ("/" + "x" * 32, False, False),
    ("/caf\u00e9", False, False),
    # A billion answers of each kind make the title long: a short path still fits, while a
    # long one would make it longer than 240 characters.
    ("/error", True, True),
    (LONG_PATH, True, False),
])
def test_interpret_title_names_the_worst_path_only_when_short_and_plain(
    tmp_path: Path, worst: str, flood: bool, named: bool
) -> None:
    report = load_summary("mixed")
    set_server_errors(report, "p0", 1)
    classes = "5xx: 17"
    if flood:
        billion = 10**9
        answers(report, "p2", {"4xx": billion, "5xx": billion, "other": billion})
        metric(report, "leas_responses{leas_path:p2}")["values"]["count"] = 3 * billion
        metric(report, "http_reqs{leas_path:p2}")["values"]["count"] = 4 * billion
        metric(report, "http_req_failed{leas_path:p2}")["values"].update(
            matches=4 * billion, total=4 * billion
        )
        metric(report, "http_reqs")["values"]["count"] += 4 * billion - 16
        classes = (
            "4xx: 1,000,000,000, 5xx: 1,000,000,001, other: 1,000,000,000, "
            "no answer: 1,000,000,000"
        )
    result = interpret(tmp_path, "mixed", summary=report, paths=["/fast", "/slow", worst])
    (errors,) = [f for f in result.findings if f.rule_id == "k6-error-rate"]
    assert errors.url_path == "/fast"
    on = f" on {worst}" if named else ""
    # The path is left out whole; the title is never cut.
    assert errors.title == (
        f"Under load, too many requests failed on 2 of 3 paths ({classes}): worst error rate "
        f"100%{on}, the limit is 1%"
    )
    assert len(errors.title) <= 240


def test_interpret_error_rate_rounds_up(tmp_path: Path) -> None:
    report = load_summary("mixed")
    set_server_errors(report, "p0", 1)
    set_server_errors(report, "p2", 0)
    result = interpret(tmp_path, "mixed", summary=report)
    titles = {f.url_path: f.title for f in result.findings if f.rule_id == "k6-error-rate"}
    # 1 of 17 is 5.882...%; shown rounded up so it never looks lower than measured.
    assert titles == {"/fast": (
        "Under load, too many requests failed on 1 of 3 paths (5xx: 1): worst error rate "
        "5.89%, the limit is 1%"
    )}


def test_interpret_short_run_is_incomplete(tmp_path: Path) -> None:
    report = load_summary("clean")
    report["config"]["duration"] = 3.2
    result = interpret(tmp_path, "clean", summary=report)
    assert not result.complete
    assert result.detail == "The load run ended before its configured duration."
    result = interpret(tmp_path, "clean", duration_ms=4000)
    assert not result.complete


def _drop(name: str) -> Callable[[dict], None]:
    return lambda r: r["results"]["metrics"].remove(metric(r, name))


def _set(name: str, **values: object) -> Callable[[dict], None]:
    return lambda r: metric(r, name)["values"].update(values)


MALFORMED: dict[str, Callable[[dict], object]] = {
    "unsupported-format": lambda r: r.update(version="2.0.0"),
    "missing-format": lambda r: r.pop("version"),
    "missing-duration": lambda r: r["config"].pop("duration"),
    "metrics-not-a-list": lambda r: r["results"].update(metrics={}),
    "missing-path-counter": _drop("http_reqs{leas_path:p1}"),
    "missing-path-responses": _drop("leas_responses{leas_path:p2}"),
    "missing-path-trend": _drop("http_req_duration{leas_path:p0}"),
    "missing-global-counter": _drop("http_reqs"),
    "duplicate-metric": lambda r: r["results"]["metrics"].append(
        copy.deepcopy(metric(r, "http_reqs"))
    ),
    "wrong-metric-type": lambda r: metric(r, "leas_responses{leas_path:p0}").update(type="rate"),
    "negative-count": _set("http_reqs{leas_path:p0}", count=-1),
    "fractional-count": _set("http_reqs{leas_path:p0}", count=16.5),
    "boolean-value": _set("http_req_duration{leas_path:p1}", p95=True),
    "string-value": _set("http_req_duration{leas_path:p1}", p95="601"),
    "path-total-disagrees": _set("http_req_failed{leas_path:p0}", total=18),
    "more-responses-than-requests": _set("leas_responses{leas_path:p0}", count=18),
    "more-failures-than-requests": _set("http_req_failed{leas_path:p2}", matches=17),
    "global-counter-disagrees": _set("http_reqs", count=52),
    "missing-class-counter": _drop("leas_responses{leas_path:p1,leas_class:2xx}"),
    "missing-median": lambda r: metric(r, "http_req_duration{leas_path:p1}")["values"].pop("med"),
    "classes-exceed-responses": _set("leas_responses{leas_path:p0,leas_class:3xx}", count=1),
    "classes-below-responses": _set("leas_responses{leas_path:p1,leas_class:2xx}", count=17),
    # The class total still agrees, but a failing answer has no failed request behind it.
    "failing-class-without-failure": lambda r: answers(r, "p0", {"2xx": 16, "5xx": 1}),
    "passing-class-of-failed-request": lambda r: answers(r, "p2", {"2xx": 1, "5xx": 15}),
}


@pytest.mark.parametrize("mutation", sorted(MALFORMED))
def test_interpret_rejects_malformed_summary(tmp_path: Path, mutation: str) -> None:
    report = load_summary("mixed")
    MALFORMED[mutation](report)
    with pytest.raises(AdapterError):
        interpret(tmp_path, "mixed", summary=report)


@pytest.mark.parametrize("data", [b"", b"{", b"[]", b'"1.0.0"', b"\xff\xfe", b"[" * 100_000])
def test_interpret_rejects_unparseable_summary(tmp_path: Path, data: bytes) -> None:
    with pytest.raises(AdapterError):
        interpret(tmp_path, "mixed", summary=data)


def test_interpret_requires_summary_file(tmp_path: Path) -> None:
    case = load_case("clean")
    with pytest.raises(AdapterError):
        K6Adapter().interpret(
            context_for(tmp_path, environment("http://127.0.0.1:8080", case["paths"])),
            registration_for(case["settings"]),
            ProcessOutcome(0, 5200, tmp_path / "stdout.txt", tmp_path / "stderr.txt"),
        )


@pytest.mark.parametrize(("name", "exit_code"), [("mixed", 0), ("clean", 99), ("dead", 0)])
def test_interpret_rejects_verdict_disagreement(tmp_path: Path, name: str, exit_code: int) -> None:
    # k6's own threshold verdict must agree with the LEAS reading of the same summary.
    with pytest.raises(AdapterError):
        interpret(tmp_path, name, exit_code=exit_code)


def test_interpret_rejects_invalid_stored_settings(tmp_path: Path) -> None:
    case = load_case("clean")
    (tmp_path / SUMMARY).write_bytes((FIXTURES / "clean" / "summary.json").read_bytes())
    with pytest.raises(AdapterError):
        K6Adapter().interpret(
            context_for(tmp_path, environment("http://127.0.0.1:8080", case["paths"])),
            registration_for(dict(case["settings"], vus="501")),
            ProcessOutcome(0, 5200, tmp_path / "stdout.txt", tmp_path / "stderr.txt"),
        )


def test_interpret_refuses_non_isolated_environment(tmp_path: Path) -> None:
    case = load_case("clean")
    (tmp_path / SUMMARY).write_bytes((FIXTURES / "clean" / "summary.json").read_bytes())
    with pytest.raises(AdapterError):
        K6Adapter().interpret(
            context_for(
                tmp_path, environment("http://127.0.0.1:8080", case["paths"], isolated=False)
            ),
            registration_for(case["settings"]),
            ProcessOutcome(0, 5200, tmp_path / "stdout.txt", tmp_path / "stderr.txt"),
        )


# --- Non-live: stepped load ------------------------------------------------------------------


def test_interpret_stepped_run_met_every_step(tmp_path: Path) -> None:
    result = interpret_stepped(tmp_path, stepped_summary("clean", "paced"), exit_code=0)
    assert result.complete and result.findings == () and result.detail is None
    assert result.coverage == 42038 + 20
    assert result.note == (
        "Steps of 1 and 3 virtual users, no pause, 5 s each: 42,058 requests. Met the limits "
        "at every step, up to 3 users. Numbers per step and path: leas artifact LEAS-TEST-001 "
        "--output FILE."
    )
    report = measurements(result)
    assert report["format"] == "leas-k6-measurements/2"
    assert report["settings"] == {
        "steps": [1, 3], "duration_seconds": 5, "think_ms": 0, "p95_ms": 250,
        "max_error_rate": 0.01,
    }
    assert report["requests"] == 42058 and report["measured_seconds"] == 80.1
    assert [(s["vus"], s["requests"], s["met_limits"]) for s in report["steps"]] == [
        (1, 42038, True), (3, 20, True),
    ]
    second = report["steps"][1]["paths"]
    assert [(p["path"], p["requests"]) for p in second] == [("/fast", 10), ("/", 10)]
    # Per second of the step's load window, not of the whole run with its pauses.
    assert second[0]["requests_per_second"] == 2.0
    assert second[0]["answers"] == {
        "2xx": 10, "3xx": 0, "4xx": 0, "429": 0, "5xx": 0, "other": 0, "no_answer": 0,
    }
    assert b"127.0.0.1" not in result.artifact


def test_interpret_stepped_findings_come_from_the_first_failing_step(tmp_path: Path) -> None:
    report = stepped_summary("mixed", "mixed", "mixed")
    # At 1 user every path meets the limits.
    set_p95(report, "p1,scenario:s0", 120.0)
    set_server_errors(report, "p2,scenario:s0", 0)
    # At 3 and at 6 users all three paths are too slow and two fail too many requests.
    for step in (1, 2):
        set_p95(report, f"p0,scenario:s{step}", 300.2)
        set_p95(report, f"p2,scenario:s{step}", 450.0)
        set_server_errors(report, f"p0,scenario:s{step}", 1)
    # Worse at 6 users, which must not show in the findings.
    set_p95(report, "p1,scenario:s2", 900.0)
    result = interpret_stepped(tmp_path, report, steps="1,3,6", exit_code=99, name="mixed")
    assert result.complete
    # One finding per limit, not one per path and step.
    assert [(f.rule_id, f.url_path, f.title, f.discriminator) for f in result.findings] == [
        ("k6-error-rate", "/fast",
         "At 3 users, too many requests failed on 2 of 3 paths (5xx: 17): worst error rate "
         "100% on /error, the limit is 1%; it met the limits at 1 user",
         path_set("/fast", "/error")),
        ("k6-latency-p95", "/fast",
         "At 3 users, 3 of 3 paths responded too slowly: worst 95th percentile 602 ms on /slow, "
         "the limit is 250 ms; it met the limits at 1 user",
         path_set("/fast", "/slow", "/error")),
    ]
    for finding in result.findings:
        assert finding.severity == FindingSeverity.MEDIUM and finding.remediation
    assert result.note is not None
    assert "Met the limits up to 1 user; failed at 3 users." in result.note
    # The later failing step is kept in the measurements only.
    steps = measurements(result)["steps"]
    assert [s["met_limits"] for s in steps] == [True, False, False]
    assert steps[2]["paths"][1]["p95_ms"] == 900.0


def test_interpret_stepped_finding_identity_is_the_set_of_failing_paths(tmp_path: Path) -> None:
    def identities(first: int, indexes: tuple[int, ...]) -> dict[str, str]:
        report = stepped_summary("clean", "clean", "clean")
        for step in range(first, 3):
            for index in indexes:
                set_p95(report, f"p{index},scenario:s{step}", 300.2 + 100 * step)
        result = interpret_stepped(tmp_path, report, steps="1,3,6", exit_code=99)
        return {f.rule_id: f.discriminator for f in result.findings}

    # The same path failing first at 3 users or first at 6 users stays the same finding.
    assert identities(1, (0,)) == identities(2, (0,)) == {"k6-latency-p95": path_set("/fast")}
    # A different set of failing paths is a new finding, which no earlier decision covers.
    assert identities(1, (1,)) == {"k6-latency-p95": path_set("/")}
    assert identities(1, (0, 1)) == {"k6-latency-p95": path_set("/fast", "/")}
    assert len({path_set("/fast"), path_set("/"), path_set("/fast", "/")}) == 3


@pytest.mark.parametrize(("failing", "verdict"), [
    ((), "Met the limits at every step, up to 6 users."),
    ((2,), "Met the limits up to 3 users; failed at 6 users."),
    ((1, 2), "Met the limits up to 1 user; failed at 3 users."),
    # A later step that meets the limits again does not raise the step reached.
    ((1,), "Met the limits up to 1 user; failed at 3 users."),
    ((0, 1, 2), "Did not meet the limits even at the first step, 1 user."),
])
def test_interpret_stepped_note_names_the_highest_step_met(
    tmp_path: Path, failing: tuple[int, ...], verdict: str
) -> None:
    report = stepped_summary("clean", "clean", "clean")
    for step in failing:
        set_p95(report, f"p0,scenario:s{step}", 300.2)
    result = interpret_stepped(tmp_path, report, steps="1,3,6", exit_code=99 if failing else 0)
    assert result.complete
    assert result.note == (
        f"Steps of 1, 3 and 6 virtual users, no pause, 5 s each: 126,114 requests. {verdict} "
        "Numbers per step and path: leas artifact LEAS-TEST-001 --output FILE."
    )
    users = ["1 user", "3 users", "6 users"]
    # Only the first failing step gives a finding, and it names the highest step met.
    assert [(f.rule_id, f.url_path, f.title) for f in result.findings] == [
        ("k6-latency-p95", "/fast", f"At {users[step]}, 1 of 2 paths responded too slowly: "
         "worst 95th percentile 301 ms, the limit is 250 ms"
         + (f"; it met the limits at {users[step - 1]}" if step else ""))
        for step in failing[:1]
    ]
    assert [s["met_limits"] for s in measurements(result)["steps"]] == [
        step not in failing for step in range(3)
    ]


def test_interpret_stepped_rate_limit_in_one_step_is_incomplete(tmp_path: Path) -> None:
    # The first step met the limits; 429 answers in the second still void the whole run.
    result = interpret_stepped(tmp_path, stepped_summary("clean", "limited"), exit_code=99)
    assert not result.complete and result.findings == ()
    assert result.coverage == 42038 + 42276
    assert result.detail == (
        "21,133 of 84,314 requests were answered with 429 (too many requests), first at 3 users: "
        "a rate limiter blocked the load, so this run did not measure the site. Let the load "
        "check through the limiter in the test environment, or lower the steps or raise "
        "think_ms."
    )
    steps = measurements(result)["steps"]
    assert [s["met_limits"] for s in steps] == [True, False]
    assert steps[1]["paths"][1]["answers"]["429"] == 21133


def test_interpret_stepped_one_rate_limited_answer_in_first_step_is_enough(tmp_path: Path) -> None:
    report = stepped_summary("clean", "clean")
    answers(report, "p0,scenario:s0", {"2xx": 21018, "429": 1})
    metric(report, "http_req_failed{leas_path:p0,scenario:s0}")["values"].update(matches=1)
    result = interpret_stepped(tmp_path, report, exit_code=0)
    assert not result.complete and result.findings == ()
    assert result.detail is not None and result.detail.startswith(
        "1 of 84,076 requests were answered with 429 (too many requests), first at 1 user:"
    )


@pytest.mark.parametrize(("names", "detail"), [
    (("clean", "dead"),
     "At 3 users, 2 of 2 environment paths returned no HTTP response; the service may be down "
     "or slower than the 60 second request timeout."),
    (("unrequested", "mixed"),
     "At 1 user, 2 of 3 environment paths received no request during the load window; "
     "increase duration_seconds or the users in that step."),
])
def test_interpret_stepped_unmeasured_step_is_incomplete(
    tmp_path: Path, names: tuple[str, str], detail: str
) -> None:
    result = interpret_stepped(tmp_path, stepped_summary(*names), exit_code=99, name=names[0])
    assert not result.complete and result.findings == ()
    assert result.detail == detail


def test_interpret_stepped_short_run_is_incomplete(tmp_path: Path) -> None:
    # One step's load window is not enough: the second step must have run too.
    report = stepped_summary("clean", "clean")
    report["config"]["duration"] = 75.0
    result = interpret_stepped(tmp_path, report, exit_code=0)
    assert not result.complete
    assert result.detail == "The load run ended before its configured duration."
    result = interpret_stepped(tmp_path, stepped_summary("clean", "clean"), exit_code=0, duration_ms=79_000)
    assert not result.complete


STEPPED_MALFORMED: dict[str, Callable[[dict], object]] = {
    "missing-step-counter": _drop("http_reqs{leas_path:p1,scenario:s1}"),
    "missing-step-class-counter": _drop("leas_responses{leas_path:p0,scenario:s0,leas_class:429}"),
    "step-classes-exceed-responses": _set(
        "leas_responses{leas_path:p0,scenario:s1,leas_class:3xx}", count=1
    ),
    "global-counter-disagrees": lambda r: metric(r, "http_reqs")["values"].update(count=84077),
    "verdict-disagrees": lambda r: None,
}


@pytest.mark.parametrize("mutation", sorted(STEPPED_MALFORMED))
def test_interpret_stepped_rejects_malformed_summary(tmp_path: Path, mutation: str) -> None:
    report = stepped_summary("clean", "clean")
    STEPPED_MALFORMED[mutation](report)
    with pytest.raises(AdapterError):
        interpret_stepped(tmp_path, report, exit_code=99 if mutation == "verdict-disagrees" else 0)


def test_interpret_stepped_settings_need_a_stepped_summary(tmp_path: Path) -> None:
    with pytest.raises(AdapterError):
        interpret_stepped(tmp_path, load_summary("clean"), exit_code=0)
    # And stored settings with both vus and steps are refused.
    with pytest.raises(AdapterError):
        interpret(tmp_path, "clean", settings=dict(STEPPED_SETTINGS, vus="2"))


# --- Non-live: settings, version and invocation ----------------------------------------------


def test_normalize_stores_defaults() -> None:
    normalized = K6Adapter().normalize(request({}))
    assert dict(normalized.settings) == DEFAULTS
    assert dict(normalized.components) == {}


@pytest.mark.parametrize(("settings", "expected"), [
    ({"vus": "1", "duration_seconds": "5", "p95_ms": "50", "max_error_rate": "0"},
     {"vus": "1", "duration_seconds": "5", "p95_ms": "50", "think_ms": "0", "max_error_rate": "0"}),
    ({"vus": "500", "duration_seconds": "600", "p95_ms": "60000", "think_ms": "60000",
      "max_error_rate": "0.5"},
     {"vus": "500", "duration_seconds": "600", "p95_ms": "60000", "think_ms": "60000",
      "max_error_rate": "0.5"}),
    ({"vus": "07", "max_error_rate": "0.100"},
     dict(DEFAULTS, vus="7", max_error_rate="0.1")),
    ({"think_ms": "01000"}, dict(DEFAULTS, think_ms="1000")),
    ({"max_error_rate": "0.000001"}, dict(DEFAULTS, max_error_rate="0.000001")),
    ({"max_error_rate": "0.0"}, dict(DEFAULTS, max_error_rate="0")),
])
def test_normalize_accepts_and_canonicalizes(settings: dict, expected: dict) -> None:
    assert dict(K6Adapter().normalize(request(settings)).settings) == expected


@pytest.mark.parametrize("settings", [
    {"rps": "5"},
    {"vus": "5", "script": "load.js"},
    {"vus": "0"}, {"vus": "501"}, {"vus": "-1"}, {"vus": "+5"}, {"vus": " 5"}, {"vus": "5.0"},
    {"vus": "1e1"}, {"vus": ""}, {"vus": "five"}, {"vus": "٥"},
    {"duration_seconds": "4"}, {"duration_seconds": "601"}, {"duration_seconds": "9999999"},
    {"p95_ms": "49"}, {"p95_ms": "60001"},
    {"think_ms": "-1"}, {"think_ms": "60001"}, {"think_ms": "0.5"}, {"think_ms": "1s"},
    {"max_error_rate": "0.6"}, {"max_error_rate": "0.51"}, {"max_error_rate": "0.5000001"},
    {"max_error_rate": "1"}, {"max_error_rate": "-0.1"}, {"max_error_rate": "1e-2"},
    {"max_error_rate": ".5"}, {"max_error_rate": "0.01 "}, {"max_error_rate": "NaN"},
])
def test_normalize_rejects_bad_settings(settings: dict) -> None:
    with pytest.raises(RegistrationError):
        K6Adapter().normalize(request(settings))


@pytest.mark.parametrize(("steps", "stored"), [
    ("5,25,50,100", "5,25,50,100"),
    ("05,025,0500", "5,25,500"),
    ("1,2", "1,2"),
    ("1,2,3,4,5,6", "1,2,3,4,5,6"),
])
def test_normalize_accepts_steps(steps: str, stored: str) -> None:
    settings = dict(K6Adapter().normalize(request({"steps": steps})).settings)
    # Stored instead of vus; registrations without steps keep exactly their settings.
    assert settings == dict(
        {k: v for k, v in DEFAULTS.items() if k != "vus"}, steps=stored
    )


@pytest.mark.parametrize("steps", [
    "5", "", "5,5", "25,5", "5,25,10", "0,5", "5,501", "1,2,3,4,5,6,7", "5, 25", " 5,25",
    "5,,25", ",5,25", "5,25,", "5;25", "5.0,25", "5-25", "+5,25", "?,??", "1e1,20",
])
def test_normalize_rejects_bad_steps(steps: str) -> None:
    with pytest.raises(RegistrationError, match="steps must be 2 to 6 whole numbers"):
        K6Adapter().normalize(request({"steps": steps}))


def test_normalize_refuses_steps_with_vus() -> None:
    with pytest.raises(RegistrationError) as refused:
        K6Adapter().normalize(request({"vus": "5", "steps": "5,25"}))
    assert str(refused.value) == (
        "k6 takes either vus (one constant load) or steps (a load in steps), not both."
    )


def test_normalize_rejects_components_and_data_dir(tmp_path: Path) -> None:
    with pytest.raises(RegistrationError):
        K6Adapter().normalize(request({}, components={"script": tmp_path}))
    with pytest.raises(RegistrationError):
        K6Adapter().normalize(request({}, data_dir=tmp_path))


def test_parse_version_real_output() -> None:
    stdout = (FIXTURES / "version.json").read_bytes()
    assert K6Adapter().parse_version(stdout, b"") == "2.4.0"


@pytest.mark.parametrize("stdout", [
    b"",
    # The plain-text form is not accepted; LEAS asks for --json.
    b"k6.exe v2.4.0 (commit/dd9395906d, go1.26.11, windows/amd64)\n",
    b"[]",
    b'{"version": 2}',
    b'{"version": "v2.4"}',
    b'{"version": "v2.4.0 extra"}',
    b'{"commit": "dd9395906d"}',
])
def test_parse_version_rejects_malformed(stdout: bytes) -> None:
    with pytest.raises(RegistrationError):
        K6Adapter().parse_version(stdout, b"")


def test_prepare_builds_bounded_invocation(tmp_path: Path) -> None:
    settings = K6Adapter().normalize(request({"max_error_rate": "0.05"})).settings
    registration = registration_for(dict(settings))
    env = environment("http://127.0.0.1:8080", ["/", "/api/items", "/a%20b/ö,(1)"])
    invocation = K6Adapter().prepare(context_for(tmp_path, env, timeout=130), registration)
    config, summary, script = tmp_path / CONFIG, tmp_path / SUMMARY, tmp_path / "leas-load.js"
    assert invocation.argv == (
        registration.executable, "run", "--address=", "--no-usage-report", "--quiet",
        "--no-color", "--log-output=none", "--include-system-env-vars=false",
        "--env", f"LEAS_K6_CONFIG={config}", "--summary-mode=compact",
        "--new-machine-readable-summary", "--summary-export", str(summary), str(script),
    )
    assert invocation.cwd == tmp_path
    assert dict(invocation.env) == {
        "K6_NO_USAGE_REPORT": "true", "K6_AUTO_EXTENSION_RESOLUTION": "false",
    }
    assert invocation.success_codes == frozenset({0, 99})
    assert script.read_bytes() == (
        files("leas.scanners").joinpath("assets", "k6", "leas-load.js").read_bytes()
    )
    assert json.loads(config.read_text("utf-8")) == {
        "base_url": "http://127.0.0.1:8080", "paths": ["/", "/api/items", "/a%20b/ö,(1)"],
        "vus": 5, "duration_seconds": 30, "graceful_stop_seconds": 70,
        "request_timeout_ms": 60000, "p95_ms": 1000, "think_ms": 0, "max_error_rate": 0.05,
    }


def test_prepare_scales_request_timeout_with_latency_limit(tmp_path: Path) -> None:
    registration = registration_for(dict(LIVE_SETTINGS, p95_ms="45000"))
    env = environment("http://127.0.0.1:8080", ["/"])
    # 5 s + (90 s request timeout + 10 s graceful stop) + 30 s start-up allowance is 135 s.
    probe = K6Adapter().prepare(context_for(tmp_path, env, timeout=134), registration)
    assert probe.argv[1] == "version"
    invocation = K6Adapter().prepare(context_for(tmp_path, env, timeout=135), registration)
    assert invocation.argv[1] == "run"
    config = json.loads((tmp_path / CONFIG).read_text("utf-8"))
    assert config["request_timeout_ms"] == 90000 and config["graceful_stop_seconds"] == 100


@pytest.mark.parametrize("env", [None, environment("http://127.0.0.1:8080", ["/"], isolated=False)])
def test_prepare_refuses_without_isolated_environment(tmp_path: Path, env: Environment | None) -> None:
    with pytest.raises(AdapterError):
        K6Adapter().prepare(context_for(tmp_path, env), registration_for(LIVE_SETTINGS))
    assert list(tmp_path.iterdir()) == []


def test_short_scan_timeout_sends_no_load(tmp_path: Path) -> None:
    registration = registration_for(LIVE_SETTINGS)
    context = context_for(
        tmp_path, environment("http://127.0.0.1:8080", ["/"]), timeout=LIVE_REQUIRED_TIMEOUT - 1
    )
    adapter = K6Adapter()
    invocation = adapter.prepare(context, registration)
    # Only the side-effect-free version probe runs; no script or configuration is written.
    assert invocation.argv == (registration.executable, "version", "--json")
    assert invocation.success_codes == frozenset({0})
    assert list(tmp_path.iterdir()) == []
    result = adapter.interpret(
        context, registration, ProcessOutcome(0, 50, tmp_path / "o", tmp_path / "e")
    )
    assert not result.complete and result.coverage == 0
    assert result.detail == (
        "The scan timeout is shorter than the 105 seconds this load check needs, so no load "
        "was sent; increase the scan timeout."
    )
    enough = context_for(
        tmp_path, environment("http://127.0.0.1:8080", ["/"]), timeout=LIVE_REQUIRED_TIMEOUT
    )
    assert adapter.prepare(enough, registration).argv[1] == "run"


def test_prepare_writes_stepped_configuration(tmp_path: Path) -> None:
    settings = K6Adapter().normalize(request(STEPPED_SETTINGS)).settings
    env = environment("http://127.0.0.1:8080", ["/", "/api/items"])
    invocation = K6Adapter().prepare(
        context_for(tmp_path, env, timeout=STEPPED_REQUIRED_TIMEOUT), registration_for(dict(settings))
    )
    assert invocation.argv[1] == "run"
    assert json.loads((tmp_path / CONFIG).read_text("utf-8")) == {
        "base_url": "http://127.0.0.1:8080", "paths": ["/", "/api/items"], "steps": [1, 3],
        "duration_seconds": 5, "graceful_stop_seconds": 70, "request_timeout_ms": 60000,
        "p95_ms": 250, "think_ms": 0, "max_error_rate": 0.01,
    }


@pytest.mark.parametrize(("settings", "required"), [
    (STEPPED_SETTINGS, STEPPED_REQUIRED_TIMEOUT),
    # 6 steps of (600 s + 70 s graceful stop) + 30 s.
    ({"steps": "1,2,3,4,5,6", "duration_seconds": "600"}, 4050),
    # 3 steps of (5 s + 90 s request timeout + 10 s graceful stop) + 30 s.
    ({"steps": "1,2,3", "duration_seconds": "5", "p95_ms": "45000"}, 345),
])
def test_stepped_timeout_grows_with_the_steps(
    tmp_path: Path, settings: dict[str, str], required: int
) -> None:
    registration = registration_for(dict(K6Adapter().normalize(request(settings)).settings))
    env = environment("http://127.0.0.1:8080", ["/"])
    adapter = K6Adapter()
    short = context_for(tmp_path, env, timeout=required - 1)
    assert adapter.prepare(short, registration).argv[1] == "version"
    assert list(tmp_path.iterdir()) == []
    result = adapter.interpret(
        short, registration, ProcessOutcome(0, 50, tmp_path / "o", tmp_path / "e")
    )
    assert not result.complete and result.coverage == 0
    assert result.detail == (
        f"The scan timeout is shorter than the {required} seconds this load check needs, so no "
        "load was sent; increase the scan timeout."
    )
    assert adapter.prepare(context_for(tmp_path, env, timeout=required), registration).argv[1] == "run"


def test_adapter_matches_core_registration() -> None:
    adapter = registry.adapter(ToolId.K6)
    assert isinstance(adapter, K6Adapter)
    assert registry.METHOD_TOOLS[Method.K6] == ToolId.K6


@pytest.mark.parametrize("env", [
    None,
    environment("http://127.0.0.1:8080", ["/"], isolated=False),
    environment("http://93.184.216.34:8080", ["/"]),
    environment("http://169.254.1.1:8080", ["/"]),
])
def test_core_refuses_load_outside_isolated_environment(
    tmp_path: Path, env: Environment | None
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.txt").write_text("LEAS k6 test project\n", encoding="utf-8")
    with pytest.raises(LeasError):
        run_method(Method.K6, project, registration_for(LIVE_SETTINGS), tmp_path, environment=env)


# --- Live: real k6 against a 127.0.0.1 fixture server ----------------------------------------


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.lock = threading.Lock()
        self.counts: Counter[str] = Counter()
        # When each request arrived, and from which client port.
        self.arrivals: list[tuple[float, int]] = []

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def total(self) -> int:
        with self.lock:
            return sum(self.counts.values())

    def handle_error(self, request, client_address) -> None:  # type: ignore[no-untyped-def]
        # k6 closing keep-alive connections at the end of a run is expected.
        if not isinstance(sys.exc_info()[1], ConnectionError):
            super().handle_error(request, client_address)


class _Handler(BaseHTTPRequestHandler):
    # Keep-alive, so a fast run does not leave thousands of sockets in TIME_WAIT.
    protocol_version = "HTTP/1.1"
    server: _Server

    def do_GET(self) -> None:  # noqa: N802
        path = self.path
        with self.server.lock:
            self.server.counts[path] += 1
            seen = self.server.counts[path]
            self.server.arrivals.append((time.monotonic(), self.client_address[1]))
        if path == "/slow":
            time.sleep(0.6)
        elif path == "/hang":
            time.sleep(7)
        status = 200
        if path == "/error":
            status = 500
        elif path == "/limited" and seen > 5:
            # A rate limiter that lets the first five requests through.
            status = 429
        elif path == "/busy" or (path == "/every-other" and seen % 2 == 0):
            status = 429
        self.send_response(status)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass


@contextmanager
def serving() -> Iterator[_Server]:
    server = _Server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def closed_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture(scope="module")
def k6() -> Path:
    return live_tool("LEAS_TEST_K6")


@pytest.fixture(scope="module")
def live_registration(k6: Path, tmp_path_factory) -> ToolRegistration:
    return register(ToolId.K6, k6, tmp_path_factory.mktemp("register"), settings=LIVE_SETTINGS)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.txt").write_text("LEAS k6 test project\n", encoding="utf-8")
    return root


@pytest.fixture
def server() -> Iterator[_Server]:
    with serving() as running:
        yield running


def test_live_registration(live_registration: ToolRegistration, k6: Path) -> None:
    assert live_registration.tool == ToolId.K6
    assert re.fullmatch(r"2\.[0-9]+\.[0-9]+", live_registration.version)
    assert dict(live_registration.settings) == dict(DEFAULTS, **LIVE_SETTINGS)
    assert live_registration.executable == str(k6.resolve())


@pytest.mark.parametrize("settings", [{"vus": "0"}, {"rps": "10"}, {"max_error_rate": "0.9"}])
def test_live_registration_rejects_bad_settings(k6: Path, tmp_path: Path, settings: dict) -> None:
    with pytest.raises(RegistrationError):
        register(ToolId.K6, k6, tmp_path / "register", settings=settings)


def test_live_healthy_service_passes(
    live_registration: ToolRegistration, server: _Server, project: Path, tmp_path: Path
) -> None:
    paths = ("/fast", "/")
    outcome = run_method(
        Method.K6, project, live_registration, tmp_path,
        environment=environment(server.base_url, paths), timeout=300,
    )
    evidence = outcome.evidence
    assert evidence.observation == Observation.SCAN_COMPLETED, evidence.detail
    assert outcome.findings == ()
    assert evidence.tool_run is not None and evidence.tool_run.exit_code == 0
    assert evidence.tool_run.environment == "fixture"
    assert evidence.tool_run.duration_ms >= 5000
    # Every request k6 counted reached the server, and every path was exercised.
    assert evidence.findings is not None and evidence.findings.coverage == server.total()
    assert set(server.counts) == set(paths) and min(server.counts.values()) > 0
    # The measured numbers are kept and bound to the evidence, and the note gives the summary.
    assert outcome.artifact is not None and evidence.tool_run.artifact_media_type == "application/json"
    report = json.loads(outcome.artifact)
    assert {p["path"]: p["requests"] for p in report["paths"]} == dict(server.counts)
    assert re.fullmatch(
        r"2 virtual users, no pause, 5 s: [0-9,]+ requests \([0-9,.]+ per second\); slowest "
        r"path: median [0-9]+ ms, 95th percentile [0-9]+ ms\. Numbers per path: leas artifact "
        r"LEAS-TEST-001 --output FILE\.",
        evidence.detail or "",
    )


def test_live_slow_and_failing_paths_are_findings(
    live_registration: ToolRegistration, server: _Server, project: Path, tmp_path: Path
) -> None:
    outcome = run_method(
        Method.K6, project, live_registration, tmp_path,
        environment=environment(server.base_url, ("/fast", "/slow", "/error")), timeout=300,
    )
    evidence = outcome.evidence
    assert evidence.observation == Observation.SCAN_COMPLETED, evidence.detail
    assert evidence.tool_run is not None and evidence.tool_run.exit_code == 99
    assert findings_by_path(outcome) == {
        ("k6-latency-p95", "/slow", FindingSeverity.MEDIUM),
        ("k6-error-rate", "/error", FindingSeverity.MEDIUM),
    }
    assert outcome.findings is not None
    titles = {f.rule_id: f.title for f in outcome.findings}
    assert titles["k6-error-rate"] == (
        f"Under load, too many requests failed on 1 of 3 paths (5xx: {server.counts['/error']}): "
        "worst error rate 100%, the limit is 1%"
    )
    assert re.fullmatch(
        r"Under load, 1 of 3 paths responded too slowly: worst 95th percentile 6[0-9]{2} ms, "
        r"the limit is 250 ms",
        titles["k6-latency-p95"],
    )
    assert evidence.findings is not None
    assert evidence.findings.medium == 2 and evidence.findings.coverage == server.total()


def test_live_rate_limited_site_is_not_measured(
    live_registration: ToolRegistration, server: _Server, project: Path, tmp_path: Path
) -> None:
    outcome = run_method(
        Method.K6, project, live_registration, tmp_path,
        environment=environment(server.base_url, ("/fast", "/limited")), timeout=300,
    )
    evidence = outcome.evidence
    # Not failed and not passed: the run measured the rate limiter, not the site.
    assert evidence.observation == Observation.INCOMPLETE
    assert outcome.findings is None
    limited = server.counts["/limited"] - 5
    total = server.total()
    assert evidence.detail == (
        f"{limited:,} of {total:,} requests were answered with 429 (too many requests): a rate "
        "limiter blocked the load, so this run did not measure the site. Let the load check "
        "through the limiter in the test environment, or lower vus or raise think_ms."
    )
    assert outcome.artifact is not None
    answered = json.loads(outcome.artifact)["paths"][1]["answers"]
    assert answered["429"] == limited and answered["2xx"] == 5


@pytest.mark.parametrize("path", ["/busy", "/every-other"])
def test_live_rate_limited_answers_never_pass(
    live_registration: ToolRegistration, server: _Server, project: Path, tmp_path: Path,
    path: str,
) -> None:
    # /busy answers every request with 429; /every-other answers 200 and 429 in turn.
    outcome = run_method(
        Method.K6, project, live_registration, tmp_path,
        environment=environment(server.base_url, (path,)), timeout=300,
    )
    evidence = outcome.evidence
    assert evidence.observation == Observation.INCOMPLETE
    assert outcome.findings is None
    assert evidence.tool_run is not None and evidence.tool_run.exit_code == 99
    total = server.total()
    limited = total if path == "/busy" else total // 2
    assert total > 0 and limited > 0
    assert evidence.detail == (
        f"{limited:,} of {total:,} requests were answered with 429 (too many requests): a rate "
        "limiter blocked the load, so this run did not measure the site. Let the load check "
        "through the limiter in the test environment, or lower vus or raise think_ms."
    )
    assert outcome.artifact is not None
    answered = json.loads(outcome.artifact)["paths"][0]["answers"]
    assert answered["429"] == limited and answered["2xx"] == total - limited


def test_live_stepped_load(k6: Path, server: _Server, project: Path, tmp_path: Path) -> None:
    with pytest.raises(RegistrationError, match="not both"):
        register(ToolId.K6, k6, tmp_path / "refused", settings=dict(STEPPED_SETTINGS, vus="2"))
    registration = register(ToolId.K6, k6, tmp_path / "register", settings=STEPPED_SETTINGS)
    assert dict(registration.settings) == {
        "steps": "1,3", "duration_seconds": "5", "p95_ms": "250", "think_ms": "0",
        "max_error_rate": "0.01",
    }
    paths = ("/fast", "/")
    # Exactly the required scan timeout is enough.
    outcome = run_method(
        Method.K6, project, registration, tmp_path,
        environment=environment(server.base_url, paths), timeout=STEPPED_REQUIRED_TIMEOUT,
    )
    evidence = outcome.evidence
    assert evidence.observation == Observation.SCAN_COMPLETED, evidence.detail
    assert outcome.findings == ()
    assert evidence.tool_run is not None and evidence.tool_run.exit_code == 0
    # The second step starts after the first step's 5 s load window and 70 s graceful stop.
    assert evidence.tool_run.duration_ms >= 80_000
    assert re.fullmatch(
        r"Steps of 1 and 3 virtual users, no pause, 5 s each: [0-9,]+ requests\. Met the "
        r"limits at every step, up to 3 users\. Numbers per step and path: leas artifact "
        r"LEAS-TEST-001 --output FILE\.",
        evidence.detail or "",
    )
    assert outcome.artifact is not None
    report = json.loads(outcome.artifact)
    assert report["format"] == "leas-k6-measurements/2"
    steps = report["steps"]
    assert [(s["vus"], s["met_limits"]) for s in steps] == [(1, True), (3, True)]
    for step in steps:
        assert [p["path"] for p in step["paths"]] == list(paths)
        assert min(p["requests"] for p in step["paths"]) > 0
    assert evidence.findings is not None
    assert evidence.findings.coverage == report["requests"] == server.total()
    # The requests came in two bursts, one per step and far apart, from one connection and
    # then from three: the steps ran one after another, each with its own number of users.
    arrivals = sorted(server.arrivals)
    gap, split = max(
        (later[0] - earlier[0], index + 1)
        for index, (earlier, later) in enumerate(pairwise(arrivals))
    )
    assert gap > 60
    first, second = arrivals[:split], arrivals[split:]
    assert [len(first), len(second)] == [s["requests"] for s in steps]
    assert len({port for _, port in first}) == 1 and len({port for _, port in second}) == 3


def test_live_stepped_short_scan_timeout_sends_no_load(
    k6: Path, server: _Server, project: Path, tmp_path: Path
) -> None:
    registration = register(ToolId.K6, k6, tmp_path / "register", settings=STEPPED_SETTINGS)
    outcome = run_method(
        Method.K6, project, registration, tmp_path,
        environment=environment(server.base_url, ("/fast",)),
        timeout=STEPPED_REQUIRED_TIMEOUT - 1,
    )
    assert outcome.evidence.observation == Observation.INCOMPLETE
    assert "180 seconds" in (outcome.evidence.detail or "")
    assert server.total() == 0


def test_live_pause_between_pages(k6: Path, server: _Server, project: Path, tmp_path: Path) -> None:
    registration = register(
        ToolId.K6, k6, tmp_path / "register", settings=dict(LIVE_SETTINGS, think_ms="1000")
    )
    outcome = run_method(
        Method.K6, project, registration, tmp_path,
        environment=environment(server.base_url, ("/fast",)), timeout=300,
    )
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED, outcome.evidence.detail
    # 2 users, one page view per second each, for 5 seconds.
    assert 8 <= server.total() <= 12
    assert (outcome.evidence.detail or "").startswith(
        f"2 virtual users, a 1,000 ms pause between pages, 5 s: {server.total()} requests"
    )


def test_live_dead_service_never_passes(
    live_registration: ToolRegistration, project: Path, tmp_path: Path
) -> None:
    outcome = run_method(
        Method.K6, project, live_registration, tmp_path,
        environment=environment(f"http://127.0.0.1:{closed_port()}", ("/fast", "/other")),
        timeout=300,
    )
    assert outcome.evidence.observation == Observation.INCOMPLETE
    assert outcome.findings is None
    assert outcome.evidence.detail == (
        "2 of 2 environment paths returned no HTTP response; the service may be down or "
        "slower than the 60 second request timeout."
    )


def test_live_unrequested_path_is_incomplete(
    k6: Path, server: _Server, project: Path, tmp_path: Path
) -> None:
    # One VU starts at /hang, which answers after the 5 s window, so /a and /b get nothing.
    registration = register(
        ToolId.K6, k6, tmp_path / "register", settings=dict(LIVE_SETTINGS, vus="1")
    )
    outcome = run_method(
        Method.K6, project, registration, tmp_path,
        environment=environment(server.base_url, ("/a", "/hang", "/b")), timeout=300,
    )
    assert outcome.evidence.observation == Observation.INCOMPLETE
    assert outcome.evidence.detail == (
        "2 of 3 environment paths received no request during the load window; "
        "increase duration_seconds or vus."
    )
    assert dict(server.counts) == {"/hang": 1}


def test_live_short_scan_timeout_sends_no_load(
    live_registration: ToolRegistration, server: _Server, project: Path, tmp_path: Path
) -> None:
    outcome = run_method(
        Method.K6, project, live_registration, tmp_path,
        environment=environment(server.base_url, ("/fast",)), timeout=LIVE_REQUIRED_TIMEOUT - 1,
    )
    assert outcome.evidence.observation == Observation.INCOMPLETE
    assert "105 seconds" in (outcome.evidence.detail or "")
    assert server.total() == 0


def _k6_processes(marker: str) -> list[int]:
    if sys.platform != "win32":
        return []
    import win32com.client  # noqa: PLC0415

    rows = win32com.client.GetObject("winmgmts:").ExecQuery(
        "SELECT ProcessId, CommandLine FROM Win32_Process WHERE Name = 'k6.exe'"
    )
    return [row.ProcessId for row in rows if marker in (row.CommandLine or "")]


def test_live_timeout_terminates_k6(k6: Path, server: _Server, tmp_path: Path) -> None:
    registration = register(
        ToolId.K6, k6, tmp_path / "register", settings=dict(LIVE_SETTINGS, duration_seconds="30")
    )
    work = tmp_path / "work-timeout"
    work.mkdir()
    context = context_for(work, environment(server.base_url, ("/fast",)), timeout=300)
    invocation = K6Adapter().prepare(context, registration)
    assert invocation.argv[1] == "run"
    with pytest.raises(runner.ToolTimeout):
        runner.run(invocation, timeout=3, work=work, executable=Path(registration.executable))
    # Load was flowing when the timeout hit, and it stops with the process tree.
    assert server.total() > 0
    time.sleep(0.5)
    settled = server.total()
    time.sleep(2)
    assert server.total() == settled
    assert _k6_processes(str(work)) == []
    assert not (work / SUMMARY).exists()


@pytest.mark.parametrize("tamper", ["userinfo-path", "userinfo-base-url"])
def test_live_script_refuses_urls_outside_environment(
    live_registration: ToolRegistration, server: _Server, tmp_path: Path, tamper: str
) -> None:
    # The adapter never writes such a configuration; this checks the script's own guard.
    with serving() as other:
        work = tmp_path / "work"
        work.mkdir()
        context = context_for(work, environment(server.base_url, ("/fast",)), timeout=300)
        invocation = K6Adapter().prepare(context, live_registration)
        config = json.loads((work / CONFIG).read_text("utf-8"))
        other_authority = other.base_url.split("://", 1)[1]
        if tamper == "userinfo-path":
            config["paths"] = ["/fast", f"@{other_authority}/fast"]
        else:
            config["base_url"] = f"http://user@{other_authority}"
        (work / CONFIG).write_text(json.dumps(config), encoding="utf-8")
        outcome = runner.run(
            invocation, timeout=120, work=work, executable=Path(live_registration.executable)
        )
        # 107 is k6's script exception exit code: the LEAS guard threw during init.
        assert outcome.exit_code == 107
        assert other.total() == 0
    assert server.total() == 0
