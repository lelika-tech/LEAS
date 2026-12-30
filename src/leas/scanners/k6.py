"""k6 bounded load check against an isolated, registered environment.

LEAS runs its own script (assets/k6/leas-load.js), never project code. A constant
number of virtual users repeatedly sends GET requests to every environment path for
the configured duration, optionally pausing between page views, and k6 exports a
machine-readable summary with per-path counters and answer classes. Findings are
medium severity: slow or failing responses under load are a release-quality and
availability risk, not a direct vulnerability. There is at most one finding per limit,
covering every path that crossed it. A path that never answered cannot be measured, and
a rate limiter's 429 answers measure the limiter rather than the site, so such a run is
incomplete and can never pass. Every run that produced a summary retains the measured
numbers per path as a JSON artifact.

With the optional steps setting, the same load runs once per step, from the fewest
virtual users to the most, one step after another. Only the first step that did not meet
the limits gives findings, which name that step; later steps are kept in the measurements
only. The note says up to which step the limits were met.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from importlib.resources import files
from itertools import pairwise
from pathlib import Path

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
)

_SCRIPT = "leas-load.js"
CONFIG = "leas-k6.json"
SUMMARY = "k6-summary.json"
_SUMMARY_LIMIT = 8 * 1024**2
# k6 exits 99 when a threshold is crossed; the measurement itself is still complete.
_THRESHOLDS_CROSSED = 99
# Process start-up, script initialisation and summary export, in seconds.
_STARTUP_ALLOWANCE = 30
_DURATION_TOLERANCE = 0.5
_INTEGER = re.compile(r"[0-9]{1,6}")
# Two to six whole numbers separated by commas.
_STEPS = re.compile(r"[0-9]{1,6}(?:,[0-9]{1,6}){1,5}")
_RATE = re.compile(r"0(?:\.[0-9]{1,6})?")
_VERSION = re.compile(r"v?([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]{1,40})?)")
_INTEGER_SETTINGS = {
    "vus": (1, 500, 5),
    "duration_seconds": (5, 600, 30),
    "p95_ms": (50, 60_000, 1000),
    # Pause after each page view; 0 keeps the behaviour of registrations made before it existed.
    "think_ms": (0, 60_000, 0),
}
_MAX_RATE = Decimal("0.5")
_DEFAULT_RATE = Decimal("0.01")
# Answer classes counted by the LEAS script; k6 counts every class but 2xx and 3xx as failed.
_CLASSES = ("2xx", "3xx", "4xx", "429", "5xx", "other")
_FAILING = ("4xx", "429", "5xx", "other")
MEASUREMENTS_MEDIA_TYPE = "application/json"
# A title names a path only when it stays well below the 300 characters a title may have, and
# only a path that LEAS shows unchanged: printable ASCII without a run that the output
# redaction would take for a token. Otherwise the path is left out, never cut.
_TITLE_LIMIT = 240
_TITLE_PATH = re.compile(r"/[!-~]{0,59}")
_TOKEN_LIKE = re.compile(r"[A-Za-z0-9+_\-=]{32,}")


@dataclass(frozen=True)
class _Limits:
    vus: int
    duration_seconds: int
    p95_ms: int
    think_ms: int
    max_error_rate: Decimal
    # Virtual users per load step, fewest first; empty for one constant load of vus.
    steps: tuple[int, ...] = ()

    @property
    def windows(self) -> tuple[int, ...]:
        """Virtual users of each load window, in the order they run."""
        return self.steps or (self.vus,)

    @property
    def request_timeout_ms(self) -> int:
        # Generous, so a slow path is measured as slow rather than as failing.
        return max(60_000, 2 * self.p95_ms)

    @property
    def graceful_stop_seconds(self) -> int:
        # Lets a request that started before the end of the load window finish.
        return self.request_timeout_ms // 1000 + 10

    @property
    def step_seconds(self) -> int:
        # A step starts only once the previous one, with its graceful stop, has ended.
        return self.duration_seconds + self.graceful_stop_seconds

    @property
    def load_seconds(self) -> int:
        # From the start of the first load window to the end of the last.
        return (len(self.windows) - 1) * self.step_seconds + self.duration_seconds

    @property
    def required_timeout(self) -> int:
        return len(self.windows) * self.step_seconds + _STARTUP_ALLOWANCE

    def settings(self) -> dict[str, str]:
        # steps appears only when set, so registrations without it keep their digest.
        users = {"steps": ",".join(map(str, self.steps))} if self.steps else {"vus": str(self.vus)}
        return {
            **users,
            "duration_seconds": str(self.duration_seconds),
            "p95_ms": str(self.p95_ms),
            "think_ms": str(self.think_ms),
            "max_error_rate": format(self.max_error_rate.normalize(), "f"),
        }


def _steps(raw: object, error: type[Exception]) -> tuple[int, ...]:
    low, high, _ = _INTEGER_SETTINGS["vus"]
    steps = tuple(map(int, raw.split(","))) if isinstance(raw, str) and _STEPS.fullmatch(raw) else ()
    if not steps or not all(low <= users <= high for users in steps) or any(
        later <= earlier for earlier, later in pairwise(steps)
    ):
        raise error(
            f"The k6 setting steps must be 2 to 6 whole numbers from {low} to {high}, separated "
            "by commas and each larger than the one before, for example 5,25,50,100."
        )
    return steps


def _limits(settings: Mapping[str, str], error: type[Exception]) -> _Limits:
    if set(settings) - {*_INTEGER_SETTINGS, "max_error_rate", "steps"}:
        raise error(
            "k6 accepts only the settings vus, steps, duration_seconds, p95_ms, think_ms and "
            "max_error_rate."
        )
    if "steps" in settings and "vus" in settings:
        raise error(
            "k6 takes either vus (one constant load) or steps (a load in steps), not both."
        )
    steps = _steps(settings["steps"], error) if "steps" in settings else ()
    values: dict[str, int] = {}
    for name, (low, high, default) in _INTEGER_SETTINGS.items():
        raw = settings.get(name)
        if raw is None:
            values[name] = default
        elif isinstance(raw, str) and _INTEGER.fullmatch(raw) and low <= int(raw) <= high:
            values[name] = int(raw)
        else:
            raise error(f"The k6 setting {name} must be a whole number from {low} to {high}.")
    raw = settings.get("max_error_rate")
    if raw is None:
        rate = _DEFAULT_RATE
    elif isinstance(raw, str) and _RATE.fullmatch(raw) and Decimal(raw) <= _MAX_RATE:
        rate = Decimal(raw)
    else:
        raise error("The k6 setting max_error_rate must be a decimal from 0 to 0.5.")
    return _Limits(max_error_rate=rate, steps=steps, **values)


def _number(value: object) -> bool:
    return (
        isinstance(value, int | float) and not isinstance(value, bool)
        and math.isfinite(value) and value >= 0
    )


def _metrics(data: bytes) -> tuple[float, dict[str, tuple[str, dict[str, object]]]]:
    """Return the measured run duration in seconds and the metrics keyed by name."""
    try:
        report = json.loads(data)
    except (ValueError, RecursionError):
        raise AdapterError("The k6 summary is not valid JSON.") from None
    version = report.get("version") if isinstance(report, dict) else None
    if not isinstance(version, str) or not version.startswith("1."):
        raise AdapterError("The k6 summary has an unsupported format.")
    config = report.get("config")
    results = report.get("results")
    duration = config.get("duration") if isinstance(config, dict) else None
    metrics = results.get("metrics") if isinstance(results, dict) else None
    if not _number(duration) or not isinstance(metrics, list):
        raise AdapterError("The k6 summary lacks its run duration or metrics.")
    table: dict[str, tuple[str, dict[str, object]]] = {}
    for item in metrics:
        if (
            not isinstance(item, dict) or not isinstance(item.get("name"), str)
            or not isinstance(item.get("type"), str) or not isinstance(item.get("values"), dict)
            or item["name"] in table
        ):
            raise AdapterError("A k6 summary metric is malformed.")
        table[item["name"]] = (item["type"], item["values"])
    return float(duration), table


def _value(table: Mapping[str, tuple[str, dict[str, object]]], name: str, kind: str, key: str) -> float:
    entry = table.get(name)
    if entry is None or entry[0] != kind:
        raise AdapterError("The k6 summary lacks a required metric.")
    value = entry[1].get(key)
    if not _number(value):
        raise AdapterError("A k6 summary value is malformed.")
    return float(value)  # type: ignore[arg-type]


def _count(table: Mapping[str, tuple[str, dict[str, object]]], name: str, kind: str, key: str) -> int:
    value = _value(table, name, kind, key)
    if not value.is_integer():
        raise AdapterError("A k6 summary count is not a whole number.")
    return int(value)


def _percent(rate: float) -> str:
    # Rounded up so a value just above the limit never displays as equal to it.
    text = f"{math.ceil(rate * 10_000) / 100:.2f}".rstrip("0").rstrip(".")
    return f"{text}%"


def _failures(classes: Mapping[str, int], unanswered: int) -> str:
    parts = [f"{name}: {classes[name]:,}" for name in _FAILING if classes[name]]
    if unanswered:
        parts.append(f"no answer: {unanswered:,}")
    return f" ({', '.join(parts)})" if parts else ""


def _users(count: int) -> str:
    return "1 user" if count == 1 else f"{count} users"


def _series(counts: tuple[int, ...]) -> str:
    return ", ".join(map(str, counts[:-1])) + f" and {counts[-1]}"


@dataclass(frozen=True)
class _Reading:
    """The counters of one path over the whole run, or within one load step."""

    requests: int
    answered: int
    failed: int
    total: int
    median: float
    p95: float
    classes: dict[str, int]

    @property
    def rate(self) -> float:
        return self.failed / self.total if self.total else 0.0

    def crossed(self, limits: _Limits) -> bool:
        # Mirrors the per-path thresholds in the LEAS script.
        return (
            self.requests == 0 or self.answered == 0
            or self.rate > float(limits.max_error_rate) or self.p95 > limits.p95_ms
        )

    def measured(self, path: str, seconds: float) -> dict:
        return {
            "path": path,
            "requests": self.requests,
            "requests_per_second": round(self.requests / seconds, 1) if seconds else 0.0,
            "failed": self.failed,
            "median_ms": round(self.median, 1),
            "p95_ms": round(self.p95, 1),
            "answers": dict(self.classes, no_answer=self.requests - self.answered),
        }


def _reading(table: Mapping[str, tuple[str, dict[str, object]]], tags: str) -> _Reading:
    """Read the submetrics the LEAS script exports for one tag set, such as leas_path:p0."""
    requests = _count(table, f"http_reqs{{{tags}}}", "counter", "count")
    answered = _count(table, f"leas_responses{{{tags}}}", "counter", "count")
    failed = _count(table, f"http_req_failed{{{tags}}}", "rate", "matches")
    total = _count(table, f"http_req_failed{{{tags}}}", "rate", "total")
    median = _value(table, f"http_req_duration{{{tags}}}", "trend", "med")
    p95 = _value(table, f"http_req_duration{{{tags}}}", "trend", "p95")
    classes = {
        name: _count(table, f"leas_responses{{{tags},leas_class:{name}}}", "counter", "count")
        for name in _CLASSES
    }
    # Inequalities, because k6 may stop a run between counting a request and its answer.
    if (
        total != requests or answered > requests or failed > total
        or sum(classes.values()) != answered
        or sum(classes[name] for name in _FAILING) > failed
        or classes["2xx"] + classes["3xx"] > total - failed
    ):
        raise AdapterError("The k6 per-path counters are inconsistent.")
    return _Reading(requests, answered, failed, total, median, p95, classes)


def _paths(count: int) -> str:
    return "1 path" if count == 1 else f"{count} paths"


def _path_set(paths: Iterable[str]) -> str:
    """A stable, non-secret name for an exact set of environment paths."""
    joined = "\0".join(sorted(paths)).encode("utf-8", "surrogatepass")
    return "paths:" + hashlib.sha256(joined).hexdigest()[:32]


def _title(head: str, worst: str, location: str, rest: str) -> str:
    """head and rest, naming the worst path between them when it is not the location."""
    if worst != location and _TITLE_PATH.fullmatch(worst) and not _TOKEN_LIKE.search(worst):
        named = f"{head} on {worst}{rest}"
        if len(named) <= _TITLE_LIMIT:
            return named
    return head + rest


def _findings(
    paths: Sequence[str], row: Sequence[_Reading], limits: _Limits, requirement: str,
    users: int | None = None, met: int | None = None,
) -> list[RawFinding]:
    """At most one finding per limit, covering every path that crossed it in one load window.

    users names the load step of a stepped run, and met the highest earlier step that met
    the limits. A finding's identity depends only on the paths that crossed the limit, never
    on the step or the measured values: its location is the first of them in the order the
    environment registers them, and its discriminator names the exact set. The same paths
    failing again stay the same finding, while a different set of paths is a new finding
    that no earlier risk decision covers. The title gives the worst value and its path.
    """
    lead = "Under load" if users is None else f"At {_users(users)}"
    tail = "" if met is None else f"; it met the limits at {_users(met)}"
    numbers = f"Numbers per path: leas artifact {requirement} --output FILE."
    max_rate = float(limits.max_error_rate)
    measured = list(zip(paths, row, strict=True))
    findings: list[RawFinding] = []
    failing = [(path, reading) for path, reading in measured if reading.rate > max_rate]
    if failing:
        location = failing[0][0]
        # max keeps the first of equal values, so ties go to the path registered first.
        worst, highest = max(failing, key=lambda item: item[1].rate)
        classes = {name: sum(reading.classes[name] for _, reading in failing) for name in _FAILING}
        unanswered = sum(reading.requests - reading.answered for _, reading in failing)
        findings.append(RawFinding(
            rule_id="k6-error-rate",
            severity=FindingSeverity.MEDIUM,
            title=_title(
                f"{lead}, too many requests failed on {len(failing)} of "
                f"{_paths(len(measured))}{_failures(classes, unanswered)}: worst error rate "
                f"{_percent(highest.rate)}",
                worst, location, f", the limit is {_percent(max_rate)}{tail}",
            ),
            url_path=location,
            remediation=(
                "5xx or no answer means the server fails under concurrent load: find and fix "
                "the cause. 4xx means a path refuses the request, for example a missing page or "
                f"a login: register paths that answer without one. {numbers}"
            ),
            discriminator=_path_set(path for path, _ in failing),
        ))
    slow = [(path, reading) for path, reading in measured if reading.p95 > limits.p95_ms]
    if slow:
        location = slow[0][0]
        worst, slowest = max(slow, key=lambda item: item[1].p95)
        findings.append(RawFinding(
            rule_id="k6-latency-p95",
            severity=FindingSeverity.MEDIUM,
            title=_title(
                f"{lead}, {len(slow)} of {_paths(len(measured))} responded too slowly: worst "
                f"95th percentile {math.ceil(slowest.p95)} ms",
                worst, location, f", the limit is {limits.p95_ms} ms{tail}",
            ),
            url_path=location,
            remediation=(
                "Profile the slow paths under concurrent load, remove the bottleneck and run "
                f"the load check again. {numbers}"
            ),
            discriminator=_path_set(path for path, _ in slow),
        ))
    return findings


def _measurements(limits: _Limits, duration: float, requests: int, paths: list[dict]) -> bytes:
    return json.dumps({
        "format": "leas-k6-measurements/1",
        "settings": {
            "vus": limits.vus,
            "duration_seconds": limits.duration_seconds,
            "think_ms": limits.think_ms,
            "p95_ms": limits.p95_ms,
            "max_error_rate": float(limits.max_error_rate),
        },
        "measured_seconds": round(duration, 1),
        "requests": requests,
        "requests_per_second": round(requests / duration, 1) if duration else 0.0,
        "paths": paths,
    }, indent=2, ensure_ascii=False).encode("utf-8")


def _stepped_measurements(
    limits: _Limits, duration: float, requests: int, steps: list[dict]
) -> bytes:
    # Rates are per second of each step's load window; the run also waits between steps.
    return json.dumps({
        "format": "leas-k6-measurements/2",
        "settings": {
            "steps": list(limits.steps),
            "duration_seconds": limits.duration_seconds,
            "think_ms": limits.think_ms,
            "p95_ms": limits.p95_ms,
            "max_error_rate": float(limits.max_error_rate),
        },
        "measured_seconds": round(duration, 1),
        "requests": requests,
        "steps": steps,
    }, indent=2, ensure_ascii=False).encode("utf-8")


class K6Adapter(Adapter):
    tool = ToolId.K6
    display_name = "k6"
    # Load is active testing: the core requires an isolated environment and per-run consent.
    methods = {Method.K6: Authorization.ACTIVE}
    supported_versions = ((2, 0, 0), (3, 0, 0))

    def normalize(self, request: RegistrationRequest) -> NormalizedRegistration:
        if request.components:
            raise RegistrationError("k6 takes no components.")
        if request.data_dir is not None:
            raise RegistrationError("k6 takes no data directory.")
        # Defaults are stored explicitly so the registration digest pins the effective limits.
        return NormalizedRegistration({}, _limits(request.settings, RegistrationError).settings())

    def version_invocation(
        self, executable: Path, normalized: NormalizedRegistration, work: Path
    ) -> Invocation:
        return Invocation((str(executable), "version", "--json"), work)

    def parse_version(self, stdout: bytes, stderr: bytes) -> str:
        try:
            report = json.loads(stdout)
        except (ValueError, RecursionError):
            raise RegistrationError("k6 did not report its version.") from None
        version = report.get("version") if isinstance(report, dict) else None
        match = _VERSION.fullmatch(version) if isinstance(version, str) else None
        if match is None:
            raise RegistrationError("k6 did not report its version.")
        return match.group(1)

    def prepare(self, context: ScanContext, registration: ToolRegistration) -> Invocation:
        environment = context.environment
        # Defence in depth: the core refuses active methods without an isolated environment.
        if environment is None or not environment.isolated:
            raise AdapterError("k6 load tests run only against an isolated environment.")
        limits = _limits(dict(registration.settings), AdapterError)
        if context.timeout < limits.required_timeout:
            # Load that could not finish is never sent; interpret reports the run as
            # incomplete. The side-effect-free version probe stands in for the run.
            return Invocation((registration.executable, "version", "--json"), context.work)
        try:
            source = files("leas.scanners").joinpath("assets", "k6", _SCRIPT).read_bytes()
        except OSError:
            raise AdapterError("The LEAS load script is missing from this installation.") from None
        script = context.work / _SCRIPT
        script.write_bytes(source)
        config = context.work / CONFIG
        users = {"steps": list(limits.steps)} if limits.steps else {"vus": limits.vus}
        config.write_text(json.dumps({
            "base_url": environment.base_url,
            "paths": list(environment.paths),
            **users,
            "duration_seconds": limits.duration_seconds,
            "graceful_stop_seconds": limits.graceful_stop_seconds,
            "request_timeout_ms": limits.request_timeout_ms,
            "p95_ms": limits.p95_ms,
            "think_ms": limits.think_ms,
            "max_error_rate": float(limits.max_error_rate),
        }), encoding="utf-8")
        return Invocation(
            (
                registration.executable, "run",
                # No REST API listener, usage report, extension download or log output.
                "--address=",
                "--no-usage-report",
                "--quiet", "--no-color",
                "--log-output=none",
                "--include-system-env-vars=false",
                "--env", f"LEAS_K6_CONFIG={config}",
                "--summary-mode=compact",
                "--new-machine-readable-summary",
                "--summary-export", str(context.work / SUMMARY),
                str(script),
            ),
            context.work,
            {"K6_NO_USAGE_REPORT": "true", "K6_AUTO_EXTENSION_RESOLUTION": "false"},
            frozenset({0, _THRESHOLDS_CROSSED}),
        )

    def interpret(
        self, context: ScanContext, registration: ToolRegistration, outcome: ProcessOutcome
    ) -> ScanResult:
        environment = context.environment
        if environment is None or not environment.isolated:
            raise AdapterError("k6 load tests run only against an isolated environment.")
        limits = _limits(dict(registration.settings), AdapterError)
        if context.timeout < limits.required_timeout:
            return ScanResult(False, (), 0, (
                f"The scan timeout is shorter than the {limits.required_timeout} seconds this "
                "load check needs, so no load was sent; increase the scan timeout."
            ))
        duration, table = _metrics(runner.read_bounded(context.work / SUMMARY, _SUMMARY_LIMIT))
        paths = environment.paths
        windows = limits.windows
        stepped = bool(limits.steps)
        # k6 tags every sample with its scenario; a stepped run has one scenario per step.
        scenarios = [f",scenario:s{step}" for step in range(len(windows))] if stepped else [""]
        readings = [
            [_reading(table, f"leas_path:p{index}{scenario}") for index in range(len(paths))]
            for scenario in scenarios
        ]
        coverage = sum(reading.requests for row in readings for reading in row)
        if _count(table, "http_reqs", "counter", "count") != coverage:
            raise AdapterError("The k6 request counters are inconsistent.")
        met = [not any(reading.crossed(limits) for reading in row) for row in readings]
        crossed = not all(met)
        if crossed != (outcome.exit_code == _THRESHOLDS_CROSSED):
            raise AdapterError("The k6 threshold verdict disagrees with its summary.")
        # Steps after the first failing one do not count, even when they met the limits: only
        # that step gives findings, and the numbers of every step stay in the measurements.
        failed = met.index(False) if crossed else len(windows)
        findings: list[RawFinding] = []
        if crossed:
            findings = _findings(
                paths, readings[failed], limits, context.requirement_id,
                windows[failed] if stepped else None,
                windows[failed - 1] if stepped and failed else None,
            )
        if stepped:
            artifact = _stepped_measurements(limits, duration, coverage, [
                {
                    "vus": users,
                    "requests": sum(reading.requests for reading in row),
                    "met_limits": ok,
                    "paths": [
                        reading.measured(path, limits.duration_seconds)
                        for path, reading in zip(paths, row, strict=True)
                    ],
                }
                for users, row, ok in zip(windows, readings, met, strict=True)
            ])
        else:
            artifact = _measurements(limits, duration, coverage, [
                reading.measured(path, duration)
                for path, reading in zip(paths, readings[0], strict=True)
            ])

        def incomplete(detail: str) -> ScanResult:
            return ScanResult(
                False, (), coverage, detail,
                artifact=artifact, artifact_media_type=MEASUREMENTS_MEDIA_TYPE,
            )

        if (
            duration < limits.load_seconds - _DURATION_TOLERANCE
            or outcome.duration_ms < limits.load_seconds * 1000
        ):
            return incomplete("The load run ended before its configured duration.")
        count = len(paths)
        for users, row in zip(windows, readings, strict=True):
            unrequested = sum(reading.requests == 0 for reading in row)
            if unrequested:
                fewer = ", or lower think_ms" if limits.think_ms else ""
                if stepped:
                    return incomplete(
                        f"At {_users(users)}, {unrequested} of {count} environment paths received "
                        "no request during the load window; increase duration_seconds or the "
                        f"users in that step{fewer}."
                    )
                return incomplete(
                    f"{unrequested} of {count} environment paths received no request during the "
                    f"load window; increase duration_seconds or vus{fewer}."
                )
        for users, row in zip(windows, readings, strict=True):
            unanswered = sum(reading.requests > 0 and reading.answered == 0 for reading in row)
            if unanswered:
                where = f"At {_users(users)}, {unanswered}" if stepped else f"{unanswered}"
                return incomplete(
                    f"{where} of {count} environment paths returned no HTTP response; the "
                    "service may be down or slower than the "
                    f"{limits.request_timeout_ms // 1000} second request timeout."
                )
        limited = [sum(reading.classes["429"] for reading in row) for row in readings]
        if any(limited):
            # A 429 is the rate limiter working, not the site failing; its fast answers would
            # also hide the real response time. The run measured the limiter, not the site.
            # One step with 429 answers is enough: the whole run is not a measurement.
            if stepped:
                first = next(users for users, blocked in zip(windows, limited) if blocked)
                return incomplete(
                    f"{sum(limited):,} of {coverage:,} requests were answered with 429 (too many "
                    f"requests), first at {_users(first)}: a rate limiter blocked the load, so "
                    "this run did not measure the site. Let the load check through the limiter "
                    "in the test environment, or lower the steps or raise think_ms."
                )
            return incomplete(
                f"{sum(limited):,} of {coverage:,} requests were answered with 429 (too many "
                "requests): a rate limiter blocked the load, so this run did not measure the "
                "site. Let the load check through the limiter in the test environment, or "
                "lower vus or raise think_ms."
            )
        pause = (
            "no pause" if limits.think_ms == 0
            else f"a {limits.think_ms:,} ms pause between pages"
        )
        if stepped:
            if failed == len(windows):
                verdict = f"Met the limits at every step, up to {_users(windows[-1])}."
            elif failed == 0:
                verdict = f"Did not meet the limits even at the first step, {_users(windows[0])}."
            else:
                verdict = (
                    f"Met the limits up to {_users(windows[failed - 1])}; failed at "
                    f"{_users(windows[failed])}."
                )
            note = (
                f"Steps of {_series(windows)} virtual users, {pause}, "
                f"{limits.duration_seconds} s each: {coverage:,} requests. {verdict} Numbers "
                f"per step and path: leas artifact {context.requirement_id} --output FILE."
            )
        else:
            slowest_p95, slowest_median = max(
                (reading.p95, reading.median) for reading in readings[0]
            )
            note = (
                f"{limits.vus} virtual users, {pause}, {limits.duration_seconds} s: {coverage:,} "
                f"requests ({coverage / duration if duration else 0:,.1f} per second); slowest path: "
                f"median {math.ceil(slowest_median)} ms, 95th percentile "
                f"{math.ceil(slowest_p95)} ms. Numbers per path: "
                f"leas artifact {context.requirement_id} --output FILE."
            )
        return ScanResult(
            True, tuple(findings), coverage, artifact=artifact,
            artifact_media_type=MEASUREMENTS_MEDIA_TYPE, note=note,
        )
