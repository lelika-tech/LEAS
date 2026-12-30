"""Shared helpers for scanner adapter tests.

Live tests run real, operator-installed tools. They are selected by environment
variables naming the executable or toolchain, and are skipped only when the
variable is absent. Nothing here fabricates scanner results.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

import pytest

from leas.discovery import collect
from leas.models import (
    Environment,
    FindingSeverity,
    Method,
    Requirement,
    Severity,
    StandardReference,
    ToolId,
    ToolRegistration,
)
from leas.scanners import registry
from leas.scanners.base import RegistrationRequest
from leas.scanners.execute import ScanOutcome, scan

PRINCIPAL = "sid:S-1-5-21-1-1-1-1001"


def live_tool(variable: str) -> Path:
    value = os.environ.get(variable)
    if not value:
        pytest.skip(f"{variable} is not set; the live tool test needs a real installation.")
    path = Path(value)
    if not path.exists():
        pytest.fail(f"{variable} points to a missing path.")
    return path


def requirement(method: Method, threshold: FindingSeverity = FindingSeverity.INFO) -> Requirement:
    return Requirement(
        id="LEAS-TEST-001", category="test", description="Adapter test requirement.",
        standard=StandardReference(publisher="LEAS", document="Test", version="1", control="T-1"),
        severity=Severity.HIGH, applies_when=(), method=method,
        acceptance_criteria=("No findings at or above the threshold.",),
        required_evidence=("Complete tool run.",), release_blocking=True,
        retest_conditions=("application_changed",), risk_acceptance_max_days=None,
        finding_threshold=threshold,
    )


def register(
    tool: ToolId, executable: Path, work: Path, *, data_dir: Path | None = None,
    components: dict[str, Path] | None = None, settings: dict[str, str] | None = None,
    timeout: float = 300,
) -> ToolRegistration:
    work.mkdir(parents=True, exist_ok=True)
    return registry.register(
        tool,
        RegistrationRequest(executable, data_dir, components or {}, settings or {}),
        work=work, principal=PRINCIPAL, timeout=timeout,
    )


def run_method(
    method: Method, project: Path, registration: ToolRegistration, tmp: Path, *,
    environment: Environment | None = None, timeout: float = 900,
    threshold: FindingSeverity = FindingSeverity.INFO,
) -> ScanOutcome:
    key = secrets.token_bytes(32)
    snapshot = collect(project.resolve(), key, 120)
    if environment is not None:
        environment = environment.model_copy(update={"application_version": snapshot.version})
    return scan(
        requirement=requirement(method, threshold), policy_fingerprint="0" * 64,
        root=project.resolve(), snapshot=snapshot, key=key, registration=registration,
        environment=environment, runs=tmp / "runs", timeout=timeout, stage_timeout=120,
    )
