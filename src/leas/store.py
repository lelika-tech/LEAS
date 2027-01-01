import hashlib
import json
import os
import secrets
import sqlite3
import stat
from collections.abc import Generator, Iterable, Mapping
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, TypeVar

from pydantic import BaseModel, ValidationError

from . import authority
from .discovery import is_link, normalize_excludes
from .models import (
    Environment,
    Evidence,
    Finding,
    FindingRecord,
    LeasError,
    Observation,
    RiskAcceptance,
    ToolId,
    ToolRegistration,
)

DB_NAME = "observations.sqlite3"
STORE_VERSION = 5
_Model = TypeVar("_Model", bound=BaseModel)
_SCHEMA = (
    "CREATE TABLE metadata (version INTEGER, target BLOB, secret BLOB, owner TEXT NOT NULL, "
    "excludes TEXT NOT NULL)",
    "CREATE TABLE evidence (id TEXT PRIMARY KEY, payload TEXT NOT NULL)",
    "CREATE TABLE risk (id TEXT PRIMARY KEY, payload TEXT NOT NULL)",
    "CREATE TABLE findings (requirement_id TEXT NOT NULL, fingerprint TEXT NOT NULL, "
    "status TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY (requirement_id, fingerprint))",
    "CREATE TABLE artifacts (requirement_id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, "
    "media_type TEXT NOT NULL, content BLOB NOT NULL)",
    "CREATE TABLE tools (tool TEXT PRIMARY KEY, payload TEXT NOT NULL)",
    "CREATE TABLE environments (name TEXT PRIMARY KEY, payload TEXT NOT NULL)",
    "CREATE TABLE journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, recorded_at TEXT NOT NULL, "
    "kind TEXT NOT NULL, subject TEXT NOT NULL, payload TEXT NOT NULL)",
    "CREATE INDEX journal_revision ON journal(subject, seq)",
    "CREATE TRIGGER journal_append_only_update BEFORE UPDATE ON journal "
    "BEGIN SELECT RAISE(ABORT, 'journal is append-only'); END",
    "CREATE TRIGGER journal_append_only_delete BEFORE DELETE ON journal "
    "BEGIN SELECT RAISE(ABORT, 'journal is append-only'); END",
)


def _target_id(root: Path) -> bytes:
    return hashlib.sha256(os.fsencode(os.path.normcase(str(root)))).digest()


def _load(model: type[_Model], payload: str, what: str) -> _Model:
    try:
        return model.model_validate_json(payload)
    except ValidationError:
        raise LeasError(f"A stored {what} does not match its schema.") from None


def state_directory(path: Path, root: Path) -> Path:
    try:
        try:
            info = path.lstat()
        except FileNotFoundError:
            info = None
        if info is not None and is_link(info):
            raise LeasError("State must be a regular directory, not a link.")
        resolved = path.resolve()
    except (OSError, RuntimeError):
        raise LeasError("The state directory could not be resolved.") from None
    if resolved.is_relative_to(root) or root.is_relative_to(resolved):
        raise LeasError("State and target directories must be separate and must not overlap.")
    return resolved


def initialize(
    directory: Path, root: Path, excludes: tuple[str, ...] = (), *, include_generated: bool = False,
) -> None:
    authority.require_operator()
    authority.require_external_storage(directory)
    excludes = normalize_excludes(excludes)
    owner = authority.principal()
    database = directory / DB_NAME
    scope = {"excludes": excludes, "include_generated": True} if include_generated else excludes
    try:
        authority.create_private_state(directory, database, owner)
        authority.check_private(directory, owner)
        authority.check_private(database, owner)
    except FileExistsError:
        raise LeasError("The state directory already exists; choose a new directory.") from None
    except OSError:
        raise LeasError("The external state directory could not be created.") from None
    try:
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for statement in _SCHEMA:
                db.execute(statement)
            db.execute(
                "INSERT INTO metadata VALUES (?, ?, ?, ?, ?)",
                (STORE_VERSION, _target_id(root), secrets.token_bytes(32), owner, json.dumps(scope)),
            )
    except sqlite3.Error:
        raise LeasError("State initialization failed; use a new directory after investigating.") from None


class Store:
    def __init__(
        self, db: sqlite3.Connection, key: bytes, excludes: tuple[str, ...] = (),
        *, include_generated: bool = False,
    ):
        self.db = db
        self.key = key
        # Fixed at init; changing scope requires a new state directory.
        self.excludes = excludes
        self.include_generated = include_generated

    @contextmanager
    def transaction(self, *, write: bool = False) -> Generator[None, None, None]:
        if write:
            authority.require_operator()
        # SQLite's default transaction mode does not group consecutive SELECTs.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield

    def _require_write(self) -> None:
        authority.require_operator()
        if not self.db.in_transaction:
            raise LeasError("State changes must be recorded within a transaction.")

    def revision(self, subject: str) -> int:
        return self.db.execute(
            "SELECT COALESCE(MAX(seq), 0) FROM journal WHERE subject = ?", (subject,)
        ).fetchone()[0]

    def read(self) -> dict[str, str]:
        return dict(self.db.execute("SELECT id, payload FROM evidence"))

    def read_risks(self) -> dict[str, str]:
        return dict(self.db.execute("SELECT id, payload FROM risk"))

    def _journal(self, kind: str, entries: Iterable[tuple[str, str]]) -> None:
        now = datetime.now(UTC).isoformat()
        self.db.executemany(
            "INSERT INTO journal (recorded_at, kind, subject, payload) VALUES (?, ?, ?, ?)",
            ((now, kind, subject, payload) for subject, payload in entries),
        )

    def record_event(self, kind: str, subject: str, payload: str) -> None:
        self._require_write()
        self._journal(kind, ((subject, payload),))

    def write(self, evidence: Mapping[str, str]) -> None:
        self._require_write()
        self.db.executemany(
            "INSERT INTO evidence VALUES (?, ?) ON CONFLICT(id) "
            "DO UPDATE SET payload = excluded.payload",
            evidence.items(),
        )
        self._journal("evidence_recorded", evidence.items())

    def _finding_records(self, requirement_id: str | None = None) -> list[FindingRecord]:
        query = "SELECT requirement_id, fingerprint, status, payload FROM findings"
        rows = (
            self.db.execute(query + " ORDER BY requirement_id, fingerprint")
            if requirement_id is None
            else self.db.execute(query + " WHERE requirement_id = ?", (requirement_id,))
        )
        records = []
        for row_requirement, fingerprint, status, payload in rows:
            record = _load(FindingRecord, payload, "finding")
            if (
                record.finding.requirement_id != row_requirement
                or record.finding.fingerprint != fingerprint
                or record.status != status
            ):
                raise LeasError("Stored findings are inconsistent with their index.")
            records.append(record)
        return records

    def findings(self, status: Literal["open", "resolved"] | None = None) -> list[FindingRecord]:
        return [r for r in self._finding_records() if status is None or r.status == status]

    def open_findings(self) -> dict[str, tuple[FindingRecord, ...]]:
        grouped: dict[str, list[FindingRecord]] = {}
        for record in self._finding_records():
            if record.status == "open":
                grouped.setdefault(record.finding.requirement_id, []).append(record)
        return {key: tuple(value) for key, value in grouped.items()}

    def record_scan(
        self, evidence: Evidence, findings: tuple[Finding, ...] | None, artifact: bytes | None
    ) -> None:
        """Record scanner evidence and findings; only a completed scan can resolve earlier findings."""
        self._require_write()
        requirement_id = evidence.requirement_id
        payload = evidence.model_dump_json()
        self.db.execute(
            "INSERT INTO evidence VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET payload = excluded.payload",
            (requirement_id, payload),
        )
        self._journal("evidence_recorded", ((requirement_id, payload),))
        run = evidence.tool_run
        if artifact is None or run is None or run.artifact_sha256 is None:
            self.db.execute("DELETE FROM artifacts WHERE requirement_id = ?", (requirement_id,))
        else:
            if hashlib.sha256(artifact).hexdigest() != run.artifact_sha256:
                raise LeasError("The scan artifact does not match its evidence digest.")
            self.db.execute(
                "INSERT INTO artifacts VALUES (?, ?, ?, ?) ON CONFLICT(requirement_id) DO UPDATE SET "
                "sha256 = excluded.sha256, media_type = excluded.media_type, content = excluded.content",
                (requirement_id, run.artifact_sha256, run.artifact_media_type, artifact),
            )
        if findings is None:
            return
        now = evidence.collected_at
        version = evidence.application_version
        existing = {r.finding.fingerprint: r for r in self._finding_records(requirement_id)}
        events: list[tuple[str, str, FindingRecord]] = []
        reported = set()
        for finding in findings:
            if finding.requirement_id != requirement_id:
                raise LeasError("A finding is bound to a different requirement.")
            reported.add(finding.fingerprint)
            previous = existing.get(finding.fingerprint)
            if previous is None:
                record = FindingRecord(
                    finding=finding, status="open", first_seen=now, last_seen=now,
                    first_version=version, last_version=version,
                )
                events.append(("finding_opened", finding.fingerprint, record))
            else:
                record = previous.model_copy(update={
                    "finding": finding, "status": "open", "last_seen": now, "last_version": version,
                    "resolved_at": None, "resolved_version": None,
                })
                if previous.status == "resolved":
                    events.append(("finding_opened", finding.fingerprint, record))
                else:
                    events.append(("", finding.fingerprint, record))
        complete = evidence.observation == Observation.SCAN_COMPLETED
        for fingerprint, previous in existing.items():
            if complete and fingerprint not in reported and previous.status == "open":
                record = previous.model_copy(update={
                    "status": "resolved", "resolved_at": now, "resolved_version": version,
                })
                events.append(("finding_resolved", fingerprint, record))
        for kind, fingerprint, record in events:
            encoded = record.model_dump_json()
            self.db.execute(
                "INSERT INTO findings VALUES (?, ?, ?, ?) ON CONFLICT(requirement_id, fingerprint) "
                "DO UPDATE SET status = excluded.status, payload = excluded.payload",
                (requirement_id, fingerprint, record.status, encoded),
            )
            if kind:
                self._journal(kind, ((requirement_id, encoded),))

    def artifact(self, requirement_id: str) -> tuple[str, str, bytes] | None:
        row = self.db.execute(
            "SELECT sha256, media_type, content FROM artifacts WHERE requirement_id = ?",
            (requirement_id,),
        ).fetchone()
        if row is None:
            return None
        sha256, media_type, content = row
        if not isinstance(content, bytes) or hashlib.sha256(content).hexdigest() != sha256:
            raise LeasError("A stored artifact does not match its digest.")
        return sha256, media_type, content

    def tools(self) -> dict[ToolId, ToolRegistration]:
        registrations = {}
        for tool, payload in self.db.execute("SELECT tool, payload FROM tools"):
            registration = _load(ToolRegistration, payload, "tool registration")
            if registration.tool.value != tool:
                raise LeasError("A stored tool registration is inconsistent with its index.")
            registrations[registration.tool] = registration
        return registrations

    def save_tool(self, registration: ToolRegistration) -> None:
        self._require_write()
        payload = registration.model_dump_json()
        self.db.execute(
            "INSERT INTO tools VALUES (?, ?) ON CONFLICT(tool) DO UPDATE SET payload = excluded.payload",
            (registration.tool.value, payload),
        )
        self._journal("tool_registered", ((f"tool:{registration.tool.value}", payload),))

    def remove_tool(self, tool: ToolId, payload: str) -> bool:
        self._require_write()
        removed = self.db.execute("DELETE FROM tools WHERE tool = ?", (tool.value,)).rowcount
        if removed:
            self._journal("tool_removed", ((f"tool:{tool.value}", payload),))
        return bool(removed)

    def environments(self) -> dict[str, Environment]:
        environments = {}
        for name, payload in self.db.execute("SELECT name, payload FROM environments"):
            environment = _load(Environment, payload, "environment")
            if environment.name != name:
                raise LeasError("A stored environment is inconsistent with its index.")
            environments[name] = environment
        return environments

    def save_environment(self, environment: Environment) -> None:
        self._require_write()
        payload = environment.model_dump_json()
        self.db.execute(
            "INSERT INTO environments VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET payload = excluded.payload",
            (environment.name, payload),
        )
        self._journal("environment_registered", ((f"env:{environment.name}", payload),))

    def remove_environment(self, name: str, payload: str) -> bool:
        self._require_write()
        removed = self.db.execute("DELETE FROM environments WHERE name = ?", (name,)).rowcount
        if removed:
            self._journal("environment_removed", ((f"env:{name}", payload),))
        return bool(removed)

    def save_approval(self, acceptance: RiskAcceptance, *, reviewed_revision: int) -> None:
        authority.require_operator()
        if acceptance.os_account != authority.principal():
            raise LeasError("The operator changed during review.")
        requirement_id = acceptance.requirement_id
        # Comparing the row alone would miss an intervening approval followed by revocation.
        if not self.db.in_transaction or self.revision(requirement_id) != reviewed_revision:
            raise LeasError("The evidence or decision changed during review; start a new review.")
        entry = (requirement_id, acceptance.model_dump_json())
        self.db.execute(
            "INSERT INTO risk VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET payload = excluded.payload",
            entry,
        )
        self._journal("risk_accepted", (entry,))

    def revoke_risk(self, requirement_id: str, payload: str) -> bool:
        with self.transaction(write=True):
            removed = self.db.execute("DELETE FROM risk WHERE id = ?", (requirement_id,)).rowcount
            if removed:
                self._journal("risk_revoked", ((requirement_id, payload),))
            return bool(removed)

    def journal(self) -> list[dict[str, object]]:
        rows = self.db.execute("SELECT seq, recorded_at, kind, subject FROM journal ORDER BY seq")
        return [
            {"seq": seq, "recorded_at": at, "kind": kind, "subject": subject}
            for seq, at, kind, subject in rows
        ]

    def last_finished_scan(self) -> tuple[str, frozenset[str]] | None:
        """When the newest finished 'leas scan' ended, and which checks had returned results by then."""
        row = self.db.execute(
            "SELECT seq, recorded_at FROM journal WHERE kind = 'scan_finished' ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        rows = self.db.execute(
            "SELECT DISTINCT subject FROM journal WHERE kind = 'evidence_recorded' AND seq < ? "
            "AND json_extract(payload, '$.observation') IN (?, ?)",
            (row[0], Observation.SCAN_COMPLETED.value, Observation.INCOMPLETE.value),
        )
        return row[1], frozenset(subject for (subject,) in rows)

    def last_event(self, *kinds: str) -> tuple[str, str] | None:
        """The kind and time of the newest journal entry of one of these kinds."""
        marks = ", ".join("?" * len(kinds))
        row = self.db.execute(
            f"SELECT kind, recorded_at FROM journal WHERE kind IN ({marks}) ORDER BY seq DESC LIMIT 1", kinds
        ).fetchone()
        return None if row is None else (row[0], row[1])


@contextmanager
def open_store(directory: Path, root: Path, *, writable: bool = False) -> Generator[Store, None, None]:
    if writable:
        authority.require_operator()
        authority.require_external_storage(directory)
    owner = authority.principal()
    path = directory / DB_NAME
    try:
        directory_info = directory.lstat()
        if is_link(directory_info) or not stat.S_ISDIR(directory_info.st_mode):
            raise LeasError("State must be a regular directory.")
        authority.check_private(directory, owner)
        info = path.lstat()
        if is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise LeasError("The state database must be a regular file.")
        authority.check_private(path, owner)
        uri = f"{path.as_uri()}?mode={'rw' if writable else 'ro'}"
        with closing(sqlite3.connect(uri, uri=True, autocommit=sqlite3.LEGACY_TRANSACTION_CONTROL)) as db:
            db.execute("PRAGMA trusted_schema = OFF")
            rows = db.execute("SELECT version, target, secret FROM metadata").fetchmany(2)
            if len(rows) == 1 and isinstance(rows[0][0], int) and rows[0][0] < STORE_VERSION:
                raise LeasError(
                    "This state was created by an earlier LEAS release; initialize a new state "
                    "directory and collect evidence again under the current policy."
                )
            if len(rows) != 1 or rows[0][0] != STORE_VERSION:
                raise LeasError("The state database format is invalid or unsupported.")
            if db.execute("SELECT owner FROM metadata").fetchone() != (owner,):
                raise LeasError("This state belongs to a different operator.")
            _, target, key = rows[0]
            if target != _target_id(root):
                raise LeasError("The state database is bound to a different target directory.")
            if not isinstance(key, bytes) or len(key) != 32:
                raise LeasError("The state database has invalid snapshot metadata.")
            (stored,) = db.execute("SELECT excludes FROM metadata").fetchone()
            try:
                scope = json.loads(stored)
                include_generated = False
                if isinstance(scope, dict):
                    include_generated = scope.get("include_generated")
                    if not isinstance(include_generated, bool):
                        raise LeasError("Invalid generated-file scope.")
                    scope = scope.get("excludes")
                excludes = normalize_excludes(scope)
            except (TypeError, ValueError, RecursionError, LeasError):
                raise LeasError("The state database has invalid scope metadata.") from None
            yield Store(db, key, excludes, include_generated=include_generated)
    except FileNotFoundError:
        raise LeasError("No state database was found; run leas init first.") from None
    except (sqlite3.Error, OSError):
        raise LeasError("The state database could not be read or updated.") from None
