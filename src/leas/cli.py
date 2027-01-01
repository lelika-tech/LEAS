import json
import math
import secrets
import sys
import time
from collections.abc import Callable
from contextlib import redirect_stdout
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from io import StringIO
from pathlib import Path
from typing import Annotated

import typer
from jinja2 import TemplateError
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from . import authority, engine, environments, gitindex, provision, quickstart, service, websetup
from .authority import interactive_stdin as _stdin_is_interactive
from .discovery import Snapshot, clean_path, collect, normalize_excludes, suggest_exclusions, target_root
from .guide import git_marks
from .models import (
    SCHEMA_VERSION,
    Assessment,
    Authorization,
    Contract,
    DiscoveryResult,
    Environment,
    LeasError,
    Observation,
    Requirement,
    State,
    ToolId,
    ToolRegistration,
)
from .report import render_html
from .scanners import execute, registry, staging
from .scanners.base import AdapterError, RegistrationError, RegistrationRequest
from .store import DB_NAME, Store, initialize, open_store, state_directory

app = typer.Typer(
    help="Check a project for leaked keys, vulnerable packages and risky code. Run 'leas' alone to be guided.",
    invoke_without_command=True,
    pretty_exceptions_enable=False,
)
risk_app = typer.Typer(help="Human-approved, expiring risk acceptance.", no_args_is_help=True)
tool_app = typer.Typer(help="Hash-pinned external scanner registrations.", no_args_is_help=True)
env_app = typer.Typer(help="Operator-approved test environments for dynamic methods.", no_args_is_help=True)
app.add_typer(risk_app, name="risk")
app.add_typer(tool_app, name="tool")
app.add_typer(env_app, name="env")

DEFAULT_SCAN_TIMEOUT = 900.0
# Reading a large or synced project can take minutes; the guided scan should not give up early.
GUIDED_SNAPSHOT_TIMEOUT = 900.0
MAX_SCAN_TIMEOUT = 86_400.0

# Set by commands written for a person; their errors are then plain text at a terminal.
_human_errors = False


def _for_person() -> None:
    global _human_errors
    _human_errors = True


def _stderr_is_terminal() -> bool:
    try:
        return sys.stderr is not None and sys.stderr.isatty()
    except (AttributeError, OSError, ValueError):
        return False


def _show_version(value: bool) -> None:
    if value:
        _emit(f"LEAS {service.leas_version()}")
        raise typer.Exit()


@dataclass(frozen=True)
class Options:
    root: Path
    state: Path | None
    timeout: float
    timeout_chosen: bool = True

    def target(self) -> service.Target:
        if self.state is None:
            raise typer.BadParameter("Specify --state before the command.")
        return service.Target.resolve(self.root, self.state, self.timeout)

    def paths(self) -> tuple[Path, Path]:
        target = self.target()
        return target.root, target.state


class Format(StrEnum):
    JSON = "json"
    HTML = "html"


class FindingFilter(StrEnum):
    OPEN = "open"
    RESOLVED = "resolved"
    ALL = "all"


@app.callback()
def options(
    ctx: typer.Context,
    # Access failures belong to the operational error path, not Typer's usage errors.
    root: Annotated[Path, typer.Option(
        readable=False, parser=websetup.read_folder, help="Application directory to read.",
    )] = Path("."),
    state: Annotated[Path | None, typer.Option(
        readable=False, parser=websetup.read_folder, help="Trusted external state directory.",
    )] = None,
    timeout: Annotated[float, typer.Option(help="Local snapshot budget in seconds.")] = 30.0,
    version: Annotated[bool, typer.Option(
        "--version", callback=_show_version, is_eager=True, help="Show the LEAS version and stop.",
    )] = False,
) -> None:
    if not math.isfinite(timeout) or timeout <= 0:
        raise typer.BadParameter("The timeout must be finite and positive.", param_hint="--timeout")
    source = ctx.get_parameter_source("timeout")
    chosen = source is not None and source.name != "DEFAULT"
    ctx.obj = Options(root, state, timeout, chosen)
    if ctx.invoked_subcommand is None:
        if not _stdin_is_interactive() or authority.is_agent():
            _emit(ctx.get_help(), err=True)
            raise typer.Exit(2)
        _guided(ctx)


def _chosen(ctx: typer.Context, name: str) -> bool:
    """Whether the person gave this option, rather than leaving its default."""
    source = ctx.get_parameter_source(name)
    return source is not None and source.name != "DEFAULT"


def _emit(text: str, *, err: bool = False, committed: bool = False) -> None:
    stream = sys.stderr if err else sys.stdout
    try:
        if stream is None:
            raise OSError
        line = text + "\n"
        buffer = getattr(stream, "buffer", None)
        if buffer is not None:
            # Bypass the pipe code page and avoid a second failed flush at interpreter exit.
            stream.flush()
            sink = getattr(buffer, "raw", buffer)
            remaining = memoryview(line.encode("utf-8"))
            while remaining:
                written = sink.write(remaining)
                if not written:
                    raise OSError
                remaining = remaining[written:]
        elif stream.write(line) != len(line):
            raise OSError
        stream.flush()
    except (OSError, ValueError):
        if committed:
            raise LeasError("Output failed after committing state; inspect state before retrying.") from None
        raise LeasError("The command output could not be written.") from None


def _json(data: Contract | dict[str, object], *, err: bool = False, committed: bool = False) -> None:
    value = data.model_dump_json() if isinstance(data, Contract) else json.dumps(data, ensure_ascii=False)
    _emit(value, err=err, committed=committed)


def _scan_timeout(value: float) -> float:
    if not math.isfinite(value) or not 0 < value <= MAX_SCAN_TIMEOUT:
        raise typer.BadParameter(
            f"The scan timeout must be greater than 0 and at most {MAX_SCAN_TIMEOUT:.0f} seconds.",
            param_hint="--scan-timeout",
        )
    return value


def _pairs(values: list[str] | None, option: str) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for value in values or ():
        key, separator, item = value.partition("=")
        if not separator or not key or not item or key in pairs:
            raise typer.BadParameter("Use unique NAME=VALUE pairs.", param_hint=option)
        pairs[key] = item
    return pairs


def _typed(prompt: str, action: str, *, optional: bool = False) -> str:
    """Read a trust decision typed by a human at a terminal; scripts and agents cannot answer."""
    authority.require_operator()
    try:
        if not _stdin_is_interactive():
            raise LeasError(f"{action} requires interactive confirmation in a terminal.")
        with redirect_stdout(sys.stderr):
            if optional:
                return typer.prompt(prompt, default="", show_default=False, err=True)
            return typer.prompt(prompt, err=True)
    except (typer.Abort, EOFError, KeyboardInterrupt, OSError, ValueError):
        raise LeasError(f"{action} was interrupted; nothing was recorded.") from None


def _confirm(expected: str, prompt: str, action: str) -> None:
    """Require a human at a terminal to type the exact subject of a trust decision."""
    if _typed(prompt, action).strip() != expected:
        raise LeasError(f"{action} was not confirmed; nothing was recorded.")


def _assessment(options: Options) -> Assessment:
    return service.read_view(options.target()).assessment


def _environment(store: Store, name: str | None) -> Environment | None:
    if name is None:
        return None
    environment = store.environments().get(name)
    if environment is None:
        raise LeasError("The requested environment is not registered; see 'leas env list'.")
    return environment


def _run_scan(
    store: Store, target: service.Target, policy: engine.Policy, snapshot: Snapshot,
    requirement: Requirement, registration: ToolRegistration, environment: Environment | None,
    scan_timeout: float, progress: Callable[[str], None] | None = None, fit: bool = False,
) -> None:
    if fit:
        # No time was chosen, so a large project gets the time its size is likely to need.
        adapter = registry.adapter(registration.tool)
        needed = min(MAX_SCAN_TIMEOUT, adapter.time_needed(requirement.method, frozenset(snapshot.digests)))
        if needed > scan_timeout:
            scan_timeout = math.ceil(needed)
            if progress is not None:
                local = registry.authorization(requirement.method) == Authorization.LOCAL
                why = "the project is large" if local else "this test can take that long"
                progress(
                    f"allowing up to {execute.elapsed(scan_timeout)} because {why} "
                    "(choose another limit with --scan-timeout SECONDS)"
                )
    # The tool runs outside any transaction; its result is recorded atomically afterwards.
    outcome = execute.scan(
        requirement=requirement, policy_fingerprint=policy.fingerprint, root=target.root,
        snapshot=snapshot, key=store.key, registration=registration, environment=environment,
        runs=target.state / service.RUNS, timeout=scan_timeout, stage_timeout=target.timeout,
        progress=progress,
    )
    with store.transaction(write=True):
        store.record_scan(outcome.evidence, outcome.findings, outcome.artifact)
    if outcome.evidence.observation in {Observation.TOOL_FAILED, Observation.TOOL_UNAVAILABLE, Observation.INCOMPLETE}:
        label = quickstart.METHOD_TOOL_LABELS.get(requirement.method, requirement.method.value)
        _log(f"ERROR: {label} did not complete: {outcome.evidence.detail or 'no scanner detail available'}")


ExcludeOption = Annotated[list[str] | None, typer.Option(
    "--exclude",
    help="Leave an entry name (such as node_modules) or root-relative path (such as apps/mobile) "
    "out of the snapshot; repeatable. Excluded content is not verified by any method.",
)]


PROBE_TIMEOUT = 120.0


def _log(text: str) -> None:
    _emit(text, err=True)


def _trust_new_tools(
    store: Store, target: service.Target, statuses: list[quickstart.ToolStatus]
) -> list[quickstart.ToolStatus]:
    """Let a human approve newly found scanners once; scripts and agents can never do this."""
    pending = [status for status in statuses if status.state == "found"]
    if not pending:
        return statuses
    if not _stdin_is_interactive():
        _log(
            "Found scanner programs that are not trusted yet: "
            f"{', '.join(status.label for status in pending)}. Run 'leas scan' in a terminal "
            "so a person can approve them; until then their checks are marked as not checked."
        )
        return statuses
    digests: dict[ToolId, str] = {}
    for status in pending:
        candidate = status.candidate
        assert candidate is not None
        try:
            digests[status.tool] = registry.digest_path(candidate.executable.resolve(strict=True))
        except (OSError, RuntimeError, RegistrationError):
            raise LeasError(f"{status.label} could not be read; nothing was trusted.") from None
    _log(quickstart.trust_prompt(pending, digests))
    answer = _typed(
        "Type yes to trust these programs, or just press Enter to skip them", "Scanner approval",
        optional=True,
    )
    if answer.strip().lower() != "yes":
        _log("Skipped. Those checks will be marked as not checked.")
        return statuses
    updated: dict[ToolId, quickstart.ToolStatus] = {}
    for status in pending:
        candidate = status.candidate
        assert candidate is not None
        try:
            registration = _pin_tool(
                store, target, status.tool,
                RegistrationRequest(candidate.executable, candidate.data_dir, {}, {}),
                digests[status.tool], PROBE_TIMEOUT,
            )
        except LeasError as error:
            updated[status.tool] = quickstart.ToolStatus(
                status.tool, status.label, "problem", f"{status.label} was found but cannot be used: {error}",
            )
        else:
            updated[status.tool] = quickstart.ToolStatus(
                status.tool, status.label, "ready", f"{status.label} {registration.version}",
                None, registration,
            )
    return [updated.get(status.tool, status) for status in statuses]


def _announce(requirement: Requirement) -> None:
    label = quickstart.METHOD_TOOL_LABELS.get(requirement.method, requirement.method.value)
    _log(f"  running {label} ...")


def _step(text: str) -> None:
    _log(f"    {text}")


def _reading(files: int, size: int) -> None:
    _log(f"  still reading project files: {files:,} read so far ({size / 1024**2:,.0f} MB)")


def _unfinished_scan(store: Store) -> str | None:
    """When the last 'leas scan' of this project started but never finished, when it started."""
    with store.transaction():
        last = store.last_event("scan_started", "scan_finished")
    if last is None or last[0] != "scan_started":
        return None
    return last[1][:16].replace("T", " ") + " UTC"


def _stopped(target: service.Target, managed: bool) -> str:
    state = "" if managed else f" --state {websetup.shell_word(str(target.state))}"
    return (
        "You pressed Ctrl+C, so the scan stopped. The checks that finished were saved. "
        f"To run only the missing checks, type: leas{state} scan {websetup.shell_word(str(target.root))} --resume"
    )


def _removed_copies(count: int) -> None:
    if count:
        _log(f"Removed {count} private project {'copy' if count == 1 else 'copies'} left by an interrupted run.")


def _report_destination(target: service.Target, output: Path | None) -> Path:
    if output is not None:
        return _export_path(target, output)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    folder = quickstart.home() / "reports"
    for attempt in range(1, 100):
        name = quickstart.report_name(target.root, stamp if attempt == 1 else f"{stamp}-{attempt}")
        candidate = _export_path(target, folder / name)
        if not candidate.exists():
            return candidate
    raise LeasError("Too many reports were written in the same second; try again.")


@app.command()
def scan(
    ctx: typer.Context,
    path: Annotated[Path | None, typer.Argument(
        readable=False, parser=websetup.read_folder,
        help="Project folder to check; defaults to --root or the current folder.",
    )] = None,
    tools: Annotated[list[Path] | None, typer.Option(
        "--tools", readable=False, help="Extra folder to look in for scanner programs; repeatable.",
    )] = None,
    exclude: ExcludeOption = None,
    include_generated: Annotated[bool, typer.Option(
        "--include-generated", help="Include vendored and minified files. Set when first scanning with this state.",
    )] = False,
    scan_timeout: Annotated[float, typer.Option(help="Per-tool budget in seconds (default 900; the code check of a large project gets more).")] = DEFAULT_SCAN_TIMEOUT,
    output: Annotated[Path | None, typer.Option(
        "--output", readable=False, help="New private HTML report file; the default is the LEAS reports folder.",
    )] = None,
    open_report: Annotated[bool, typer.Option(
        "--open/--no-open", help="Open the report in your browser when finished.",
    )] = True,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON for scripts instead of text.")] = False,
    enforce: Annotated[bool, typer.Option("--gate", help="Exit 1 when the release gate is denied.")] = False,
    resume: Annotated[bool, typer.Option(
        "--resume", help="Keep the scanner results that are still current and run only the missing checks.",
    )] = False,
) -> None:
    """Check a project end to end: set up, run every available scanner and explain the result."""
    if not as_json:
        _for_person()
    _scan_timeout(scan_timeout)
    authority.require_operator()
    started = time.monotonic()
    options: Options = ctx.obj
    root = target_root(path if path is not None else options.root)
    managed = options.state is None
    if managed or output is None:
        quickstart.ensure_home()
    state = quickstart.project_state(root) if options.state is None else options.state
    target = service.Target.resolve(
        root, state, options.timeout if options.timeout_chosen else GUIDED_SNAPSHOT_TIMEOUT,
    )
    wanted = normalize_excludes(list(exclude or ()))
    destination = _report_destination(target, output)
    _log(f"LEAS {service.leas_version()} - checking {target.root}")
    if not target.state.exists():
        scope = tuple(dict.fromkeys((*quickstart.DEFAULT_EXCLUDES, *wanted)))
        # Read the project before its scope is fixed: a first check that fails must leave --exclude open.
        collect(
            target.root, secrets.token_bytes(32), target.timeout, normalize_excludes(scope), _reading, _log,
            include_generated=include_generated,
        )
        initialize(target.state, target.root, scope, include_generated=include_generated)
        _log(f"First check of this project. Results are kept privately in {target.state}")
    policy = engine.load_policy()
    run_id = secrets.token_hex(8)
    with open_store(target.state, target.root, writable=True) as store:
        # Only now is this folder known to be LEAS state, so only now may anything in it be deleted.
        removed = staging.remove_abandoned(target.state / service.RUNS)
        if managed:
            for database in (quickstart.home() / "projects").glob(f"*/{DB_NAME}"):
                if database.parent != target.state:
                    removed += staging.remove_abandoned(database.parent / service.RUNS)
        _removed_copies(removed)
        if (wanted and not set(wanted) <= set(store.excludes)) or (
            include_generated and not store.include_generated
        ):
            raise LeasError(
                "This project was first checked with a different scope, which cannot change. "
                f"To change it, delete the results folder {target.state} (this erases earlier results) "
                "and run 'leas scan' again."
            )
        unfinished = _unfinished_scan(store)
        if unfinished is not None:
            _log(f"The last scan of this project (started {unfinished}) did not finish. "
                 "The checks it finished were saved.")
            if not resume and _stdin_is_interactive():
                answer = _typed(
                    "Type yes to run only the missing checks, or just press Enter to run them all", "Resume",
                    optional=True,
                )
                resume = answer.strip().lower() == "yes"
            elif not resume:
                _log("Running every check again; add --resume to run only the missing ones.")
        with store.transaction():
            registered = {
                tool: item for tool, item in store.tools().items()
                if not quickstart.inside_project(item, target.root)
            }
        _log("Checking the approved scanner programs (this can take a minute)...")
        found = quickstart.find_candidates(target.root, tuple(tools or ()))
        statuses = _trust_new_tools(store, target, quickstart.plan_tools(registered, found))
        with store.transaction(write=True):
            earlier = store.last_finished_scan()
            store.record_event("scan_started", run_id, "{}")
    ready = [status.label for status in statuses if status.state == "ready"]
    for status in statuses:
        if status.state in {"problem", "blocked"}:
            _log(f"ERROR: {status.label} cannot run: {status.detail}")
    _log(f"Scanners ready: {', '.join(ready) or 'none'}. Running checks (the first run can take minutes)...")
    database = next((s.registration.data_dir for s in statuses if s.registration and s.registration.data_dir), None)
    age = provision.database_age_days(Path(database)) if database else None
    try:
        _run_audit(
            target, policy, None, scan_timeout, _announce, confine=True, resume=resume,
            fit=not _chosen(ctx, "scan_timeout"),
        )
    except KeyboardInterrupt:
        # Each finished check was recorded on its own; the running tool was stopped with its copy.
        raise LeasError(_stopped(target, managed)) from None
    with open_store(target.state, target.root, writable=True) as store, store.transaction(write=True):
        store.record_event("scan_finished", run_id, "{}")
    view = service.read_view(target, all_findings=True)
    built = engine.build_report(view.assessment, list(view.records))
    decision = engine.gate(view.assessment)
    # Read after the run, so the marks match the files as they are now; advice only.
    git = git_marks(built, gitindex.read_index(target.root))
    fresh = quickstart.new_findings(built, earlier)
    _export(destination, (
        render_html(built, leas_version=service.leas_version(), git=git, summaries=view.summaries,
                    fresh=quickstart.new_note(fresh)) + "\n"
    ).encode("utf-8"))
    seconds = time.monotonic() - started
    git_history = (target.root / ".git").exists()
    if as_json:
        data = quickstart.summary_data(
            built, decision, statuses, root=target.root, seconds=seconds,
            report_path=destination, excluded=built.excluded, database_age=age, git_history=git_history, git=git,
            fresh=fresh,
        )
        _json({"leas_version": service.leas_version(), **data}, committed=True)
    else:
        _emit(quickstart.summary_text(
            built, decision, statuses, root=target.root, seconds=seconds,
            report_path=destination, excluded=built.excluded, database_age=age, git_history=git_history, git=git,
            fresh=fresh,
        ), committed=True)
        if open_report and _stdin_is_interactive():
            import webbrowser

            webbrowser.open(destination.as_uri())
    if enforce and not decision.allowed:
        raise typer.Exit(1)


@app.command()
def setup(
    ctx: typer.Context,
    tools: Annotated[list[Path] | None, typer.Option(
        "--tools", readable=False, help="Extra folder to look in for scanner programs; repeatable.",
    )] = None,
    install: Annotated[bool, typer.Option(
        "--install", help="Download the missing scanners and refresh the vulnerability list, after you type yes.",
    )] = False,
) -> None:
    """Show the scanner programs LEAS can use on this computer; with --install, get the missing ones."""
    _for_person()
    root = target_root(ctx.obj.root)
    registered = {}
    state = quickstart.project_state(root) if ctx.obj.state is None else ctx.obj.state
    if state.exists():
        with open_store(service.Target.resolve(root, state, ctx.obj.timeout).state, root) as store:
            with store.transaction():
                registered = store.tools()
    search = quickstart.search_directories(root, tuple(tools or ()))
    extra = tuple(tools or ())
    statuses = quickstart.plan_tools(registered, quickstart.find_candidates(root, extra))
    if install and _install_missing(statuses):
        statuses = quickstart.plan_tools(registered, quickstart.find_candidates(root, extra))
    _emit(quickstart.setup_text(statuses, search, provision.installable()))


def _install_missing(statuses: list[quickstart.ToolStatus]) -> bool:
    """Install missing scanners after a person types yes; return whether anything was attempted."""
    authority.require_operator()
    available = provision.installable()
    missing = tuple(s.tool for s in statuses if s.state in ("missing", "blocked", "problem") and s.tool in available)
    age = provision.database_age_days(provision.database_path().parents[2])
    database = ToolId.OSV_SCANNER in available and (age is None or age >= 1)
    if not missing and not database:
        _log("All scanners LEAS can install are already here.")
        return False
    names = [quickstart.TOOL_LABELS[tool] for tool in missing]
    if database:
        names.append("today's list of known vulnerabilities")
    _log(
        f"LEAS will download: {', '.join(names)}.\n"
        "They come from the official project pages and are free to use. Programs are checked against built-in "
        "checksums. A full install needs about 1.5 GB of disk space. Nothing about your projects is sent."
    )
    answer = _typed("Type yes to download, or just press Enter to skip", "Scanner installation", optional=True)
    if answer.strip().lower() != "yes":
        _log("Skipped. Nothing was downloaded.")
        return False
    problems = provision.install(missing, database=database, log=_log)
    _log("Done." if not problems else f"Finished with {len(problems)} problem(s); run 'leas setup --install' to retry.")
    return True


@app.command("test-site")
def test_site(
    ctx: typer.Context,
    path: Annotated[Path | None, typer.Argument(
        readable=False, help="Project folder checked with 'leas scan'; defaults to --root or the current folder.",
    )] = None,
    tools: Annotated[list[Path] | None, typer.Option(
        "--tools", readable=False, help="Extra folder to look in for the website checkers; repeatable.",
    )] = None,
    env: Annotated[str | None, typer.Option(
        "--env", help="Saved test site to use; the default is the only one, else the one named local.",
    )] = None,
) -> None:
    """Prepare the website checks: approve the checkers, show the commands and offer to run them in order."""
    _for_person()
    authority.require_operator()
    options: Options = ctx.obj
    root = target_root(path if path is not None else options.root)
    state = quickstart.project_state(root) if options.state is None else options.state
    if not state.exists():
        raise LeasError("Run 'leas scan' on this project first; the website checks build on its results.")
    # Reading a large project can take minutes, as in 'leas scan'.
    target = service.Target.resolve(
        root, state, options.timeout if options.timeout_chosen else GUIDED_SNAPSHOT_TIMEOUT,
    )
    _log(f"LEAS {service.leas_version()} - preparing the website checks for {target.root}")
    statuses = websetup.find_web_tools(target.root, tuple(tools or ()))
    with open_store(target.state, target.root, writable=True) as store:
        with store.transaction():
            registered = {
                tool: item for tool, item in store.tools().items()
                if not quickstart.inside_project(item, target.root)
            }
            sites = store.environments()
        environment = _saved_site(sites, env)
        ready = _trust_web_tools(store, target, statuses, registered)
        saved = None if environment is None else websetup.SavedSite(
            environment, _registered_for_code(target, store, environment), tuple(sorted(sites)),
        )
    policy = engine.load_policy()
    _emit(websetup.next_steps(
        target.root, target.state, policy.requirements, ready, managed=options.state is None, saved=saved,
    ))
    _offer_site_steps(ctx, target, policy, ready, saved)


def _saved_site(sites: dict[str, Environment], chosen: str | None) -> Environment | None:
    """The saved test site to use: the chosen one, the only one, the one named local, or the first by name."""
    if chosen is not None:
        if chosen not in sites:
            saved = ", ".join(sorted(sites)) or "none yet"
            raise LeasError(f"No test site called {chosen} is saved (saved: {saved}). Leave out --env to set one up.")
        return sites[chosen]
    if not sites:
        return None
    return sites.get("local") if "local" in sites else sites[min(sites)]


def _registered_for_code(target: service.Target, store: Store, environment: Environment) -> bool:
    """Whether a saved test site was registered for the code as it is now; old registrations never were."""
    if environment.application_version is None:
        return False
    _log(f"Checking whether the code changed since the test site {environment.name} was saved...")
    version = collect(
        target.root, store.key, target.timeout, store.excludes, _reading, _log,
        include_generated=store.include_generated,
    ).version
    try:
        environments.require_build(environment, version)
    except LeasError:
        return False
    return True


def _offer_site_steps(
    ctx: typer.Context, target: service.Target, policy: engine.Policy, ready: dict[ToolId, str],
    saved: websetup.SavedSite | None,
) -> None:
    """Offer a person at a terminal to run the printed steps in order; every step still asks for its approval."""
    reading, active = websetup.site_checks(policy.requirements)
    if not any(engine.SCANNERS[item.method] in ready for item in (*reading, *active)):
        return
    # Scripts and AI agents only get the printed steps.
    if authority.is_agent() or not _stdin_is_interactive():
        return
    answer = _typed(
        "Type yes to run these steps now, one at a time (each step still asks for your approval), "
        "or press Enter to do them yourself", "Running the steps", optional=True,
    )
    if answer.strip().lower() != "yes":
        return
    try:
        _run_site_steps(target, policy, ready, saved, reading, active)
    except KeyboardInterrupt:
        raise LeasError(
            "You pressed Ctrl+C, so the steps stopped. The checks that finished were saved; "
            "the steps above show what is left."
        ) from None
    except LeasError as error:
        raise LeasError(f"{error} The steps above show how to go on.") from None
    _log("\nMaking one report with every result...")
    scan(
        ctx, path=target.root, tools=None, exclude=None, scan_timeout=DEFAULT_SCAN_TIMEOUT, output=None,
        open_report=True, as_json=False, enforce=False, resume=True,
    )


def _site_address(default: str) -> str:
    for _ in range(3):
        typed = _typed(
            f"Address of the test copy (press Enter for {default})", "The test site address", optional=True,
        ).strip()
        try:
            return environments.parse_base_url(typed or default)[0]
        except LeasError as error:
            _log(f"  {error} For example: {websetup.DEFAULT_SITE}")
    raise LeasError("No usable address was given; nothing was recorded.")


def _run_site_steps(
    target: service.Target, policy: engine.Policy, ready: dict[ToolId, str], saved: websetup.SavedSite | None,
    reading: list[Requirement], active: list[Requirement],
) -> None:
    environment = None if saved is None else saved.environment
    name = "local" if environment is None else environment.name
    _log("\nLEAS does not start your site. Start the test copy of your site now.")
    _typed("Press Enter when it is running", "Running the steps", optional=True)
    origin = _site_address(websetup.DEFAULT_SITE if environment is None else environment.base_url)
    if saved is not None and environment is not None and saved.bound and origin == environment.base_url:
        _log(f"Using the saved test site {name}; it was registered for the code as it is now.")
    else:
        _log(
            "Isolated means a throwaway copy on this computer or a private network: it allows attack and "
            "load tests. Never say yes for a live site."
        )
        isolated = _typed(
            "Type yes if this is an isolated test copy, or press Enter if it is not", "Environment registration",
            optional=True,
        ).strip().lower() == "yes"
        paths = ["/"] if environment is None else list(environment.paths)
        environment = _register_environment(target, name, origin, paths, isolated, target.root)
        _log(f"Saved the test site {name}.")
    for requirement in reading:
        _site_check(target, policy, ready, requirement, name)
    if not active:
        return
    if not environment.isolated:
        _log(f"The attack and load tests need an isolated test copy; {name} is not one, so they are left out.")
        return
    if any(engine.SCANNERS[item.method] in ready for item in active):
        answer = _typed("Type yes to also run the attack and load tests", "Attack and load testing", optional=True)
        if answer.strip().lower() != "yes":
            _log("Skipped the attack and load tests.")
            return
    for requirement in active:
        # Each one still asks the person to type the site's name (see _verify_scan).
        _site_check(target, policy, ready, requirement, name)


def _site_check(
    target: service.Target, policy: engine.Policy, ready: dict[ToolId, str], requirement: Requirement, env: str,
) -> None:
    """Run one website check like 'leas verify ID --env NAME' and say in one line how it went."""
    tool = engine.SCANNERS[requirement.method]
    label = websetup.check_label(requirement)
    if tool not in ready:
        _log(f"  {label}: not checked, because {websetup.WEB_LABELS[tool]} is not ready yet")
        return
    _announce(requirement)
    assessment = _verify_scan(
        target, policy, requirement, tool, env, DEFAULT_SCAN_TIMEOUT, fit=True, progress=_step,
    )
    result = next(item for item in assessment.requirements if item.requirement.id == requirement.id)
    _log(f"  {label}: {websetup.result_line(result)}")


def _trust_web_tools(
    store: Store, target: service.Target, statuses: list[websetup.WebToolStatus],
    registered: dict[ToolId, ToolRegistration],
) -> dict[ToolId, str]:
    """Show each website checker and let a person approve the ones found; return the ready ones."""
    ready: dict[ToolId, str] = {}
    pending: list[websetup.WebToolStatus] = []
    _log("Website checkers:")
    for status in statuses:
        registration = registered.get(status.tool)
        if registration is not None:
            ready[status.tool] = registration.version
            _log(f"  ready:   {status.label} {registration.version} (already approved)")
        elif status.state == "found":
            pending.append(status)
            _log(f"  found:   {status.detail}")
        else:
            _log(f"  missing: {status.label} - {status.detail}")
    if not pending:
        return ready
    if not _stdin_is_interactive():
        _log(
            f"Not approved: {', '.join(status.label for status in pending)}. Run 'leas test-site' in a terminal "
            "so a person can approve them."
        )
        return ready
    digests: dict[ToolId, str] = {}
    for status in pending:
        candidate = status.candidate
        assert candidate is not None
        try:
            digests[status.tool] = registry.digest_path(candidate.executable.resolve(strict=True))
        except (OSError, RuntimeError, RegistrationError):
            raise LeasError(f"{status.label} could not be read; nothing was trusted.") from None
    _log(websetup.trust_prompt(pending, digests))
    answer = _typed(
        "Type yes to trust these programs, or just press Enter to skip them", "Website checker approval",
        optional=True,
    )
    if answer.strip().lower() != "yes":
        _log("Skipped. Nothing was approved.")
        return ready
    for status in pending:
        candidate = status.candidate
        assert candidate is not None
        request = RegistrationRequest(
            candidate.executable, None, dict(candidate.components), dict(candidate.settings),
        )
        try:
            registration = _pin_tool(store, target, status.tool, request, digests[status.tool], PROBE_TIMEOUT)
        except LeasError as error:
            _log(f"  {status.label} was found but cannot be used: {error}")
        else:
            ready[status.tool] = registration.version
            _log(f"  approved: {status.label} {registration.version}")
    return ready


def _last_project(update: Path | None = None) -> Path | None:
    """The project checked last, so that a repeat check needs only Enter. A convenience, never trusted."""
    note = quickstart.home() / "last-project.txt"
    try:
        if update is not None:
            note.write_text(str(update), encoding="utf-8")
            return update
        path = Path(note.read_text(encoding="utf-8").strip())
        return path if path.is_absolute() and path.is_dir() else None
    except (OSError, ValueError):
        return None


def _ask_project() -> Path:
    last = _last_project()
    _log("Which project do you want to check?")
    _log("  Drag the project folder into this window (or paste its path) and press Enter.")
    if last is not None:
        _log(f"  Or just press Enter to check this one again: {last}")
    while True:
        typed = _typed("Project folder", "The check", optional=True)
        chosen = quickstart.typed_folder(typed)
        if chosen is None and last is not None and not typed.strip():
            return last
        if chosen is None:
            _log("  Please give the project folder, for example C:\\projects\\my-shop")
        elif not chosen.is_dir():
            _log(f"  This folder does not exist: {chosen}")
        elif chosen.resolve() in (Path(chosen.anchor).resolve(), Path.home().resolve()):
            _log("  That is a whole disk or user folder. Please choose the folder of one project.")
        else:
            return chosen.resolve()


def _guided(ctx: typer.Context) -> None:
    """The whole journey for a person: pick a project, get the scanners, scan, read the report."""
    _for_person()
    code = 0
    try:
        _log(f"\nLEAS {service.leas_version()} - checks a project for leaked keys, vulnerable packages and risky code")
        _log("Everything runs on this computer. Your files are not changed.\n")
        quickstart.ensure_home()
        root = _ask_project()
        statuses = quickstart.plan_tools({}, quickstart.find_candidates(root))
        if any(s.state == "missing" and s.tool in provision.installable() for s in statuses):
            _log("\nSome scanners are not installed yet. Without them LEAS can check very little.")
            _install_missing(statuses)
        _last_project(root)
        _log("")
        scan(ctx, path=root, tools=None, exclude=None, output=None, scan_timeout=DEFAULT_SCAN_TIMEOUT,
             open_report=True, as_json=False, enforce=False)
    except LeasError as error:
        _log(f"\nLEAS stopped: {error}")
        code = 3
    if code:
        raise typer.Exit(code)


@app.command()
def init(ctx: typer.Context, exclude: ExcludeOption = None) -> None:
    """Initialize state outside the application directory; the scope is fixed from then on."""
    root, state = ctx.obj.paths()
    initialize(state, root, tuple(exclude or ()))
    _json({"schema_version": SCHEMA_VERSION, "initialized": True}, committed=True)


def _discovery_text(result: DiscoveryResult) -> str:
    lines = [f"Files scanned: {result.files_scanned}"]
    if result.technologies:
        lines.append("Technologies detected (files that triggered each, at most 5 shown):")
        lines.extend(
            f"  {technology.value}: {', '.join(result.signals.get(technology, ()))}"
            for technology in result.technologies
        )
    else:
        lines.append("Technologies detected: none")
    lines.append(
        f"Excluded from the snapshot and not verified: {', '.join(result.excluded)}"
        if result.excluded else "Excluded from the snapshot: none"
    )
    lines.append(
        "Suggested exclusions (advisory; scope is fixed at init, a different scope needs a new state directory)"
    )
    if result.suggested_exclusions:
        lines.extend(
            f"  {item.path} ({item.files} {'file' if item.files == 1 else 'files'}): {item.reason}"
            for item in result.suggested_exclusions
        )
    else:
        lines.append("  none")
    return "\n".join(lines)


@app.command()
def discover(
    ctx: typer.Context, exclude: ExcludeOption = None,
    human: Annotated[bool, typer.Option("--human", help="Print readable text instead of JSON.")] = False,
) -> None:
    """Detect technology signals in the root and in nested workspaces, without creating state."""
    snapshot = collect(
        target_root(ctx.obj.root), secrets.token_bytes(32), ctx.obj.timeout, tuple(exclude or ())
    )
    result = DiscoveryResult(
        technologies=snapshot.technologies, files_scanned=len(snapshot.sizes), excluded=snapshot.excluded,
        signals={
            technology: tuple(sorted({clean_path(path) for path in paths}))
            for technology, paths in snapshot.signals.items()
        },
        suggested_exclusions=suggest_exclusions(snapshot.sizes, snapshot.excluded),
    )
    if human:
        _emit(_discovery_text(result))
    else:
        _json(result)


def _run_audit(
    target: service.Target, policy: engine.Policy, env: str | None, scan_timeout: float,
    progress: Callable[[Requirement], None] | None = None, confine: bool = False, resume: bool = False,
    fit: bool = False,
) -> tuple[Assessment, list[str]]:
    """Record built-in evidence and run every registered scanner that is allowed to run unattended.

    With resume, a scanner whose completed result still matches this exact snapshot, policy, tool and
    environment is kept, and so is an incomplete one that a person accepted; every other scanner check
    runs again. With fit, scan_timeout was not chosen,
    and a scanner may get more time on a large project.
    """
    attempted: list[str] = []
    reading = None if progress is None else _reading
    notice = None if progress is None else _log
    steps = None if progress is None else _step
    with open_store(target.state, target.root, writable=True) as store:
        snapshot = collect(
            target.root, store.key, target.timeout, store.excludes, reading, notice,
            include_generated=store.include_generated,
        )
        observations = engine.evaluate(policy, snapshot)
        with store.transaction(write=True):
            tools = store.tools()
            if confine:
                tools = {t: r for t, r in tools.items() if not quickstart.inside_project(r, target.root)}
            environment = _environment(store, env)
            if environment is not None:
                environments.require_build(environment, snapshot.version)
            store.write(observations)
            before = service.assess(store, policy, snapshot)[0] if resume else None
            current = set() if before is None else set(before.scanner_coverage.completed)
            # Running an accepted incomplete check again could end the acceptance without need.
            accepted = set() if before is None else {
                result.requirement.id for result in before.requirements if result.state == State.RISK_ACCEPTED
            } - current
        for requirement in policy.requirements:
            tool = engine.SCANNERS.get(requirement.method)
            if tool is None or tool not in tools or not engine.applies(requirement, snapshot):
                continue
            authorization = registry.authorization(requirement.method)
            # Active tests always need a separate, explicitly confirmed verify command.
            if authorization == Authorization.ACTIVE:
                continue
            if authorization == Authorization.PASSIVE and environment is None:
                continue
            if requirement.id in current:
                if progress is not None:
                    label = quickstart.METHOD_TOOL_LABELS.get(requirement.method, requirement.method.value)
                    _log(f"  keeping the finished {label} result")
                continue
            if requirement.id in accepted:
                if progress is not None:
                    label = quickstart.METHOD_TOOL_LABELS.get(requirement.method, requirement.method.value)
                    _log(f"  keeping the {label} result: it is not finished, but a person accepted that")
                continue
            if progress is not None:
                if resume and not attempted:
                    _log(
                        "  The checks that did not finish start again from the beginning: LEAS does not keep "
                        "their parts, because those can contain your code."
                    )
                progress(requirement)
            _run_scan(
                store, target, policy, snapshot, requirement, tools[tool],
                None if authorization == Authorization.LOCAL else environment, scan_timeout, steps, fit,
            )
            attempted.append(requirement.id)
        if attempted and collect(
            target.root, store.key, target.timeout, store.excludes, reading,
            include_generated=store.include_generated,
        ).version != snapshot.version:
            raise LeasError("Source changed during the audit; results were recorded for the earlier snapshot. Re-audit.")
        with store.transaction():
            assessment, _ = service.assess(store, policy, snapshot)
    return assessment, attempted


@app.command()
def audit(
    ctx: typer.Context,
    env: Annotated[str | None, typer.Option(
        "--env", help="Registered environment for passive dynamic methods; never used for active tests.",
    )] = None,
    scan_timeout: Annotated[float, typer.Option(help="Per-tool budget in seconds (default 900; the code check of a large project gets more).")] = DEFAULT_SCAN_TIMEOUT,
    enforce: Annotated[bool, typer.Option(
        "--gate", help="Include the gate decision and exit 1 when denied.",
    )] = False,
    human: Annotated[bool, typer.Option("--human", help="Show coverage and results as text.")] = False,
) -> None:
    """Record built-in evidence and run registered local (and, with --env, passive) scanners."""
    _scan_timeout(scan_timeout)
    target = ctx.obj.target()
    assessment, attempted = _run_audit(
        target, engine.load_policy(), env, scan_timeout, fit=not _chosen(ctx, "scan_timeout"),
    )
    decision = engine.gate(assessment)
    if human:
        _emit(_assessment_text(assessment, attempted), committed=True)
    elif enforce:
        _json({
            "schema_version": SCHEMA_VERSION, "attempted_scanners": attempted,
            "assessment": assessment.model_dump(mode="json"), "gate": decision.model_dump(mode="json"),
        }, committed=True)
    else:
        _json(assessment, committed=True)
    if enforce and not decision.allowed:
        raise typer.Exit(1)


@app.command()
def status(ctx: typer.Context, human: Annotated[bool, typer.Option("--human")] = False) -> None:
    """Show the current verification assessment."""
    assessment = _assessment(ctx.obj)
    if not human:
        _json(assessment)
        return
    _emit(_assessment_text(assessment))


def _assessment_text(assessment: Assessment, attempted: list[str] | None = None) -> str:
    table = Table("Requirement", "State", "Release-blocking", title="LEAS source baseline")
    for result in assessment.requirements:
        table.add_row(result.requirement.id, result.state, "yes" if result.requirement.release_blocking else "no")
    output = StringIO()
    Console(file=output, color_system=None).print(table)
    coverage = assessment.scanner_coverage
    completed = len(coverage.completed)
    lines = [
        output.getvalue().rstrip("\n"),
        f"Release gate: {'ALLOWED' if engine.gate(assessment).allowed else 'DENIED'}",
        f"Current scanner evidence: {completed} of {completed + len(coverage.pending)} "
        "applicable checks completed (not necessarily passed).",
    ]
    if assessment.not_checked:
        lines.append(f"Not checked, because LEAS cannot read it: {', '.join(assessment.not_checked)}.")
    if attempted is not None:
        lines.append(f"Scanner checks attempted this audit: {', '.join(attempted) or 'none'}.")
    for result in assessment.requirements:
        if result.requirement.id in coverage.pending:
            lines.append(f"{result.requirement.id} ({result.requirement.method}): {result.reason}")
    return "\n".join(lines)


@app.command("next")
def next_step(ctx: typer.Context) -> None:
    """Return the next unresolved requirement, its evidence contract and open findings."""
    view = service.read_view(ctx.obj.target())
    _json(engine.next_requirement(view.assessment, view.context.findings))


def _verify_scan(
    target: service.Target, policy: engine.Policy, requirement: Requirement, tool: ToolId,
    env: str | None, scan_timeout: float, fit: bool = False, progress: Callable[[str], None] | None = None,
) -> Assessment:
    authorization = registry.authorization(requirement.method)
    with open_store(target.state, target.root, writable=True) as store:
        snapshot = collect(
            target.root, store.key, target.timeout, store.excludes,
            None if progress is None else _reading, None if progress is None else _log,
            include_generated=store.include_generated,
        )
        with store.transaction():
            registration = store.tools().get(tool)
            environment = _environment(store, env)
        if engine.applies(requirement, snapshot):
            if registration is None:
                raise LeasError(
                    f"Register {tool.value} with 'leas tool register' before verifying this requirement."
                )
            if authorization == Authorization.LOCAL and environment is not None:
                raise LeasError("This method scans the source snapshot and takes no environment.")
            if authorization != Authorization.LOCAL and environment is None:
                raise LeasError("This method tests a running application; specify a registered --env.")
            if environment is not None:
                environments.require_build(environment, snapshot.version)
            if authorization == Authorization.ACTIVE:
                if environment is None or not environment.isolated:
                    raise LeasError("Active testing is restricted to isolated environments.")
                _confirm(
                    environment.name,
                    f"Active testing sends attack or load traffic to {environment.base_url}. "
                    f"Type {environment.name} to approve",
                    "Active testing",
                )
                with store.transaction(write=True):
                    store.record_event("active_scan_approved", requirement.id, json.dumps({
                        "requirement_id": requirement.id,
                        "environment": environment.name,
                        "environment_digest": execute.environment_digest(environment),
                        "approved_by": authority.principal(),
                        "approved_at": datetime.now(UTC).isoformat(),
                    }))
            _run_scan(
                store, target, policy, snapshot, requirement, registration, environment, scan_timeout,
                progress=progress, fit=fit,
            )
        with store.transaction():
            return service.assess(store, policy, snapshot)[0]


@app.command()
def verify(
    ctx: typer.Context,
    requirement_id: str,
    env: Annotated[str | None, typer.Option("--env", help="Registered environment for dynamic methods.")] = None,
    scan_timeout: Annotated[float, typer.Option(help="Tool budget in seconds (default 900; the code check of a large project gets more).")] = DEFAULT_SCAN_TIMEOUT,
) -> None:
    """Evaluate and record evidence for a single requirement."""
    _scan_timeout(scan_timeout)
    target = ctx.obj.target()
    policy = engine.load_policy()
    (requirement,) = policy.select(requirement_id)
    tool = engine.SCANNERS.get(requirement.method)
    if tool is not None:
        assessment = _verify_scan(
            target, policy, requirement, tool, env, scan_timeout, fit=not _chosen(ctx, "scan_timeout"),
        )
    else:
        if env is not None:
            raise LeasError("Built-in checks read the source snapshot and take no environment.")
        with open_store(target.state, target.root, writable=True) as store:
            snapshot = collect(
                target.root, store.key, target.timeout, store.excludes, include_generated=store.include_generated,
            )
            observations = engine.evaluate(policy, snapshot, requirement_id)
            with store.transaction(write=True):
                store.write(observations)
                assessment, _ = service.assess(store, policy, snapshot)
    result = next(value for value in assessment.requirements if value.requirement.id == requirement_id)
    _json({
        "schema_version": assessment.schema_version,
        "application_version": assessment.application_version,
        "policy_fingerprint": assessment.policy_fingerprint,
        "result": result.model_dump(mode="json"),
    }, committed=result.evidence is not None)


@app.command()
def findings(
    ctx: typer.Context,
    requirement: Annotated[str | None, typer.Option("--requirement", help="Limit to one requirement.")] = None,
    status_: Annotated[FindingFilter, typer.Option("--status", help="Finding lifecycle filter.")] = FindingFilter.OPEN,
) -> None:
    """List normalized scanner findings (redacted, without matched content)."""
    _json(service.findings(ctx.obj.target(), requirement, status_.value))


def _export_path(target: service.Target, output: Path) -> Path:
    try:
        destination = output.parent.resolve(strict=True) / output.name
    except (OSError, RuntimeError):
        raise LeasError("The output directory does not exist or cannot be resolved.") from None
    if output.name in ("", "..") or any(
        destination.is_relative_to(path) for path in (target.root, target.state)
    ):
        raise LeasError("Write exports outside the application and state directories.")
    authority.require_external_storage(destination.parent)
    return destination


def _export(destination: Path, content: bytes) -> None:
    try:
        authority.write_private_export(destination, content)
    except FileExistsError:
        raise LeasError("The output file already exists; choose a new path.") from None
    except OSError:
        raise LeasError("The private output file could not be written.") from None


def _saved_target(options: Options) -> service.Target:
    """The given --state, or else the results that 'leas scan' saved for the project in --root."""
    if options.state is not None:
        return options.target()
    root = target_root(options.root)
    state = quickstart.project_state(root)
    if not state.exists():
        raise LeasError(
            f"LEAS has no results for {root}. Run 'leas scan' on it first, or give --root with the project folder."
        )
    # Reading a large project can take minutes, as in 'leas scan'.
    return service.Target.resolve(
        root, state, options.timeout if options.timeout_chosen else GUIDED_SNAPSHOT_TIMEOUT,
    )


@app.command()
def artifact(
    ctx: typer.Context,
    requirement_id: str,
    output: Annotated[Path, typer.Option(
        "--output", readable=False, help="New private file outside the application, state and LEAS checkout.",
    )],
) -> None:
    """Export the retained artifact, such as an SBOM, from current scanner evidence.

    Without --state, it reads the results that 'leas scan' saved for the project in --root.
    """
    target = _saved_target(ctx.obj)
    policy = engine.load_policy()
    policy.select(requirement_id)
    destination = _export_path(target, output)
    with open_store(target.state, target.root) as store:
        snapshot = collect(
            target.root, store.key, target.timeout, store.excludes, include_generated=store.include_generated,
        )
        with store.transaction():
            assessment, _ = service.assess(store, policy, snapshot)
            stored = store.artifact(requirement_id)
    result = next(value for value in assessment.requirements if value.requirement.id == requirement_id)
    run = None if result.evidence is None else result.evidence.tool_run
    if run is None or run.artifact_sha256 is None or stored is None or stored[0] != run.artifact_sha256:
        raise LeasError("No artifact is bound to current evidence for this requirement; run verify first.")
    sha256, media_type, content = stored
    _export(destination, content)
    _json({
        "schema_version": SCHEMA_VERSION,
        "requirement_id": requirement_id,
        "application_version": assessment.application_version,
        "state": result.state.value,
        "sha256": sha256,
        "media_type": media_type,
        "bytes": len(content),
        "path": str(destination),
    })


@app.command()
def report(
    ctx: typer.Context,
    format_: Annotated[Format, typer.Option("--format", help="Report output format.")] = Format.JSON,
    output: Annotated[Path | None, typer.Option(
        "--output", readable=False, help="New private file outside the application, state and LEAS checkout.",
    )] = None,
) -> None:
    """Write a redacted JSON or HTML assessment to stdout or a new private file."""
    target = ctx.obj.target()
    destination = _export_path(target, output) if output is not None else None
    view = service.read_view(target, all_findings=True)
    built = engine.build_report(view.assessment, list(view.records))
    text = (
        render_html(
            built, leas_version=service.leas_version(), git=git_marks(built, gitindex.read_index(target.root)),
            summaries=view.summaries,
        )
        if format_ == Format.HTML else built.model_dump_json()
    )
    if destination is None:
        _emit(text)
        return
    content = (text + "\n").encode("utf-8")
    _export(destination, content)
    _json({"schema_version": SCHEMA_VERSION, "bytes": len(content)})


@app.command()
def ui(
    ctx: typer.Context,
    port: Annotated[int, typer.Option(min=0, max=65535, help="Loopback port; 0 picks a free one.")] = 0,
    open_browser: Annotated[bool, typer.Option(
        "--open/--no-open", help="Open the dashboard in the default browser.",
    )] = True,
) -> None:
    """Serve a read-only live dashboard on 127.0.0.1 until interrupted (Ctrl+C)."""
    import webbrowser

    from .dashboard import Dashboard, banner

    target = ctx.obj.target()
    # Fail before serving if the state cannot be read.
    with open_store(target.state, target.root):
        pass
    try:
        server = Dashboard(target, port)
    except OSError:
        raise LeasError("The dashboard could not listen on the requested loopback port.") from None
    with server:
        _emit(banner(server))
        if open_browser:
            webbrowser.open(server.url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


@app.command()
def gate(ctx: typer.Context) -> None:
    """Enforce blocking checks for the current source snapshot."""
    decision = engine.gate(_assessment(ctx.obj))
    _json(decision)
    if not decision.allowed:
        raise typer.Exit(1)


@app.command()
def doctor(ctx: typer.Context) -> None:
    """Describe implemented integrations; with --state, also check registered tools."""
    options = ctx.obj
    _json(service.doctor(None if options.state is None else options.target()))


@app.command()
def journal(ctx: typer.Context) -> None:
    """List the append-only decision journal (subjects and timestamps only)."""
    root, state = ctx.obj.paths()
    with open_store(state, root) as store:
        _json({"schema_version": SCHEMA_VERSION, "entries": store.journal()})


@app.command()
def mcp(ctx: typer.Context) -> None:
    """Serve read-only LEAS tools to an AI agent over stdio (Model Context Protocol)."""
    from .mcp import serve

    serve(ctx.obj.target())


def _pin_tool(
    store: Store, target: service.Target, tool: ToolId, request: RegistrationRequest, shown: str,
    probe_timeout: float,
) -> ToolRegistration:
    """Register a tool the human already approved, provided its bytes are still the ones shown."""
    run = staging.RunDirectory(target.state / service.RUNS)
    try:
        # Checked before the version probe, so a program swapped after approval is never started.
        if registry.digest_path(request.executable.resolve(strict=True)) != shown:
            raise LeasError("The executable changed after confirmation; it was not run or recorded.")
        run.create()
        registration = registry.register(
            tool, request, work=run.path, principal=authority.principal(), timeout=probe_timeout,
        )
    except RegistrationError as error:
        raise LeasError(str(error)) from None
    except OSError:
        raise LeasError("Private tool storage could not be prepared.") from None
    finally:
        run.remove()
    if registration.executable_sha256 != shown:
        raise LeasError("The executable changed after confirmation; nothing was recorded.")
    with store.transaction(write=True):
        store.save_tool(registration)
    return registration


@tool_app.command("register")
def tool_register(
    ctx: typer.Context,
    tool: ToolId,
    executable: Annotated[Path, typer.Argument(readable=False, help="Tool executable to pin by hash.")],
    data_dir: Annotated[Path | None, typer.Option(
        readable=False, help="Offline database or cache directory the tool requires.",
    )] = None,
    component: Annotated[list[str] | None, typer.Option(
        "--component", help="NAME=PATH of a file or directory the tool loads; pinned by hash.",
    )] = None,
    setting: Annotated[list[str] | None, typer.Option("--setting", help="Adapter setting NAME=VALUE.")] = None,
    probe_timeout: Annotated[float, typer.Option(help="Version probe budget in seconds.")] = 120.0,
) -> None:
    """Pin a scanner executable by SHA-256 after a human confirms the trust decision."""
    authority.require_operator()
    _scan_timeout(probe_timeout)
    target = ctx.obj.target()
    components = {name: Path(path) for name, path in _pairs(component, "--component").items()}
    settings = _pairs(setting, "--setting")
    with open_store(target.state, target.root, writable=True) as store:
        try:
            shown = registry.digest_path(executable.resolve(strict=True))
        except (OSError, RuntimeError, RegistrationError):
            raise LeasError("The executable does not exist or cannot be read.") from None
        _confirm(
            tool.value,
            f"LEAS will run {executable} (sha256 {shown}) as the operator. Type {tool.value} to trust it",
            "Tool registration",
        )
        registration = _pin_tool(
            store, target, tool, RegistrationRequest(executable, data_dir, components, settings),
            shown, probe_timeout,
        )
    _json({"schema_version": SCHEMA_VERSION, "tool": registration.model_dump(mode="json")}, committed=True)


@tool_app.command("list")
def tool_list(ctx: typer.Context) -> None:
    """Show registered tools as recorded; use doctor to re-verify their hashes."""
    root, state = ctx.obj.paths()
    with open_store(state, root) as store:
        with store.transaction():
            registrations = store.tools()
    _json({
        "schema_version": SCHEMA_VERSION,
        "tools": [item.model_dump(mode="json") for item in registrations.values()],
    })


@tool_app.command("remove")
def tool_remove(ctx: typer.Context, tool: ToolId) -> None:
    """Remove a registration; its evidence becomes stale, which only tightens the gate."""
    root, state = ctx.obj.paths()
    record = json.dumps({"tool": tool.value, "removed_at": datetime.now(UTC).isoformat()})
    with open_store(state, root, writable=True) as store:
        with store.transaction(write=True):
            removed = store.remove_tool(tool, record)
    _json({"schema_version": SCHEMA_VERSION, "tool": tool.value, "removed": removed}, committed=removed)


@env_app.command("add")
def env_add(
    ctx: typer.Context,
    name: str,
    url: Annotated[str, typer.Option("--url", parser=websetup.read_word, help="Origin such as http://127.0.0.1:3000.")],
    path: Annotated[list[str] | None, typer.Option(
        "--path", parser=websetup.read_word, help="URL path to test; repeatable.",
    )] = None,
    isolated: Annotated[bool, typer.Option(
        "--isolated", help="Disposable environment on loopback or a private address; permits active tests.",
    )] = False,
    build_root: Annotated[Path | None, typer.Option(
        "--build-root", readable=False, parser=websetup.read_folder,
        help="Source tree used to build the running app. Required to enable dynamic verification.",
    )] = None,
) -> None:
    """Register a test environment after a human confirms the target."""
    authority.require_operator()
    environment = _register_environment(ctx.obj.target(), name, url, path or ["/"], isolated, build_root)
    _json({"schema_version": SCHEMA_VERSION, "environment": environment.model_dump(mode="json")}, committed=True)


def _register_environment(
    target: service.Target, name: str, url: str, paths: list[str], isolated: bool, build_root: Path | None,
) -> Environment:
    """Save a test environment once a person types its name; shared by 'env add' and 'test-site'."""
    authority.require_operator()
    origin, host = environments.parse_base_url(url)
    if isolated and not environments.is_isolated_host(host):
        raise LeasError("An isolated environment must use localhost or a loopback or private IP address.")
    addresses = environments.resolve(host)
    if isolated and not all(environments.is_isolated_host(address) for address in addresses):
        raise LeasError("An isolated environment must resolve only to loopback or private addresses.")
    try:
        environment = Environment(
            name=name, base_url=origin, paths=tuple(dict.fromkeys(paths)), isolated=isolated,
            addresses=addresses, registered_by=authority.principal(), registered_at=datetime.now(UTC),
        )
    except ValidationError:
        raise LeasError(
            "Use a lowercase name (letters, digits, hyphens) and 1-50 paths starting with '/'."
        ) from None
    scope = "passive and active (attack and load)" if isolated else "passive"
    with open_store(target.state, target.root, writable=True) as store:
        build = target_root(build_root) if build_root is not None else None
        if build is not None:
            state_directory(target.state, build)
            version = _build_version(target, store, build)
            environment = environment.model_copy(update={"application_version": version})
            prompt = (
                f"Confirm {origin} serves a build of source snapshot {version} "
                f"and approve {scope} testing. LEAS cannot verify the running binary."
            )
        else:
            prompt = f"Register {origin} without a build binding. Testing is disabled until added with --build-root."
        _confirm(name, f"{prompt} Type {name} to confirm", "Environment registration")
        if build is not None and _build_version(target, store, build) != environment.application_version:
            raise LeasError("The build source changed during approval; register again.")
        with store.transaction(write=True):
            store.save_environment(environment)
    return environment


def _build_version(target: service.Target, store: Store, build: Path) -> str:
    version = collect(
        target.root, store.key, target.timeout, store.excludes, include_generated=store.include_generated,
    ).version
    if build != target.root and collect(
        build, store.key, target.timeout, store.excludes, include_generated=store.include_generated,
    ).version != version:
        raise LeasError("The build source does not match the application snapshot. Rebuild before registering.")
    return version


@env_app.command("list")
def env_list(ctx: typer.Context) -> None:
    """Show registered test environments."""
    root, state = ctx.obj.paths()
    with open_store(state, root) as store:
        with store.transaction():
            registered = store.environments()
    _json({
        "schema_version": SCHEMA_VERSION,
        "environments": [item.model_dump(mode="json") for item in registered.values()],
    })


@env_app.command("remove")
def env_remove(ctx: typer.Context, name: str) -> None:
    """Remove an environment; dependent evidence becomes stale, which only tightens the gate."""
    root, state = ctx.obj.paths()
    record = json.dumps({"environment": name, "removed_at": datetime.now(UTC).isoformat()})
    with open_store(state, root, writable=True) as store:
        with store.transaction(write=True):
            removed = store.remove_environment(name, record)
    _json({"schema_version": SCHEMA_VERSION, "environment": name, "removed": removed}, committed=removed)


@risk_app.command("accept")
def risk_accept(
    ctx: typer.Context,
    requirement_id: str,
    approver: Annotated[str, typer.Option(help="Accountable human approver.")],
    justification: Annotated[str, typer.Option(help="Reason and compensating controls.")],
    days: Annotated[int, typer.Option(help="Validity in days; capped by the policy.")],
) -> None:
    """Accept a current failure, or a code check Semgrep cannot finish, for a limited time.

    Without --state, it uses the results that 'leas scan' saved for the project in --root.
    """
    target = _saved_target(ctx.obj)
    root, state = target.root, target.state
    policy = engine.load_policy()
    policy.select(requirement_id)
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, target.timeout, store.excludes, include_generated=store.include_generated)
        with store.transaction():
            revision = store.revision(requirement_id)
            reviewed, _ = service.assess(store, policy, snapshot)
    details = engine.validate_review(
        policy, reviewed, requirement_id, approver=approver, justification=justification, days=days
    )

    result = next(item for item in reviewed.requirements if item.requirement.id == requirement_id)
    if engine.acceptable_gap(result) and result.evidence is not None:
        _log(
            f"This check is incomplete. {result.evidence.detail or ''}\n"
            "Accepting means that you know problems in those files can go unnoticed, and that you accept the "
            "issues that were found. The check will never be shown as passed. The acceptance ends when any "
            "file in the project changes."
        )
    # Neither the human prompt nor filesystem I/O should hold a SQLite write lock.
    _require_human_approval(requirement_id)
    policy = engine.load_policy()
    with open_store(state, root, writable=True) as store:
        snapshot = collect(root, store.key, target.timeout, store.excludes, include_generated=store.include_generated)
        if (snapshot.version, policy.fingerprint) != (
            reviewed.application_version, reviewed.policy_fingerprint
        ):
            raise LeasError("The application or policy changed during review; run verify first.")
        with store.transaction(write=True):
            now = datetime.now(UTC)
            current = engine.assess(
                policy, snapshot, store.read(), store.read_risks(), now, service.context(store)
            )
            acceptance = engine.accept_risk(
                policy, current, requirement_id, approver=details.approver,
                justification=details.justification, days=days, now=now,
            )
            store.save_approval(acceptance, reviewed_revision=revision)
    _json(
        {"schema_version": SCHEMA_VERSION, "risk_acceptance": acceptance.model_dump(mode="json")},
        committed=True,
    )


def _require_human_approval(requirement_id: str) -> None:
    _confirm(requirement_id, f"Type {requirement_id} to approve this risk acceptance", "Risk acceptance")


@risk_app.command("revoke")
def risk_revoke(ctx: typer.Context, requirement_id: str) -> None:
    """Remove a risk acceptance; this only tightens the gate and needs no approval."""
    target = _saved_target(ctx.obj)
    root, state = target.root, target.state
    engine.load_policy().select(requirement_id)
    record = json.dumps({
        "requirement_id": requirement_id,
        "revoked_at": datetime.now(UTC).isoformat(),
    })
    with open_store(state, root, writable=True) as store:
        revoked = store.revoke_risk(requirement_id, record)
    _json(
        {"schema_version": SCHEMA_VERSION, "requirement_id": requirement_id, "revoked": revoked},
        committed=revoked,
    )


@risk_app.command("list")
def risk_list(ctx: typer.Context) -> None:
    """Show recorded risk acceptances and whether each still applies to the current snapshot."""
    target = _saved_target(ctx.obj)
    root, state = target.root, target.state
    policy = engine.load_policy()
    with open_store(state, root) as store:
        snapshot = collect(root, store.key, target.timeout, store.excludes, include_generated=store.include_generated)
        with store.transaction():
            risks = store.read_risks()
            assessment, _ = service.assess(store, policy, snapshot)
    _json({
        "schema_version": SCHEMA_VERSION,
        "application_version": assessment.application_version,
        "risk_acceptances": [
            {
                "requirement_id": result.requirement.id,
                "applies": result.state == State.RISK_ACCEPTED,
                "state": result.state,
                "reason_code": result.reason_code,
                "reason": result.reason,
            }
            for result in assessment.requirements
            if result.requirement.id in risks
        ],
    })


def main() -> None:
    global _human_errors
    _human_errors = False
    try:
        app()
    except SystemExit as exc:
        # Typer translates Ctrl+C outside the approval prompt to exit 130.
        if exc.code != 130:
            raise
        message = (
            "You pressed Ctrl+C, so the command stopped before it finished. "
            "Check what was saved before you run it again."
        )
    except LeasError as exc:
        message = str(exc)
    except RegistrationError as exc:
        # Registration messages are fixed LEAS text, never tool output.
        message = str(exc)
    except (OSError, UnicodeError, TemplateError, ValidationError, AdapterError):
        message = "The local verification operation could not be completed."
    except Exception:
        # A defect must never surface as exit 1, which pipelines read as a gate denial.
        message = "An unexpected internal error occurred; no decision was made."
    else:
        return
    try:
        if _human_errors and _stderr_is_terminal() and not authority.is_agent():
            # A person reads this; scripts and agents, which read stderr through a pipe, get JSON.
            _emit(f"\nLEAS stopped: {message}", err=True)
        else:
            _json({"schema_version": SCHEMA_VERSION, "error": message}, err=True)
    except LeasError:
        # No diagnostic channel remains, but the process must still fail closed.
        raise SystemExit(3) from None
    raise SystemExit(3)


if __name__ == "__main__":
    main()
