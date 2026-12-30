# Contributing to LEAS

LEAS decides whether a release may go ahead, so a change that quietly makes the gate more permissive is a security defect even when every test passes. This guide explains how to set up, test and change LEAS in a way the maintainers can review.

- **Found a vulnerability?** Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
- **Licensing.** Read the [Community License](LICENSE.md), the [Business License notice](COMMERCIAL-LICENSE.md) and the [contribution grant](#contribution-grant) before submitting a change. Third-party notices are in [NOTICE](NOTICE).
- **Scope.** LEAS drives external scanners. It does not reimplement or bundle them. It downloads them only when a person types `yes`, with built-in checksums. A defect in a scanner belongs to that scanner's project.

Contents: [Reporting a bug or proposing a change](#reporting-a-bug-or-proposing-a-change) · [Development setup](#development-setup) · [Running the tests](#running-the-tests) · [Repository layout](#repository-layout) · [Conventions](#conventions) · [Security-sensitive code](#security-sensitive-code) · [Policy and baseline changes](#policy-and-baseline-changes) · [Adding a scanner adapter](#adding-a-scanner-adapter) · [Adding or changing a requirement](#adding-or-changing-a-requirement) · [Documentation](#documentation) · [Code review checklist](#code-review-checklist)

## Contribution grant

You keep ownership of your contribution. To submit code, documentation, tests or other original material for inclusion in LEAS, include this statement in your pull request:

> I have the right to submit this contribution and agree to the LEAS contribution grant in CONTRIBUTING.md.

By making that statement, you grant Le Lika AB a worldwide, perpetual, irrevocable, non-exclusive, royalty-free copyright license to use, reproduce, modify, create derivative works of, display, perform, distribute and sublicense your contribution as part of LEAS and its derivatives. This includes licensing it under the LEAS Community License and under separate paid business agreements, without further consent or payment to you.

Confirm that you have any necessary employer or client permission. Identify third-party material and its license separately; do not grant rights you do not hold. The grant applies only to material you intentionally submit for inclusion, not ordinary issue reports or questions. It gives you no additional right to run or distribute LEAS.

Maintainers: obtain and retain the statement from each contributor before merging. If permission or third-party terms are unclear, do not merge until they are resolved.

## Reporting a bug or proposing a change

- Search the existing issues first.
- For a bug, give the LEAS version (`leas --version`), the operating system and Python version, the command you ran, its exit code and the error message. A minimal synthetic project that reproduces the problem is worth more than a description.
- **Do not paste** state directories, `tool list` output (it holds local paths and an account identifier), reports about a private project, or anything that looks like a secret.
- For a new feature, or anything that changes what the gate decides, open an issue first. Agreeing on the behaviour is cheaper than reviewing a large patch.
- Keep a pull request to one logical change. Describe what changed and why, whether it affects gate decisions or recorded evidence, which tests you ran, on which platform and with which `LEAS_TEST_*` variables set.

Changes that contradict the design are unlikely to be accepted: LEAS uploading anything or downloading anything without a typed `yes`; an option that skips a typed confirmation or lets an agent approve something; honouring suppressions that the scanned project controls; storing matched secret values; or a path on which missing, stale or incomplete evidence can pass. (A person can accept, for a limited time, a code check that only Semgrep's own limits keep incomplete. It is then reported as an accepted risk, never as passed.)

## Development setup

LEAS needs CPython 3.12. The locked requirements target CPython 3.12 on Windows x64 and Linux x86-64 and install wheels only, so no compiler is needed. Run these commands from the repository root.

Windows (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install --only-binary=:all: --require-hashes -r requirements\qualification.txt
.venv\Scripts\python.exe -m pip install --no-deps --no-build-isolation -e .
.venv\Scripts\python.exe -m pip check
.venv\Scripts\leas.exe doctor
```

Linux:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements/qualification.txt
.venv/bin/python -m pip install --no-deps --no-build-isolation -e .
.venv/bin/python -m pip check
.venv/bin/leas doctor
```

- `requirements/runtime.txt` pins every runtime dependency with hashes. `requirements/qualification.txt` adds the test runner and the build tools that `--no-build-isolation` uses. `--require-hashes` makes pip reject anything that is not in the lock.
- `-e .` is an editable install, so `leas` and the tests run your working tree. `--no-deps` stops pip from resolving anything outside the lock.
- A plain `pip install -e ".[test]"` would resolve whatever versions the package index serves today. Results from such an environment are not comparable with the qualified one.
- `leas doctor` should print `"leas_version"` and the implemented integrations. It needs no state.
- To try a change by hand, use a throwaway project and a state directory outside the repository, as in the [tutorial](docs/getting-started.md). Never point LEAS at a project or state that you care about while you test a change.
- Changing a dependency means changing `pyproject.toml` and the lock files together, with hashes taken from the published wheels, and explaining the need and the licence in the pull request.
- Maintainers build and qualify releases; see [Build and qualify a release](docs/operations.md#build-and-qualify-a-release). Contributors do not need to build a wheel.

`.gitignore` covers `.venv/`, `__pycache__/` and the other local artefacts these commands produce.

## Running the tests

Run a focused selection while you work:

```powershell
.venv\Scripts\python.exe -I -B -m pytest -p no:cacheprovider -q tests\test_mcp.py
.venv\Scripts\python.exe -I -B -m pytest -p no:cacheprovider -q -k read_only tests\test_mcp.py
.venv\Scripts\python.exe -I -B -m pytest -p no:cacheprovider -q "tests/test_mcp.py::test_server_process_cannot_change_state"
```

On Linux use `.venv/bin/python`. `-I` runs Python in isolated mode, `-B` writes no bytecode and `-p no:cacheprovider` writes no `.pytest_cache`, so a run does not depend on or modify its surroundings.

Before you open a pull request, run the whole suite with the command that the release procedure uses:

```powershell
Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = '1'
$env:PYTHONDONTWRITEBYTECODE = '1'
.venv\Scripts\python.exe -I -B -m pytest -q -rs -p no:cacheprovider --basetemp FRESH_DIR tests
```

```sh
unset PYTHONPATH
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONDONTWRITEBYTECODE=1 \
  .venv/bin/python -I -B -m pytest -q -rs -p no:cacheprovider --basetemp FRESH_DIR tests
```

**`FRESH_DIR` must be a new, disposable directory: pytest may remove what it holds.** Use a different one for every run. On Windows, where long paths are disabled, keep it short (the ZAP live tests need paths under about 106 characters and fail early with a message otherwise). Without any live-scanner variable the whole suite takes a few minutes. `-rs` lists every skipped test with its reason.

### Live scanner tests

Parser and engine tests replay output captured from real scanner runs (`tests/fixtures/`) and always run. The live tests run real, operator-installed tools. A live test is **skipped when its variable is unset or empty**, and it **errors** when the variable names a path that does not exist, so a typo cannot pass as a skip. Nothing fabricates scanner results.

| Variable | Set it to | Used by | Qualified with |
| --- | --- | --- | --- |
| `LEAS_TEST_GITLEAKS` | The Gitleaks executable | `test_scanner_engine.py`, `test_gitleaks_stripe.py` | 8.30.1 |
| `LEAS_TEST_SEMGREP` | `python.exe` (in `Scripts`) or `bin/python` of a dedicated Semgrep virtual environment | `test_scanner_semgrep.py`, `test_semgrep_blocked_summary.py` | 1.185.0 |
| `LEAS_TEST_SEMGREP_RUNS` | Optional directory for the run directories. On Windows its 8.3 short path must leave each run's work directory at 79 characters or less | the same | |
| `LEAS_TEST_OSV` | The osv-scanner executable | `test_scanner_osv.py` | 2.3.8 |
| `LEAS_TEST_OSV_DB` | A directory holding `osv-scanner/npm/all.zip`, the offline npm database (the docstring of `test_scanner_osv.py` has the command that creates it) | the same | |
| `LEAS_TEST_TRIVY` | The trivy executable | `test_scanner_trivy.py` | 0.77.0 |
| `LEAS_TEST_SYFT` | The syft executable | `test_scanner_syft.py` | 1.58.0 |
| `LEAS_TEST_K6` | The k6 executable | `test_scanner_k6.py` | 2.4.0 |
| `LEAS_TEST_ZAP_JAVA`, `LEAS_TEST_ZAP_JDK`, `LEAS_TEST_ZAP_HOME` | The `java` executable inside the JDK, the JDK home directory and the ZAP directory that holds `zap-<version>.jar`. The tests are skipped when any of the three is missing | `test_scanner_zap.py` | ZAP 2.17.1 |
| `LEAS_TEST_NODE`, `LEAS_TEST_BROWSER_TOOLCHAIN` | A Node.js 20 or later executable, and a directory with `node_modules/playwright-core` and `node_modules/axe-core` installed with `npm install --ignore-scripts --no-bin-links`. The tests run only when both are set | `test_scanner_playwright.py` | |

The live browser tests use the installed Microsoft Edge (Playwright channel `msedge`) and never download a browser. Run live tests only with tool builds you have reviewed, because they run those programs with your privileges, exactly as `tool register` does. The ZAP and k6 live tests send attack and load traffic, but only to servers that the tests start on the loopback interface.

A skipped live test means that integration was not exercised on your machine. Say so in the pull request instead of presenting an adapter change as tested. The release procedure accepts a run only when nothing is skipped except the documented platform-only tests (POSIX permission tests on Windows; NTFS, Windows process and command-interpreter tests on Linux).

## Repository layout

| Path | Contents |
| --- | --- |
| `src/leas/cli.py` | The command-line application: global options, commands, confirmations and exit codes. |
| `src/leas/service.py` | Read-only operations shared by the CLI and the MCP server. |
| `src/leas/engine.py` | Policy loading and validation, evaluators, requirement states, staleness, risk acceptance and the gate. |
| `src/leas/store.py` | The state database: evidence, findings, registrations, risk acceptances and the append-only journal. |
| `src/leas/discovery.py` | Snapshot collection and hashing, exclusions and technology detection. |
| `src/leas/models.py` | The data contracts (Pydantic models) and enumerations. |
| `src/leas/authority.py` | Operator identity, the `LEAS_AGENT` refusal and owner-only storage. |
| `src/leas/environments.py` | Test-environment URL parsing and the isolation rule. |
| `src/leas/report.py`, `src/leas/templates/` | JSON and HTML reports. |
| `src/leas/dashboard.py` | The read-only loopback dashboard. |
| `src/leas/mcp.py` | The read-only Model Context Protocol server. |
| `src/leas/policy/baseline.yaml` | The 14 requirements of LEAS Baseline 2.0. |
| `src/leas/scanners/` | The adapter contract (`base.py`), registration (`registry.py`), execution (`execute.py`, `runner.py`, `staging.py`), one module per tool, and LEAS-owned configuration and scripts in `assets/`. |
| `tests/` | The pytest suite. `tests/fixtures/` holds output captured from real tool runs. |
| `requirements/` | The hash-pinned lock files. |
| `tools/` | `check_public.py` checks publication inputs, `qualify.py` checks a fresh installation, and `vendor_gitleaks_rules.py` with `gitleaks-leas-rules.toml` regenerates the packaged Gitleaks configuration. |
| `docs/` | Getting started, reference, scanners, architecture, operations and standards. |

## Conventions

These are visible in the existing code. Follow the style of the file you are editing.

- **Style.** Python 3.12, 4-space indentation, double-quoted strings, lines mostly under about 110 characters. Most modules start with `from __future__ import annotations`. No formatter or linter is configured, so do not reformat code you are not changing: the diff should show only your change.
- **Line endings.** The source and test files currently use CRLF line endings. Keep the line endings of the file you edit and never convert files in bulk: releases are built from the files byte for byte, so a conversion changes the release artifact.
- **Data contracts.** Data that crosses a trust boundary (project files, tool output, stored state, operator input) is validated by a model in `models.py`. Models derive from `Contract` (frozen, `extra="forbid"`) and use constrained string types and `StrEnum`s.
- **Errors.** A user-facing failure raises `LeasError` with a fixed message that LEAS wrote. Never put tool output, file content, a secret or text from an untrusted source into a message. The CLI turns an unexpected exception into exit code 3 ("An unexpected internal error occurred; no decision was made."), never into a gate decision.
- **Fail closed.** Anything missing, stale, incomplete, unparsable or unexpected must end as `blocked`, `not_tested`, `stale` or `failed`, never `passed`.
- **Running other programs.** Scanners run only through `scanners/runner.py`; `provision.py` uses `subprocess` only to install Semgrep. Commands are argument lists, never a shell string, and runs are time-bounded, output-bounded and killed as a process tree. Keep it that way.
- **No hidden network use.** LEAS uploads nothing. Only `provision.py` downloads, after a typed `yes` and with built-in checksums. Apart from that and the loopback dashboard, the only network activity of the process itself is the host-name lookup when a test environment is registered.
- **Secrets.** A matched secret value is never stored, logged or reported. A finding carries the rule, the file and the line. In tests, build secret-like strings at run time from fragments, as `tests/test_gitleaks_stripe.py` does, so that no file of the repository holds a realistic secret.
- **Windows and POSIX.** Platform-specific code is guarded with `sys.platform == "win32"`, and behaviour stays equivalent (owner-only modes `0700` and `0600` on POSIX, a protected ACL on Windows). Test both where you can, and skip a platform-only test with an explicit reason.
- **Comments.** Short comments that explain why, and a docstring at the top of a module. Do not narrate the code.
- **Tests.** `tests/` is not a package. Helpers are imported by name (`from scanner_support import live_tool, register, run_method`). `tests/builtin_policy.py` restricts the policy to the built-in checks so that they can be tested in isolation. Fixtures are real captured output with machine details replaced by a neutral placeholder; do not invent scanner output.

## Files intended for publication

Use only synthetic projects for fixtures. Review captured output, including logs, for identifying names, paths, URLs and operator data. Never copy a private project's reports into the test suite. Keep builds, working environments and private evidence separate from the clean copy used for publication.

When adding, renaming or removing files, review the corresponding entries in [the public inventory](tools/public-files.txt). Each line gives one relative directory (`.` for the root) followed by its literal file names, separated by spaces. No globs. List runtime data explicitly in [pyproject.toml](pyproject.toml) as well. Do not generate the list from a development tree or add files just to clear an error. Run the [publication checks](docs/operations.md#check-publication-inputs) on the clean tree and built wheel; the inventory itself and any changes to it require review.

## Security-sensitive code

A change in these areas needs tests in the same pull request. Include at least one case for hostile input or for a failure, not only the success path.

| Area | What it protects | The tests should cover |
| --- | --- | --- |
| `store.py` | The state database and the append-only journal | State changes that are journaled, the triggers that block updates and deletes, format-version handling, and that nothing sensitive is stored |
| `authority.py` and the confirmation flow in `cli.py` | Operator identity, the `LEAS_AGENT` refusal, typed confirmations, private storage | Refusal under `LEAS_AGENT`, without a terminal, with wrong text and on interruption; owner-only permissions on Windows and POSIX |
| `engine.py` and `policy/baseline.yaml` | The gate decision: which requirements apply, states, staleness and risk acceptance | Each state and transition, always in the fail-closed direction; the limits of risk acceptance |
| `discovery.py` | What is read and hashed, exclusions, and the technology signals that decide which requirements apply | Hostile layouts (links, reparse points, special or hard-linked files, oversized manifests, files that change while being read) and applicability for every signal |
| `scanners/` (`registry`, `runner`, `staging`, `execute`, adapters, `assets/`) | Hash-pinned execution of external programs on a verified private copy, strict parsing of untrusted output, neutralized suppressions | Malformed or hostile tool output, hash mismatch, timeouts, oversized output, an adapter that does not match its registration |
| `environments.py` | Test environments and the isolation rule that permits active testing | Accepted and refused hosts (names, literals, private, link-local and metadata addresses) and the re-check at scan time |
| `dashboard.py`, `mcp.py`, `report.py`, `templates/` | Surfaces that show untrusted text to people and agents, and the read-only guarantee | Escaping, no scripts, token and `Host` checks, refusal of writes, and no paths in errors |

## Policy and baseline changes

"Policy" here means everything that decides what a release must satisfy:

- `src/leas/policy/baseline.yaml`: requirements, thresholds, blocking class, applicability, risk-acceptance limits;
- the LEAS-owned scanner configuration in `src/leas/scanners/assets/`: the Gitleaks rules and allowlists, the Semgrep rules, the OSV-Scanner and Syft configuration, the k6 and browser scripts;
- the gate, state and staleness logic in `engine.py`, and the evaluator revision.

Such a change **needs maintainer review and must never weaken the release criteria silently.** Lowering a threshold, making a requirement non-blocking, raising a risk-acceptance ceiling, narrowing when a requirement applies, adding an allowlist, or widening an allowlist or exclusion must be:

1. named explicitly in the pull request description and in the [CHANGELOG](CHANGELOG.md), with the reason;
2. covered by a test that shows the intended effect and nothing broader. An allowlist must be scoped to a single rule, match the secret value only (never a path) and stay narrower than the rule; `tests/test_gitleaks_stripe.py` is a model.

Two mechanics to know about:

- **The policy fingerprint** is a SHA-256 over the baseline bytes and the evaluator revision (see `engine.parse_policy`). When it changes, every recorded piece of evidence becomes `stale` and every risk acceptance bound to the old fingerprint stops applying, so operators must scan again. Say so in the CHANGELOG. The examples in the documentation show a shortened fingerprint; refresh them. Maintainers record the new value in the test record in `docs/operations.md`.
- **Evidence is bound to the fingerprint, not to packaged configuration or an adapter's command line.** If a change can alter what a scan covers or finds (rules, allowlists, arguments, parsing), say so in the pull request. The maintainers decide whether the evaluator revision must change so that existing evidence goes stale. Do not change it casually: it forces every operator to scan again.

The packaged Gitleaks configuration `src/leas/scanners/assets/gitleaks/leas-gitleaks.toml` is generated and says "do not edit by hand". Change `tools/gitleaks-leas-rules.toml` or `LEAS_ALLOWLISTS` in `tools/vendor_gitleaks_rules.py`, then run `python tools/vendor_gitleaks_rules.py UPSTREAM_GITLEAKS_TOML`, where the argument is `config/gitleaks.toml` from the pinned Gitleaks tag. The script refuses a file that does not match the pinned SHA-256 and removes every path-based allowlist. Review the diff of the generated file.

## Adding a scanner adapter

An adapter turns a LEAS method into a fixed argument vector and turns the tool's result files back into raw findings. It never decides pass or fail: the engine applies the policy threshold. All tool output is untrusted input.

1. **Core registration.** In `models.py` add a `ToolId` member for a new tool and a `Method` member for each method.
2. **Registry.** In `scanners/registry.py` add entries to `_ADAPTERS` (module and class), `METHOD_TOOLS`, `METHOD_AUTHORIZATION` and `INTEGRATIONS`. The core, not the adapter, classifies a method as `local`, `passive` or `active`, and `registry.adapter()` refuses an adapter whose `tool` or `methods` differ from these tables ("An adapter does not match its core registration.").
3. **The adapter.** In `scanners/<tool>.py` subclass `Adapter` from `scanners/base.py`:
   - set the class attributes `tool`, `display_name`, `methods`, `supported_versions` (inclusive minimum, exclusive maximum) and, when the tool needs one, `requires_data_dir`;
   - implement `version_invocation` (a side-effect-free command that prints the version), `parse_version`, `prepare` (write LEAS-authored configuration under `context.work` and return the `Invocation`) and `interpret` (read the result files with bounded reads and return a `ScanResult`);
   - override `normalize` only when the tool takes components or settings, and reject bad input with `RegistrationError` and a fixed message.
4. **Rules for `prepare` and `interpret`.** Pass only arguments that LEAS controls. Use LEAS-authored configuration and neutralize the suppression and configuration files that the scanned project controls. Take finding titles from rule metadata, never from matched content. Report `complete=False` with a LEAS-written `detail` when the tool did not cover the required scope, so that zero findings from an incomplete scan can never read as a pass. Raise `AdapterError` on output that is malformed or unexpected; the scan is then recorded as `tool_failed`.
5. **Assets.** Put LEAS-owned configuration or scripts in `scanners/assets/<tool>/`. The package data already includes `scanners/assets/**/*`.
6. **Requirement.** A scanner method needs a requirement in `baseline.yaml` (next section). That is a policy change.
7. **Tests.** Add `tests/test_scanner_<tool>.py` with parser tests that replay captured output from real runs (`tests/fixtures/<tool>/`), plus live tests that call `live_tool("LEAS_TEST_<TOOL>")`. Add the variable to the table above and to the module docstring.
8. **Documentation.** Add a section to `docs/scanners.md` and a row to the scanner tables there and in `docs/reference.md`. Add the licence to `docs/standards.md` and, when anything is vendored, to `NOTICE`. Update `docs/architecture.md` and the CHANGELOG.

`tools/qualify.py` fails unless every scanner integration reports `implemented`, so a half-finished adapter cannot be released by accident.

## Adding or changing a requirement

Requirements live in `src/leas/policy/baseline.yaml` and are parsed by `engine.parse_policy`, which refuses a policy that:

- is empty or repeats an ID;
- gives a `finding_threshold` to a requirement that is not a scanner requirement, or omits it from one that is;
- lists `retest_conditions` that differ from what the engine enforces: `application_changed` and `policy_changed` for every method, plus `tool_changed` for a scanner method, plus `environment_changed` for a scanner method that is not `local`.

Each entry carries an ID of the form `LEAS-AREA-NNN`, a category, a description, a standard reference, a severity, `applies_when` (technologies; an empty list means always), the method, acceptance criteria, required evidence, `release_blocking`, the retest conditions, `risk_acceptance_max_days` (`null` prohibits risk acceptance) and, for a scanner method, `finding_threshold`. Cite an external standard by identifier and version only. Never copy its text.

- A new **built-in** check is, today, "a non-empty root file from a set of names" (`engine.CHECKS`). Anything richer needs a new evaluator in `engine.py`: discuss the design in an issue first.
- A new **scanner** requirement also needs the adapter described above.
- Adding or changing a requirement is a policy change (see above): the fingerprint changes and every operator must scan again. Add tests for each state it can reach, update the documentation that lists the requirements, and add a CHANGELOG entry.

## Documentation

- Write for the public: no personal names, e-mail addresses, machine or account names, absolute local paths, private repository or customer names, real findings or secret values. Use placeholders such as `PROJECT_DIR` and `STATE_DIR`.
- Document only behaviour you ran. Capture output from the real CLI, trim it where you say so, and shorten digests.
- Say which LEAS version a statement describes when it is version-specific.
- Use relative links, and keep them working.
- A user-visible change gets a [CHANGELOG](CHANGELOG.md) entry under the next version, in the existing style: a short summary, then bold, factual bullets, including known limitations.
- `README.md` is packaged as the long description of the wheel, so changing it changes the built artifact. Maintainers re-pin the reviewed wheel hash at release time.

## Code review checklist

For authors before they ask for review, and for reviewers:

- [ ] Every failure path stays closed. Missing, stale, partial, unparsable and unexpected input never produces `passed`, and an internal error ends as exit code 3, not as a gate decision.
- [ ] If the change alters what the gate allows, the pull request and the CHANGELOG say so, a test proves exactly that effect, and a maintainer has approved it.
- [ ] Error messages, journal entries and reports contain only fixed LEAS-written text and validated values. No tool output, file content, secret or untrusted path.
- [ ] No matched secret value or file content is stored, logged, printed or reported.
- [ ] External programs run only through `scanners/runner.py`: an argument list, no shell, a verified hash, time and output limits. Paths and settings come from the operator, not from the project.
- [ ] Untrusted input (project files, scanner output, environment responses, MCP messages, operator text) is bounded in size, parsed strictly and validated by a model.
- [ ] The agent and approval barriers still hold: `LEAS_AGENT` refusals, typed confirmations at a terminal, no option that skips a prompt, an MCP server that stays read-only.
- [ ] Behaviour is equivalent on Windows and POSIX wherever files, permissions, processes or paths are involved.
- [ ] Tests cover the new behaviour and at least one hostile or failure case. Live scanner tests were run, or the pull request says that they were not. Fixtures hold no realistic secret and no machine details.
- [ ] A new dependency is justified, pinned with hashes in `requirements/` and checked for licence compatibility.
- [ ] Documentation and CHANGELOG are updated; examples match real output and use placeholders instead of real paths, names and hosts.
- [ ] No unrelated reformatting and no line-ending churn.
