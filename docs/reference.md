# LEAS reference

The details behind the short [README](../README.md): every command, every rule of the release gate, and the controlled installation. To check a project you do not need this page.

Contents: [What LEAS is and is not](#what-leas-is-and-is-not) · [Implemented and planned](#implemented-and-planned) · [Platforms](#platforms) · [Install](#install) · [Quick start](#quick-start) · [Commands](#commands) · [How the gate decides](#how-the-gate-decides) · [Exit codes](#exit-codes) · [Scanner prerequisites](#scanner-prerequisites) · [Security model](#security-model) · [AI agents](#ai-agents)

## What LEAS is and is not

LEAS **is**:

- **A release gate.** A packaged policy of 14 requirements (secrets, static analysis, dependency vulnerabilities, SBOM, container configuration, web security, end-to-end page checks, accessibility, load and more) is evaluated against the current snapshot of your project. Every requirement ends in one explicit state, and the gate allows a release only when every release-blocking requirement is resolved.
- **A driver for other people's scanners.** LEAS runs Gitleaks, Semgrep, OSV-Scanner, Trivy, Syft, OWASP ZAP, Playwright with axe-core, and k6 as separate processes with LEAS-controlled configuration, and turns their output into normalized, redacted findings.
- **Local-first and read-only by default.** LEAS reads your project and writes only to its own state directory, which lives outside the project. Changing state, registering a tool or accepting a risk is a deliberate operator action.
- **Made for people and AI agents.** Commands print JSON, `leas next` tells an agent what to fix first, and a read-only MCP server lets an agent look but not touch.

LEAS **is not**:

- **A scanner.** It reimplements no scanner check and bundles no scanner. Apart from three built-in file checks (release notes, dependency lockfile, container definition), a finding exists only because a scanner that you registered reported it.
- **A service.** There is no account and no cloud. LEAS uploads nothing and sends nothing about your projects. The installer downloads LEAS's own libraries; scanners and the public vulnerability list are downloaded only after you type `yes`. Apart from that and its loopback dashboard, the only network activity of the LEAS process is the host-name lookup when you register a test environment; the scanners make their own connections.
- **A certification or a deployment approval.** The gate covers a source snapshot and a registered test environment. It does not verify what runs in production: the deployed-identity requirement (LEAS-OPS-001) is planned, not implemented.
- **A sandbox or an identity system.** Registered scanners run with your privileges and are not network-sandboxed, and a typed confirmation proves that someone sat at a terminal, not who they are. See the [security model](#security-model).
- **Proof that software is secure.** A pass is evidence from the checks that ran, within the limits of those checks. Excluded paths are not verified at all.

## Implemented and planned

| Area | Status | What exists today |
| --- | --- | --- |
| Requirement library and release gate | Implemented | 14 requirements in the packaged LEAS Baseline 2.0, 13 of which can be evaluated. The gate is fail-closed and the policy ships inside LEAS: it is not read from the project it assesses. |
| Built-in checks | Implemented | Release notes (LEAS-REL-001), Node.js lockfile (LEAS-DEP-001) and container definition (LEAS-CTR-001). |
| Scanner integrations | Implemented | Gitleaks, Semgrep, OSV-Scanner, Syft, Trivy (configuration scan), OWASP ZAP (baseline and active), Playwright, axe-core and k6. Each tool is pinned by hash at registration and runs with LEAS-controlled configuration and offline settings. Suppressions that the project controls (ignore files, inline allow comments) are not honoured. |
| Technology discovery | Implemented | Recognizes Next.js, React, Payload CMS, Node.js, JavaScript, MongoDB, PostgreSQL, Linux and Docker. Reads nested workspace manifests outside `node_modules` and detects nested container and Linux markers. Built-in lockfile and container checks still require root-level files. |
| Evidence, findings and the journal | Implemented | Normalized, redacted findings with an open and resolved lifecycle, the retained SBOM, and an append-only decision journal. |
| Risk acceptance | Implemented | Human-approved, time-limited exceptions for a whole failed requirement, bound to the exact failure. |
| Test environments | Implemented | Passive environments for ZAP baseline, Playwright and axe-core; isolated environments for active ZAP and k6 runs. |
| Reports, dashboard and AI interface | Implemented | JSON and self-contained HTML reports, the read-only dashboard (`leas ui`), `leas next`, and the read-only MCP server (`leas mcp`). |
| Deployed-artifact identity (LEAS-OPS-001) | Planned | No evaluator exists. The requirement is always `blocked` with reason `missing_evaluator`. It is not release-blocking, so the gate ignores it, and it cannot be risk-accepted. |
| Trivy image and root-filesystem scanning, host CIS checks | Planned | Only Trivy's configuration scan of Dockerfiles and infrastructure-as-code files exists. CIS benchmark content cannot be redistributed; see [standards.md](standards.md). |
| Signed attestations and signed, separately authenticated approvals | Planned | Approvals today are typed at a terminal and the approver name is not authenticated. |
| Hash-pinned browsers and network sandboxing of tool processes | Planned | The Edge or Chrome browser is not hash-pinned and scanners are not network-sandboxed. |
| Finding assignment workflows and per-finding risk acceptance | Planned | Risk acceptance covers a whole requirement. |

The authoritative list is [Implemented versus planned](architecture.md#implemented-versus-planned) in the architecture document.

## Platforms

| Platform | Status |
| --- | --- |
| Python | 3.12 or newer (`requires-python` is `>=3.12`). The locked dependencies and every qualification run use CPython 3.12. |
| Windows x64 | **Tested** with CPython 3.12 and the five code scanners. The website checks were last run with an earlier version. |
| Linux x86-64 with musl | **Not tested for this version.** Version 0.5.0 ran on Alpine Linux. |
| Linux x86-64 with glibc | **Not tested.** The locked requirements name glibc as well as musl, but no glibc distribution has been qualified. Run the test suite yourself before you rely on it. |
| macOS, Linux on ARM, Python 3.13 and 3.14 | **Not tested.** `requirements/install.txt` has locked libraries and `leas setup --install` has checksums for them, but nobody has run LEAS there yet. |
| Windows on ARM and other architectures | **Not supported.** |
| Windows with Smart App Control on | Works, but Windows sometimes refuses Semgrep's unsigned files. The source-code check is then shown as not finished and the release gate stays closed. |

See the [test record](operations.md#test-record) for what was really run.

## Install

Most people should use the installer described in [Start here](../README.md#start-here). It creates one private folder (`%LOCALAPPDATA%\LEAS` on Windows, `~/.local/share/leas` elsewhere). Running it again updates LEAS and keeps your results. To uninstall, delete that folder, the desktop icon and, on Windows, the LEAS entry in your user PATH.

The rest of this section is for controlled installations. LEAS needs Python 3.12 or newer and belongs in its own virtual environment. For anything that enforces a release decision, install LEAS and the scanners where the project's developers and agents cannot change them: see [Separate authorities first](operations.md#separate-authorities-first).

### From a release wheel

No release has been published yet, so this applies only to a wheel you built and checked yourself or, later, to a published one.

You need three things from the same release: the wheel (`leas-VERSION-py3-none-any.whl`), the SHA-256 that the release publishes for it, and the file `requirements/runtime.txt` from the matching source tag. Below, WHEEL_FILE is the path of the wheel, EXPECTED_SHA256 is the published digest and LEAS_ENV is the new virtual environment. Take the expected digest from a different place than the wheel itself, so that one compromised download location cannot vouch for itself.

**1. Verify the wheel before you install it.** The check exits with 0 when the digests match and with 1 when they differ. The comparison is case-sensitive, so give the digest in lowercase hexadecimal (`Get-FileHash` prints uppercase).

PowerShell:

```powershell
python -I -c "import hashlib,sys; sys.exit(hashlib.file_digest(open(sys.argv[1],'rb'),'sha256').hexdigest()!=sys.argv[2])" WHEEL_FILE EXPECTED_SHA256
$LASTEXITCODE
```

sh:

```sh
python3 -I -c 'import hashlib,sys; sys.exit(hashlib.file_digest(open(sys.argv[1],"rb"),"sha256").hexdigest()!=sys.argv[2])' WHEEL_FILE EXPECTED_SHA256
echo $?
```

Continue only if it printed `0`. Anything else means that the file is not the one that was published: do not install it.

**2. Install the wheel, then the locked dependencies.** The second command accepts only the exact files whose hashes are listed in `runtime.txt`.

PowerShell:

```powershell
python -m venv LEAS_ENV
LEAS_ENV\Scripts\python.exe -m pip install --no-deps --no-cache-dir WHEEL_FILE
LEAS_ENV\Scripts\python.exe -m pip install --only-binary=:all: --require-hashes -r requirements\runtime.txt
LEAS_ENV\Scripts\python.exe -m pip check
```

sh:

```sh
python3 -m venv LEAS_ENV
LEAS_ENV/bin/python -m pip install --no-deps --no-cache-dir WHEEL_FILE
LEAS_ENV/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements/runtime.txt
LEAS_ENV/bin/python -m pip check
```

**3. Check the installation.** `pip check` must report no broken requirements. `leas --version` prints the installed version. `leas doctor` needs no state and prints it as `leas_version` together with the integrations this installation implements.

PowerShell:

```powershell
LEAS_ENV\Scripts\leas.exe doctor
```

sh:

```sh
LEAS_ENV/bin/leas doctor
```

Activate the virtual environment or call `leas` by its full path.

On a machine without internet access, add `--no-index --find-links WHEELHOUSE` to both `pip install` commands, where WHEELHOUSE is a folder that holds the locked wheels. Maintainers and operators who build, qualify and pin a release follow [Build and qualify a release](operations.md#build-and-qualify-a-release).

### From source, for development

A source checkout is for contributors. It installs from the locked, hashed requirements and then the package in editable mode, from the repository root.

PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install --only-binary=:all: --require-hashes -r requirements\qualification.txt
.venv\Scripts\python.exe -m pip install --no-deps --no-build-isolation -e .
```

sh:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements/qualification.txt
.venv/bin/python -m pip install --no-deps --no-build-isolation -e .
```

[CONTRIBUTING.md](../CONTRIBUTING.md#development-setup) has the details, the test suite and the conventions. Do not use a plain `pip install .` for anything you rely on: it resolves whatever versions the package index serves today instead of the hash-locked ones.

## Quick start

This section shows the individual commands behind `leas scan`, for people who want full control or who set up a release pipeline. If you only want to check a project, [Start here](../README.md#start-here) is all you need.

This takes about five minutes and needs no scanner. It assumes that `leas` is on your `PATH` (see [Install](#install)). PROJECT_DIR is the project to assess. STATE_DIR is a **new** directory for LEAS's state: it must be outside the project, its parent must exist and the directory itself must not exist yet. Global options such as `--root` and `--state` go **before** the command. Quote paths that contain spaces.

**Already set up?** Run `leas --root PROJECT_DIR --state STATE_DIR audit --gate --human` for one command that collects configured local checks and enforces the gate. Add `--env NAME` for registered passive checks. The read-only `ui` dashboard shows the results. This does **not** install scanners, run active tests, or guarantee complete coverage. On a new project, start below.

**What ran?** With no tools registered, only the applicable built-in file checks run. This is not a vulnerability assessment. In `audit --gate` JSON, `attempted_scanners` is specific to this run; `assessment.scanner_coverage.completed` includes current evidence from earlier runs and can include failed requirements. Check `pending` for gaps. A historical finding without current evidence is not proof of a fix.

**Keep the results private.** Store state, exports and reports outside both the project and LEAS, in a private location that is not synced or published. Redaction does not anonymize paths, package inventories, operator notes or findings. Do not share a dashboard URL or send private output to an external agent.

**Reading the dashboard:** Start with **What to fix**, which lists the problems in order with the steps to solve them. For the evidence behind it, go to **What was found?** and select a category to see its records, locations and last observation dates. **Historical open** means an earlier result has not been reconfirmed or marked fixed. Under **Release blockers**, select a blocker and expand **Pass criteria and evidence**. A stale result requires fresh evidence, not necessarily a code change. The dashboard refreshes the view, not the scans. See the [report guide](getting-started.md#how-to-read-the-html-report).

The shortened examples use a small synthetic Next.js project with a lockfile and a Dockerfile but no changelog. Digests are shortened, and your project will give different results.

**1. Discover.** `discover` lists the technologies LEAS recognizes and creates no state. The technologies decide which requirements apply.

```text
leas --root PROJECT_DIR discover
```

```json
{"schema_version":2,"technologies":["Next.js","React","Node.js","Docker"],"files_scanned":4,"excluded":[]}
```

**2. Initialize.** `init` creates the state directory and fixes the scope. `--exclude node_modules` leaves installed dependencies out of the snapshot (repeat the option for other entries; drop it if you have nothing to exclude). **Excluded content is not verified by any method**, so exclude only what you do not ship. The scope cannot change later without a new state directory.

```text
leas --root PROJECT_DIR --state STATE_DIR init --exclude node_modules
```

```json
{"schema_version": 2, "initialized": true}
```

**3. Audit.** `audit` records the built-in evidence and runs the scanners you have registered, which is none yet. It prints the complete assessment as JSON; `status --human` shows the same decision as a table.

```text
leas --root PROJECT_DIR --state STATE_DIR audit
leas --root PROJECT_DIR --state STATE_DIR status --human
```

```text
              LEAS source baseline
┌───────────────┬────────────┬──────────────────┐
│ Requirement   │ State      │ Release-blocking │
├───────────────┼────────────┼──────────────────┤
│ LEAS-REL-001  │ failed     │ yes              │
│ LEAS-DEP-001  │ passed     │ yes              │
│ LEAS-CTR-001  │ passed     │ yes              │
│ LEAS-OPS-001  │ blocked    │ no               │
│ LEAS-SEC-001  │ not_tested │ yes              │
│ LEAS-SAST-001 │ not_tested │ yes              │
│ LEAS-SCA-001  │ not_tested │ yes              │
│ LEAS-SBOM-001 │ not_tested │ yes              │
│ LEAS-CTR-002  │ not_tested │ yes              │
│ LEAS-DAST-001 │ not_tested │ yes              │
│ LEAS-DAST-002 │ not_tested │ no               │
│ LEAS-E2E-001  │ not_tested │ yes              │
│ LEAS-A11Y-001 │ not_tested │ yes              │
│ LEAS-PERF-001 │ not_tested │ no               │
└───────────────┴────────────┴──────────────────┘
```

**4. Ask the gate.** `gate` exits with 0 when the release is allowed and with 1 when it is denied. Here it is denied:

```text
leas --root PROJECT_DIR --state STATE_DIR gate
```

```json
{"schema_version":2,"scope":"source_and_test_environment","application_version":"f7635304…","policy_fingerprint":"70566eec…","allowed":false,"blockers":["LEAS-REL-001","LEAS-SEC-001","LEAS-SAST-001","LEAS-SCA-001","LEAS-SBOM-001","LEAS-CTR-002","LEAS-DAST-001","LEAS-E2E-001","LEAS-A11Y-001"],"accepted_risks":[],"excluded":["node_modules"],"not_checked":[]}
```

This is the correct result, and it shows how LEAS reasons:

- LEAS-REL-001 is `failed` because the sample has no `CHANGELOG.md`. LEAS-DEP-001 and LEAS-CTR-001 are `passed` because a lockfile and a Dockerfile exist.
- The scanner requirements are `not_tested`, never `passed`: no scanner has run, so nothing is known, and a missing scanner is not a pass. If a scanner is registered but cannot run, its requirement is `blocked` (reason `tool_unavailable`) instead. Either way the gate stays closed until real evidence exists.
- LEAS-OPS-001 is `blocked` because deployed-artifact identity has no evaluator yet. It is not release-blocking, so it is not among the blockers, and neither are LEAS-DAST-002 and LEAS-PERF-001.

**5. Go on.**

- `next` returns the next unresolved requirement as JSON: its acceptance criteria, its evidence contract and its open findings. `findings` lists all open findings.

  ```text
  leas --root PROJECT_DIR --state STATE_DIR next
  leas --root PROJECT_DIR --state STATE_DIR findings
  ```

- Add a non-empty `CHANGELOG.md` and run `audit` again. LEAS-REL-001 then passes, and any evidence that you recorded before the change is `stale` until `audit` runs again.

- Write a self-contained HTML report (no scripts, no network requests). Use an existing private `OUT_DIR` outside the application, state and LEAS checkout. `--output` creates a new file, never overwrites one and prints just the schema version and byte count. Without it, `report` prints the report to stdout. Avoid shell redirection and transcript logging: those copies are not protected by LEAS.

  PowerShell:

  ```powershell
  leas --root PROJECT_DIR --state STATE_DIR report --format html --output OUT_DIR\report.html
  ```

  sh:

  ```sh
  leas --root PROJECT_DIR --state STATE_DIR report --format html --output OUT_DIR/report.html
  ```

- Open the same page as a live, read-only dashboard on `127.0.0.1`. `ui` prints a URL that contains a random token, so treat the URL as a credential. Press Ctrl+C to stop it.

  ```text
  leas --root PROJECT_DIR --state STATE_DIR ui --no-open
  ```

- Register the scanners you have installed. This is a trust decision that only a person at a real terminal can make: LEAS shows the tool's SHA-256 and asks you to type the tool's name. It refuses when input is piped or redirected, when `LEAS_AGENT` is set and when the typed text is wrong, and no option skips the prompt. See [scanners.md](scanners.md) for each tool and the [tutorial](getting-started.md#register-scanners) for a walk-through.

  ```text
  leas --root PROJECT_DIR --state STATE_DIR tool register gitleaks GITLEAKS_EXECUTABLE
  leas --root PROJECT_DIR --state STATE_DIR audit
  ```

The [tutorial](getting-started.md) covers all of this, and more, step by step on a sample project.

## Commands

Global options come before the command. `leas --version` prints the version and stops. Every command except `scan`, `test-site`, `artifact`, `setup`, `discover` and `doctor` needs `--state` (`scan`, `test-site` and `artifact` use the project's private per-user folder unless you give one). `--timeout` (default 30 seconds) is the budget for taking the local snapshot of the project, and `--scan-timeout` (default 900, at most 86,400 seconds) is the per-tool budget for `scan`, `audit` and `verify`. When you do not give `--scan-timeout`, the code check (Semgrep) gets 120 seconds plus 0.75 seconds per JavaScript or TypeScript file if that is more.

| Command | What it does | Writes state |
| --- | --- | --- |
| `scan [PATH] [--tools DIR] [--exclude NAME] [--scan-timeout SECONDS] [--output FILE] [--json] [--gate] [--no-open] [--resume]` | The one-command guided check: private setup, scanner discovery, a one-time typed approval of new scanners, every available local check, a plain-language summary and a private HTML report. Results live in the per-user LEAS folder (`%LOCALAPPDATA%\LEAS`, or `$XDG_DATA_HOME/leas`), or in `--state` when you give one. The scope (`--exclude`) is fixed by the first scan that can read the project. `--resume` keeps the results that are still current and runs only the missing checks; a check that did not finish starts again from the beginning. After an interrupted scan, LEAS offers this in a terminal. Places in files that Git does not track are marked "not in Git" (read from `.git/index`; Git is never run). | Yes |
| *(none)* | Typing `leas` alone, or using the desktop icon, asks for a project folder and then does the same as `scan`. | Yes |
| `test-site [PATH] [--tools DIR] [--env NAME]` | Prepare the website checks after a `scan`: find ZAP, Playwright with axe-core and k6, show each with its path and the start of its SHA-256 and pin them only after you type `yes` in a terminal, then print the next commands with this project's paths (start a test copy, `env add`, `verify`, `scan --resume`), quoted for Command Prompt and PowerShell. A saved test site is used (`--env` picks one; the default is the only one, else `local`, else the first by name) and is not registered again while it matches the code. In a terminal, after another typed `yes`, it runs the steps in order with their usual approvals and ends with `scan --resume`. It never starts your site. | Yes (approved checkers; with the steps, also the test site and results) |
| `setup [--tools DIR] [--install]` | List the scanner programs LEAS can use on this computer. `--install` downloads the missing ones and refreshes the vulnerability list, after you type `yes`. | No (`--install` writes to the LEAS tools folder) |
| `discover [--exclude NAME] [--human]` | Detect technology signals without creating state. | No |
| `init [--exclude NAME]` | Initialize the state outside the project and fix the scope. Run once per project. | Yes |
| `audit [--env NAME] [--gate] [--human]` | Record built-in evidence and run registered local scanners; with `--env`, also registered passive scanners. `--gate` enforces the decision. Never runs active tests. | Yes |
| `verify ID [--env NAME]` | Evaluate and record evidence for one requirement. The active methods (ZAP active scan, k6) run only here, against an isolated environment, after a typed approval. | Yes |
| `status [--human]` | Show the current assessment of every requirement. | No |
| `next` | Return the next unresolved requirement with its evidence contract and open findings. | No |
| `findings [--requirement ID] [--status open, resolved or all]` | List normalized scanner findings, redacted and without matched content. | No |
| `gate` | Enforce the blocking checks for the current snapshot: exit 0 allowed, exit 1 denied. | No |
| `report [--format json or html] [--output FILE]` | Write a redacted assessment with findings to stdout or a new private file. | No |
| `artifact ID --output FILE` | Export a retained artifact, such as an SBOM or a non-authoritative incomplete analysis summary, to a new private file outside the project, state and LEAS checkout. Without `--state` it reads the results of `leas scan` for `--root` or the current folder. The HTML report also shows a kept text summary under "Why this check did not finish". | No |
| `ui [--port N] [--no-open]` | Serve a read-only dashboard on 127.0.0.1 until Ctrl+C. | No |
| `journal` | List the append-only decision journal: subjects and timestamps only. | No |
| `doctor` | Describe the implemented integrations; with `--state`, also check the registered tools. | No |
| `risk accept ID`, `risk revoke ID`, `risk list` | Human-approved, expiring risk acceptance. `accept` needs `--approver`, `--justification` and `--days`. | `accept` and `revoke` |
| `tool register TOOL EXECUTABLE`, `tool list`, `tool remove TOOL` | Hash-pinned scanner registrations. `register` takes `--data-dir`, `--component NAME=PATH`, `--setting NAME=VALUE` and `--probe-timeout`. | `register` and `remove` |
| `env add NAME --url ORIGIN --build-root DIR`, `env list`, `env remove NAME` | Operator-approved test environments. `add` takes `--path` (repeatable) and `--isolated`. Without a build root the registration is disabled for testing. | `add` and `remove` |
| `mcp` | Serve read-only LEAS tools to an AI agent over stdio (Model Context Protocol). | No |

The tool names are `semgrep`, `gitleaks`, `osv-scanner`, `trivy`, `syft`, `zap`, `k6` and `playwright`. Commands print JSON (schema version 2) on standard output, except with `--human`, `report --format html` and `mcp` (JSON-RPC over stdio). Operational errors (exit code 3) are JSON on standard error, `{"schema_version": 2, "error": "..."}`, with one exception: when a person runs `scan` (without `--json`), `test-site`, `setup` or plain `leas` and standard error is a terminal, the same message is plain text (`LEAS stopped: ...`), unless `LEAS_AGENT` is set. Usage errors (exit code 2) are the usual command-line usage message. Prompts and diagnostics go to standard error too. The eleven commands that write state (`scan`, `test-site`, `init`, `audit`, `verify`, `risk accept`, `risk revoke`, `tool register`, `tool remove`, `env add` and `env remove`) are refused with exit code 3 in any process where `LEAS_AGENT` is set; see [AI agents](#ai-agents).

`audit --gate` returns `assessment`, `gate` and `attempted_scanners` (requirement IDs attempted this invocation). Compare this with `assessment.scanner_coverage.completed` and `.pending`: these reflect **current evidence**, including previous runs. A completed check can fail. A finding with `current_evidence: false` is historical or resolved, not proof of a current issue. A partial analysis remains blocked. What Semgrep, Trivy and OSV-Scanner did find is listed as current findings, but it never passes the check and never resolves an earlier finding. `not_checked` names code and packages in the project that no LEAS check can read, such as Python code; the gate reports it but does not deny because of it, unless LEAS can read none of the code.

## How the gate decides

`leas gate` evaluates the 14 requirements of the packaged policy against the **current** project:

1. LEAS reads the project, read-only and minus the exclusions you fixed at `init`, and computes the *application version*, a keyed digest of the exclusions and of the path and content of every file in the snapshot.
2. For each requirement it looks for recorded evidence that is bound to that application version, to the policy fingerprint, to the registered tool (its SHA-256) and, for dynamic methods, to the registered test environment. Evidence collected under anything else is `stale`.
3. Each requirement gets exactly one state from the table below. Programs should read `state` and `reason_code`, not the English text.
4. The gate **allows** the release only when every release-blocking requirement is resolved. `passed`, `not_applicable` and `risk_accepted` are resolved; every other state is not. Otherwise the gate denies and lists the blockers. LEAS-OPS-001, LEAS-DAST-002 and LEAS-PERF-001 are not release-blocking: they are recorded and shown but never hold the gate.

| State | Reason code | Meaning |
| --- | --- | --- |
| `passed` | none | Current, complete evidence meets the requirement. |
| `failed` | `check_failed` | Complete evidence shows that the requirement is not met. |
| `not_tested` | `missing_evidence` | No evidence is recorded yet, for example because the required tool is not registered. |
| `blocked` | `tool_unavailable` | A registered tool could not start or failed its integrity check. |
| `blocked` | `tool_failed` | The tool ran but did not complete: timeout, crash or output LEAS could not interpret. |
| `blocked` | `missing_coverage` | The check or scan did not cover the required scope. |
| `blocked` | `scope_lost` | A signal that was evaluated and blocking earlier has disappeared. |
| `blocked` | `missing_evaluator` | The method is planned, not implemented (LEAS-OPS-001). |
| `stale` | `stale_evidence` | The snapshot, the policy, the tool registration or the environment changed since the evidence was collected. |
| `risk_accepted` | `risk_accepted` | A permitted, current, human-approved exception for a current failure, or for a code check that only Semgrep's own limits keep incomplete. |
| `not_applicable` | `no_matching_signal` | No technology signal makes the requirement apply. |

A missing, unregistered, failing or timed-out scanner is never a pass, and zero findings count as a pass only when the scanner proves that it covered the whole scope. Stored evidence that is inconsistent with its findings, provenance or method is an operational error (exit 3), not a state.

**Risk acceptance.** `risk_accepted` is the only way an unmet blocking requirement can pass. Only a current `failed` result qualifies, never `not_tested` or `stale`. A `blocked` result qualifies only when it is a code check that is incomplete because of Semgrep's own limits (files that ran out of time also when tried again, or that Semgrep could not read) and nothing else is missing. A person confirms it at a terminal by typing the requirement ID, and records an approver, a justification of 20 to 1000 characters and a number of whole days. The policy caps the days: 30 for every requirement that allows an exception, and LEAS-DEP-001 and LEAS-OPS-001 prohibit exceptions altogether. The acceptance is bound to the exact failure: a new or changed finding, a changed project or a changed policy ends it, and it lapses on its expiry date. `risk revoke` removes it at once. See [Risk acceptance and expiry](getting-started.md#risk-acceptance-and-expiry).

The requirements of LEAS Baseline 2.0:

| Requirement | Verifies | Method | Applies when | Blocks the gate |
| --- | --- | --- | --- | --- |
| LEAS-REL-001 | A non-empty `CHANGELOG.md` at the project root | Built-in | Always | Yes |
| LEAS-DEP-001 | A dependency lockfile for a Node.js application | Built-in | Node.js | Yes |
| LEAS-CTR-001 | A container definition (a Dockerfile or a compose file) | Built-in | Docker | Yes |
| LEAS-OPS-001 | The running deployment matches the verified release artifact | None yet | Always | No |
| LEAS-SEC-001 | No credentials or other secrets in the snapshot | Gitleaks | Always | Yes |
| LEAS-SAST-001 | No high-risk insecure code patterns in JavaScript and TypeScript | Semgrep | Node.js or any JavaScript or TypeScript file; blocked when the project only has code in other languages | Yes |
| LEAS-SCA-001 | No dependency with a known high or critical vulnerability | OSV-Scanner | Node.js | Yes |
| LEAS-SBOM-001 | A software bill of materials for the snapshot | Syft | Node.js | Yes |
| LEAS-CTR-002 | No insecure container build configuration | Trivy | Docker | Yes |
| LEAS-DAST-001 | No passively observable security misconfiguration in the running web application | ZAP baseline | Next.js, React or Payload CMS | Yes |
| LEAS-DAST-002 | Resistance to common injection attacks in an isolated test deployment | ZAP active scan | Next.js, React or Payload CMS | No |
| LEAS-E2E-001 | Every declared page loads without errors in a real browser | Playwright | Next.js, React or Payload CMS | Yes |
| LEAS-A11Y-001 | Automatically testable WCAG 2.2 level A and AA success criteria | axe-core | Next.js, React or Payload CMS | Yes |
| LEAS-PERF-001 | Response times and error rates within operator-set limits under load | k6 | Next.js, React or Payload CMS | No |

A missing technology signal normally results in `not_applicable`. If a release-blocking requirement already has recorded evidence and its signal disappears, LEAS blocks it instead. Compare `leas discover` with the stack you really ship. Automated accessibility rules cover only part of WCAG 2.2, and a pass is not conformance. The full contracts, with the standard each requirement cites, are in the [architecture document](architecture.md) and [standards.md](standards.md).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The command completed. For `gate` or `audit --gate`: the release is **allowed**. |
| 1 | `gate` or `audit --gate`: the release is **denied**. |
| 2 | Usage error: an unknown command or option, an invalid value, or a missing `--state`. |
| 3 | Operational failure: missing or unreadable state, a project that cannot be read safely, a refused prompt (no terminal, a wrong confirmation or `LEAS_AGENT` set), an interrupted operation, a scan that could not start, or an unexpected internal error. LEAS reports a defect of its own as 3, never as 1, so that a pipeline cannot mistake it for a gate denial. |

Exit 0 from plain `audit` or `verify` only says the command ran. In a release job require **both** exit code 0 and `allowed: true` from `gate` (or `gate.allowed: true` from `audit --gate`), and treat everything else as a stop. The [tutorial](getting-started.md#use-leas-in-ci) shows the separate gate in PowerShell and sh.

## Scanner prerequisites

LEAS bundles no scanner. `leas setup --install` gets the five code scanners from their official releases after you type `yes`; the others you install yourself and verify against the publisher's checksum or signature. `leas scan` finds them (in `LEAS_TOOLS`, the LEAS tools folder and `PATH`; never inside the project) and asks you once to trust each; `leas tool register` does the same step explicitly. Either way LEAS pins the program's SHA-256. Until a tool is trusted its requirement is `not_tested`. LEAS accepts the versions below; the versions used in the qualification were Gitleaks 8.30.1, OSV-Scanner 2.3.8, Trivy 0.77.0, Syft 1.58.0, k6 2.4.0, Semgrep 1.185.0 and ZAP 2.17.1.

The Licence column shows each tool's own licence, not the LEAS licence. LEAS itself is under the [LEAS Community License](../LICENSE.md).

| Scanner | Verifies | Requirement | Class | Versions LEAS accepts | Licence | Obtain from |
| --- | --- | --- | --- | --- | --- | --- |
| Gitleaks | Secrets in the files of the snapshot | LEAS-SEC-001 | Local | 8.28 up to, not including, 9 | MIT | github.com/gitleaks/gitleaks |
| Semgrep CE | Insecure code patterns in JavaScript and TypeScript, supplemented by bounded semantic and selected shell, SQL and Python checks | LEAS-SAST-001 | Local | 1.185 up to, not including, 2 | LGPL-2.1 | github.com/semgrep/semgrep, or the `semgrep` package on PyPI |
| OSV-Scanner | Known vulnerabilities in locked dependencies, against an offline database that you maintain | LEAS-SCA-001 | Local | 2.3.8 up to, not including, 2.8.0 | Apache-2.0 | github.com/google/osv-scanner |
| Syft | A CycloneDX software bill of materials | LEAS-SBOM-001 | Local | 1.58 up to, not including, 2 | Apache-2.0 | github.com/anchore/syft |
| Trivy | Insecure container build configuration in Dockerfiles and infrastructure-as-code files | LEAS-CTR-002 | Local | 0.77.x only | Apache-2.0 | github.com/aquasecurity/trivy |
| OWASP ZAP, baseline | Passive web security checks | LEAS-DAST-001 | Passive | 2.17 up to, not including, 3 | Apache-2.0 | zaproxy.org and github.com/zaproxy/zaproxy |
| Playwright | Every registered page loads in a real browser without errors | LEAS-E2E-001 | Passive | playwright-core 1.40 up to, not including, 2 | Apache-2.0 | github.com/microsoft/playwright, or the `playwright-core` package on npm |
| axe-core | Automatically testable accessibility rules | LEAS-A11Y-001 | Passive | 4.8 up to, not including, 5 | MPL-2.0 | github.com/dequelabs/axe-core, or the `axe-core` package on npm |
| OWASP ZAP, active scan | Common injection attacks | LEAS-DAST-002 | Active | as above | Apache-2.0 | as above |
| k6 | Response time and error rate under load | LEAS-PERF-001 | Active | 2.0 up to, not including, 3 | AGPL-3.0, run as a separate process only | github.com/grafana/k6 |

- **Local** scanners read a verified private copy of the snapshot and need no environment. **Passive** checks use ordinary requests. For dynamic checks supply the actual build source with `env add NAME --url ORIGIN --build-root DIR`. LEAS compares it against the target with identical scope and requires operator confirmation. A source change requires rebuilding and re-registering. This does **not** authenticate the running binary; re-register after any redeployment. **Active** methods require separate per-run authorization and isolation; `audit` never runs them.
- ZAP also needs a Java runtime (Java 17 or later; JDK 21 was qualified) and the automation add-on 0.62.0 or later, so use ZAP 2.17.1 or later. Playwright and axe-core run in a Node.js toolchain that you create, and use the Microsoft Edge or Google Chrome that is already installed, which is not hash-pinned. OSV-Scanner needs an offline vulnerability database whose freshness LEAS cannot attest.
- Edge and Chrome run only on glibc, so the browser checks cannot run on musl distributions such as Alpine Linux.
- LEAS runs every scanner with its own packaged configuration. It never honours the project's ignore files or inline allow comments.

[scanners.md](scanners.md) has one section per integration: how to obtain a trustworthy build, the exact `tool register` command for Windows and Linux, the data each tool needs, what each `blocked` reason means and the known limitations.

## Security model

LEAS is built so that the party being assessed cannot argue the gate into a pass.

- **Read-only by default.** Only the commands marked in the [command table](#commands) write state; the others change nothing. LEAS reads the project through a verified snapshot and never writes into it. Its state lives in a private, owner-only directory outside the project.
- **A person approves the risky decisions.** Registering a scanner, registering a test environment, running an active test and accepting a risk each need a typed confirmation from a human at a real terminal. Piped or redirected input, a wrong answer and a process marked with `LEAS_AGENT` are refused, and no option skips the prompt. The typed text proves that someone was at a terminal, not who they were: the approver name is not authenticated.
- **Agents cannot approve.** A process with `LEAS_AGENT` set, and every call through the MCP server, can read and cannot change state. An agent can fix code and propose tests, but only the operator's `audit` or `verify` produces evidence.
- **Fail closed.** A missing, unregistered, failing or timed-out scanner is never a pass. Unreadable or inconsistent state and internal errors end in exit code 3 without a decision, never in a pass.
- **Evidence is bound to what was tested.** A result belongs to one snapshot, one policy, one pinned scanner and one registered environment, and becomes `stale` when any of them changes.
- **The project cannot edit the rules.** The policy ships inside LEAS, and LEAS runs each scanner with its own packaged configuration, so ignore files, inline allow comments and tool settings in the project do not suppress findings.
- **Scanners are pinned, then trusted.** LEAS records a scanner's SHA-256 at registration and checks it before every run. A changed binary makes its evidence unusable until a person registers it again. A registered scanner runs with your privileges and without a network sandbox: LEAS sets offline flags and closed-port proxies, so run scans on a host without production network access.
- **Active testing is fenced.** Attack and load traffic goes only through `verify`, only to an environment registered with `--isolated` (host `localhost`, or a loopback or private IP address), and only after a typed approval for that run, which the journal records.
- **Redacted, not anonymous.** Findings omit raw matches. File names, URL paths and operator-entered text can still disclose sensitive information. HTML reports are escaped and script-free.
- **No automatic uploads or downloads.** LEAS uploads nothing and sends nothing about your projects. The installer downloads LEAS's own libraries; scanners and the public vulnerability list are downloaded only after you type `yes`. Programs and libraries are checked against SHA-256 values built into LEAS; the vulnerability list changes daily and is protected by HTTPS only. The scanners make their own connections.

`LEAS_AGENT` is a safety catch, not a security boundary: a process that can clear the variable, read the state directory or replace the installation can defeat it. Give agents and developers a different operating-system account (or an isolated job identity) from the operator, as [Separate authorities first](operations.md#separate-authorities-first) describes. A typed confirmation is not authentication, the journal is not a signed ledger, offline vulnerability databases are only as fresh as you keep them, and LEAS verifies a source snapshot and a registered test environment, not the deployed artifact (LEAS-OPS-001 is planned). The [threat model](architecture.md#threat-model) lists every documented residual risk. To report a vulnerability in LEAS itself, follow [SECURITY.md](../SECURITY.md).

## AI agents

LEAS is meant to sit beside an AI coding agent: the agent can see what is wrong and what to do next, and it cannot declare the work finished.

- **Mark the agent's process.** Set `LEAS_AGENT=1` (any value counts, even an empty one). Every state-changing command is then refused with exit code 3 and `{"schema_version": 2, "error": "State changes are refused while LEAS_AGENT is set."}` on standard error, while the read-only commands keep working.
- **Read JSON, not prose.** Commands print JSON (schema version 2) with stable `state` and `reason_code` fields, and operational errors (exit code 3) are JSON on standard error. `--human`, the HTML report and the dashboard are meant for people.
- **Ask what to do next.** `leas next` returns the next unresolved requirement with its acceptance criteria, the evidence it needs, which methods are available and its open findings. `actionable` is false when nothing can run, and `awaiting_operator` lists the requirements that need an operator to register a tool or an environment.
- **Work in a loop.** The agent reads `status`, `next` and `findings`, fixes code and proposes tests. The operator, a person or a job under a separate identity, runs `audit` or `verify`. The agent then reads `gate`.

```text
leas --root PROJECT_DIR --state STATE_DIR next
leas --root PROJECT_DIR --state STATE_DIR gate
```

For agents that speak the Model Context Protocol, LEAS serves the same read-only views over standard input and output:

```text
leas --root PROJECT_DIR --state STATE_DIR mcp
```

The server offers five tools: `status`, `next`, `gate`, `findings` and `doctor`. It supports protocol versions 2025-06-18, 2025-03-26 and 2024-11-05 and sets `LEAS_AGENT=1` for itself, so no MCP call can write state, register a tool, run a scan or accept a risk. Register the command above in your MCP client the way that client describes; LEAS needs nothing else. LEAS adds no host paths to responses, but they can contain snapshot-relative file names, text that a scanner supplied and operator-written risk text: see [AI agent interface](architecture.md#ai-agent-interface). The [tutorial](getting-started.md#use-leas-with-an-ai-agent) walks through the marker and the server.
