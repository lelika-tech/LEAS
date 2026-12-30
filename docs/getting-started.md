# Getting started with LEAS

This tutorial takes you from an empty state directory to a release-gate decision on a small synthetic Node.js project. You will discover a project, initialize LEAS, run an audit, read the results, resolve a failing requirement, produce reports, and learn how scanners, test environments, risk acceptance, CI and AI agents fit in.

Examples are adapted from a Windows PowerShell 5.1 session for LEAS 0.6.0 and updated for the 0.12.0 candidate. `doctor` will show the installed version. Output is abbreviated and digests are shortened to eight hexadecimal characters. LEAS prints the same JSON on Linux; only the shell syntax, the path separators and the hashing command differ.

**Fast path.** If you only want to check a project, you do not need this tutorial: follow [Start here](../README.md#start-here) in the README. You then type `leas`, choose a folder and get a numbered list of what to fix. The rest of this tutorial explains the individual commands behind it, which you need for CI, risk acceptance and the dynamic checks.

Contents: [Before you start](#before-you-start) · [Conventions](#conventions) · [Create the sample project](#create-the-sample-project) · [Check the installation](#check-the-installation) · [How discovery works](#how-discovery-works) · [Initialize the state](#initialize-the-state) · [Run the first audit](#run-the-first-audit) · [Read the results](#read-the-results) · [Risk acceptance and expiry](#risk-acceptance-and-expiry) · [Fix the failure and re-scan](#fix-the-failure-and-re-scan) · [Reports and the dashboard](#reports-and-the-dashboard) · [Register scanners](#register-scanners) · [Passive dynamic scans with an environment](#passive-dynamic-scans-with-an-environment) · [Active tests](#active-tests) · [Use LEAS in CI](#use-leas-in-ci) · [Use LEAS with an AI agent](#use-leas-with-an-ai-agent) · [Troubleshooting](#troubleshooting) · [Clean up](#clean-up)

## Before you start

- **Keep the project, LEAS checkout and private results separate.** Use a local, non-synced directory for state and exports. Reports can identify a project even without raw scanner matches. Use only the synthetic example when sharing a reproduction.
- **Install LEAS** as described in the [README](../README.md#start-here) and make sure `leas` is on your `PATH`. `leas --version` prints the installed version.
- **You do not need any scanner for the first half of this tutorial.** Built-in checks run without one. Scanners are covered from [Register scanners](#register-scanners) onwards and in [scanners.md](scanners.md).
- **Some steps need a human at a real console.** Registering a scanner, registering a test environment, approving an active test and accepting a risk all stop at a prompt where you type a name. LEAS refuses to continue when standard input is not a terminal (a pipe, a redirect, a CI job), when `LEAS_AGENT` is set, and when the typed text is wrong. No option skips the prompt. This tutorial shows the prompt text for those steps and does not try to automate them.

## Conventions

Global options come **before** the command:

```text
leas [--root DIR] [--state DIR] [--timeout SECONDS] COMMAND [OPTIONS]
```

- `--root` is the project to assess (default: the current directory).
- `--state` is LEAS's private state directory. Every command except `scan`, `setup`, `discover` and `doctor` needs it; `scan` keeps its state in the per-user LEAS folder unless you pass `--state`.
- `--timeout` is the budget for taking the local snapshot of the project, in seconds (default 30). Raise it for a very large project.

LEAS writes JSON (schema version 2) to standard output, except for `--human`, `report --format html` and the MCP protocol. Operational errors are JSON on standard error, `{"schema_version": 2, "error": "..."}`, except that `scan`, `test-site`, `setup` and plain `leas` print them as plain text (`LEAS stopped: ...`) when a person runs them in a terminal; usage errors (a mistyped command or option) are the usual command-line usage message. The exit code says what kind of failure it was: see [Use LEAS in CI](#use-leas-in-ci).

Two rules about the state directory:

- It must be **outside** the project, in a location only you can access. LEAS refuses a state directory that contains or equals the project.
- **LEAS creates it.** Its parent must already exist and the directory itself must not.

The tutorial uses three directories. PowerShell:

```powershell
$WORK = Join-Path $HOME 'leas-tutorial'
$PROJECT_DIR = Join-Path $WORK 'sample-app'
$STATE_DIR = Join-Path $WORK 'state'
$OUT_DIR = Join-Path $WORK 'out'
```

bash:

```sh
WORK="$HOME/leas-tutorial"
PROJECT_DIR="$WORK/sample-app"
STATE_DIR="$WORK/state"
OUT_DIR="$WORK/out"
```

In bash, quote the variables (`"$PROJECT_DIR"`); the examples below use PowerShell syntax unless a block says otherwise.

## Create the sample project

The sample is a minimal Next.js-style shop with a lockfile, a Dockerfile and an installed dependency. It has no source code and its lockfile is hand-written, so it exercises LEAS's built-in checks but is not suitable for real scanners: use your own project when you try those.

```text
sample-app/
  Dockerfile
  package-lock.json
  package.json
  node_modules/
    example-dep/
      index.js
```

PowerShell (`-Encoding ascii` avoids the byte-order mark that Windows PowerShell 5.1 would otherwise add):

```powershell
New-Item -ItemType Directory -Force (Join-Path $PROJECT_DIR 'node_modules\example-dep') | Out-Null
New-Item -ItemType Directory -Force $OUT_DIR | Out-Null

Set-Content -Encoding ascii -Path (Join-Path $PROJECT_DIR 'package.json') -Value @'
{
  "name": "sample-shop",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "next": "14.2.5",
    "react": "18.3.1",
    "react-dom": "18.3.1"
  }
}
'@

Set-Content -Encoding ascii -Path (Join-Path $PROJECT_DIR 'package-lock.json') -Value @'
{
  "name": "sample-shop",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "sample-shop",
      "version": "1.0.0",
      "dependencies": {
        "next": "14.2.5",
        "react": "18.3.1",
        "react-dom": "18.3.1"
      }
    },
    "node_modules/next": { "version": "14.2.5" },
    "node_modules/react": { "version": "18.3.1" },
    "node_modules/react-dom": { "version": "18.3.1" }
  }
}
'@

Set-Content -Encoding ascii -Path (Join-Path $PROJECT_DIR 'Dockerfile') -Value @'
FROM node:20-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY . .
USER node
EXPOSE 3000
CMD ["npm", "start"]
'@

Set-Content -Encoding ascii -Path (Join-Path $PROJECT_DIR 'node_modules\example-dep\index.js') -Value 'module.exports = "example";'
```

bash:

```sh
mkdir -p "$PROJECT_DIR/node_modules/example-dep" "$OUT_DIR"

cat > "$PROJECT_DIR/package.json" <<'EOF'
{
  "name": "sample-shop",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "next": "14.2.5",
    "react": "18.3.1",
    "react-dom": "18.3.1"
  }
}
EOF

cat > "$PROJECT_DIR/package-lock.json" <<'EOF'
{
  "name": "sample-shop",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "sample-shop",
      "version": "1.0.0",
      "dependencies": {
        "next": "14.2.5",
        "react": "18.3.1",
        "react-dom": "18.3.1"
      }
    },
    "node_modules/next": { "version": "14.2.5" },
    "node_modules/react": { "version": "18.3.1" },
    "node_modules/react-dom": { "version": "18.3.1" }
  }
}
EOF

cat > "$PROJECT_DIR/Dockerfile" <<'EOF'
FROM node:20-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY . .
USER node
EXPOSE 3000
CMD ["npm", "start"]
EOF

echo 'module.exports = "example";' > "$PROJECT_DIR/node_modules/example-dep/index.js"
```

There is deliberately no `CHANGELOG.md` yet. You will add it later.

## Check the installation

```powershell
leas doctor
```

`doctor` needs no state. It lists what this installation implements (reformatted and trimmed):

```json
{
  "schema_version": 2,
  "leas_version": "0.12.0",
  "built_in_methods": ["release-notes", "node-lockfile", "container-definition"],
  "scanner_integrations": [
    {"name": "Semgrep", "tool": "semgrep", "status": "implemented",
     "methods": [{"id": "semgrep", "authorization": "local"}]},
    {"name": "OWASP ZAP", "tool": "zap", "status": "implemented",
     "methods": [{"id": "zap-baseline", "authorization": "passive"},
                 {"id": "zap-active", "authorization": "active"}]},
    "... Gitleaks, OSV-Scanner, Trivy, Syft, Playwright, k6, axe-core ..."
  ],
  "planned_methods": ["deployed-identity"]
}
```

- **Built-in methods** run inside LEAS with nothing to install.
- **Scanner integrations** are adapters for external tools you install yourself. Each method has an authorization class: `local` scans the source snapshot, `passive` tests a registered running application with ordinary requests, `active` sends attack or load traffic (see [Active tests](#active-tests)).
- **Planned methods** are listed so that nothing looks implemented that is not: `deployed-identity` is the planned check that the running deployment is the verified artifact (LEAS-OPS-001). It has no evaluator yet.

With `--state` (after the next steps), `doctor` also adds `registered` for every integration, the registered environments, and, for a registered tool, its `version`, whether its hash still `verified` and any `problem`.

## How discovery works

`leas discover` reads the project and lists the technologies it recognizes. It creates no state, so you can run it before you commit to a scope.

```powershell
leas --root $PROJECT_DIR discover
```

```json
{"schema_version":2,"technologies":["Next.js","React","Node.js","Docker"],"files_scanned":4,"excluded":[]}
```

`files_scanned` counts every file LEAS read and hashed to build the **snapshot** of your project. The snapshot is what evidence is bound to: change any file in it and the application version changes (see [Fix the failure and re-scan](#fix-the-failure-and-re-scan)).

The technologies decide which requirements apply. LEAS reads the root `package.json` and every nested `package.json` outside `node_modules`; a nested manifest can only **add** technologies. Container and Linux markers match at any depth. The table lists the signals:

| Technology | Signal |
| --- | --- |
| Next.js | a `next` dependency in the root `package.json`, or a root `next.config.js`, `.mjs`, `.ts` or `.cjs` |
| React | a `react` dependency |
| Payload CMS | a `payload` dependency, or a root `payload.config.ts` or `.js` |
| Node.js | a root `package.json`, `.nvmrc`, `.node-version` or lockfile (`package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `bun.lockb`) |
| JavaScript | any `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts` or `.cts` file outside `node_modules` that is not a test file |
| MongoDB | a `mongodb`, `mongoose` or `@payloadcms/db-mongodb` dependency |
| PostgreSQL | a `pg`, `postgres` or `@payloadcms/db-postgres` dependency |
| Linux | an `etc/os-release`, `os-release` or `debian/control` file in the snapshot |
| Docker | a root `Dockerfile`, `compose.yaml`, `compose.yml`, `docker-compose.yaml`, `docker-compose.yml` or `.dockerignore` |

Dependencies are read from `dependencies`, `devDependencies`, `peerDependencies` and `optionalDependencies`. A requirement that needs a technology LEAS did not find is `not_applicable` and cannot block the gate:

- Node.js: LEAS-DEP-001, SAST-001, SCA-001 and SBOM-001.
- JavaScript: LEAS-SAST-001. When a project only has code in other languages, this requirement is `blocked`, not `not_applicable`.
- Docker: LEAS-CTR-001 and CTR-002.
- Next.js, React or Payload CMS: LEAS-DAST-001, DAST-002, E2E-001, A11Y-001 and PERF-001.
- Always: LEAS-REL-001, SEC-001 and OPS-001.

**Monorepos.** Frameworks declared only in `apps/*/package.json` are detected, so the dynamic requirements apply. LEAS fails closed (exit 3, naming the first offending path) on more than 512 manifests, more than 16 MiB of manifests, or an oversized or invalid nested manifest; fix it or use `init --exclude` in a new state directory. Nested Dockerfiles or manifests make LEAS-CTR-001 and LEAS-DEP-001 applicable, and their criteria ask for root-level files, so a monorepo without them can now fail those requirements. `discover` also prints `signals` (where each technology was seen) and `suggested_exclusions` (advisory only; LEAS never applies them), and `discover --human` prints a readable summary. Do not accept a gate unless `discover` lists every technology you ship.

**What stops collection.** LEAS fails closed rather than guessing. It stops with an error that names the entry on symbolic links and Windows reparse points, hard-linked or special files, Windows alternate data streams (except the mark on downloaded files) and reserved names, more than 100,000 entries or 4 GiB, a `package.json` over 1 MiB or one that is not valid JSON, and a project that changes while it is being read ("The target changed during collection; retry on a stable snapshot."). A cloud-synchronized folder can trigger the last one: pause synchronization or assess a staged copy. A top-level `.git` directory is skipped.

**Exclusions.** A directory of installed dependencies is not your code, and its lockfile is the right input for dependency checks. `--exclude` removes entries from the snapshot:

```powershell
leas --root $PROJECT_DIR discover --exclude node_modules
```

```json
{"schema_version":2,"technologies":["Next.js","React","Node.js","Docker"],"files_scanned":3,"excluded":["node_modules"]}
```

- A bare name (`node_modules`) matches an entry with that name at any depth. A path with `/` (`apps/legacy`) matches one root-relative entry; use `/` on Windows too. Matching is case-insensitive on Windows. An exclusion that names nothing is accepted without a warning, so check the spelling against `files_scanned`.
- At most 64 exclusions of up to 255 characters each. Wildcards, `.` and `..` segments, backslashes, colons, control characters and the characters `< > " | ? * [ ]` are refused: `--exclude 'node_*'` stops with "An exclusion must be a directory or file name, or a root-relative path using '/', without wildcards, '.' or '..'."
- **Excluded entries are not opened, hashed or copied to a scanner, so nothing in them is verified.** Never exclude something you deploy. Every report and gate decision lists the exclusions, and they are part of the application version.
- The scope is **fixed when you initialize the state**. To change it, initialize a new state. `leas scan` fixes it at the first scan that can read the whole project, so after an error you can add `--exclude` and try again.

## Initialize the state

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR init --exclude node_modules
```

```json
{"schema_version": 2, "initialized": true}
```

The state directory now holds `observations.sqlite3` (a `runs` directory appears once tools are registered or scans run). The database holds the evidence, findings, tool and environment registrations and an append-only journal. It also holds the project's identity, your account, the exclusions and a random per-state secret that keys the application version. The directory is private to your account: mode `0700`/`0600` on Linux and a protected ACL on Windows.

What you will see if you get it wrong:

| Mistake | Result |
| --- | --- |
| No `--state` | exit 2, `Invalid value: Specify --state before the command.` |
| Parent of the state directory missing | exit 3, `Private state could not be created on this filesystem.` |
| State directory inside or around the project | exit 3, `State and target directories must be separate and must not overlap.` |
| State directory already exists | exit 3, `The state directory already exists; choose a new directory.` |

Before anything has been recorded, `status --human` shows all requirements as `not_tested`, except LEAS-OPS-001, which is `blocked` because it has no evaluator:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR status --human
```

```text
              LEAS source baseline
┌───────────────┬────────────┬──────────────────┐
│ Requirement   │ State      │ Release-blocking │
├───────────────┼────────────┼──────────────────┤
│ LEAS-REL-001  │ not_tested │ yes              │
│ LEAS-DEP-001  │ not_tested │ yes              │
│ LEAS-CTR-001  │ not_tested │ yes              │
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

Three requirements are not release-blocking: LEAS-OPS-001, LEAS-DAST-002 and LEAS-PERF-001. `status` only reads recorded evidence and compares it with the project as it is now. It never runs a check.

## Run the first audit

For a human-readable audit **and** gate decision in one step:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR audit --gate --human
```

This sample returns 1 (denied). The coverage line counts scanner requirements with current, complete evidence, **not** passes. The attempts line counts only this invocation. A fast run that attempted no scanners is not evidence of a clean project. For automation omit `--human`: `audit --gate` returns `assessment`, `attempted_scanners` (requirement IDs), `gate` and `schema_version`.

For the original collection-only workflow:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR audit
```

`audit` records evidence for the built-in checks and runs every registered local scanner (and, with `--env`, the passive ones). No scanner is registered yet, so only the three built-in checks run. The command exits 0 and prints one JSON document (about 21 KB). It starts like this:

```json
{"schema_version":2,"scope":"source_and_test_environment","application_version":"201b9572…","policy_fingerprint":"70566eec…","technologies":["Next.js","React","Node.js","Docker"],"requirements":[ … 14 entries … ],"scanner_coverage":{"completed":[],"pending":[ … 10 IDs … ]},"excluded":["node_modules"],"not_checked":[]}
```

- `scope` says what the decision covers: a source snapshot plus registered test environments. It is **not production authorization**.
- `application_version` identifies the exact snapshot (and its exclusions). It is keyed to the state, so it differs between states and can only be compared within one.
- `policy_fingerprint` identifies the release policy ("LEAS Baseline 2.0", 14 requirements, packaged inside LEAS). The same fingerprint means the same release criteria.

The document is long; summarize it. `status` reads the same assessment without recording anything, so you do not need to run the audit again. PowerShell:

```powershell
$a = leas --root $PROJECT_DIR --state $STATE_DIR status | ConvertFrom-Json
$a.requirements | ForEach-Object { '{0,-14} {1,-11} {2}' -f $_.requirement.id, $_.state, $_.reason_code }
```

bash (any JSON tool works; this one needs only Python):

```sh
leas --root "$PROJECT_DIR" --state "$STATE_DIR" status | python3 -c "
import json, sys
for r in json.load(sys.stdin)['requirements']:
    print(r['requirement']['id'].ljust(14), r['state'].ljust(11), r['reason_code'] or '')
"
```

```text
LEAS-REL-001   failed      check_failed
LEAS-DEP-001   passed
LEAS-CTR-001   passed
LEAS-OPS-001   blocked     missing_evaluator
LEAS-SEC-001   not_tested  missing_evidence
LEAS-SAST-001  not_tested  missing_evidence
LEAS-SCA-001   not_tested  missing_evidence
LEAS-SBOM-001  not_tested  missing_evidence
LEAS-CTR-002   not_tested  missing_evidence
LEAS-DAST-001  not_tested  missing_evidence
LEAS-DAST-002  not_tested  missing_evidence
LEAS-E2E-001   not_tested  missing_evidence
LEAS-A11Y-001  not_tested  missing_evidence
LEAS-PERF-001  not_tested  missing_evidence
```

### What the states mean, and why this result is correct

| State | Meaning |
| --- | --- |
| `passed` | Current evidence meets the acceptance criteria. |
| `failed` (`check_failed`) | Current evidence shows the criteria are not met. |
| `not_tested` (`missing_evidence`) | No evidence has been recorded. |
| `stale` (`stale_evidence`) | Evidence exists but the project, the policy, the tool or the environment has changed since. |
| `blocked` | LEAS cannot decide. The reason is `missing_evaluator`, `tool_unavailable`, `tool_failed`, `missing_coverage` or `scope_lost`. |
| `risk_accepted` | The check failed and a human accepted the risk for a limited time. |
| `not_applicable` (`no_matching_signal`) | The requirement needs a technology that was not detected. |

`passed`, `not_applicable` and `risk_accepted` count as **resolved**. The gate allows a release only when every **release-blocking** requirement is resolved. LEAS never counts missing, stale or incomplete evidence as a pass.

That is what you see here:

- **LEAS-REL-001 `failed`**: the project has no `CHANGELOG.md`. You will fix that below.
- **LEAS-DEP-001 and LEAS-CTR-001 `passed`**: a root lockfile and a root Dockerfile exist.
- **The scanner requirements are `not_tested`, not `blocked`.** No scanner is registered, so there is no evidence. "No recorded evidence; the required tool is not registered." is exactly right, and the release-blocking ones keep the gate closed until the evidence exists. That is the point of a fail-closed gate.
- **LEAS-OPS-001 is `blocked` / `missing_evaluator`.** This one is real: the check that the running deployment matches the verified artifact is planned and has no evaluator. It is not release-blocking, and it cannot be accepted as a risk either.
- **`blocked` / `tool_unavailable` appears only for a scanner you have registered** when it can no longer run: the binary changed after registration (the registered hash no longer matches, "The registered tool changed or is no longer supported; register it again.") or the process cannot start ("The tool could not be started on this host."). Register the reviewed build again and re-run. See [Reading scanner results](scanners.md#reading-scanner-results) for the other reasons.

## Read the results

All of these read recorded evidence and the project's current state. None changes anything.

**`next`** returns the requirement to work on next, its evidence contract and its open findings:

```powershell
$n = leas --root $PROJECT_DIR --state $STATE_DIR next | ConvertFrom-Json
'{0} {1} {2}; actionable={3}' -f $n.next.requirement.id, $n.next.state, $n.next.reason_code, $n.actionable
$n.awaiting_operator -join ', '
```

```text
LEAS-REL-001 failed check_failed; actionable=True
LEAS-DAST-001, LEAS-SAST-001, LEAS-SCA-001, LEAS-SEC-001, LEAS-A11Y-001, LEAS-CTR-002, LEAS-E2E-001, LEAS-SBOM-001, LEAS-DAST-002, LEAS-OPS-001, LEAS-PERF-001
```

The JSON has the keys `schema_version`, `application_version`, `policy_fingerprint`, `next`, `findings`, `findings_truncated`, `actionable` and `awaiting_operator`. LEAS puts runnable work first. For dynamic methods `actionable` requires an appropriate registration bound to the current snapshot. This does not grant authorization. `awaiting_operator` lists requirements without an available method, including LEAS-OPS-001, which is planned and cannot be enabled by registration.

**`findings`** lists normalized scanner findings. There are none yet:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR findings
```

```json
{"schema_version": 2, "status": "open", "application_version": "201b9572…", "findings": []}
```

Use `--requirement ID` to filter and `--status open|resolved|all`. Once a scanner has run, each record looks like this (a synthetic example, shown with shortened digests):

```json
{
  "finding": {
    "fingerprint": "645b064a…",
    "requirement_id": "LEAS-SAST-001",
    "tool": "semgrep",
    "rule_id": "example.rule-id",
    "severity": "high",
    "title": "Example finding title",
    "location": {"path": "src/example.js", "url_path": null, "line": 12},
    "package": null,
    "advisories": [],
    "cwe": [95],
    "remediation": "Example remediation text."
  },
  "status": "open",
  "current_evidence": true,
  "first_seen": "2025-01-15T09:30:00Z", "last_seen": "2025-01-15T09:30:00Z",
  "first_version": "893e7af3…", "last_version": "893e7af3…",
  "resolved_at": null, "resolved_version": null
}
```

`current_evidence` is false for resolved or historical records. A stale or incomplete run does not resolve earlier findings. A scanner hit is not automatically a confirmed vulnerability. Matched secrets are identified by file, line and rule, never by value. Titles and locations are untrusted text.

**`gate`** is the decision:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR gate
echo $LASTEXITCODE
```

```json
{"schema_version":2,"scope":"source_and_test_environment","application_version":"201b9572…","policy_fingerprint":"70566eec…","allowed":false,"blockers":["LEAS-REL-001","LEAS-SEC-001","LEAS-SAST-001","LEAS-SCA-001","LEAS-SBOM-001","LEAS-CTR-002","LEAS-DAST-001","LEAS-E2E-001","LEAS-A11Y-001"],"accepted_risks":[],"excluded":["node_modules"],"not_checked":[]}
```

```text
1
```

The exit code is 1: **the gate is denied**. `blockers` lists every release-blocking requirement that is not resolved. `accepted_risks` lists requirements that pass only because of an active risk acceptance. A permitted release has `"allowed":true`, an empty `blockers` list and exit code 0.

**`journal`** is the append-only record of what LEAS recorded, with subjects and timestamps only:

```powershell
(leas --root $PROJECT_DIR --state $STATE_DIR journal | ConvertFrom-Json).entries | ForEach-Object { '{0} {1} {2}' -f $_.seq, $_.kind, $_.subject }
```

```text
1 evidence_recorded LEAS-REL-001
2 evidence_recorded LEAS-DEP-001
3 evidence_recorded LEAS-CTR-001
```

Each entry also has a `recorded_at` time in UTC. Other kinds you will meet are `finding_opened`, `finding_resolved`, `tool_registered`, `tool_removed`, `environment_registered`, `environment_removed`, `active_scan_approved`, `risk_accepted` and `risk_revoked`. Database triggers block updates and deletes, which stops ordinary misuse but not someone who owns the database file.

## Risk acceptance and expiry

LEAS-REL-001 is failing. There are two ways out: fix the cause (next section) or have a **person** accept the risk for a short time. A script, a CI job or an agent process marked with `LEAS_AGENT` cannot do it, because LEAS requires the confirmation to be typed at a terminal. It does not authenticate who is typing: see the [threat model](architecture.md#threat-model).

```text
leas --root PROJECT_DIR --state STATE_DIR risk accept LEAS-REL-001 --approver "Release manager" --justification "Release notes follow after the tag; tracked in the backlog." --days 7
```

LEAS validates the request first and then asks a human at the console to type the requirement ID. The prompt goes to the error stream:

```text
Type LEAS-REL-001 to approve this risk acceptance:
```

Run from a script or a pipe, the same command stops at that point: `Risk acceptance requires interactive confirmation in a terminal.` (exit 3). Typing anything but the ID stops with `Risk acceptance was not confirmed; nothing was recorded.` These refusals come before the prompt, all with exit 3:

| Situation | Message |
| --- | --- |
| The policy never allows it (LEAS-DEP-001, LEAS-OPS-001) | `The release policy prohibits risk acceptance for this requirement.` |
| `--days` below 1 or above the limit of 30 | `Risk acceptance for this requirement must be 1 to 30 days.` |
| An acceptance already applies | `A current risk acceptance already exists; revoke it first.` |
| The requirement is not `failed`, or has no complete current evidence (for example `not_tested`, `stale`, `passed`) | `Only a current failed check with complete evidence, or a code check that only Semgrep's own limits keep incomplete, is eligible; run verify first.` |
| Approver empty or over 100 characters, or justification under 20 or over 1000 characters (after trimming white space) | `The approver must be 1-100 characters and the justification 20-1000 characters.` |
| An unknown requirement ID | `The requested requirement does not exist in the packaged policy.` |

The rules:

- **Only a current `failed` result with complete evidence is eligible.** A scanner result that is `blocked`, `not_tested` or `stale` is not. The one exception is a code check that Semgrep cannot finish because of its own limits: files that ran out of time also when tried again, or that it could not read. `leas scan` then prints the command under NEXT. Without `--state`, `leas risk` uses the results that `leas scan` saved for the project folder you are in. The check is never shown as passed, and any change in the project ends the acceptance.
- **One to 30 days** for every requirement that allows acceptance at all. LEAS-DEP-001 and LEAS-OPS-001 never do.
- **The acceptance is exact.** It is bound to the application version, the policy fingerprint and, for a scanner, the exact set of findings that was reviewed. Change a file or the policy and the evidence goes `stale`; after you re-verify, the result is `failed` again with "The recorded risk acceptance no longer applies." appended to its reason, and a person has to review it again. The same happens when a scan reports a different set of findings.
- **It expires.** It is valid from approval until `expires_at` on the host clock; after that the requirement is `failed` again with the same sentence. Use a trusted clock: a clock rolled back could make an unrevoked acceptance valid again, so revoke decisions you no longer want.
- **Revoking is immediate and needs no approval**, because it can only tighten the gate. `leas ... risk revoke LEAS-REL-001` prints `{"schema_version": 2, "requirement_id": "LEAS-REL-001", "revoked": false}` when there was nothing to revoke and `"revoked": true` when it removed an acceptance.
- **The approver name is free text and is not authenticated.** LEAS also records the operating-system account (a user ID on Linux, a security identifier on Windows) and the time. Everything you type is stored and shown as entered (the HTML report prints the justification and approver), so never put secrets or machine paths in it.
- While an acceptance applies, the requirement is `risk_accepted` with the reason "Risk accepted over a failed result by APPROVER until EXPIRY.", the gate stops counting it as a blocker, and `gate` lists it under `accepted_risks` so that a reviewer can see it. Inspect the findings (`leas ... findings --requirement ID`) before you type the ID.

`risk list` shows each recorded acceptance and whether it still applies to the current project:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR risk list
```

```json
{"schema_version": 2, "application_version": "201b9572…", "risk_acceptances": []}
```

Each entry has `requirement_id`, `applies`, `state`, `reason_code` and `reason`.

If you try an acceptance in the tutorial state, run `risk revoke LEAS-REL-001` afterwards so that the later outputs match.

## Fix the failure and re-scan

Create the missing release history. PowerShell:

```powershell
Set-Content -Encoding ascii -Path (Join-Path $PROJECT_DIR 'CHANGELOG.md') -Value @'
# Changelog

## 1.0.0

- First release of the sample shop.
'@
```

bash:

```sh
printf '# Changelog\n\n## 1.0.0\n\n- First release of the sample shop.\n' > "$PROJECT_DIR/CHANGELOG.md"
```

You changed a file in the snapshot, so the **application version changed**. Evidence is only valid for the exact version, policy, tool registration and environment that produced it. `status` reads the project as it is now and shows what that did:

```powershell
$s = leas --root $PROJECT_DIR --state $STATE_DIR status | ConvertFrom-Json
$s.requirements | Where-Object { $_.state -eq 'stale' } | ForEach-Object { '{0} {1} {2}' -f $_.requirement.id, $_.state, $_.reason }
```

```text
LEAS-REL-001 stale The source snapshot changed since this check.
LEAS-DEP-001 stale The source snapshot changed since this check.
LEAS-CTR-001 stale The source snapshot changed since this check.
```

The earlier results no longer count, and `gate` now lists 11 blockers (the three stale requirements and the eight scanner requirements) and exits 1. Re-collect evidence, either for one requirement or for all:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR verify LEAS-REL-001
```

`verify` prints `{"schema_version": ..., "application_version": ..., "policy_fingerprint": ..., "result": {...}}`; here `result.state` is `passed` and `result.evidence.observation` is `nonempty_input_present`. Only that requirement is refreshed: LEAS-DEP-001 and LEAS-CTR-001 stay `stale`. Note the exit code: `verify` exits 0 when it completes the evaluation, **whether the result is `passed` or `failed`**. Read `result.state`. Use `gate` or `audit --gate` to enforce the decision.

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR audit
```

`audit` refreshes everything it can run. Now the three built-in checks pass and the gate is down to the requirements that need scanners:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR gate
```

```json
{"schema_version":2,"scope":"source_and_test_environment","application_version":"1084d336…","policy_fingerprint":"70566eec…","allowed":false,"blockers":["LEAS-SEC-001","LEAS-SAST-001","LEAS-SCA-001","LEAS-SBOM-001","LEAS-CTR-002","LEAS-DAST-001","LEAS-E2E-001","LEAS-A11Y-001"],"accepted_risks":[],"excluded":["node_modules"],"not_checked":[]}
```

Exit code 1 again, with eight blockers. `next` now points at LEAS-DAST-001 (`not_tested`, `actionable: false`): nothing LEAS can run on its own is left, and the rest waits for an operator to register tools. Every `audit` appends one `evidence_recorded` entry to the journal per built-in check, including checks whose evidence was already current.

After changing a project, policy, tool or environment, re-collect stale evidence. `audit` covers built-in and registered local methods, plus passive ones with `--env`. It never runs active tests. Rebuild and bind the test environment again after a source change.

## Reports and the dashboard

**JSON report.** `report` writes the assessment plus all findings (open and resolved) to standard output. It has the same keys as `audit` plus `findings`:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR report
```

**HTML report.** Create a new self-contained file for private review:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR report --format html --output (Join-Path $OUT_DIR 'report.html')
```

bash:

```sh
leas --root "$PROJECT_DIR" --state "$STATE_DIR" report --format html --output "$OUT_DIR/report.html"
```

- `--output` writes UTF-8 with private permissions, then prints a JSON receipt containing `schema_version` and `bytes`. Omit `--format html` and choose a `.json` file for a private JSON export. Choose a fresh name each time.
- Keep the destination outside the project, state and LEAS checkout. Shell redirection, browser downloads and terminal logs are outside LEAS's control.
- The page has no scripts, no fonts and no network requests. Filters use CSS only.

### How to read the HTML report

Start with **What to fix**: numbered groups, most urgent first, each with the reason, the steps and every place. A place marked **not in Git** is in a file that Git does not track (LEAS reads `.git/index`; it never runs Git). A push does not share such a file, but it is still on your computer, so fix it too. **What was checked** shows in one word per check whether it passed, found problems, was only partly done or needs the running website. The rest is the evidence, for reviewers:

1. **Result:** read the reason below the decision. A denied gate with zero failed checks can mean required results are missing, incomplete or stale. A scanner that failed to execute is not a completed check with a negative result.
2. **What was found?** Compare current open findings with historical open records. Select a category to jump to its first record. A package inventory counts package entries, not defects. A zero finding count with incomplete coverage is not an all-clear.
3. **Release blockers:** select a release blocker and expand **Pass criteria and evidence**. Check what was required, which result is available and what needs new evidence. A policy change can invalidate results even when the source still matches. A planned check cannot be enabled by registration.
4. **Coverage and checks:** review pending scanner requirements separately from built-in checks. Filter checks to **Unresolved** or **Blocking the gate**. A completed scanner check can still fail the criteria.
5. **Scope:** confirm the technology signals, exclusions, snapshot and policy match the intended release. Excluded content is not verified.
6. **Records:** filter by current, historical or resolved status. Review the last observation date, reported title and location, if available. Scanner text is untrusted. Historical evidence alone does not establish that an issue persists or has been fixed.

Refreshing the dashboard does not run checks. A saved report never refreshes: generate another private file when evidence changes.

**Live dashboard.** `ui` serves the same page on `127.0.0.1` and rebuilds it from the current files and state on every load, so an edit shows up immediately, for example as `stale`.

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR ui --no-open
```

```json
{"schema_version": 2, "url": "http://127.0.0.1:PORT/TOKEN/", "read_only": true}
```

- `--port` picks the port (default 0: a free one). Without `--no-open` LEAS opens your default browser. Stop the dashboard with Ctrl+C.
- **The URL contains a random token and is a credential.** Anyone on the same machine who learns it can read the report. On shared hosts use `--no-open` and stop the dashboard when you are done.
- It is read-only: `audit`, `verify` and every approval happen in the terminal. A wrong token gets 404, a non-GET request gets 405 ("The dashboard is read-only; use the leas command line to change state.") and a request with another `Host` header gets 421. `report.json` under the same URL serves the JSON.

## Register scanners

Everything above ran without a scanner. To verify secrets, code, dependencies, the SBOM and container configuration you register external tools. Each registration is a **trust decision by a human**:

1. Download the tool from its official release and verify the publisher's checksum or signature.
2. Compute its SHA-256 and compare it with your reviewed record. PowerShell:

   ```powershell
   (Get-FileHash -Algorithm SHA256 -LiteralPath 'TOOLS_DIR\gitleaks.exe').Hash.ToLower()
   ```

   Linux:

   ```sh
   sha256sum /opt/leas-tools/gitleaks/gitleaks
   ```

3. At a real console, register it:

   ```powershell
   leas --root $PROJECT_DIR --state $STATE_DIR tool register gitleaks 'TOOLS_DIR\gitleaks.exe'
   ```

   ```sh
   leas --root "$PROJECT_DIR" --state "$STATE_DIR" tool register gitleaks /opt/leas-tools/gitleaks/gitleaks
   ```

   LEAS hashes the file, shows the hash and waits for you:

   ```text
   LEAS will run TOOLS_DIR\gitleaks.exe (sha256 64_HEX_DIGITS) as the operator. Type gitleaks to trust it:
   ```

   Compare the displayed hash with your record. Type `gitleaks` only if it matches. A script gets `Tool registration requires interactive confirmation in a terminal.`; a wrong answer gets `Tool registration was not confirmed; nothing was recorded.`; a missing file gets `The executable does not exist or cannot be read.`
4. Check the result with `doctor`, which re-hashes every registered tool, and run `audit`:

   ```powershell
   leas --root $PROJECT_DIR --state $STATE_DIR doctor
   leas --root $PROJECT_DIR --state $STATE_DIR audit
   ```

`verify LEAS-SEC-001` without a registered Gitleaks stops with `Register gitleaks with 'leas tool register' before verifying this requirement.` (exit 3).

After registration, `audit` copies the snapshot to a private work area, runs each registered local scanner there, and records the result as evidence bound to the snapshot, the policy and the tool registration. Possible results per scanner requirement: `passed` (the scan covered the required scope and nothing reached the threshold), `failed` (findings at or above the threshold), `blocked` (the tool could not run, failed, or did not cover the scope) or `stale`. Zero findings count as a pass only when the adapter can prove the scan covered everything it had to. A tool that is missing, failing or timed out is never a pass.

The per-tool details are in [scanners.md](scanners.md): how to obtain a trustworthy binary, the exact `tool register` arguments for Semgrep, OWASP ZAP, Gitleaks, OSV-Scanner, Trivy, Syft, Playwright, k6 and axe-core, offline databases, what each `blocked` reason means and each tool's known limitations. This tutorial did not run real scanners: registering one needs a person at a console and a binary you have reviewed. Use your own project for that step.

## Passive dynamic scans with an environment

**Shortcut.** After `leas scan PROJECT`, run `leas test-site PROJECT`. It finds ZAP, Playwright with axe-core and k6, asks you to type `yes` to approve the ones it found, and prints the commands below with your own paths. When you have already saved a test site with `env add`, it uses that one (choose another with `--env NAME`) and skips `env add` while the site still matches the code.

**On Windows**, if a folder name contains `%` or `&`, open a terminal in the project folder and run `leas test-site .`. Copy the printed commands exactly into Command Prompt or PowerShell. Keep any `:win:` prefix and the characters after it. They let LEAS read the original path instead of a name Windows might substitute.

In a terminal LEAS also offers to run the steps for you, one at a time: type `yes`, start your test copy yourself (LEAS never starts it), and answer each step's own question. The site is registered for the project folder itself, so start the test copy from that folder. Attack and load tests run only on an isolated site, after another `yes` and the typed site name for each test. At the end LEAS runs `scan --resume` to make one report. The rest of this section explains those commands.

Dynamic checks need an approved environment **and** a matching build source. Use the actual source directory used to produce the running build for `BUILD_DIR`. LEAS compares it to `PROJECT_DIR` using the same state key and exclusions before and after confirmation. Do not substitute the current checkout for an older build. If a separate copy differs, stop and reconcile the build rather than excluding differences just to get a pass.

```text
leas --root PROJECT_DIR --state STATE_DIR env add local --url http://127.0.0.1:3000 --path / --path /login --build-root BUILD_DIR
```

- `NAME` is lowercase letters, digits and hyphens, starting with a letter (at most 32 characters).
- `--url` is an **origin only**: `http` or `https`, a host and optionally a port. No credentials, path, query or fragment.
- `--path` is a URL path to test, repeatable (1 to 50, each starting with `/`; default `/`).
- LEAS resolves the host name when you register and stores the addresses it finds. Apart from the loopback dashboard and `leas setup --install`, that lookup is the only network activity of the LEAS process itself. The scanners you register make their own connections and are not network-sandboxed.

Without `--build-root` the origin is recorded but disabled for testing. Re-register after rebuilding or redeploying, even at the same URL. This invalidates prior results and dynamic exceptions. LEAS relies on the operator to verify which build is actually running. The prompt includes the full snapshot ID:

```text
Confirm http://127.0.0.1:3000 serves a build of source snapshot DIGEST and approve passive testing. LEAS cannot verify the running binary. Type local to confirm:
```

**What passive means.** A passive method sends only ordinary requests, and no attack or load traffic, to the registered origin and paths: ZAP's scope is limited to the origin and the browser checks block requests to any other origin. LEAS does not restrict which host a passive environment may name, so register only systems you are entitled to test.

**What `--isolated` adds.** `--isolated` declares the environment a **disposable test deployment** and is the only way to permit active tests. LEAS accepts it only when the host is `localhost` or an IP address in a loopback or private range, such as `127.0.0.1`, `::1` or an RFC 1918 address:

```text
leas --root PROJECT_DIR --state STATE_DIR env add local --url http://127.0.0.1:3000 --path / --isolated --build-root BUILD_DIR
```

```text
Confirm http://127.0.0.1:3000 serves a build of source snapshot DIGEST and approve passive and active (attack and load) testing. LEAS cannot verify the running binary. Type local to confirm:
```

Any other host is refused before the prompt with "An isolated environment must use localhost or a loopback or private IP address." That includes every host name except `localhost` (a name can be re-pointed) and link-local, metadata, multicast, reserved and unspecified addresses such as `169.254.169.254`. `localhost` must also resolve only to loopback or private addresses ("An isolated environment must resolve only to loopback or private addresses."). The host check is repeated at scan time ("The isolated environment must use a loopback or private address."). Active tests can run only against an isolated environment, and every active run needs its own typed approval ([Active tests](#active-tests)).

Using an environment:

- `leas ... audit --env local` runs the registered local scanners and the passive methods against `local`. It never runs active tests.
- `leas ... verify LEAS-E2E-001 --env local` runs one passive requirement.
- `leas ... env list` shows the environments with `name`, `base_url`, `paths`, `isolated`, the resolved `addresses`, `registered_by` and `registered_at`. `env remove NAME` removes one. `doctor --state` lists them with `name`, `base_url` and `isolated`.
- Changing or removing an environment makes its dynamic evidence `stale`.
- A local method with `--env` stops with "This method scans the source snapshot and takes no environment."; a dynamic method without it stops with "This method tests a running application; specify a registered --env."; an unknown name stops with "The requested environment is not registered; see 'leas env list'."

## Active tests

Two requirements send attack or load traffic and are never part of `audit`: LEAS-DAST-002 (ZAP active scan) and LEAS-PERF-001 (k6 load test). Both are non-blocking: the result is recorded and visible, and the gate does not wait for it. They run only through `verify`, only against an `--isolated` environment, and each run needs a fresh typed approval:

```text
leas --root PROJECT_DIR --state STATE_DIR verify LEAS-DAST-002 --env local
```

```text
Active testing sends attack or load traffic to http://127.0.0.1:3000. Type local to approve:
```

LEAS journals the approval (`active_scan_approved`, with the environment, its digest, the operating-system account and the time) before it starts. Against a non-isolated environment the command stops with "Active testing is restricted to isolated environments." Never point an active test at a shared or production system, and agree the test window with the environment owner.

## Use LEAS in CI

LEAS speaks in exit codes:

| Code | Meaning |
| --- | --- |
| 0 | The command completed. For `gate` or `audit --gate`: **allowed**. |
| 1 | `gate` or `audit --gate`: the gate is **denied** (a blocker exists). |
| 2 | Usage error: an unknown command or option, or an invalid value. |
| 3 | Operational failure: the state is missing or unreadable, the project cannot be read, a prompt was refused or interrupted, a scan could not be started, Ctrl+C, or an unexpected internal error ("An unexpected internal error occurred; no decision was made."). LEAS reports a defect of its own as exit 3, never as 1, so a pipeline cannot mistake it for a gate denial. |

Exit 0 from plain `audit` or `verify` only says the command ran. In a release job, require **both** exit code 0 and `allowed: true` from `gate` (or `gate.allowed: true` from `audit --gate`), and treat everything else as a stop. A job that only reads decisions runs `gate`, ideally with `LEAS_AGENT=1` so that it cannot change anything.

PowerShell:

```powershell
$out = leas --root $PROJECT_DIR --state $STATE_DIR gate
$code = $LASTEXITCODE
$out
if ($code -ne 0) { exit $code }
if (-not (($out | ConvertFrom-Json).allowed)) { exit 1 }
```

With a missing state this exits 3 and prints `{"schema_version": 2, "error": "No state database was found; run leas init first."}` to standard error; with the gate denied it exits 1. (If you capture standard error with `2>&1` in Windows PowerShell 5.1, the shell wraps each line in a `NativeCommandError` record; the LEAS message is the JSON text inside it.)

bash:

```sh
out=$(leas --root "$PROJECT_DIR" --state "$STATE_DIR" gate)
code=$?
printf '%s\n' "$out"
[ "$code" -eq 0 ] || exit "$code"
printf '%s' "$out" | python3 -c "import json, sys; sys.exit(0 if json.load(sys.stdin)['allowed'] is True else 1)"
```

Two things CI cannot do by design: register a scanner or an environment and accept a risk, because those need a person at a console. Provision the state and the registrations once as the operator, on the machine that runs the release job, and let the job collect evidence and read the decision. For the strict conditions a deployment pipeline should enforce on the `gate` output (schema, scope, application version, policy fingerprint, empty blockers, only independently approved risks) and for separating the operator from the application's developers and agents, see [Separate authorities first](operations.md#separate-authorities-first) and [Deploy and operate](operations.md#deploy-and-operate).

## Use LEAS with an AI agent

Set `LEAS_AGENT` in the agent's environment and LEAS refuses every state change from that process. Any value works, even an empty one:

```powershell
$env:LEAS_AGENT = '1'
leas --root $PROJECT_DIR --state $STATE_DIR audit
```

```json
{"schema_version": 2, "error": "State changes are refused while LEAS_AGENT is set."}
```

That is exit 3. The same refusal applies to `init`, `verify`, `risk accept`, `risk revoke`, `tool register`, `tool remove`, `env add` and `env remove`: nothing is created or recorded. These read-only commands keep working, with JSON on standard output: `status` (also `--human`), `next`, `findings`, `gate` (exit 1 when denied), `report`, `doctor`, `journal`, `risk list`, `tool list` and `env list`.

A typical agent loop:

1. Run `leas ... next`. It returns the requirement to work on, its evidence contract, its open findings and what is waiting for an operator.
2. Fix the code. The agent cannot refresh evidence, so `status` shows the affected requirements as `stale` until an operator (or a job running under the operator's identity) runs `audit` or `verify`.
3. Run `next` again.

For agents that speak the Model Context Protocol, `leas ... mcp` serves **read-only** tools over standard input and output: `status`, `next`, `gate`, `findings` and `doctor`. There is no `audit`, `verify`, approval or registration tool (calling an unknown one returns the JSON-RPC error "Unknown tool."), and the server sets `LEAS_AGENT` itself. Its `instructions` tell the agent to call `next` first.

`LEAS_AGENT` is a safety catch, not a security boundary. A process that clears the variable can write state, so real separation needs a separate operating-system account for the agent: see [Separate authorities first](operations.md#separate-authorities-first).

## Troubleshooting

All of these are exit 3 unless noted; the message is in the `error` field on standard error.

| Message | What to do |
| --- | --- |
| `No state database was found; run leas init first.` | Check `--state`; initialize first. |
| `State and target directories must be separate and must not overlap.` | Use a state directory outside the project. |
| `Private state could not be created on this filesystem.` | Create the parent directory first, and use a local filesystem you own. |
| `The state directory already exists; choose a new directory.` | `init` never reuses a directory. Pick a new path. |
| `The target directory is not accessible.` | Check `--root`. |
| `The local snapshot exceeded its timeout.` | Raise `--timeout`, or exclude directories that are not deployable. |
| `The target contains a link or reparse point.` / `... a hard-linked file.` / `... a non-regular file.` | Remove it, or exclude that directory at `init` if it is not deployable. |
| `The target changed during collection; retry on a stable snapshot.` | Stop whatever writes to the project (builds, editors, cloud sync) or assess a staged copy. |
| `The root package.json is not a supported JSON manifest.` | Fix the root manifest. |
| `State changes are refused while LEAS_AGENT is set.` | Run state-changing commands in the operator's session, without `LEAS_AGENT`. |
| `Tool registration requires interactive confirmation in a terminal.` (also for environments and risk acceptance) | Run the command at a real console. |
| `Register gitleaks with 'leas tool register' before verifying this requirement.` | Register the tool first. |
| `The requested requirement does not exist in the packaged policy.` | Check the ID with `status`. |
| `The local verification operation could not be completed.` | A file or data error that LEAS does not describe further. Check permissions and free space, and retry; if it persists, keep the state and report it. |
| `An unexpected internal error occurred; no decision was made.` | Treat as a failed gate. Keep the state, retry once, and report it (see [SECURITY.md](../SECURITY.md) if it looks exploitable). |
| `You pressed Ctrl+C, so the scan stopped. The checks that finished were saved. To run only the missing checks, type: leas scan PROJECT --resume` | Type the command it shows. A check that did not finish starts again from the beginning. |
| `You pressed Ctrl+C, so the command stopped before it finished. Check what was saved before you run it again.` | For a command that writes state, check `status` and `journal` before you run it again. |
| `The tool exceeded the scan timeout and was terminated. Allow more time with --scan-timeout SECONDS.` (a `blocked` result, not exit 3) | Raise `--scan-timeout`, for example to 3600. A large project, a slow disk, a cloud-synced folder or an antivirus program that checks every file can make a scanner slow. |
| `The scan time ran out: Semgrep analyzed X of Y JavaScript or TypeScript files.` or `Semgrep could not fully check X of Y files: ...` (a `blocked` result, not exit 3) | The problems in the files that were read are listed, but the rest was not fully read, so the check cannot pass. Follow the hint in the message: it says whether a longer `--scan-timeout` can help. The HTML report shows why under "Why this check did not finish", including files that look built or minified, which you can leave out with `--exclude` when they are not your code. |

## Clean up

```powershell
Remove-Item -Recurse -Force $WORK
```

```sh
rm -rf "$WORK"
```

Where to go next: [scanners.md](scanners.md) for each integration, [operations.md](operations.md) for the operator runbook, [architecture.md](architecture.md) for the contracts and the threat model, and the [README](../README.md) for the command overview.
