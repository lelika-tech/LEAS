# LEAS architecture, contracts and threat model (0.12.0 candidate)

Operational procedures and version-specific test coverage are in [operations.md](operations.md) and standards provenance in [standards.md](standards.md).

## Architecture

LEAS is a local Python library and CLI. The engine accepts typed inputs and returns typed results; the CLI (Typer) and the MCP server are thin transports over the same `service` layer. YAML is the requirement source, Pydantic validates every contract, SQLite holds current evidence and an append-only journal, and JSON or autoescaped Jinja2 HTML render a bounded, redacted projection.

| Location | Responsibility |
| --- | --- |
| `src/leas/models.py` | Versioned requirement, evidence, finding, tool, environment and decision contracts (JSON schema 2) |
| `src/leas/policy/baseline.yaml` | LEAS Baseline 2.0: 14 LEAS-authored requirements; the target can never supply policy |
| `src/leas/discovery.py` | Keyed source snapshot and workspace-aware technology adapters |
| `src/leas/engine.py` | Built-in evaluators, staleness, scanner verdicts, `next` and the gate |
| `src/leas/scanners/` | Scanner core (`registry`, `execute`, `runner`, `base`) and one adapter per external tool |
| `src/leas/environments.py` | Test environment validation (origin, paths, isolation) |
| `src/leas/store.py` | SQLite format 5: transactions, evidence, findings, artifacts, tools, environments, risk, journal |
| `src/leas/authority.py` | Operator identity, agent marker, terminal checks, private state permissions |
| `src/leas/service.py` | Read views shared by the CLI and MCP (`assess`, `read_view`, `doctor`) |
| `src/leas/cli.py`, `src/leas/report.py`, `src/leas/dashboard.py`, `src/leas/mcp.py` | CLI, reports, the read-only loopback dashboard and the read-only MCP server |
| `requirements/`, `tools/check_public.py`, `tools/public-files.txt`, `tools/qualify.py` | Hash-pinned environments, publication inventory, offline privacy checks and installed-wheel qualification |
| `tests/` | Behavioural, adversarial, live-scanner and platform tests |

Data flow for one decision: `collect` builds a snapshot of the target → `engine.evaluate` records built-in observations → `execute.scan` runs each registered, applicable scanner in a private work copy → the adapter turns tool output into a bounded `ScanResult` → `execute` normalizes findings, binds the result to the snapshot, policy, tool registration and environment, and commits evidence, findings, artifact and journal entries in one transaction → `engine.assess` derives each requirement state → `gate` allows only when every blocking requirement is `passed`, `not_applicable` or `risk_accepted`.

## Requirement contract

Each requirement declares: unique `id`, `category`, `description`, `standard` (publisher, document, version, control), `severity`, `applies_when` (technologies), verification `method`, `acceptance_criteria`, `required_evidence`, `release_blocking`, `retest_conditions`, `risk_acceptance_max_days` (1–365 or `null` = prohibited), `references` (external standard identifiers, see [standards.md](standards.md)) and, for scanner methods only, `finding_threshold`. The policy fingerprint is SHA-256 over `LEAS evaluators v10`, one NUL byte and the exact YAML bytes.

| ID | Method | Applies when | Blocking | Fails at | Max acceptance |
| --- | --- | --- | --- | --- | --- |
| LEAS-REL-001 | release-notes (built-in) | always | yes | — | 30 days |
| LEAS-DEP-001 | node-lockfile (built-in) | Node.js | yes | — | prohibited |
| LEAS-CTR-001 | container-definition (built-in) | Docker | yes | — | 30 days |
| LEAS-OPS-001 | deployed-identity (**planned**, no evaluator) | always | no | — | prohibited |
| LEAS-SEC-001 | gitleaks | always | yes | any finding | 30 days |
| LEAS-SAST-001 | semgrep | Node.js, JavaScript | yes | high | 30 days |
| LEAS-SCA-001 | osv-scanner | Node.js | yes | high | 30 days |
| LEAS-SBOM-001 | syft | Node.js | yes | SBOM incomplete | 30 days |
| LEAS-CTR-002 | trivy-config | Docker | yes | high | 30 days |
| LEAS-DAST-001 | zap-baseline (passive) | Next.js, React, Payload CMS | yes | medium | 30 days |
| LEAS-DAST-002 | zap-active (active) | Next.js, React, Payload CMS | no | high | 30 days |
| LEAS-E2E-001 | playwright (passive) | Next.js, React, Payload CMS | yes | any finding | 30 days |
| LEAS-A11Y-001 | axe-core (passive) | Next.js, React, Payload CMS | yes | medium | 30 days |
| LEAS-PERF-001 | k6 (active) | Next.js, React, Payload CMS | no | threshold breach | 30 days |

The exact acceptance criteria, evidence and retest conditions are in [baseline.yaml](../src/leas/policy/baseline.yaml) and are returned verbatim by `leas next`. Baseline 2.0 is LEAS-authored; it cites external standards by identifier only and is not a certification against any of them.

## Evidence and finding contracts

**Evidence** (one current record per requirement): `requirement_id`, `application_version` (keyed snapshot ID), `policy_fingerprint`, `evaluator` (method), `collected_at` (UTC), `observation`, and for scanners `tool`, `tool_run` and `findings`, plus an optional bounded, LEAS-authored `detail`.

- `tool_run`: tool, version, `registration_digest` (SHA-256 over the registration: executable hash, component tree hashes, data directory path, version and settings), `environment` and `environment_digest` for dynamic methods, `result_sha256` of the normalized findings (compact JSON; the raw tool output is deleted with the private run directory), `artifact_sha256` and media type when an artifact is retained (the Syft SBOM), exit code and duration.
- `findings`: counts per severity, `coverage` (number of scanned units) and `digest` over the open finding fingerprints.
- Observations: built-in `nonempty_input_present` / `nonempty_input_missing`; scanner `scan_completed`, `incomplete_coverage`, `tool_unavailable`, `tool_failed`.

**Findings** are normalized by the adapter into allowlisted fields: `fingerprint` (keyed HMAC, so it reveals nothing about content), `rule_id`, `severity`, `title`, `location` (relative path and line, or URL path for dynamic tools), `package`, `advisories`, `cwe`, `remediation`. Matched content, secret values, request/response bodies and raw tool output are never stored. A finding whose fingerprint disappears from a later complete scan becomes `resolved`. Raw tool output is kept only in the per-run work directory, which is deleted after the run.

**Current versus historical.** `scanner_coverage.completed` lists scanner requirement IDs with complete current evidence (including failures). `pending` lists the remaining in-scope scanner requirements, including scope loss. An open record must match its completed evidence's time and application version. `report`, `findings` and `next` derive `current_evidence` at read time. An incomplete run retains older open records for follow-up but does not count them as current. The dashboard counts only current open findings by severity.

## States and reason codes

Use `state` and `reason_code`, not English text.

| State | Reason code | Meaning |
| --- | --- | --- |
| `not_applicable` | `no_matching_signal` | No applicable technology signal and no earlier blocking evidence to retain |
| `blocked` | `scope_lost` | A previously evaluated blocking signal disappeared; restore it or review scope with new state |
| `blocked` | `missing_evaluator` | The method is planned, not implemented (LEAS-OPS-001) |
| `blocked` | `missing_coverage` | The check or scan did not cover the required scope (`incomplete_coverage`) |
| `blocked` | `tool_unavailable` | The registered tool could not start or failed its integrity check |
| `blocked` | `tool_failed` | The tool ran but did not complete (timeout, crash, unparseable output) |
| `not_tested` | `missing_evidence` | No recorded evidence (including: required tool not registered) |
| `stale` | `stale_evidence` | Snapshot, policy, tool registration or environment changed since collection |
| `failed` | `check_failed` | Complete evidence shows the requirement is not met |
| `passed` | `null` | Current, complete, matching positive evidence |
| `risk_accepted` | `risk_accepted` | A permitted, current, human-approved exception for a current failure, or for a code check that only Semgrep's own limits keep incomplete |

Fail-closed rules: a missing, unregistered, failing or timed-out scanner is never a pass; zero findings count as a pass only when the adapter proves complete coverage; stored evidence that is inconsistent with its findings, provenance or method is an operational error (exit 3), not a state.

## Scanner integrations (implemented)

LEAS does not reimplement scanners. An operator registers each external tool once with `leas tool register`; LEAS pins the executable and every component tree by SHA-256, records the data directory path (its contents are an operator-maintained database and are not hashed), probes the version against the adapter's supported range, and records the registration after typed terminal confirmation. Before every run the core re-hashes the executable and components; any change produces `tool_unavailable` and re-registration makes existing evidence `stale`.

| Tool | Methods (authorization) | Supported versions | Registration | Offline and suppression controls |
| --- | --- | --- | --- | --- |
| Gitleaks | gitleaks (local) | 8.28 – <9 | executable | packaged LEAS config (the Gitleaks v8.30.1 default rules with every path allowlist removed, plus LEAS rules; regenerated by `tools/vendor_gitleaks_rules.py`), `dir` subcommand (filesystem scan of the staged copy, no Git history), ignore files and inline allow comments neutralized, `--redact`; the zero bytes inside UTF-16 and UTF-32 text are removed in the private copy first, so that keys in it can match; binary files (by MIME type) are not scanned |
| Semgrep CE | semgrep (local) | 1.185 – <2 | the venv's `python`; `venv-config`, `venv-lib`, `venv-scripts` and `python-home` derived and pinned | packaged LEAS rules only (20 rules, JavaScript/TypeScript), `--metrics off`, `--oss-only`, no registry rules, `.semgrepignore` and `nosemgrep` not honoured, runs in Python UTF-8 mode, any unparsed file makes the scan incomplete (the result gives the error count first, then how many issues the partial analysis found and how many were high or critical, then up to two affected files; those issues are recorded as current findings, but the check stays blocked and nothing earlier is resolved), a rule identifier that LEAS did not supply, or that is not a string, rejects the report |
| OSV-Scanner | osv-scanner (local) | 2.3.8 – <2.8.0 | executable, `--data-dir` (offline DB) | `--offline`, no resolution or call analysis, target config ignored |
| Trivy | trivy-config (local) | 0.77 – <0.78 | executable (no data dir) | embedded checks only, new private cache per run, `--skip-check-update`, telemetry off, target ignores neutralized; standard error is an allowlist (routine `DEBUG`, `INFO` and `WARN` log lines, blank lines and the one exact embedded-checks notice), so any other line makes the scan incomplete, and the result names up to two affected snapshot files (never Trivy's error text) |
| Syft | syft (local) | 1.58 – <2 | executable | packaged LEAS config, update check off, CycloneDX SBOM retained as artifact |
| OWASP ZAP | zap-baseline (passive), zap-active (active) | 2.17 – <3, automation add-on ≥ 0.62.0 | `bin/java` of `--component jdk=`, `--component zap=`, `--setting heap-mb=` | `-cmd -silent`, scope limited to the environment origin, add-on updates off |
| Playwright + axe-core | playwright, axe-core (passive) | Playwright 1.40 – <2 | `node`, `--component toolchain=`, `--setting channel=msedge\|chrome` | requests outside the registered origin are blocked |
| k6 | k6 (active) | 2.0 – <3 | executable, `--setting vus=` or `steps=` (2 to 6 increasing loads, each judged on its own), `duration_seconds=, p95_ms=, max_error_rate=, think_ms=` | `--no-usage-report`, LEAS script only, origin-restricted |

Dynamic methods require an operator-confirmed build source. Registration compares the build tree and application snapshot using the same key and exclusions before and after confirmation. Only the snapshot ID is retained, not the build path. The environment digest covers the full registration including this ID, addresses, operator and time. Unbound registrations and mismatched snapshots cannot be used. An operator must keep the application immutable and re-register on redeployment: LEAS cannot detect a substituted running binary or independently verify a deployed artifact.

Authorization classes are enforced centrally in `execute.scan`, not by adapters:

- **local** methods read a private copy of the snapshot and take no environment.
- **passive** methods need a registered environment (`leas env add`) and send only ordinary requests.
- **active** methods need an environment registered with `--isolated` whose host is `localhost` or a loopback or private IP literal (rechecked at scan time; a passive environment has no host restriction), are never run by `audit`, and require `leas verify ID --env NAME` with typed terminal approval recorded in the journal for every run.

The runner starts each tool with a minimal environment (no inherited proxies, tokens or tool configuration), in a new process group (POSIX) or a kill-on-close job object (Windows), with a per-tool `--scan-timeout`, and bounds stdout/stderr (64 MiB) and result files (128 MiB). Adapters set closed-port proxies where tools would otherwise reach the network.

## Risk acceptance

Risk accepted is the only state that lets an unmet blocking requirement pass the gate.

- **Policy-owned eligibility.** `risk_acceptance_max_days` comes from the packaged policy; LEAS-DEP-001 and LEAS-OPS-001 prohibit exceptions.
- **Evidence first.** Only a current `failed` / `check_failed` result is eligible, with one exception: an acceptable gap. That is a Semgrep scan that is `blocked` / `missing_coverage` only because files ran out of time also when tried again, or could not be read by Semgrep. Every retry must have run, every required file must have been scanned, no rule may have been skipped, and no other kind of error may have occurred. The evidence then carries a digest of the gap in `tool_run.result_sha256`. All other blocked, incomplete, untested and stale results are never eligible.
- **Binding.** The decision binds requirement, application version, policy fingerprint, the accepted state and, for scanners, the `findings_digest`. For a gap this digest covers the affected files, their kinds of problem and the findings; an accepted gap stays in `scanner_coverage.pending`. Dynamic exceptions also require the same `environment_digest`. A changed finding set or a new environment registration invalidates the exception.
- **Explicit confirmation.** A nonblank approver (1–100 characters), a justification (20–1000), whole days within the ceiling, and typing the requirement ID on terminal stdin. Pipes and null devices do not qualify; `LEAS_AGENT` refuses. `os_account` records the effective UID or Windows token SID. The free-form approver is not authenticated.
- **Expiry and revocation.** Active in `[approved_at, expires_at)` against the host clock; `risk revoke` removes it immediately. A clock rolled back can revive an unrevoked decision: use a trusted clock.

## State, concurrency and journal

Format 5 binds one target and its fixed scope exclusions to one private state directory owned by one operator (POSIX `0700`/`0600`; Windows protected owner/SYSTEM ACL). Earlier formats are refused with an upgrade message. Writers use `BEGIN IMMEDIATE` and commit evidence, findings, artifacts and journal events together; prompts and scans hold no write lock. Concurrent reviews are detected by the reviewed journal sequence. Journal update and delete are blocked by triggers; this stops ordinary misuse, not a database owner.

## Snapshot and coverage

The snapshot covers regular files under the root, including hidden files and `node_modules`, excluding only the top-level `.git` and the operator's scope exclusions. Exclusions are fixed by `init --exclude` (bare names match at any depth, slash paths are root-relative, case-insensitive on Windows, no wildcards, at most 64); excluded entries are skipped without being opened, are reported in every assessment, report and gate decision, and are bound into the application version, so evidence collected under another scope is stale. Links, reparse points, hard-linked files, special files, ambiguous Windows names, colliding paths and alternate data streams stop collection, and the message names the entry. The one accepted stream is `Zone.Identifier`, the mark Windows puts on downloaded files; it is not read or copied. Each file is re-checked after reading (device, inode, size, modification time, link count and mode, plus change time on POSIX; Windows compares only the file type and read-only bit of the mode because path and handle queries synthesize different execute bits, and its change time can advance on a plain read). The application version is an HMAC (per-state key) over the exclusions and sorted relative paths and bytes. Scanners receive a private copy of exactly the snapshot files, verified against the snapshot hashes before the run, so a target change during a scan cannot be attributed to the tested version. The copy of a killed scan is removed by the next `leas scan`: each run holds an operating-system lock, so a run that is still going is never touched.

Discovery reads declared manifest keys in the root and every nested `package.json` outside `node_modules` (at most 512 manifests and 16 MiB; an oversized, invalid or excess manifest fails closed with exit 3). Nested manifests only add technologies; Linux markers match at any depth. Lack of a signal is not proof of absence, and a requirement whose technology is not detected is `not_applicable`, so it cannot block the gate. The one exception is LEAS-SAST-001: when a project has code and LEAS can read none of it, the requirement is `blocked` (`missing_coverage`). `not_checked`, in every assessment, report and gate decision, names the languages and package files that no check reads; it is derived from file names. HTML pages are listed too, but do not block on their own. Policy effect: nested Dockerfiles or manifests make LEAS-CTR-001 and LEAS-DEP-001 applicable, and their criteria say "root-level", so such monorepos can fail them (fail-closed). `Snapshot.signals` is not part of the application version. Compare `discover` with the real stack before relying on `gate`.

## CLI contract

Global options precede the command: `leas --root DIR --state DIR --timeout SECONDS COMMAND`. JSON (schema 2) and HTML are UTF-8 on stdout; prompts and diagnostics go to stderr. Exit codes: **0** completed, **1** gate denied, **2** usage error, **3** operational failure.

| Command | Behaviour |
| --- | --- |
| `scan [PATH] [--tools DIR] [--exclude NAME]... [--scan-timeout S] [--output FILE] [--open\|--no-open] [--json] [--gate]` | Guided one-command check built from the same engine as `init`, `tool register` and `audit`: private per-user state (or the global `--state`), discovery of scanner programs, one typed approval for programs that are not yet pinned, `audit` of every local check, then a private HTML report and a plain-language summary. Never starts passive or active checks. Refuses `LEAS_AGENT`. `--gate` exits 1 when the gate is denied. |
| *(none)* | At a terminal: ask for a project folder, offer to install missing scanners, then run `scan`. Otherwise print help and exit 2 |
| `setup [--tools DIR] [--install]` | List the scanner programs that `scan` would find. `--install` downloads the missing ones after a typed `yes` |
| `init [--exclude NAME]...` | Create private format-5 state for one target with a fixed scope |
| `discover [--exclude NAME]... [--human]` | Report technology signals (no state) |
| `audit [--env NAME] [--scan-timeout S] [--gate] [--human]` | Record built-in evidence and run registered local scanners, plus passive scanners with `--env`; never active ones. `--gate` returns the assessment, attempted scanner IDs and decision and exits 1 if denied. |
| `status [--human]` | Current assessment |
| `next` | Next unresolved requirement with criteria, evidence, methods and up to 100 open findings. Requirements with an available method come first (then blocking, severity, ID); `actionable` is false when nothing can run, and `awaiting_operator` lists requirements that need a tool or environment registered |
| `verify ID [--env NAME] [--scan-timeout S]` | Evaluate one requirement; active methods prompt for approval |
| `findings [--requirement ID] [--status open\|resolved\|all]` | Normalized, redacted findings |
| `artifact ID --output FILE` | Export a retained artifact after re-checking its hash; same private destination rules as report files |
| `report --format json\|html [--output FILE]` | Redacted report to stdout or a new private UTF-8 file; file mode returns only `schema_version` and `bytes` on stdout. HTML is self-contained, script-free and limited by CSP to its hash-pinned stylesheet |
| `ui [--port N] [--open/--no-open]` | Live read-only dashboard on `127.0.0.1` behind a random URL token; re-snapshots on every load; checks Host, allows only GET/HEAD; never writes state |
| `gate` | Recompute snapshot and enforce; `blockers` and `accepted_risks` |
| `doctor` | Built-in checks and integration status; with the global `--state`, re-verify registered tools |
| `journal` | Append-only history (kind, subject, time) |
| `mcp` | Read-only MCP server on stdio |
| `tool register\|list\|remove` | Hash-pinned tool registrations (typed confirmation) |
| `env add\|list\|remove` | Test environments (typed confirmation; `--build-root DIR` required to enable testing; `--isolated` for active testing) |
| `risk accept\|revoke\|list` | Human-approved, expiring exceptions |

Managed exports require a new file outside the application and its state. State creation, writable opens and exports also reject the running package and recognized LEAS source trees (an ancestor containing `tools/public-files.txt` or `src/leas/cli.py`). This is a guard against operator mistakes, not a sandbox. Use trusted, stable parent directories outside synced storage. A renamed or partial checkout without either marker, shell redirection, terminal logging, a compromised operator and other programs copying results are outside this guard.

**How `scan` keeps the trust model.** `src/leas/quickstart.py` holds only support logic (paths, discovery, summary text), `guide.py` groups current findings into the ordered fix plan used by the console, the JSON and the HTML report (it never drops a finding or changes a severity), and `cli.py` runs everything. `gitindex.py` reads `.git/index` itself (it never runs Git) so that the plan can mark places in files that Git does not track as "not in Git". The mark is advice only: it changes no result, finding or gate decision, and an index LEAS cannot read marks nothing. `scan --resume` skips only checks whose completed result still matches the current snapshot, policy, tool and environment. `websetup.py` backs `leas test-site`: it finds the website checkers and pins them only after a typed `yes` on a real terminal, like `scan`, and prints the next steps with command-line quoting for the current shell. It never starts the site. Only after another typed `yes` on a real terminal does `cli.py` run those steps in order, each through the same code and approvals as `env add` and `verify` (an active test still needs the typed site name), and then `scan --resume`.

`provision.py` is the only part of LEAS that downloads. It runs only after a typed `yes`, never for an agent or without a terminal, accepts HTTPS only (also after redirects), checks every program and library against a built-in SHA-256 before use, takes one named file out of each archive, and moves finished files into place in one step. The vulnerability list is data without a published checksum: a tampered list could hide advisories, and only HTTPS protects it. Installed scanners are still untrusted until a person approves them for a project. Discovery proposes candidates but never grants trust: a program is pinned only by `tool register`'s own path after a person types `yes` on a real terminal. With non-interactive input or `LEAS_AGENT` set, nothing new is pinned and the affected checks stay `not_tested`. Candidates must be absolute, real executable files outside the scanned project; links are resolved first and the real file is pinned. The scope is fixed by the first scan of a project. The per-user folder itself is created with mode 0700 on POSIX and inherits the user-profile permissions on Windows (`%LOCALAPPDATA%` is user-private by default); each project state and each report inside it is created by LEAS's existing private-permission code, and both are refused inside the project or the LEAS checkout like any other state or export.

## AI agent interface

`leas next` returns `schema_version`, `application_version`, `policy_fingerprint`, the next requirement (ID, state, reason code, acceptance criteria, required evidence, method availability) and its open findings. `leas mcp` serves the tools `status`, `next`, `gate`, `findings` and `doctor` over stdio (protocol versions 2025-06-18, 2025-03-26, 2024-11-05). The server sets `LEAS_AGENT=1` for itself, so no MCP call can write state, register tools, run scans or approve risk. LEAS adds no host filesystem paths to responses, but three kinds of text come back that LEAS does not scrub of paths: snapshot-relative file names in findings, text that a scanner supplied (such as a finding title), which is cleaned of hidden characters and token-like runs but not of paths, so a scanner that quotes a host path would pass it on, and operator-authored text in a risk acceptance (approver, justification and OS account name; see the residual risks). Agents remediate code and propose tests; only an operator run of `audit`/`verify` produces evidence, and only a human at a terminal can accept risk.

## Threat model

**Assets:** the gate decision and its inputs (policy, evidence, findings, risk decisions, journal), the tool registrations, secrets that may exist in the target, and the integrity of test environments.

**Actors and trust:**

| Actor | Trust |
| --- | --- |
| Operator (separate OS account) | Trusted to install LEAS and tools, register environments, run scans and approve risk |
| AI agent / application developer | Untrusted for decisions: may edit the target, read JSON views, run read-only commands; `LEAS_AGENT` set |
| Target files, scanner output, web responses | Untrusted data |
| Registered tools and their data | Trusted after explicit, hash-pinned registration |
| OS, clock, Python installation, state directory | Trusted |

**Threats and mitigations (implemented):**

| Threat | Mitigation |
| --- | --- |
| Missing evidence or missing tool treated as pass | `not_tested` / `blocked`; gate denies |
| Stale evidence reused after code, policy, tool or environment change | Evidence bound to keyed snapshot, policy fingerprint, registration and environment digests |
| Target suppresses findings (ignore files, inline comments, tool config) | Adapters run with LEAS-packaged config and neutralize target suppressions in the private copy |
| Target tampers with scan input during the run | Scanners read a verified private copy |
| Scanner swapped after registration | Re-hash before each run; mismatch is `tool_unavailable` and evidence goes stale |
| Agent approves its own failure or weakens criteria | Policy is packaged; writes refuse `LEAS_AGENT`; risk acceptance needs a terminal, typed ID and a current failure or an acceptable gap |
| Active scanning of the wrong target | Active methods only via `verify`, isolated private/loopback environment, per-run typed approval, journal record |
| Secrets leaking into reports or state | Findings store no matched content; gitleaks runs with `--redact`; reports render allowlisted fields only |
| Hostile scanner output | Bounded reads, strict parsing, typed normalization; unparseable or unexpectedly structured output is `tool_failed`; evidence text blanks every Unicode control, format, separator, surrogate and default-ignorable character (and a short named list of other blank or filler characters) and redacts token-like runs; a URL path is recorded exactly as reported or not at all |
| Runaway tool | Per-tool timeout, process-tree kill, output limits |
| Tool telemetry or update calls | Offline flags and closed-port proxies per adapter |
| Path or content leakage via MCP | Read-only tools; LEAS adds no host paths to responses (snapshot-relative file names and operator-authored risk text appear as stored, and scanner-supplied text is cleaned but not scrubbed of paths); bounded request lines |
| Hostile text in reports (finding titles, paths, operator text) | Autoescaped templates; no scripts; CSP `default-src 'none'` with a hash-pinned stylesheet |
| Other local users, web pages or DNS rebinding reaching the dashboard | Loopback bind with exclusive port ownership (no address reuse, so no co-listener can receive requests), 256-bit URL token compared in constant time, exact Host check, GET/HEAD only, `no-store`, `frame-ancestors 'none'`, no write endpoints |
| Out-of-scope content treated as verified | Exclusions are explicit, fixed at init, shown in every output and bound to the application version |

**Residual risks and limitations (documented, not mitigated):**

- Registered tools run with operator privileges and are trusted; findings-consistency checks only catch naive database tampering.
- There is no network sandbox; offline behaviour relies on tool flags and proxy variables. Run scans on a host without production network access.
- Vulnerability databases (OSV) are operator-maintained; their freshness is not attested.
- The browser used by Playwright (Edge/Chrome channel) is not hash-pinned, and a hostile page could interfere with axe-core in its own context.
- Typed confirmation proves terminal interaction, not identity; the approver name is not authenticated.
- An operator-equivalent process or database owner can forge state; the journal is not a signed ledger.
- Source identity is not deployment identity (LEAS-OPS-001 is planned).
- Automated accessibility rules cover only part of WCAG 2.2; a pass is not conformance.
- Excluded paths are not verified at all; an operator who excludes deployable inputs weakens the gate. The exclusion list is visible in every output for review.
- The dashboard URL token is a bearer credential: a local process that reads it (for example from a browser command line) can read the report, though not change state.
- Technology discovery is signal-based: a technology with no manifest or marker signal is not detected, and its requirements are `not_applicable`.
- File names are not scanned for secrets, and they are not all shown the same way. A finding location is a snapshot-relative path that LEAS checks against the snapshot and then stores as is, so it keeps characters such as bidirectional controls. The files named in a scanner's incomplete-result detail are part of evidence text, which is cleaned: it blanks control, format, separator, surrogate and default-ignorable characters (including the Hangul fillers, the combining grapheme joiner, variation selectors, tag characters, reserved ignorable code points and the Braille blank U+2800, plus four other characters that render as nothing, blanked by name: U+13441, U+13442, U+16FE4 and U+1D159), redacts token-like runs of 32 or more characters and keeps at most 300 characters, so a name can appear shortened or redacted there. The default-ignorable set was cross-checked against the ICU property on Windows and the named list comes from the Unicode 15.0 character names in Python 3.12, so this is a blocklist: a character that renders as nothing, is not default-ignorable and is not named blank or filler would not be caught. As a side effect emoji variation selectors are dropped. Visible look-alike characters (for example Cyrillic letters that resemble Latin ones) are not detected, so two different names can still look alike. Do not put secrets in file names; reports are meant to be shared.
- A scanner-reported URL path is recorded exactly as reported or not at all: nothing is trimmed, shortened or edited. A path that cannot be shown faithfully (whitespace of any kind, a hidden character, a backslash or more than 2048 characters) has no location, and its finding keeps a distinct identity through a keyed digest of the reported path, which is not stored or shown. A file path that a scanner reports outside the snapshot is not recorded and takes no part in the identity, so findings of one rule that differ only by such a path are one finding.
- Trivy's standard error is classified by its log format and level only. A failure that Trivy itself logs at `INFO` or `WARN` is not detected; the embedded-checks confirmation, the report structure and the per-file Dockerfile coverage check are still enforced.
- Operator-authored text (a risk acceptance's approver and justification) is stored and returned as entered by the reports, `status` and the MCP server; the JSON views also carry the approver's OS account name. Do not put secrets or host paths in it.

## Implemented versus planned

**Implemented in the 0.12.0 candidate:** everything in this document except the items below.

**Planned:**

1. LEAS-OPS-001 deployed-artifact identity (authenticated deployment digest).
2. Trivy image and root-filesystem scanning; host CIS checks (CIS content cannot be redistributed; see [standards.md](standards.md)).
3. Signed attestations and signed, separately authenticated approvals.
4. Hash-pinned browsers; network sandboxing of tool processes.
5. Finding assignment workflows and per-finding risk acceptance.

## Testing and acceptance

Release acceptance requires, on the installed wheel: the full suite passing on Windows and Linux with every live scanner variable set (no unexpected skips), `tools/qualify.py` reporting every scanner integration as implemented, reproducible wheels, and the adversarial cases (missing/stale/forged evidence, tool swap, suppression attempts, agent writes, expired and revoked risk, concurrent reviews, filesystem objects) passing. See [operations.md](operations.md) for the procedure and the qualification record.
