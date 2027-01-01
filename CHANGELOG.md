# Changelog

## 0.12.0b2 (unreleased)
- Print scanner failures to stderr with safe exit or launch details. Give Semgrep more time per rule and report every known incomplete file separately from its compact summary.
- Exclude generated and vendored files by default; `scan --include-generated` opts in when creating state. Report generated-file skips and unfinished applicable scanners instead of saying READY.
- Record coordinates and a redacted span for secret findings. Classify redaction fixtures and Firebase client configuration separately at INFO.
- Add offline ReDoS and normalized-path redirect rules with original positive and negative fixtures. These are bounded JavaScript/TypeScript checks, not a general proof of linear regex complexity or safe redirect behavior.
- Retain OSV-Scanner stderr as a private diagnostic artifact on failure or incomplete coverage; it may contain sensitive data.
- Supplement the ReDoS and normalized-path redirect rules with bounded same-file semantic analysis. Report identified analysis gaps as incomplete coverage rather than treating them as clean.
- Add generic semantic detectors for 26 further bug classes, with original positive and negative fixtures (`tests/fixtures/<class>/`). The classes cover federated email linking, unsigned cookie security state, one-time token lifecycle, spoofable client IP headers, rate-limit bypass, CSP and matcher gaps, HTML email injection, crypto failure modes, session revocation, inverted role hierarchies, authentication-only privileged routes, fail-open tenant filters, hardcoded credentials and unsafe flags, write-opening feature flags, GraphQL limits, JWT decode without verify, public caching of authenticated responses, control characters in display names, insecure randomness, account enumeration and non-constant comparisons, prototype-polluting merges, unsandboxed SVG, DB TLS, swallowed migration privilege errors, access overrides and backup script exposure. The new class findings name their source, sink and input origin. Precision is uneven: review findings manually. High and critical findings can block the code-check gate.
- Invalidate earlier evaluator evidence (v13). Use new state for a changed generated-file scope and rerun the checks before relying on results.

## 0.12.0b1 (unreleased)

- Prepare the first public beta from the internal 0.12.0 candidate.
- Make the test suite independent of checkout line endings and platform-specific change-time reporting.

## 0.12.0 (unreleased)

Results of earlier versions are stale (evaluators v11): check every project again. Earlier risk acceptances no longer apply either.

- **Licensing:** This beta is source-available under the [LEAS Community License](LICENSE.md). Individuals and independent freelancers can use it free, including for paid client work. Company use, bundling and resale need a [separate paid agreement](COMMERCIAL-LICENSE.md). See the [contribution grant](CONTRIBUTING.md#contribution-grant) before submitting changes.
- **Publication:** Removed field-test details and historical run results from the release documentation. Synthetic fixtures used by the tests are kept out of the installed package.

- **A person can accept a code check that Semgrep cannot finish.** Until now, a large project with a few files that are too complex for Semgrep could never pass. When every retry ran, every file was scanned and the only problems are files that ran out of time or that Semgrep could not read, `leas scan` prints a `leas risk accept` command. It needs a typed confirmation at a terminal, a name, a reason and at most 30 days, like every risk acceptance. The check is never shown as passed: the result word is RISKS ACCEPTED and the check is marked RISK. The acceptance ends when any file in the project changes, or when a new scan finds other affected files or other issues.
- **`leas risk` works without `--state`** for a project checked with `leas scan`.
- **`leas scan --resume` keeps an accepted unfinished check** instead of running it again.
- **LEAS says what is new.** The console, the JSON (`new_findings`) and the HTML report of `leas scan` count the findings that were first seen after the last finished scan, per check. For packages it says that new warnings can appear without any change in your project.
- **The attack test (ZAP active) gets up to 60 minutes when you choose no time.** With the usual 15 minutes, `leas test-site` stopped it before it was done. It still ends as soon as its rules are finished.
- With accepted risks, `leas scan` no longer says READY or that every required check passed.

Known limits:

- Any change in the project ends an acceptance, so a large project needs a new code check and a new decision for every release.
- Which files run out of time can differ between runs. A new full scan can therefore end an acceptance even when nothing changed.
- macOS and Linux are untested. The website checks do not log in.

To roll back, run the installer of 0.11.0 again and check the project again. State format 5 is unchanged.

## 0.11.0 (unreleased)

Results of earlier versions are stale (evaluators v10): check every project again. Earlier risk acceptances no longer apply either; accept again after you review the new results.

The code check (Semgrep) on large projects:

- **The message says what to do.** It now says how many files could not be fully checked and why (ran out of time, could not be fully read, other errors), and whether a longer `--scan-timeout` can help. When files were tried again and still did not finish, it says that more time will not help.
- **The kept summary names the cause.** When time ran out, it lists the slowest files (with size and seconds) and the slowest LEAS rules. It names the places where Semgrep stopped following data, the lines it could not read, and files that look built or minified, with the hint to leave them out with `--exclude`. It never shows the content of a file.
- **The summary is in the report.** A check that did not finish has a new box "Why this check did not finish" in the HTML report. Before, the summary could only be saved with `leas artifact`, and that needed `--state`. `leas artifact` now also works without `--state` for a project checked with `leas scan`.
- **Findings that can change between runs are marked.** A finding in a file that ran out of time can come and go between runs, because Semgrep may stop at a different place. The message says how many such findings there are. Without a time-out, the summary is the same on every run.
- When more files ran out of time than LEAS tries again (200), the message says how many were not tried again.

Easier to use:

- **`leas --version`** prints the version.
- **Ctrl+C gives a plain message** instead of JSON: the checks that finished were saved, and this is the command to run only the missing ones (`leas scan PROJECT --resume`). Scripts and AI agents still get JSON. The exit code stays 3.
- **No more "Terminate batch job (Y/N)?"** after Ctrl+C on Windows. The `leas` command now ends its batch file before LEAS starts. The desktop icon opens a window that stays open.
- **`leas scan --resume` says that unfinished checks start again from the beginning.** LEAS does not keep the parts of an unfinished check, because those can contain your code.

Website checks:

- **Copied commands keep the right folder in Command Prompt and PowerShell.** `leas test-site` and the Ctrl+C resume message protect special characters with `:win:`. Copy that part too: LEAS restores the original name after the Windows launcher has handled the command.
- **`leas test-site` uses a test site you already saved** with `leas env add`, and does not ask you to register it again while it matches the code. Choose another one with `--env NAME`.
- **`leas test-site` can run the steps for you.** In a terminal it asks whether to run them now, one at a time. Every step still asks for your approval: you still type `yes` for attack and load tests, and the site's name for each one.
- **ZAP says what went wrong in its own setup** in LEAS's words, for example a page that answered 404, a host that was not found or a ZAP that is too old. At most four reasons are shown, most useful first. ZAP's own text is never shown, because it can hold private addresses or names.
- **Fewer load-test findings.** k6 now gives at most one finding per limit (error rate and response time), covering every path that crossed it, with the worst value and its path. In a stepped run only the first step that failed gives findings, and they say the highest load that met the limits, for example "it met the limits at 25 users".

Known limits:

- **An unfinished code check starts again from part 1** after `--resume`. Keeping finished parts would mean storing raw Semgrep output between runs, and that can contain your code. The other finished checks are kept, as before.
- **When typing a path yourself on Windows,** the shell can still change `&` or a name such as `%OS%` before LEAS sees it. Open a terminal in the project folder and use `.` as the path, or enter the folder in the desktop app.
- The cause list helps you decide, but LEAS cannot make Semgrep finish a file that is too complex. Leave such files out with `--exclude` when they are not your own code.
- ZAP, Playwright and axe-core were not run live again for this version; their tests use recorded output. macOS and Linux are untested.

To roll back, run the installer of 0.10.0 again and check the project again. State format 5 is unchanged.

## 0.10.0 (unreleased)

Results of earlier versions are stale (evaluators v9): check every project again.

Scans that finish more often:

- **A cloud-sync client no longer stops the scan.** A folder is now compared by the names of the files in it, not by its time stamp, so a sync client that only touches a folder changes nothing. When a file really changes while LEAS reads the project, LEAS says which file and what changed (size, time and so on), then reads the whole project again, up to two more times. A file that keeps changing still stops the scan: LEAS never checks a mix of old and new files.
- **An interrupted scan can be continued.** The next `leas scan` says that the last one did not finish. In a terminal it asks whether to run only the missing checks; `leas scan --resume` does this without asking. Checks whose files changed since then run again.

The code check (Semgrep) on large projects:

- **More time by default for large projects.** When you do not choose `--scan-timeout`, LEAS allows 120 seconds plus 0.75 seconds per JavaScript or TypeScript file, and says so. A project with 4,000 such files gets about 52 minutes.
- **Files that ran out of time get a second try.** Up to 200 such files are checked again in groups of 10, with four times the time per rule. What the first try found is kept.
- **Fewer, larger parts.** LEAS fills each part up to the Windows command-line limit (at most 2,000 files), instead of 500 files. Fewer parts are faster.
- **The message says what went wrong**, for example "Problems: timeout in 89 files, partial parse in 35 files." The saved summary (`leas artifact LEAS-SAST-001 --output FILE`) also lists the problems by kind.
- The TLS rule now also understands `const isProduction = process.env.NODE_ENV === "production"` followed by `isProduction ? {...} : { rejectUnauthorized: false }` (and the same with `isDev`). That case is now low, not high. It stays high when the variable is changed later.

Easier to follow:

- **No more long silences.** LEAS says when it checks the approved scanners and prepares a private copy, says "still running" every 30 seconds while a scanner works, and shows "part 3 of 11" for a check that runs in parts.
- **Findings in files that Git does not track are marked "not in Git"** in the console, the JSON (`not_in_git` per item and `git_index`) and the HTML report. LEAS reads `.git/index` itself and never runs Git. The mark is advice only: those findings still count and must still be fixed, because the files are on your computer. When LEAS cannot read the index, it says so and marks nothing.
- Long messages are cut between file names and say how many more there are, instead of stopping in the middle of a name.

Website checks:

- **New command `leas test-site`.** Run it after `leas scan`. It finds the website checkers, asks you to approve them (type yes), and prints the next commands with your project's own paths: start a test copy, register it, run the website checks and continue the scan. It never starts your site and never sends load on its own.
- **k6 can raise the load in steps**, for example `--setting steps=5,25,50,100`. Each step is judged on its own, findings name their step, and the result says up to which step the limits were met. A step run needs more time: give `--scan-timeout` of at least the number of steps × (duration + request timeout + 10 s) + 30 s.
- A rate limiter that answers 429 was tested with a real k6 run: the result is blocked and never a pass.

Known limits:

- A scan that ran out of time starts the code check from the beginning next time; finished parts are not reused.
- The second try for slow files often helps, but cannot promise that every file finishes. Then the check stays unfinished, as before.
- The TLS rule still reports high for some forms: `process.env["NODE_ENV"]`, the comparison written the other way round, destructuring, a helper function, and `isDev && {...}`. Check them by hand.
- The "not in Git" marks cannot be shown when the project folder is itself a Git worktree or submodule, uses a split or sparse index, or has an index or file names in it larger than 64 MiB; LEAS then says why and marks nothing.
- ZAP, Playwright and axe-core were not run again for this version. macOS and Linux are untested.

To roll back, run the installer of 0.9.0 again and check the project again. State format 5 is unchanged.

## 0.9.0 (unreleased)

Results of earlier versions are stale (evaluators v8): check every project again.

Results you can trust more:

- **The code check keeps what it found when time runs out.** Semgrep now reads the files in batches of up to 500, within one shared time limit. If the time runs out, the problems in the finished batches are listed, the check stays unfinished, and the message says how many files were read and how to allow more time with `--scan-timeout`. Before, one time-out lost everything. Each batch adds a few seconds.
- Every scanner that runs out of time now names `--scan-timeout` in its message.
- The Semgrep summary of files that it could not fully read lists up to 1,000 files.
- **New result NOT CHECKED** when no code scanner returned results. Before, this looked like UNKNOWN. `scan --json` has a `result` field with the result word and a `next` list with the next steps.
- The console and JSON keep the reason a check stopped, even when it found problems first. The HTML report marks partial results instead of calling them completed evidence.
- Trivy: files that are named like a Dockerfile but are of another type, such as `dockerfile.js` or `Dockerfile.md`, no longer block the container check. They are left out and named in a note. YAML and JSON files are still checked.
- OSV-Scanner: the upgrade advice no longer suggests a release that another advisory found in the same check still affects, and it marks a jump to a new major version.
- Fewer false alarms in the code rules:
  - Command injection: a value declared as a number, or the result of `*`, `/`, `-`, `%` or `**`, is no longer reported.
  - Turning off TLS certificate checks only in code that runs outside production, for example inside `if (process.env.NODE_ENV !== "production")`, is now low instead of high. It is still reported, because a server may not set `NODE_ENV`.
  - A weak random token gives one finding instead of several.
- ZAP: the active scan reports only what its attack rules find. Header and cookie problems come from the baseline check, so they are no longer counted twice. A completed scan says that pages behind a login were not tested. Plan errors use fixed descriptions for recognized problems; other details are hidden to protect private information.
- ZAP: the automation add-on must be 0.62.0 or later, which comes with ZAP 2.17.1. ZAP 2.17.0 has 0.58.0, which cannot run the LEAS plan. When several copies of the add-on are present, the newest counts. The docs now ask for Java 17 or later.

Load test (k6):

- **A rate limiter no longer looks like a slow or broken website.** Any 429 answer ("too many requests") makes the run blocked and says how many there were, because the run measured the limiter and not the site.
- Error-rate findings say which kinds of answer failed (4xx, 429, 5xx, no answer).
- The numbers per path are always kept, also for a blocked run: `leas artifact LEAS-PERF-001 --output FILE`. A complete run shows a one-line summary.
- New setting `think_ms`: a pause after each page view. `vus` can now go up to 500.

Easier to use:

- `leas scan` says how far it is every few seconds while it reads a large project.
- When the project has a Git folder, the next steps and the report advise checking a fresh clone before a release, because the working folder can hold files that are not in Git. LEAS still never runs Git itself, because a project's Git settings can start programs.
- The README explains big projects, `--scan-timeout`, and why a successful command does not mean all checks passed.

Private data:

- Root-level field notes and ZIP archives are ignored by default. The publication instructions now include a separate credential check of the source and unpacked wheel.

Known limits:

- k6 cannot yet raise the load in steps.
- Findings are not marked as tracked or untracked by Git.
- There is no guided command yet to set up a test copy of a website.
- ZAP, Playwright and axe-core were not run again for this version. macOS and Linux are untested.

To roll back, run the installer of 0.8.0 again and check the project again. State format 5 is unchanged.

## 0.8.0 (unreleased)

An independent review of 0.7.0 found that LEAS could say READY after checking very little. Results of earlier versions are stale: check every project again.

Safer results:

- **No READY for code that LEAS cannot read.** A project with only Python, PHP or other unsupported code is now blocked on the code check. A project that mixes such code with JavaScript gets PARTLY CHECKED. The console, the JSON, the report and the gate (`not_checked`) name what was not read. Git history is named as not checked as well.
- **JavaScript without a `package.json` is checked for risky code.** Before, the check was skipped.
- **An unreadable lockfile no longer hides the vulnerable packages of the other lockfiles.** The check stays unfinished, and what was found is shown. An empty lockfile of a package without dependencies is accepted when OSV-Scanner confirms that it read it.
- **Keys in UTF-16 and UTF-32 text files are found.** Windows PowerShell writes such files with `>` and `>>`.
- **Three new code rules** for request data that reaches file access (CWE-22), a request made by the server (CWE-918) or a redirect (CWE-601). The first two block a release. 22 dangerous and 20 safe examples were added to the tests. A code check takes somewhat longer.
- Evaluators v7. The policy change is stricter: LEAS-SAST-001 also applies to plain JavaScript and TypeScript files.

Easier to use:

- Files that were downloaded with a browser no longer stop a scan on Windows.
- When a file stops a scan, the message names it and says how to leave it out.
- A first scan that fails no longer fixes the scope, so `--exclude` can still be added.
- `scan --json` gives the age of the vulnerability list.
- A short README. The details moved to `docs/reference.md`, and test records of versions that were never published are gone.
- The Trivy hint named version 0.78, which LEAS refuses. The text about Smart App Control no longer says that Semgrep can never run.

Private data:

- **The project copy of a killed scan is deleted by the next `leas scan`.** Before, it stayed on disk, including any `.env` file. A scan that is still running is not touched.

For maintainers:

- A GitHub workflow runs the tests on Windows and Linux. It has not run yet.

Known limits:

- React, Next.js and Payload projects cannot reach READY without a running test copy of the website.
- Semgrep does not look inside request handlers assigned to a class field, so risky code there is not found. See `docs/scanners.md`.
- macOS and Linux are untested. ZAP, Playwright, axe-core and k6 were not run again for this version.

To roll back, run the installer of 0.7.0 again and check the project again. State format 5 is unchanged.

## 0.7.0 (unreleased)

For people using LEAS:

- **Installer.** `install.cmd` (Windows, no Python needed) and `install.sh` (macOS, Linux) set up LEAS, the `leas` command, a desktop icon on Windows, and the scanners.
- **`leas` alone guides you.** It asks for a project folder, offers to install missing scanners, scans, and opens the report. It remembers the last project.
- **`leas scan PATH`** does the same in one command, with `--json` and `--gate` for scripts. Results stay in a private per-user folder. The first scan fixes the scope; dependency and cache folders are left out and named.
- **`leas setup --install`** downloads Gitleaks, Syft, Trivy, OSV-Scanner, Semgrep (Windows x64) and the vulnerability list after a typed `yes`. Programs must match built-in checksums.
- **A fix plan instead of a list of records.** The console and the HTML report start with numbered groups: what is wrong, why it matters, how to fix it and where. Leaked keys come first. Several advisories for one package become one upgrade. Tests and helper scripts are separate from application code, and a file with very many unspecific hits is listed apart. No finding is dropped and no severity is changed.

False alarms:

- **The code rules follow data instead of the shape of the code.** They report a line when a value from outside can reach a dangerous call. Fixed text, numbers, the program's own paths, sanitized text and bound query values are no longer reported. Google Ads queries are not SQL, Payload and Sequelize conditions are not MongoDB injection, CSRF and consent cookies are meant to be readable, and message IDs are not secrets.
- Medium code findings are listed under "Worth a look: LEAS cannot tell whether these are safe".
- Test files are not checked for code patterns. They are still checked for secrets.
- Trivy's claim that a Kubernetes pod allows root is a low note when every container in the file forbids it, and stays high otherwise.
- **Secret rules skip visible filler:** words such as `test-secret-key`, counting sequences, `<PLACEHOLDER>`, `%s`, short passwords for a database on this computer, and MongoDB record IDs. The nearest real-looking value is still reported.
- 87 dangerous and 45 safe code examples are part of the test suite, plus one dangerous example that is a known gap. On eight public projects the new rules kept every confirmed weakness of the deliberately vulnerable ones; operator injection in Sequelize before version 5 is the one known loss.
- Evaluators v6: results from earlier versions are stale and the project has to be checked again.

Fixed:

- **Findings from an incomplete Semgrep or Trivy scan were thrown away.** One file that could only be partly read hid every issue in all other files. They are now recorded and shown as current. The check still stays blocked, and an incomplete scan never resolves an earlier finding.
- **Semgrep could give up on a very large function without saying so,** mostly on a busy computer. LEAS now reads that signal, marks the scan as incomplete, and checks such files with simpler patterns, listed under "Worth a look".
- A scanner that is swapped after a person approved it is no longer started for its version check.
- A risk-accepted check is shown as accepted, not as passed.
- Windows Smart App Control refusing Semgrep is explained instead of reported as an unexpected status.
- `scan` ignores registered scanners inside the scanned project, including their components.

Changed:

- OSV-Scanner is accepted from 2.3.8 up to, not including, 2.8.0, because 2.8.0 moved its offline database.
- State format 5 is unchanged. To roll back, reinstall 0.6.3 or 0.6.2 and check the project again.

Known limits:

- Semgrep cannot read some valid TypeScript, such as `vi.importActual<typeof import('x')>()`, so projects that use it stay blocked on that check.
- ZAP and axe-core still report nothing when their run is incomplete.
- A typed `yes` proves a terminal, not a person. `scan --json` contains local paths. The report folder is checked before writing, not held open. The vulnerability list has no published checksum.
- macOS and Linux are untested for this version.

## 0.6.3 (unreleased)

- Redesign the live and saved HTML reports around the release decision, current versus historical findings, next steps and evidence. Link each category to its records and each blocker to its criteria. Separate inventory coverage from finding counts.
- Distinguish changes to the source snapshot, verification policy or both in stale evidence explanations. The `stale_evidence` reason code, decision rules, policy fingerprint and state format are unchanged.

## 0.6.2 (unreleased)

- Refuse to initialize or update private state in the LEAS checkout or running package. Existing state in those locations must be moved with writers stopped before use.
- Add `report --output FILE` for private UTF-8 JSON or HTML without shell redirection. Report and artifact exports require a new file outside the application, state and LEAS checkout. Set private permissions before writing content. A plain `report` still writes to stdout.
- No change to evaluator v5, policy, gate criteria, integrations or SQLite format 5.

## 0.6.1 (unreleased)

- Limit the wheel to the two runtime packages and explicitly named assets. Unrelated reports, templates and scanner output are not package data.
- Add an offline source and wheel publication check with operator-supplied private identifiers. Keep the identifier list, test state, reports and build outputs outside the checkout.
- Reject unexpected wheel metadata and verify license and notice bytes during installation qualification. Distinguish Windows Application Control refusal from invalid launcher output without printing host paths.
- Remove private pilot details from the public documentation and clarify the limits of redaction and platform qualification. No scanner, evaluator, policy or state format changes from 0.6.0.

## 0.6.0

- **Build-source binding.** A URL alone no longer qualifies for dynamic verification. At `env add`, supply `--build-root DIR` for the source used to build the running application. LEAS compares scoped snapshots before and after operator confirmation. A mismatch or an unbound registration stops testing. A new registration invalidates prior dynamic evidence and its exceptions, even at the same URL. The running binary is not independently authenticated.
- **Release decision in one command.** `audit --gate` reports attempted scanner requirements, the assessment and gate decision, with exit 1 on denial. `--human` displays coverage and explains gaps. Plain `audit` retains its collection-only exit semantics. A source change detected after scanner attempts stops the audit without a decision.
- **Evidence clarity.** JSON, HTML and the dashboard distinguish incomplete scanner coverage from completed checks, and retained findings from current evidence. `findings` now reads a fresh assessment. No incomplete scan counts as a pass or resolves previous findings.
- **Upgrade.** Baseline YAML and format 5 are unchanged. Evaluators v5 (`c90e16bf…`) invalidate previous evidence. Back up state, re-register test environments against the correct build source, and re-audit. For rollback, use a clean older installation and compatible state as described in [operations](docs/operations.md#recover-or-roll-back).

## 0.5.0

This release adds workspace discovery and reduces false positives. The state format (5) is unchanged and 0.4.x state is read as is, but the evaluator revision is now `LEAS evaluators v4`: the policy fingerprint changes from `c29dbd8c…` to `6308a980…` (the baseline YAML is byte-identical), so every piece of evidence collected by 0.4.x is **stale** and must be re-collected with `audit`. Rolling back to 0.4.1 needs no state change but stales evidence again.

- **Workspace-aware discovery.** Every `package.json` outside `node_modules` is read; nested manifests only add technologies, and Linux markers match at any depth. `discover` gains `signals` (where each technology was seen) and `suggested_exclusions` (advisory, never applied), and `--human` prints a readable summary. Limits (fail closed with exit 3, naming the first offending path): 512 manifests, 16 MiB of manifests, and any oversized or invalid nested manifest.
  - **Policy effect:** nested Dockerfiles or manifests make LEAS-CTR-001 and LEAS-DEP-001 applicable. Their criteria say "root-level", so a monorepo that has only nested ones can now fail them (fail closed). The dynamic requirements now apply to monorepos that declare frameworks only in `apps/*`.
  - The snapshot version formula is unchanged; `signals` is not part of it.
- **Semgrep blocked-scan summary.** A scan blocked by analysis errors stays `blocked` / `missing_coverage` and records no partial match as a finding, but it now retains a bounded (8 KiB), non-authoritative text summary. Export it with `leas artifact LEAS-SAST-001 --output FILE`. The blocked reason points to this command. The summary never echoes Semgrep messages or source text.
- **Gitleaks rule precision (asset changed).**
  - Public Stripe publishable keys (`pk_live_…`, `pk_test_…`) are no longer reported by `generic-api-key`. `sk_`, `rk_` and `whsec_` keys are still detected.
  - `leas-payload-secret-literal` no longer matches schema or code expressions, member paths such as `process.env.X`, bare identifiers followed by `;` or `,`, and `${VAR}` templates; it still matches a quoted literal of 8 or more characters and an unquoted value of 16 or more characters, which may contain punctuation (but no whitespace, quotes or parentheses).
  - `leas-mongodb-uri-credentials` and `leas-postgres-uri-credentials` skip upper-case `$NAME`, `${NAME}`, `{{name}}`, `%NAME%`, `<word>` and `[word]` references (words of at most 11 letters) and the literal placeholder passwords `pass`, `password`, `changeme`, `xxx`. Lower-case or mixed-case `$name` is reported.
- **Semgrep rule precision (asset changed).** `leas-mongodb-operator-injection` accepts `schema.safeParse(...).data` as a sanitizer (raw request bodies and multi-spread objects stay flagged). `leas-node-command-injection-exec` also detects `promisify(exec)` aliases called with a non-literal command.
- **Known limitations:**
  - Rule precision was verified on Semgrep 1.185.0 and Gitleaks 8.30.1 only.
  - The `safeParse(...).data` sanitizer trusts the schema like the existing `.parse(...)` sanitizer does: a permissive schema (`z.any()`, `.passthrough()`) can still let a MongoDB operator object through without a finding.
  - The placeholder allowlists also hide letters-only passwords inside `${}`, `{}`, `{{}}` or `%%` wrappers, and a letters-only payload secret followed by `;` or `,` after a space.
  - Windows and the real scanners were exercised; the new tests were not run on Linux before this entry (see the qualification record).
- **Documentation:** new README, getting-started, scanners, CONTRIBUTING and SECURITY documents and a `.gitignore`.

## 0.4.1

This release improves Windows compatibility and handling of incomplete scanner output. No policy, gate rule or state format changed: state from 0.4.0 is read as is.

- **Fixed (Windows): Semgrep reported `tool_failed` ("The tool exited with an unexpected status").**
  - Semgrep writes its JSON report in the Windows ANSI code page unless Python runs in UTF-8 mode. It crashed with `UnicodeEncodeError` when a message quoted a character that code page cannot encode, such as `→` next to a bare `&` in JSX text. The report was left empty and the exit status was 2.
  - LEAS now runs Semgrep with `-X utf8`. Isolated mode (`-I`) ignores `PYTHONUTF8`, so the flag is needed.
  - The failure was fail-closed, never a pass, but it made LEAS-SAST-001 unusable on affected repositories.
- **Clearer incomplete Semgrep results:** when Semgrep reports analysis errors, the detail gives the error count first, then (only when the partial analysis found issues) how many it found and how many were high or critical, then up to two affected files. Partial results are still not recorded as findings, and the requirement stays `blocked`.
- **Actionable Trivy errors:** when Trivy cannot parse a file, the detail now names up to two affected snapshot files, for example a vendored `dockerfile.js` (Trivy treats a file as a Dockerfile by its name). Only paths verified to be in the snapshot are named, after the evidence-text cleaning described below; Trivy's error text, which quotes file content, is never repeated. A result that stays blocked is still blocked.
- **Fixed: Trivy Dockerfile coverage now follows Trivy's own naming rule (fail-open gap).** LEAS blocks CTR-002 when Trivy did not evaluate a file that LEAS expected it to check. The expectation was case-sensitive and narrower than Trivy's, so a Dockerfile in a folder Trivy skips, such as `dev/dockerfile.prod` (Trivy never scans a top-level `dev`, `proc` or `sys` folder), was not expected and the requirement could pass without it being checked. The rule was measured against Trivy 0.77.0 with LEAS's exact command line: a file counts when its name without its last extension is `dockerfile` or `containerfile` in any letter case (`Dockerfile.prod`, `Dockerfile.bak`, `dockerfile.js`, `DockerFile.md`) or its extension is `.dockerfile` or `.containerfile` in any case (`api.Dockerfile`, `.dockerfile`); a lower-case `.dockerignore` extension is the only exception. Names such as `Dockerfile.prod.bak` and `readme.dockerfile.md` are not evaluated by Trivy and are not required. A live test now runs the real Trivy over 33 names and fails if LEAS and Trivy disagree in either direction.
- **Hardened handling of hostile scanner output** (found while reviewing the changes above; all fail closed, none can pass a gate):
  - A Semgrep result whose rule identifier is not a string (for example a list) raised an uncaught `TypeError`. `audit` stopped with exit 3 and recorded nothing. It is now rejected like any rule LEAS did not supply, and recorded as `tool_failed`.
  - Any adapter that meets a report structure it did not anticipate (`TypeError`, `KeyError`, `IndexError`, `AttributeError`, arithmetic errors) is now recorded as `tool_failed` ("The tool output could not be interpreted.") instead of aborting the audit.
  - Trivy's standard error is no longer ignored: it is checked against an allowlist. For a scan that exits 0, every non-blank line must be a routine log line (an RFC 3339 time, a tab, `DEBUG`, `INFO` or `WARN`, a tab and the message) or Trivy's one expected `[misconfig] Falling back to embedded checks` notice. That notice counts only as an `ERROR` line with exactly one `err="…"` attribute; the same text with any other attribute, such as a `file_path`, is an error. Anything else makes the scan incomplete, whatever it says: a line at another level (`ERROR`, `FATAL`, and unexpected spellings such as `ERR`, `PANIC` or `CRITICAL`), a line whose time stamp is missing or malformed (for example `error:<TAB>INFO<TAB>…`) and any text outside the log format. The notice is matched in constant memory however long its value is (a plain pattern needed about 150 bytes for every character of it, 146 MiB for a 1 MiB value). A failure that Trivy itself logs at `INFO` or `WARN` is still routine (see the limitations below).
  - Evidence text now blanks every Unicode control, format, line and paragraph separator and surrogate character, not only a fixed list. For example U+061C, U+00AD, U+180E, interlinear annotation and tag characters could previously reach evidence text. It also blanks the default-ignorable code points that are not format characters: the Hangul fillers (U+115F, U+1160, U+3164, U+FFA0), the combining grapheme joiner (U+034F), the Khmer inherent vowels, the Mongolian and ordinary variation selectors, reserved ignorable code points, and the Braille blank (U+2800). Four more characters that render as nothing are blanked by name: the Egyptian hieroglyph blanks (U+13441, U+13442), the Khitan small script filler (U+16FE4) and the musical null notehead (U+1D159). The default-ignorable set was cross-checked against the ICU `Default_Ignorable_Code_Point` property on Windows: no such character survives. The named list comes from the Unicode 15.0 character names in Python 3.12, and a test fails if a character named blank or filler there is not blanked. As a side effect emoji variation selectors are dropped. Visible look-alike characters are not detected.
  - A scanner-reported URL path is now recorded exactly as reported or not at all. Its origin, query and fragment are removed; the rest is never trimmed, shortened or edited. A path that is empty, does not start with `/`, is longer than 2048 characters, or contains a backslash, any whitespace (including leading or trailing whitespace and line or paragraph separators) or a hidden character gets no location. Before, edge whitespace was trimmed, interior whitespace was removed and a long path was cut, so `/a<U+2028>b` became `/ab`, `/a` and `/a ` were one location, and two long URLs with the same first 2048 characters were one. A finding whose URL path could not be recorded keeps its own identity: a keyed digest of the reported path is part of its fingerprint, so different URLs stay different findings and the same URL keeps the same identity on every run. The text itself is not stored or shown. The fingerprint of every finding that has a recorded location, or reports none, is unchanged.
- **Documentation:** troubleshooting entries for both tools and the known limitation that Semgrep's JavaScript parser reports a partial parse for some valid React code (a bare `&` in JSX text, type arguments such as `g<typeof import('x')>()`).
- **Internal:** one shared `describe_names` helper for adapter messages (`scanners/base.py`).
- **Known limitations (documented, not changed in this release):**
  - Technology discovery reads only the root `package.json` and root-level files. In a workspace monorepo whose root manifest does not declare `next`, `react` or `payload`, `discover` lists only `Node.js` and the five dynamic requirements are `not_applicable`, so they cannot block the gate. This was reproduced on a fixture; a repository that declares the frameworks in the root manifest is detected correctly. Compare `discover` with the real stack before relying on `gate`. Workspace-aware discovery is planned; it changes which requirements apply and needs an explicit decision on Node.js applicability for nested-only layouts.
  - Semgrep blocks the whole requirement when any file fails to parse, and its partial findings are not recorded. A bare `&` in JSX text is enough to trigger this.
  - Trivy's standard error is judged by its log format and level only. A failure that Trivy itself logs at `INFO` or `WARN` level is not detected. The embedded-checks confirmation, the report structure and the per-file Dockerfile coverage check still apply.
  - A file path that a scanner reports outside the snapshot is not recorded as a location, and findings of the same rule that differ only in such a path are one finding. (A URL path that cannot be recorded keeps its own identity, as described above.)
  - Finding locations store file names as stored: LEAS checks them against the snapshot but does not scan them for secrets or clean them. The files named in the incomplete-result detail of Semgrep and Trivy are evidence text and are cleaned (hidden characters blanked, token-like runs of 32 or more characters redacted, 300 characters kept). Operator-authored risk text is returned as entered by reports, `status` and the MCP server. See the residual risks in [architecture.md](docs/architecture.md).

## 0.4.0

This release improves snapshot handling on Windows and adds a browser UI.

- **Breaking state change:** state format 5 records the scope exclusions. Initialize new state and re-audit; 0.3.0 state is refused with an explanatory message.
- **Scope exclusions for monorepos:** `leas init --exclude NAME` (repeatable). A bare name such as `node_modules` excludes entries with that name at any depth; a path such as `apps/legacy` excludes one root-relative entry. Matching is case-insensitive on Windows; wildcards, `..`, empty segments and more than 64 patterns are rejected before state is created.
  - Excluded entries are skipped without being opened, so dependency junctions and cloud placeholders inside them no longer stop collection.
  - The exclusions are fixed for the state's lifetime and bound into the application version: evidence collected under a different scope is stale.
  - Every assessment, report, gate decision and discovery result lists them as `excluded`.
  - `leas discover --exclude NAME` previews a scope without state.
- **Actionable `leas next`:**
  - Requirements that can be verified now (a method is available) come before those waiting on an operator to register a tool or environment.
  - New fields: `actionable` and `awaiting_operator`.
  - Previously, `next` could recommend a requirement whose only method (for example ZAP) was not registered.
- **HTML report rewritten:**
  - Gate verdict with blockers and accepted risks, state and severity summary, next step, snapshot panel (including exclusions), filterable requirement and finding tables, and risk-acceptance details.
  - Still a single self-contained file with no scripts, fonts or network requests; a Content Security Policy permits only its own hash-pinned stylesheet.
- **New `leas ui`:** a live, read-only dashboard on `127.0.0.1`.
  - It uses a random port and a 256-bit URL token, and re-reads files and state on every page load.
  - It rejects other Host headers (DNS rebinding), wrong tokens and non-GET methods, and has no write endpoints.
  - It claims its port exclusively, so no other local process can bind the same port and receive the tokenized requests. Python's `HTTPServer` enables address reuse by default, which on Windows would allow this; a busy port is an error (exit 3).
  - `--no-open` suppresses opening the browser.
- **Fixed (Windows):** collection no longer fails with "changed during collection" on unchanged files:
  - NTFS (notably in OneDrive folders) can advance a file's change time on a plain read, so Windows no longer compares change time.
  - Windows reports execute bits for `.bat`/`.cmd`/`.exe` paths but not for open handles, so only the file type and read-only bit of the mode are compared.
  - Content hashes and the remaining metadata are still checked, and POSIX behaviour is unchanged.

## 0.3.0

- **Attribution:** [NOTICE](NOTICE) records attribution for the cited standards. No scanner and no external standard text is bundled.
- **Scanner integrations:** these now run as real, hash-pinned external tools: Gitleaks, Semgrep (LEAS-authored rules only), OSV-Scanner (offline), Trivy (container configuration), Syft (CycloneDX SBOM), OWASP ZAP (passive baseline and approved active scan), Playwright, axe-core and k6.
  - Each adapter builds a fixed argument vector. Target projects cannot choose executables, arguments, rules or suppressions.
  - Scanners run on a verified private copy of the snapshot, with bounded time and output and telemetry turned off.
  - Results are normalized into redacted findings. A missing, failed, timed-out, partial or unparseable scan is never a pass.
- **Trust decisions:**
  - `leas tool register|list|remove` pins each executable and its components by SHA-256 after typed confirmation, and records the path of an offline database (OSV), whose freshness the operator manages. Any later change to a pinned file makes the tool unusable, and its evidence becomes stale. Trivy takes no data directory: it uses only its embedded checks, with a new private cache for every scan.
  - `leas env add|list|remove` registers operator-approved test origins.
  - Active methods (ZAP active scan and k6) run only through `verify`, only against an `--isolated` loopback or private environment, and only after a typed approval that is recorded in the journal. `audit` never runs them.
- **Baseline 2.0:** 14 requirements with scanner thresholds and `tool_changed` / `environment_changed` retest triggers. External standards are cited by identifier and version only: ASVS 5.0.0, WSTG v4.2, API Security Top 10 2023, CWE 5.1, SSDF 1.1, CIS Docker (numbers only), WCAG 2.2 and ISO/IEC 25010:2023. See [docs/standards.md](docs/standards.md).
- **Findings and artifacts:**
  - `leas findings` lists normalized findings with their open/resolved lifecycle.
  - `leas artifact` exports a retained artifact, such as the SBOM, that is bound to current evidence.
  - Risk acceptance of a scanner failure is bound to the exact set of open findings.
- **AI agents:** `leas mcp` serves a read-only Model Context Protocol interface over stdio with these tools: `status`, `next`, `gate`, `findings`, `doctor`. The server marks itself as an agent (`LEAS_AGENT=1`), so no state change is possible through it. `leas next` now includes open findings.
- **Breaking state change:** state format 4 and JSON schema 2. Initialize new state and re-audit; 0.2.0 state is refused with an explanatory message.
- **Security fix (found in the pre-release security review):** the Gitleaks configuration no longer extends the Gitleaks default configuration, which also brought in its global path allowlist. Before this fix, a secret placed under `node_modules/`, in a lockfile, an SVG, or a file named like `bootstrap*.js` or `*gitleaks.toml*` was skipped while the scan was reported as complete, so `LEAS-SEC-001` could pass. LEAS now ships the Gitleaks v8.30.1 default rules (MIT, see NOTICE) with every path allowlist removed, plus its own rules. Because more files are scanned, findings may appear that a plain Gitleaks run does not report.
- **Fixed:** the isolated-environment check now treats IPv6 loopback `::1` as loopback. Scanner run directories deeper than the Windows `MAX_PATH` limit (for example, ZAP add-on caches) are now removed reliably. A scan that cannot be prepared, for example because the state path is too long for Semgrep on Windows, now reports the reason instead of a generic tool failure. On Linux, a new state directory no longer inherits the setgid bit from its parent (for example a home directory with mode 2755); it is now exactly `0700`.
- **Docs:** README, architecture (contracts, CLI specification, threat model, implemented versus planned) and operations (scanner provisioning, active testing, daily runbook, upgrade and rollback) rewritten for 0.3.0. Recorded scanner fixtures contain no local machine paths. Operations adds link-free Linux tool layouts and the 0.3.0 qualification record (Windows and Alpine Linux).
- **Still planned:** deployed-identity verification (`LEAS-OPS-001`), Trivy root-filesystem and image scanning, and host-level CIS checks.

## 0.2.0

- **Breaking state change:** format 3 binds private state to a native operator UID/SID. Preserve old state, initialize a new directory, re-audit and review exceptions again. Application agents must have separate OS authority; any `LEAS_AGENT` marker prevents state changes.
- **P0 (AUD-13, AUD-04):** serialize decisions and journal writes, read a consistent assessment, recheck evidence, policy, application and event revision after confirmation, and reject conflicting reviews. Baseline 1.1 permits exceptions only for eligible evidenced failures. Add stable reason codes for scope loss, missing coverage, unavailable verification and other outcomes.
- **P1 (AUD-03, AUD-05, AUD-06, AUD-07):** use UTF-8 output, separate prompts from JSON, handle cancellation, inaccessible inputs and failed writes explicitly, and reject ambiguous Windows names and additional streams.
- **P2:** add hash-pinned runtime and qualification environments, installed-wheel verification, and [deployment, separation, recovery and rollback procedures](docs/operations.md). The same wheel passed 42 Windows and 43 Linux project cases, with platform-only skips covered on the other OS, plus all 8 unchanged Windows release contracts.
- Scanner execution and production authorization remain out of scope.

## 0.1.0

- Add the Phase 1 architecture, requirement and evidence contracts, CLI specification, threat model, roadmap and release operations.
- Add technology discovery, local snapshot-bound evidence, a source-baseline gate, agent-oriented JSON, and HTML reports.
- Publish scanner integration and standards-import plans without shipping scanners or external standards content.
- Add policy-bounded risk acceptance (`leas risk accept|revoke|list`). It requires interactive human confirmation, refuses `LEAS_AGENT` sessions, binds to the application version and policy, expires, and appears in `gate` as `accepted_risks`.
- Add an append-only SQLite journal of evidence and risk events (`leas journal`); the state format is now version 2.
