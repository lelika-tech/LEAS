# LEAS operations (0.12.0b2)

This runbook covers separation of duties, building and qualifying a release, provisioning scanners, daily operation, upgrade, rollback and recovery. LEAS verifies a **source snapshot and a registered test environment** (gate scope `source_and_test_environment`). It does not attest the deployed artifact (LEAS-OPS-001 is planned) and does not replace production change control.

**Assumptions.** The operator account, OS, clock, Python installation, LEAS installation, registered scanners and state directory are trusted and outside the control of the application's developers and agents. Scans run on a host without production network access. Test environments registered as `--isolated` are disposable.

**Risks.** A compromised operator or registered scanner can forge evidence. Offline databases (OSV) go stale unless refreshed. Without a network sandbox, a misbehaving tool could still reach the network if its offline flags fail. Typed confirmation proves terminal interaction, not identity.

## Separate authorities first

| Role | Permitted access |
| --- | --- |
| Application agent | Edit application workspace, propose tests, read JSON (`status`, `next`, `findings`, `gate`, `doctor`, `mcp`). Set `LEAS_AGENT=1`. No control of release inputs after staging, trusted jobs, toolchain, scanners, policy, state, backups or decision channel. |
| Operator | Read immutable staged inputs and the reviewed installation. Install and register scanners, register test environments, own the private state parent, run evidence collection and approve active tests. Only an accountable human confirms an exception. |
| Release job | Invoke the exact reviewed executable from a neutral directory with a controlled environment. For read-only decisions under the operator identity, set `LEAS_AGENT=1`. Never run application code with operator privileges. |

Use distinct OS accounts or isolated job identities, not just separate terminals. A marked process cannot change state even with an empty marker or `0`. A different UID/SID cannot use the operator's database directly. Give agents the minimum exported JSON they need rather than sharing the database. Keep the executable, interpreter, dependencies, all parent directories and release output outside agent control. Do not inherit application-controlled `PATH`, `PYTHONPATH`, plugin settings or working directories.

Before enforcement, test with disposable state under the actual permissions: the operator must be able to initialize, audit, confirm and revoke. Without relying on the marker, the separate application identity must be unable to read or write the database, replace its parent, modify the installation or publish a decision. If this cannot be guaranteed, do not enforce from that environment.

## Check publication inputs

Use a clean, stable, reviewed copy of **LEAS only**. Keep private projects, scanner state, backups, identifier lists, reports, virtual environments and build output outside it. Never publish a development directory as a zip. Ignore rules are a convenience, not a release boundary.

1. Compare proposed source files with [the public inventory](../tools/public-files.txt). Inspect changes to the inventory, build configuration, tools, docs and fixture contents. Recorded outputs must come from synthetic projects. A new file needs a review even when its extension looks harmless.
2. Prepare a private UTF-8 text file outside the checkout, one distinctive project name, domain, path fragment or other **non-secret** identifier per line (64 KiB total). Cover all projects used for testing. Do not put the list in source, examples, shell history or build logs. Use a trusted Python 3.12 interpreter to run [the checker](../tools/check_public.py) from the LEAS root. Substitute the private list path for `MARKERS` and keep it out of any published logs.

   PowerShell (including 5.1):

   ```powershell
   $OutputEncoding = [Text.UTF8Encoding]::new($false); Get-Content -LiteralPath MARKERS -Encoding UTF8 -ErrorAction Stop | python -I -B .\tools\check_public.py; if ($LASTEXITCODE -ne 0) { throw 'Stop publication' }
   ```

   POSIX shell:

   ```sh
   python3.12 -I -B tools/check_public.py < MARKERS
   ```

3. After the offline builds below, repeat the check with `--wheel W` directly after `check_public.py`, where `W` is the external wheel path. Require exit 0 and a numeric wheel member count. Stop on any error. Inspect discrepancies locally without publishing diagnostics or adding exceptions. Repeat after any change. Complete installation qualification separately.
4. Separately check the clean source and every unpacked wheel member for credentials using a trusted local secret checker with redaction enabled. Review every match, including those in tests and bundled rules. Stop on an unexplained match or an incomplete check. Keep a private record of the artifact hashes, counts and pass/fail results outside the source tree, never the matched values or identifier list.

The check compares the exact file inventory, checks UTF-8 names and content for supplied literals (case-insensitive, with path separators normalized) and common profile paths, and rejects links, binary NULs and files over 4 MiB. It checks wheel members including metadata, not just importable modules. It assumes trusted tooling and an immutable checkout. It does not inspect root `.git` metadata, history, remotes, source distributions or other archives, or prove that unknown, encoded or paraphrased private data is absent. Review those separately before sharing them. Confirm private reporting is available to users before publication. Never promote on the strength of this check alone.

## Build and qualify a release

The package declares compatibility ranges in [pyproject.toml](../pyproject.toml). The narrower [runtime lock](../requirements/runtime.txt) and [qualification lock](../requirements/qualification.txt) select CPython 3.12 wheels for Windows AMD64 and Linux x86-64. The latter includes the runtime plus build/test tools. Review changes to the release sources, installer, lock files and expected fingerprints outside the application job.

Commands below are individual steps; substitute absolute paths and stop on any nonzero result. `P` is trusted CPython, `R` a reviewed LEAS source tree, `H` a dedicated wheelhouse, `B` and `Q` the Python executables in new build and qualification venvs (`Scripts\python.exe` on Windows, `bin/python` on Linux). `S`, `OUT` and `FRESH` are separate new scratch paths. Use a neutral working directory.

1. On an approved dependency-preparation machine for each platform, fetch only the pinned binary distributions, or provision `H` from a reviewed cache. No LEAS project or application content is needed by the package index.

   ```text
   P -I -m pip --isolated --disable-pip-version-check download --only-binary=:all: --require-hashes -r R/requirements/qualification.txt -d H
   ```

   Independently check names, versions, file hashes, yanked status, licenses and current advisories before promotion. If a platform has no approved wheel, stop and review a new resolution. Never drop the hashes or silently build dependencies from source.

2. [Check publication inputs](#check-publication-inputs), then build offline. Copy only `R/pyproject.toml`, `R/README.md`, `R/LICENSE.md`, `R/COMMERCIAL-LICENSE.md`, `R/NOTICE` and clean `R/src` into `S`, preserving exact bytes. Set `SOURCE_DATE_EPOCH=1704067200` in the build process for this release.

   ```text
   P -I -m venv BUILD_ENV
   B -I -m pip --isolated --disable-pip-version-check install --no-index --find-links H --only-binary=:all: --require-hashes -r R/requirements/qualification.txt
   B -I -m pip --isolated --disable-pip-version-check check
   B -I -m pip --isolated --disable-pip-version-check wheel --no-index --no-cache-dir --no-build-isolation --no-deps -w OUT S
   ```

   Rebuild independently from a second clean copy. Require identical bytes and run the [wheel publication check](#check-publication-inputs) before installation. Record the reviewed SHA-256 of `W` (the wheel), expected evaluator/policy fingerprint and lock digests in a protected release record. Do not derive approval pins from the candidate installation.

3. Install that exact wheel offline into a fresh venv on each target platform. `HASH` and `POLICY` below are the approved lowercase hexadecimal values. Verify the wheel **before** installation. The reference installation uses the CPython-bundled pip for the local wheel and then installs the pinned qualification environment.

   ```text
   P -I -m venv QUALIFICATION_ENV
   Q -I -c "import hashlib,sys; sys.exit(hashlib.file_digest(open(sys.argv[1],'rb'),'sha256').hexdigest()!=sys.argv[2])" W HASH
   Q -I -m pip --isolated --disable-pip-version-check install --no-index --no-deps --no-cache-dir W
   Q -I -m pip --isolated --disable-pip-version-check install --no-index --find-links H --only-binary=:all: --require-hashes -r R/requirements/qualification.txt
   Q -I -m pip --isolated --disable-pip-version-check check
   Q -I -B R/tools/qualify.py W --wheel-sha256 HASH --policy-fingerprint POLICY
   ```

   [The verifier](../tools/qualify.py) compares the source, wheel and installed modules, YAML, template, scanner assets and distribution metadata (including the Community License, business notice and third-party notices). It checks the import location, entry point, policy and installed `doctor` output, and fails unless every scanner integration reports `implemented`. Archive its JSON with the release record; compare the observed locks and installed versions to approved inputs. The generated launcher's digest is installation-specific. Failure to execute it, including an OS application-control refusal, is a failed qualification. Do not disable host protections.

4. Run the suite from outside the source tree as a non-administrator where possible. Unset `PYTHONPATH`; set `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` and `PYTHONDONTWRITEBYTECODE=1`. Set every `LEAS_TEST_*` variable listed in the scanner test modules so that the live scanner tests run against the exact scanner builds you will register. Use a new disposable `FRESH` for every invocation: pytest may remove existing contents. Do not run discovery over other temporary directories. Keep `FRESH` short (ZAP needs paths under about 106 characters where Windows long paths are disabled).

   ```text
   Q -I -B -m pytest -q -rs -p no:cacheprovider --basetemp FRESH R/tests
   ```

   Require all tests to pass with no skips other than the documented platform-only ones (POSIX permission tests on Windows; NTFS, Windows process and command-interpreter tests on Linux). A skipped live scanner test means that integration is not qualified on this platform. Reject a different wheel or policy even if all functional tests pass.

## Provision and register scanners

Install scanners from their official releases on the operator side, verify the publisher's checksums or signatures, and keep them outside agent control. `leas setup --install` can fetch the five code scanners for a single user after a typed `yes`; for a separated operator account, provision them yourself. Register each tool once per state; registration runs a version probe, shows the SHA-256 and requires typing the tool name. Re-register after every upgrade; existing evidence then becomes `stale` and must be re-collected.

| Tool | Register (append `--root`/`--state` globals) | Notes |
| --- | --- | --- |
| Gitleaks 8.x (≥ 8.28) | `tool register gitleaks PATH/gitleaks` | Uses the packaged rules only (no default-config path allowlists). Expect findings in `node_modules`, lockfiles and SVG files that a default Gitleaks run would skip; remove the secret or record a reviewed risk acceptance. Binary executables are not scanned. |
| Semgrep CE 1.x (≥ 1.185) | `tool register semgrep VENV/Scripts/python.exe` (POSIX: `VENV/bin/python`) | Install Semgrep into a dedicated virtual environment without system site-packages (for example `pip install --require-hashes` from verified wheels). LEAS pins the venv configuration, `Lib`, `Scripts` and the base Python home automatically, and runs `python -X utf8 -I -B -m semgrep.console_scripts.pysemgrep` (UTF-8 mode is needed on Windows, where Semgrep otherwise crashes writing its report when a message holds a character outside the ANSI code page). Only the packaged LEAS rules are used; registry rules are never fetched and metrics and version checks are off. On Windows, semgrep-core needs a short temp path: keep the state directory short (for example `C:\leas\app`), otherwise scans fail closed with an explanatory message. Expect 10–30 s per scan for re-hashing the pinned environment. Tested with 1.185.0 on Windows and Alpine Linux; see the Linux layout notes below. |
| OSV-Scanner (2.3.8 up to, not including, 2.8.0) | `tool register osv-scanner PATH/osv-scanner --data-dir DB` | Populate `DB` on a networked machine with `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=DB osv-scanner scan source --offline-vulnerabilities --download-offline-databases -r ANY_NODE_PROJECT`, then copy it to the operator host. Refresh it at least daily; the contents are not hashed, so freshness is your control. |
| Trivy 0.77.x | `tool register trivy PATH/trivy` | No data directory: only the checks embedded in the binary are used, with a new private cache per scan. |
| Syft 1.x (≥ 1.58) | `tool register syft PATH/syft` | |
| OWASP ZAP 2.x (≥ 2.17.1, automation add-on ≥ 0.62.0) | `tool register zap JDK/bin/java --component jdk=JDK --component zap=ZAP_HOME [--setting heap-mb=N]` | The executable must be `bin/java` inside the `jdk` component (Java 17 or later). Install the add-ons you need beforehand; LEAS disables add-on updates. ZAP 2.17.0 is refused because its automation add-on is too old. Tested with ZAP 2.17.1 on Microsoft JDK 21 (Windows) and Eclipse Temurin 21 (Alpine Linux). Use `--scan-timeout` of at least 180 s. Limitations: no AJAX spider and no authenticated scanning; the DOM XSS rule (40026) is off because it needs a browser; Log4Shell (OAST) checks are skipped. ZAP unpacks a native helper into the per-scan work directory. |
| Playwright + axe-core | `tool register playwright PATH/node --component toolchain=DIR [--setting channel=msedge\|chrome]` | Create `DIR` with `npm install --ignore-scripts --no-bin-links playwright-core axe-core`. The browser is the installed Edge or Chrome, which LEAS does not pin: keep it updated through managed channels. |
| k6 2.x | `tool register k6 PATH/k6 [--setting vus=5 --setting duration_seconds=30 --setting p95_ms=1000 --setting max_error_rate=0.01 --setting think_ms=0]` | Defaults shown; `vus` up to 500. Instead of `vus`, `--setting steps=5,25,50` raises the load in 2 to 6 steps, each judged on its own. Use `--scan-timeout` of at least duration + request timeout + 40 s (with steps: number of steps × (duration + request timeout + 10 s) + 30 s), otherwise the run is reported incomplete without sending load. Any 429 answer makes the run blocked, because a rate limiter was measured instead of the site. The numbers per path are kept: `artifact LEAS-PERF-001 --output FILE`. |

**Linux tool layouts.** LEAS rejects symbolic and hard links inside every pinned tool directory, so stock Linux layouts fail registration with "A registered tool directory contains a link" or "The Semgrep pyvenv.cfg does not exist". Build link-free copies as the operator, then check each with `find DIR -type l`, which must print nothing:

- **JDK for ZAP:** extract the official archive, then copy it with every link replaced by its target: `cp -RL jdk-21… /opt/leas-tools/jdk`.
- **Semgrep:** `python3 -m venv` links `bin/python` to the system interpreter, and `--copies` still pins the link-filled `/usr` prefix. Copy the interpreter and its standard library into a private prefix, build the venv from that copy, then install the hash-locked wheels:

  ```sh
  mkdir -p /opt/leas-tools/py/bin /opt/leas-tools/py/lib
  cp -L /usr/bin/python3.12 /opt/leas-tools/py/bin/python3.12
  cp -RL /usr/lib/python3.12 /opt/leas-tools/py/lib/python3.12
  /opt/leas-tools/py/bin/python3.12 -I -m venv --copies /opt/leas-tools/semgrep
  /opt/leas-tools/semgrep/bin/python -I -m pip install --only-binary=:all: --require-hashes -r semgrep-requirements.txt
  ```

  On musl (Alpine), lock the `musllinux_1_2` Semgrep wheel. Then register `/opt/leas-tools/semgrep/bin/python`.
- **ZAP:** install it root-owned with normal modes (directories 0755, files 0644, `zap.sh` 0755). ZAP copies its `config.xml` out of the install directory and keeps the file mode, so it cannot start from a read-only (0444/0555) copy.
- **Playwright:** LEAS accepts only the Edge and Chrome channels. Both are glibc-only, so the browser checks cannot run on musl distributions such as Alpine.

On Windows, register native `.exe` files only. `leas doctor` (with `--state`) re-hashes every registration and reports changes; `tool list` and `tool remove TOOL` manage them.

## Test environments and active testing

Bind each test deployment with `env add NAME --url ORIGIN --build-root DIR --path /p1 --path /p2`. Supply the actual build source directory; the scope and bytes must match the reviewed source. Confirm the displayed origin and source snapshot by typing the name. A registration without a build root is disabled for testing. Use `--isolated` only for disposable environments on loopback or private addresses. Rebuild and re-register after source changes. Re-register on every redeployment, even when the URL and source stay the same. This invalidates earlier dynamic results and exceptions. The process relies on operator confirmation, not independent verification of the running binary.

- `audit --env NAME` runs passive checks (ZAP baseline, Playwright, axe-core) in addition to local scanners. It never runs active tests.
- `verify LEAS-DAST-002 --env NAME` and `verify LEAS-PERF-001 --env NAME` run active tests after the operator types the environment name; each approval is journaled. Never point them at shared or production systems, and agree the test window with the environment owner.

## Deploy and operate

**Quick path with `leas scan`:** results live in `%LOCALAPPDATA%\LEAS` (Windows) or `$XDG_DATA_HOME/leas` (`~/.local/share/leas` when unset): `projects\<name>-<id>` holds one state per project and `reports` holds the HTML reports. Set `LEAS_HOME` (an absolute path) to move it. A scan works on a private copy of the project below `projects\<name>-<id>\runs` and deletes it afterwards. When LEAS is killed, that copy, including any `.env` file, stays until the next `leas scan` of any project, which removes it. `leas setup --install` puts scanners in `tools` below it; `LEAS_TOOLS` adds other folders. `app`, `bin` and `python` hold the program itself. The user installer (`install.cmd`, `install.sh`) can be run again to update; it replaces `app` and keeps `projects`, `reports` and `tools`. Keep the folder private and out of synced storage. A scanner is pinned only after a person types `yes`, so a person must approve the scanners once before unattended jobs can use `scan --json --gate` or `audit --gate`.

**Upgrading to 0.12.0b2:** state format 5 is unchanged. The evaluators changed (v13), so earlier results are stale and earlier risk acceptances no longer apply: check every project again. Generated-file scope changes require fresh state.

**Upgrading to 0.12.0b1:** state format 5 is unchanged. The evaluators changed (v11), so earlier results are stale and earlier risk acceptances no longer apply: check every project again.

**Upgrading to 0.11.0:** state format 5 is unchanged. The evaluators changed (v10), so earlier results are stale: check every project again. Environments and scanner approvals are kept. Earlier risk acceptances no longer apply, because they are bound to the policy fingerprint: review the new results and accept again if needed (the load check's findings are now also grouped by limit). Run the installer again: it replaces the `leas` command in `bin` and the desktop icon.

**Upgrading to 0.10.0:** state format 5 is unchanged. The evaluators changed (v9), so earlier results are stale: check every project again. Environments and scanner approvals are kept. k6 registrations without `steps` keep their settings.

**Upgrading to 0.9.0:** state format 5 is unchanged. The evaluators changed (v8), so earlier results are stale: check every project again. Environments and scanner approvals are kept. A ZAP that was registered with an automation add-on older than 0.62.0 stays registered, but its scans fail with "The ZAP automation plan reported errors": install ZAP 2.17.1 or later and register it again.

**Storage boundary:** keep state and exports in separate, private, non-synced locations outside the application and LEAS. If old state is in a LEAS checkout, stop writers, preserve the entire closed state directory privately with its permissions, verify ownership and run `status` at the new location before resuming. Review any previously synced or shared copies separately. Never move the state back into the checkout.

1. For a minimal installation, repeat the fresh offline installation and verification with `runtime.txt` in place of `qualification.txt`, using the same wheel and an approved bootstrap. Retain the tested toolchain separately. Smoke-test on disposable inputs before switching the trusted job. Pin the invocation to the qualified absolute executable path.
2. Upgrade to **format 5** (from 0.3.0 or earlier) by preserving the former state privately, reviewing scope and open decisions, and running `init` with a new path under a protected local parent. 0.4.x refuses older state with exit 3 and an upgrade message; there is no in-place upgrade. Do not copy old decisions or keys. Register tools and environments in the new state, re-audit every application and review exceptions anew. Verify the POSIX owner and `0700` directory / `0600` database or the protected Windows operator/SYSTEM ACL. Do not loosen permissions to share state.
3. Select one staged root and state per application. Compare `discover` and `status` with the release inventory; a parent root does not cover nested apps. Discovery reads the root and every nested `package.json` outside `node_modules` (a nested manifest only adds technologies; at most 512 manifests and 16 MiB, otherwise exit 3 naming the first offending path), so frameworks declared only in `apps/*` are detected and the dynamic requirements (LEAS-DAST-001, DAST-002, E2E-001, A11Y-001, PERF-001) apply. Nested Dockerfiles or manifests make LEAS-CTR-001 and LEAS-DEP-001 applicable even though their criteria say "root-level". Use `discover --human` and its advisory `suggested_exclusions`. Do not accept a gate unless `discover` lists every technology you ship. For monorepos or trees with dependency installs, fix the scope at initialization with `init --exclude NAME` (repeatable): a bare name such as `node_modules` excludes entries with that name at any depth, and a path such as `apps/legacy` excludes one root-relative entry (case-insensitive on Windows; at most 64 patterns; no wildcards). Excluded entries are not opened, hashed or copied to scanners, so nothing in them is verified: never exclude deployable inputs. Every report shows the exclusions, and they are bound to the application version. To change scope, initialize new state. Preview a scope read-only with `discover --exclude NAME` without `--state`. On OneDrive or similar synchronized folders, a running sync can change files during collection. LEAS names the file and what changed, then reads the project again, up to two more times; if the files keep changing it refuses with "The target changed during collection". Pause sync or stage a copy. `audit` and `verify ID` write observations, not authorization. A disappeared evaluated blocking signal requires restoration or reviewed scope removal followed by new state. Investigate every `blocked` result (`tool_unavailable`, `tool_failed`, `missing_coverage`) instead of retrying blindly; fix staging rather than omitting deployable inputs. Apply an external job deadline in addition to `--timeout` and `--scan-timeout`.
4. Require `gate` exit 0 and one complete UTF-8 JSON object with schema 2, scope `source_and_test_environment`, the application version from the reviewed assessment, the pinned policy fingerprint, `allowed: true`, empty `blockers` and only independently approved `accepted_risks`. Reject missing, malformed or unexpected values. The version is comparable only within the same state. Keep the tree immutable until handoff and recheck if a decision changes. Retain independent production controls.
5. Use a trusted clock. Stop during unexplained time shifts. For `risk accept`, inspect the underlying failure and its findings (`findings --requirement ID`) and the compensating control before typing the ID. A scanner exception covers exactly the current set of findings; any new finding voids it. Use reportable text only: approver, principal, dates and justification are not secrets and must not contain them. On a conflict, restart review from current `status`, `risk list` and `journal`; do not automatically replace the first decision. Use `risk revoke ID` promptly and confirm the gate closes if the failure persists. Revoke obsolete decisions even when inactive, since exact file restoration can restore eligibility.
6. Hand agents only read access: run `leas mcp` (it marks itself as an agent) or give them the minimum reviewed `next`/`findings` JSON. Use `artifact LEAS-SBOM-001 --output FILE` for an SBOM or `report --format html --output FILE` for a report. Choose a new file in an existing, trusted directory. LEAS creates these files with owner-only access on POSIX or a protected operator/SYSTEM ACL on Windows. Treat all exports and any partial files from a failed write as confidential. A plain `report` writes to stdout; shell redirects and logs do not inherit LEAS file protections.
7. View results. `report --format html` writes a self-contained page: no scripts, fonts or network requests; a Content Security Policy permits only its own hash-pinned stylesheet. Filters use CSS only. `ui` serves the same page as a live, read-only dashboard on `127.0.0.1` with a random port and a random 256-bit URL token; every page load re-reads the files and state, so edits show immediately (for example as `stale`). The dashboard has no write actions: run `audit`, `verify` and approvals in the terminal. It rejects other Host headers (DNS rebinding), wrong tokens and non-GET methods, sends `no-store` and `frame-ancestors 'none'`, and stops with Ctrl+C. Treat the printed URL as a credential: anyone on the same host who learns it can read the report. On shared hosts use `--no-open` (a browser launch can expose the URL in process listings) and stop the dashboard when done. Like `report`, it can identify the project through file names, findings and operator text.

## Daily runbook

| Situation | Action |
| --- | --- |
| New candidate build | Stage the tree, `audit [--env NAME]`, `verify` the active requirements if in scope, `gate` |
| `not_tested` with "tool is not registered" | Install and register the tool, then `verify ID` |
| `blocked` / `tool_unavailable` | The binary or a component changed or cannot start: compare `doctor` output, reinstall the reviewed build, re-register |
| `blocked` / `tool_failed` | Read `status` detail; raise `--scan-timeout` for slow scans; check tool health; re-run |
| `blocked` / `missing_coverage` | The scan could not cover its scope (unreadable lockfile, unreachable page, parse errors, too-short k6 budget): fix the input, re-run |
| `blocked` / `missing_coverage` from Semgrep ("analysis error(s)") | Semgrep could not fully parse the named files. The incomplete result is recorded as evidence, and the issues that were found are listed as current findings. The check stays blocked, because the partly read files can hide more, and it never resolves an earlier finding. A bounded summary names the files: the HTML report shows it under "Why this check did not finish", and `leas artifact LEAS-SAST-001 --output FILE` saves it. Fix the cause, or scope out files that are not deployable code with a new `init --exclude`. Known trigger in React code: a bare `&` in JSX text (`<h1>A & B</h1>`; write `&amp;`) or type arguments such as `g<typeof import('x')>()`. A person can accept this result for a limited time only when Semgrep's own limits are all that is missing; `leas scan` then prints the command |
| `blocked` / `missing_coverage` from Semgrep ("The scan time ran out" or "could not fully check") | The message says how many files were not fully checked, why, and whether a longer `--scan-timeout` can help. The HTML report shows the kept summary under "Why this check did not finish": the slowest files and rules, lines Semgrep could not read, and files that look built or minified. Follow the hint: raise `--scan-timeout`, or leave out built or copied files that are not your code with `--exclude`. Issues in files that ran out of time can change between runs |
| A scan was stopped or the computer restarted | Run `leas scan PROJECT --resume`: checks with current results are kept and only the missing ones run. A check that did not finish starts again from the beginning, because LEAS does not keep its parts. Without `--resume`, a terminal asks; a script runs every check again |
| `blocked` / `missing_coverage` from k6 ("answered with 429") | A rate limiter answered the load, so the site was not measured. Let the load check through the limiter in the test environment, or lower `vus` or raise `think_ms`, then re-register k6 and re-run |
| `blocked` / `missing_coverage` from Trivy ("could not fully check FILE") | Trivy treats a file as a Dockerfile from its name alone: the name without its last extension is `dockerfile` or `containerfile` in any letter case (so `Dockerfile.prod`, `dockerfile.prod`, `dockerfile.js` and `dockerfile.md` qualify), or the extension is `.dockerfile` or `.containerfile`. A lower-case `.dockerignore` extension is the only exception, and names such as `Dockerfile.prod.bak` do not qualify. When the extension shows another file type (for example `.js`, `.md`, `.txt` or `.html`, but never `.yaml` or `.json`), LEAS leaves the file out of Trivy's copy and names it in a note instead of blocking. Check for unrelated files with such names. Correct the staging layout; never exclude deployable inputs. "Trivy evaluated no checks for N Dockerfile(s)" means a Dockerfile by this rule was not evaluated; Trivy never scans `.git` folders or the top-level `proc`, `sys` and `dev` folders. Trivy's standard error is an allowlist: for a scan that exits 0, every non-blank line must be a routine log line (`<RFC 3339 time><TAB>DEBUG, INFO or WARN<TAB>message`) or Trivy's one expected embedded-checks notice (an `ERROR` line with a single `err` attribute and nothing else). Any other line, whatever it says, blocks the requirement with a generic detail ("N error(s)"), and so does a notice that is missing or decorated. A failure that Trivy itself logs at INFO or WARN level is not detected |
| `stale` | Code, policy, tool or environment changed: re-run `audit` or `verify ID` |
| `failed` | Remediate using `findings`; re-run. Consider `risk accept` only with compensating controls and a short expiry |
| OSV database older than your policy | Refresh it as above; no re-registration needed (the path is unchanged) |
| Operational error (exit 3) | Read stderr; on "inconsistent" evidence errors treat state as tampered: preserve it, initialize fresh state, re-audit |

## Recover or roll back

- **Rolling back 0.12.0b2:** reinstall a previously qualified version and check every project again; do not rely on evidence from the newer evaluator.
- **Rolling back 0.12.0b1:** run the installer of 0.11.0 again. State format 5 and the registrations are unchanged, but the evaluators differ, so check every project again.
- **Rolling back 0.11.0:** run the installer of 0.10.0 again. State format 5 and the registrations are unchanged, but the evaluators differ, so check every project again.
- **Rolling back 0.10.0:** run the installer of 0.9.0 again. State format 5 is unchanged, but the evaluators differ, so check every project again. k6 registrations that use `steps` must be registered again with `vus`, because 0.9.0 does not know that setting.
- **Rolling back 0.9.0:** run the installer of 0.8.0 again. State format 5 is unchanged, but the evaluators differ, so check every project again. `leas scan` state and reports live in the per-user LEAS folder (`%LOCALAPPDATA%\LEAS` or `$XDG_DATA_HOME/leas`); keep them private. LEAS never deletes them: delete the `projects\<name>-<id>` folder yourself to reset a project, which erases its earlier results and lets you change its scope.
- Treat failed output after a write as potentially committed. Check current state and the last journal events before retrying. Keep reports, journal history and backups private. Monitor database growth; `journal` lists the full history.
- Back up using SQLite-aware tooling or with writers stopped and the database closed. Protect the snapshot key with the database. Keep an independent record of decisions and revocations if required. Local journal triggers do not defend against an administrator or rollback.
- On corruption, permission drift or regressions, stop promotion and preserve evidence. Restore only a previously qualified compatible installation in a clean environment. Reconcile revocations made since any restored backup before use. If uncertain, initialize fresh state, re-audit and require new human decisions. Never reuse a previous gate response.
- **Rolling back a scanner:** reinstall the previous reviewed build and re-register it; evidence collected with the newer build becomes stale and must be re-collected.

## Test record

LEAS 0.12.0b2 is a beta tested on Windows x64 with Python 3.12. Other platforms and Python versions are not qualified. Keep run logs, project details and test results in a private release record outside the checkout.

Policy fingerprint (LEAS Baseline 2.0, evaluators v13): `2fa658daaa4f08e81d23e53548cfd42af6b33b253f03f942f90e64bdaec17697`.

