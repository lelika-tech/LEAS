# Scanner integrations

LEAS drives nine integrations built on eight external tools and supplements Semgrep with bounded semantic code checks, turning results into evidence that the release gate can evaluate. LEAS uploads nothing, and it downloads tools only through `leas setup --install` after you type `yes`. Apart from that and its loopback dashboard, the only network activity of the LEAS process itself is the host-name lookup when you register a test environment; the scanners you register make their own connections.

This page explains how to obtain and register each tool, which data it needs, what the `blocked` results mean and what each integration cannot do. For the runbook around it (separation of duties, Linux layouts, upgrades) see [operations.md](operations.md#provision-and-register-scanners); for the contracts see [architecture.md](architecture.md#scanner-integrations-implemented).

Contents: [Quick install](#quick-install), [How registration works](#how-registration-works), [Summary](#summary), [Reading scanner results](#reading-scanner-results), then [Semgrep](#semgrep), [OWASP ZAP](#owasp-zap), [Gitleaks](#gitleaks), [OSV-Scanner](#osv-scanner), [Trivy](#trivy), [Syft](#syft), [Playwright](#playwright), [k6](#k6) and [axe-core](#axe-core).

## Quick install

Run `leas setup --install` and type `yes`. It installs what is missing in the LEAS tools folder and refreshes the vulnerability list. The desktop installer does the same.

| Scanner | Version | Source | Windows x64 | macOS, Linux (x64, ARM64) |
| --- | --- | --- | --- | --- |
| Gitleaks | 8.30.1 | GitHub release | Yes | Yes, untested |
| Syft | 1.58.0 | GitHub release | Yes | Yes, untested |
| Trivy | 0.77.0 | GitHub release | Yes | Yes, untested |
| OSV-Scanner, with the npm vulnerability list | 2.3.8 | GitHub release, OSV project | Yes | Yes, untested |
| Semgrep, with a private Python 3.12.10 | 1.185.0 | PyPI, NuGet | Yes | No, see [Semgrep](#semgrep) |

- Every program and library must match a SHA-256 built into LEAS, taken from the publisher's own checksum list. Anything else is deleted unopened.
- Installing is not trusting. `leas scan` still asks a person once per project and then pins the exact files.
- **Windows Smart App Control** sometimes refuses Semgrep's unsigned files. The installer tests this, removes Semgrep again and says so. Its decision can change, so trying again another day can work. LEAS never tries to get around Windows protection.
- **Do not start the installed Semgrep or its Python yourself.** Python can then write cache files, which changes the approved folder, and LEAS asks for approval again.
- **OSV-Scanner 2.8.0 and newer** keep their database in `osv-scalibr/` instead of `osv-scanner/`. LEAS does not read that layout, so it refuses those versions.

`leas scan` looks for scanners in this order: `--tools DIR`, the folders in `LEAS_TOOLS`, the LEAS tools folder (`%LOCALAPPDATA%\LEAS\tools` on Windows, `$XDG_DATA_HOME/leas/tools` or `~/.local/share/leas/tools` elsewhere) and `PATH`. It ignores relative entries and everything inside the project. A link is followed to the real file. You can also install a scanner yourself, for example with winget or Homebrew, if its version is in the accepted range. Point `LEAS_OSV_DB` at your own copy of the OSV database.

ZAP, Playwright, axe-core and k6 test a running website and are not part of `leas scan`; see [getting-started.md](getting-started.md#passive-dynamic-scans-with-an-environment).

## How registration works

1. **Obtain the tool from its official release** (the project locations are in the [summary](#summary)). Verify the checksum or signature that the publisher provides for that release, then compute the SHA-256 yourself and record it in your own release record. LEAS can only pin what you give it: it cannot tell you whether the file is the one you meant to install.
2. **Keep the tool outside the application workspace** in a location that only the operator account can write. Registered tools run with the operator's privileges and are not network-sandboxed (a sandbox is planned, see the [threat model](architecture.md#threat-model)).
3. **Register it once per state directory.** Global options such as `--root` and `--state` come before the command:

   ```text
   leas --root PROJECT_DIR --state STATE_DIR tool register TOOL EXECUTABLE [--data-dir DIR] [--component NAME=PATH]... [--setting NAME=VALUE]... [--probe-timeout SECONDS]
   ```

   `TOOL` is one of `semgrep`, `gitleaks`, `osv-scanner`, `trivy`, `syft`, `zap`, `k6` or `playwright` (the `playwright` registration serves both the Playwright and the axe-core checks). `--probe-timeout` is the version-probe budget and defaults to 120 seconds.

4. **A human types the tool name.** LEAS computes the SHA-256 of the executable and of every component, shows it and asks for confirmation. The prompt goes to the terminal's error stream:

   ```text
   LEAS will run EXECUTABLE (sha256 64_HEX_DIGITS) as the operator. Type gitleaks to trust it:
   ```

   This needs a person at a real console. If standard input is not a terminal (a pipe, a CI job, a redirect), LEAS stops with `Tool registration requires interactive confirmation in a terminal.` and exit code 3. Typing anything other than the tool name stops with `Tool registration was not confirmed; nothing was recorded.` With `LEAS_AGENT` set, registration is refused outright. There is no option that skips the prompt, by design.
5. **LEAS then probes the version** and checks it against the range its adapter supports (the ranges are in the [summary](#summary)). The registration records the tool, the executable path, its SHA-256, the version, the data directory, the component hashes, the settings, the operating-system account and the time, and prints it as JSON. The record contains local paths and an account identifier (a user ID on Linux, a security identifier on Windows): review `tool list` output before you paste it into a public issue.
6. **Re-register after every upgrade.** A new binary has a new hash. Evidence collected with the old registration becomes `stale` and must be collected again with `verify` or `audit`.

Related commands:

| Command | What it does |
| --- | --- |
| `tool list` | Shows the registrations as recorded. It does not re-hash anything. |
| `doctor` with `--state` | Re-hashes every registration and reports `verified` and a `problem` text for any change. Without `--state` it only describes the integrations. |
| `tool remove TOOL` | Removes the registration. Its evidence becomes `stale`, which only tightens the gate. |

On Windows, register native `.exe` files only, not `.cmd` or `.bat` shims. On Linux, LEAS rejects symbolic and hard links inside every pinned tool directory, so stock layouts of Semgrep and the JDK need link-free copies (see [Semgrep](#semgrep), [OWASP ZAP](#owasp-zap) and [operations.md](operations.md#provision-and-register-scanners)).

### Pin the hash before you register

Compare the file with the SHA-256 from your reviewed record first, and register only on a match. In Windows PowerShell:

```powershell
$tool = 'TOOLS_DIR\gitleaks.exe'
$expected = 'REVIEWED_SHA256_LOWERCASE_HEX'
$actual = (Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw 'SHA-256 differs from the reviewed record. Stop.' }
leas --root $PROJECT_DIR --state $STATE_DIR tool register gitleaks $tool
if ($LASTEXITCODE -ne 0) { throw "Registration failed with exit code $LASTEXITCODE." }
```

On Linux:

```sh
tool=/opt/leas-tools/gitleaks/gitleaks
expected=REVIEWED_SHA256_LOWERCASE_HEX
actual=$(sha256sum "$tool" | cut -d ' ' -f 1)
[ "$actual" = "$expected" ] || { echo 'SHA-256 differs from the reviewed record. Stop.' >&2; exit 1; }
leas --root "$PROJECT_DIR" --state "$STATE_DIR" tool register gitleaks "$tool"
```

Either command stops at the typed-confirmation prompt until you type the tool name. To register several tools in one sitting on Windows, check every hash first and then register each tool in a loop:

```powershell
param([switch]$Check)
$ErrorActionPreference = 'Stop'
$PROJECT_DIR = 'PROJECT_DIR'
$STATE_DIR = 'STATE_DIR'

# Semgrep is a Python environment: LEAS pins its files itself, so it has no single file hash.
$plan = @(
    @{ Name = 'gitleaks';    Path = 'TOOLS_DIR\gitleaks.exe';                 Sha = 'REVIEWED_SHA256'; Extra = @() },
    @{ Name = 'semgrep';     Path = 'TOOLS_DIR\semgrep-venv\Scripts\python.exe'; Sha = $null;          Extra = @() },
    @{ Name = 'osv-scanner'; Path = 'TOOLS_DIR\osv-scanner.exe';              Sha = 'REVIEWED_SHA256'; Extra = @('--data-dir', 'TOOLS_DIR\osv-db') },
    @{ Name = 'trivy';       Path = 'TOOLS_DIR\trivy.exe';                    Sha = 'REVIEWED_SHA256'; Extra = @() },
    @{ Name = 'syft';        Path = 'TOOLS_DIR\syft.exe';                     Sha = 'REVIEWED_SHA256'; Extra = @() }
)

foreach ($t in $plan) {
    if (-not (Test-Path -LiteralPath $t.Path)) { throw "$($t.Name): file not found: $($t.Path)" }
    $actual = (Get-FileHash -LiteralPath $t.Path -Algorithm SHA256).Hash.ToLower()
    if ($t.Sha -and $actual -ne $t.Sha) { throw "$($t.Name): SHA-256 differs from the reviewed record. Stop." }
    Write-Host ('{0,-12} {1}' -f $t.Name, $actual)
}
if ($Check) { Write-Host 'Dry run finished: nothing was registered.'; return }

foreach ($t in $plan) {
    Write-Host "=== Registering $($t.Name). Type '$($t.Name)' when asked. ==="
    $extra = $t.Extra
    leas --root $PROJECT_DIR --state $STATE_DIR tool register $t.Name $t.Path @extra
    if ($LASTEXITCODE -ne 0) { throw "Registration of $($t.Name) failed with exit code $LASTEXITCODE." }
}
leas --root $PROJECT_DIR --state $STATE_DIR tool list
```

Run it with `-Check` first: it verifies files and hashes and registers nothing.

### Authorization classes

LEAS decides how intrusive a method is, not the adapter, and enforces it centrally:

| Class | Methods | What it needs | When it runs |
| --- | --- | --- | --- |
| local | Gitleaks, Semgrep, OSV-Scanner, Trivy, Syft | Nothing else. It scans a verified private copy of the snapshot and takes no environment. | `audit` and `verify ID` |
| passive | ZAP baseline, Playwright, axe-core | A registered test environment bound to the build source. Ordinary requests only. | `audit --env NAME` and `verify ID --env NAME` |
| active | ZAP active scan, k6 | An environment registered with `--isolated` (loopback or private addresses) and a typed approval for every run, recorded in the journal. | `verify ID --env NAME` only. `audit` never runs active tests. |

All dynamic methods need a matching source binding (`--build-root DIR` at registration) and human confirmation. LEAS does not authenticate the running binary. See [Passive dynamic scans](getting-started.md#passive-dynamic-scans-with-an-environment) in the tutorial and [operations.md](operations.md#test-environments-and-active-testing).

## Summary

| Integration | Verifies | Requirement | Blocks the gate | Class | Tool versions LEAS accepts | Licence |
| --- | --- | --- | --- | --- | --- | --- |
| [Semgrep](#semgrep) | Insecure code patterns in JavaScript and TypeScript, supplemented by bounded semantic and selected shell, SQL and Python checks | LEAS-SAST-001 | Yes, on a high or critical finding | local | 1.185 up to, not including, 2 | LGPL-2.1 (Semgrep CE) |
| [OWASP ZAP](#owasp-zap) | Passive web security checks (baseline) | LEAS-DAST-001 | Yes, on a medium or higher alert | passive | 2.17 up to, not including, 3 | Apache-2.0 (add-ons separately licensed) |
| | Active attack scan | LEAS-DAST-002 | No; the result is recorded and shown. It fails on a high or critical alert | active | as above | as above |
| [Gitleaks](#gitleaks) | Secrets in the files of the snapshot | LEAS-SEC-001 | Yes, on any finding | local | 8.28 up to, not including, 9 | MIT |
| [OSV-Scanner](#osv-scanner) | Known vulnerabilities in locked dependencies | LEAS-SCA-001 | Yes, on a high or critical finding | local | 2.3.8 up to, not including, 2.8.0 | Apache-2.0 |
| [Trivy](#trivy) | Insecure container build configuration (Dockerfiles and infrastructure-as-code files) | LEAS-CTR-002 | Yes, on a high or critical finding | local | 0.77.x | Apache-2.0 |
| [Syft](#syft) | A CycloneDX software bill of materials | LEAS-SBOM-001 | Yes, when the SBOM is incomplete | local | 1.58 up to, not including, 2 | Apache-2.0 |
| [Playwright](#playwright) | Every registered page loads in a real browser without errors | LEAS-E2E-001 | Yes, on any finding | passive | playwright-core 1.40 up to, not including, 2 | Apache-2.0 |
| [k6](#k6) | Response time and error rate under load | LEAS-PERF-001 | No; the result is recorded and shown. It fails on a threshold breach | active | 2.0 up to, not including, 3 | AGPL-3.0 (run as a separate process only) |
| [axe-core](#axe-core) | Automatically testable accessibility rules | LEAS-A11Y-001 | Yes, on a medium or higher violation | passive | axe-core 4.8 up to, not including, 5 | MPL-2.0 |

Licences are those listed in [standards.md](standards.md#scanner-licences). They are each tool's own licence, not the LEAS licence: LEAS itself is under the [LEAS Community License](../LICENSE.md). The external scanners are installed separately; LEAS ships scanner configuration and its own semantic checks. The installer also installs the MIT-licensed Tree-sitter Python and TypeScript parser libraries.

Where to obtain each tool: use the official release of the project, never an unreviewed mirror.

| Integration | Upstream project |
| --- | --- |
| Semgrep CE | github.com/semgrep/semgrep and the `semgrep` package on PyPI |
| OWASP ZAP | zaproxy.org and github.com/zaproxy/zaproxy |
| Java runtime for ZAP | A Java 17 or later JDK you trust (the qualification used JDK 21: Microsoft Build of OpenJDK on Windows and Eclipse Temurin on Alpine Linux; a later Windows test also ran on Java 17) |
| Gitleaks | github.com/gitleaks/gitleaks |
| OSV-Scanner | github.com/google/osv-scanner |
| Trivy | github.com/aquasecurity/trivy |
| Syft | github.com/anchore/syft |
| Playwright | github.com/microsoft/playwright and the `playwright-core` package on npm |
| axe-core | github.com/dequelabs/axe-core and the `axe-core` package on npm |
| k6 | github.com/grafana/k6 |

`leas doctor` lists the same integrations with their methods and authorization class. The versions used in the tests were Gitleaks 8.30.1, OSV-Scanner 2.3.8, Trivy 0.77.0, Syft 1.58.0, k6 2.4.0, Semgrep 1.185.0 and ZAP 2.17.1.

## Reading scanner results

A scanner requirement is `passed` only when a complete scan by the registered tool found nothing at or above the requirement's threshold. Zero findings from an incomplete scan are never a pass.

| State and reason code | Meaning for a scanner requirement | What to do |
| --- | --- | --- |
| `not_tested` / `missing_evidence` | No evidence yet. If the tool is not registered the text says "the required tool is not registered". An unregistered scanner is **not** `blocked`: it has simply not run. | Register the tool, then `verify ID` or `audit`. |
| `blocked` / `tool_unavailable` | A registered tool could not run: its executable or a component no longer matches the registration, it is no longer supported, or it could not be started on this host. | Compare `doctor --state`, reinstall the reviewed build and register it again. |
| `blocked` / `tool_failed` | The tool did not complete: it exceeded `--scan-timeout`, exited with an unexpected status, produced output LEAS could not interpret, or LEAS could not prepare the run. | Read the detail in `status`, raise `--scan-timeout` for slow scans, check the tool's health and run again. |
| `blocked` / `missing_coverage` | The scan finished but could not cover its required scope (for example an unreadable lockfile, an unreachable page, parse errors or a too-short k6 budget). | Fix the input or the scope and run again. Never exclude deployable inputs to make it pass. |
| `stale` / `stale_evidence` | The application, the policy, the registered tool or the environment changed after the evidence was collected. | Run `audit` or `verify ID` again. |
| `failed` / `check_failed` | A complete scan found open findings at or above the threshold. | Read `findings`, fix the cause and run again. A time-limited [risk acceptance](getting-started.md#risk-acceptance-and-expiry) is possible only with human approval. |
| `passed` | Complete scan, nothing at or above the threshold. | Nothing. |

Only `failed` results are eligible for risk acceptance. An incomplete or failed scan is `blocked` and cannot be accepted, with one exception: a Semgrep scan that is incomplete only because of Semgrep's own limits (see below).

Every integration stores normalized findings (rule, severity, title, location and, where available, package, advisories, CWE and remediation text). Matched secret values and request and response bodies are not stored as findings. Raw tool output is normally discarded, but OSV failure or incomplete-coverage stderr is retained as a private artifact and may contain sensitive data. Finding titles and locations come from scanners and from your application, so treat them as untrusted text.

## Semgrep

**Purpose.** LEAS-SAST-001 looks for high-risk insecure coding patterns in JavaScript and TypeScript with Semgrep Community Edition. It is a local method: no environment is involved.

**Obtain.** Semgrep CE is a Python package. Create a dedicated virtual environment without system site-packages and install reviewed, hash-locked wheels into it, for example `pip install --only-binary=:all: --require-hashes -r semgrep-requirements.txt`. Review that lock file yourself: LEAS pins the files of the environment at registration, but it cannot judge whether the wheels are the ones you intended. LEAS accepts Semgrep 1.185 up to, not including, 2; 1.185.0 was qualified on Windows and on Alpine Linux.

**Register.** Register the virtual environment's interpreter, not a `semgrep` launcher:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR tool register semgrep TOOLS_DIR\semgrep-venv\Scripts\python.exe
```

```sh
leas --root "$PROJECT_DIR" --state "$STATE_DIR" tool register semgrep /opt/leas-tools/semgrep/bin/python
```

The adapter takes no data directory, components or settings. LEAS derives and pins four components itself (`venv-config`, `venv-lib`, `venv-scripts` and `python-home`), so there is no single file hash for Semgrep. The virtual environment must not include system site-packages, must not be a link, and its `pyvenv.cfg` must name an absolute interpreter home.

**What LEAS runs.** `python -X utf8 -I -B -m semgrep.console_scripts.pysemgrep scan` with the packaged LEAS rules only: 21 rules for JavaScript and TypeScript, `--metrics off`, `--oss-only`, no registry rules, and neither `.semgrepignore` files nor `nosemgrep` comments honoured. Each rule has a 30-second timeout. The rules cover CWE-95, 78, 89, 943, 295, 22 and 918 at high severity (these block) and CWE-79, 614, 1004, 338, 942 and 601 at medium severity (shown under "Worth a look", but they do not block). TLS checks turned off only outside production (`NODE_ENV !== "production"`, or an `isProduction` or `isDev` variable that is set once from it) are low. LEAS names the files to check one by one, in as few parts as the Windows command line allows (at most 2,000 files each), and all parts share the one scan time. Each part adds a few seconds of start-up time.

**Scan time.** When you do not give `--scan-timeout`, Semgrep gets 120 seconds plus 0.75 seconds per JavaScript or TypeScript file, if that is more than the default 900 seconds (at most 86,400). LEAS then prints "allowing up to …". When you give `--scan-timeout`, LEAS uses exactly that.

**Second try.** Files whose analysis ran out of time get one more try in groups of 10, with 120 seconds per rule instead of 30 (at most 200 files), within the same scan time. A file that still does not finish counts as not fully read, and the check stays blocked. The second try often helps, but it is not guaranteed.

**What counts as a problem.** The rules for shell commands, database queries and HTML follow data: they report a line only when a value from outside (a function parameter, a request, a download, a file, parsed JSON, React state, an error text) can reach it. Numbers, fixed text, the program's own paths, bound query values and text that went through a function whose name says that it sanitizes or escapes are not reported. The MongoDB rule knows that Payload (`where: { field: { equals: value } }`) and SQL libraries such as Sequelize 5 and newer bind values, and reports only a condition that the request controls as a whole. Cookies are reported for a missing `httpOnly` only when their name points to a login. `Math.random()` is reported for tokens, passwords and session IDs, not for list or message IDs. The rules for file access, requests made by the server and redirects start only from request data (`req.query`, `req.params`, `req.body`, form and JSON data, URL parameters), not from every function parameter. They accept a fixed site or folder in front of the value, `path.basename`, an allow-list, and `path.resolve` followed by a check that the result is still inside the folder.

**What that can miss.** A function that is called `sanitize` but does not clean is trusted. Data that arrives through another file, a class field or a return value of an unknown function is not followed, and some anonymous callbacks are not either (see `KNOWN_GAPS` in `tests/test_semgrep_rule_accuracy.py`). In very large files Semgrep stops following data. LEAS then marks the check as partly done, names the files, and also applies patterns that look only at the shape of the code; those hits are listed under "Worth a look". Operator injection in Sequelize before version 5 is not reported. **Request handlers assigned to a class field (`class C { get = async (req, res) => { ... } }`) are not checked by any rule that follows data, because Semgrep does not look inside them; class methods are.** The three request rules do not follow data through a helper function, an unknown function or a schema `.parse()`, do not know clients made with `axios.create`, and trust a function called `isValidUrl` even if it only checks the format. A file with many routes (about 100) can reach Semgrep's limit; the check is then shown as partly done. Test files (`__tests__`, `__mocks__`, `*.test.*`, `*.spec.*`) are not checked for code patterns; they are checked for secrets. Only `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts` and `.cts` files are analysed, matches are made within single functions, and data is not tracked across files.

**Data.** Nothing to download: no registry, no metrics, no version check.

**Blocked results.**

- `blocked` / `missing_coverage`: the snapshot has no JavaScript or TypeScript file; Semgrep reported analysis errors (a file it could not parse, or one that ran out of time); Semgrep skipped a LEAS rule; it did not analyse every JavaScript or TypeScript file; or the scan time ran out. The message names the kinds of problem, for example `Problems: timeout in 89 files, partial parse in 35 files.` When analysis errors occur, the issues that were found are recorded and shown as current findings, but the check stays blocked, because the partly read files can hide more. Such a scan never resolves an earlier finding. A bounded, non-authoritative text summary of the errors and partial matches is retained; it lists up to 1,000 files. The HTML report shows it under "Why this check did not finish", and `leas artifact LEAS-SAST-001 --output FILE` saves it (without `--state` for a project checked with `leas scan`). A person can accept this result for a limited time only when every retry ran, every file was scanned, no rule was skipped and the only problems are files that ran out of time or that Semgrep could not read. Known triggers in React code are a bare `&` in JSX text (`<h1>A & B</h1>`; write `&amp;`) and type arguments such as `g<typeof import('x')>()`. Fix the cause, or scope out files that are not deployable code with a new `init --exclude`.
- `blocked` / `missing_coverage` with `The scan time ran out: Semgrep analyzed N of M JavaScript or TypeScript files.`: the parts that finished are kept and their issues are recorded, the files of the other parts count as not analysed, and the check stays blocked. Run again with a larger `--scan-timeout`, for example `leas scan --scan-timeout 3600`, or without `--scan-timeout` so that LEAS picks a time that fits the project.
- **What the message tells you.** `Semgrep could not fully check N of M files: ...` counts the files by cause (ran out of time, could not be fully read, other errors) and says whether a longer `--scan-timeout` can help: it cannot when files also ran out of time on the second try, and it may when not every file could be tried again. It also counts the issues that are in files that ran out of time, because those can change between runs: Semgrep may stop at a different place each time. When time ran out, the kept summary lists the slowest files (size and seconds) and the slowest LEAS rules; it always lists the places where Semgrep stopped following data, lines it could not read, and files that look built or minified (very long lines) with the hint to leave them out with `leas scan PATH --exclude NAME` when they are not your code. The summary holds file names, line numbers, rule names and numbers, never file content. Without a time-out, it is the same on every run.
- `blocked` / `tool_failed` with `The tool exceeded the scan timeout and was terminated.`: not even the first part finished in time. Raise `--scan-timeout`.
- `blocked` / `tool_failed` with `The LEAS run directory path is too long for Semgrep on Windows; use a shorter state directory.`: see the next paragraph.

**Known limitations.**

- On Windows, `semgrep-core` needs a short temporary path (79 characters or fewer for the run's work directory). Keep the state directory path short, for example a new folder directly under the drive root.
- Expect 10 to 30 seconds per scan to re-hash the pinned environment.
- Only the packaged rules run. Semgrep finds the patterns those rules encode and nothing else.
- On Linux, `python3 -m venv` links `bin/python` to the system interpreter and `--copies` still pins the link-filled `/usr` prefix. Copy the interpreter and its standard library into a private prefix, build the virtual environment from that copy, and install the hash-locked wheels (the `musllinux_1_2` wheel on Alpine). The commands are in [operations.md](operations.md#provision-and-register-scanners). Check the result with `find DIR -type l`, which must print nothing.

## OWASP ZAP

**Purpose.** ZAP feeds two requirements. LEAS-DAST-001 (`zap-baseline`) spiders and passively scans a registered test environment without sending attacks. LEAS-DAST-002 (`zap-active`) actively scans an isolated, disposable environment after a typed approval.

**Obtain.** Download the cross-platform ZAP release from the project and a Java 17 or later JDK from a vendor you trust, and verify both against the publishers' checksums. LEAS accepts ZAP 2.17 up to, not including, 3, with the automation add-on 0.62.0 or later. ZAP 2.17.0 ships add-on 0.58.0, which LEAS refuses at registration, so use ZAP 2.17.1 or later. 2.17.1 was qualified with Microsoft Build of OpenJDK 21 on Windows and Eclipse Temurin 21 on Alpine Linux.

**ZAP home.** The ZAP directory must contain exactly one `zap-<version>.jar` and, in its `plugin` directory, the add-ons `automation` (0.62.0 or later), `network`, `spider`, `pscan`, `pscanrules`, `ascanrules`, `reports` and `exim`. LEAS disables add-on updates, so install the add-ons you need before you register. Registration fails with `The ZAP installation lacks required add-ons: ...` and names the missing ones. Add-ons carry their own licences.

**Register.** The executable is the JDK's `bin/java` and must sit inside the `jdk` component. Exactly two components are required, and the adapter takes no data directory:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR tool register zap TOOLS_DIR\jdk\bin\java.exe --component jdk=TOOLS_DIR\jdk --component zap=TOOLS_DIR\zap
```

```sh
leas --root "$PROJECT_DIR" --state "$STATE_DIR" tool register zap /opt/leas-tools/jdk/bin/java --component jdk=/opt/leas-tools/jdk --component zap=/opt/leas-tools/zap
```

The only setting is `--setting heap-mb=N` (the Java heap; default 1024, allowed 256 to 65536).

**Run it.** Register an environment first, then:

```text
leas --root PROJECT_DIR --state STATE_DIR audit --env NAME --scan-timeout 180
leas --root PROJECT_DIR --state STATE_DIR verify LEAS-DAST-002 --env NAME --scan-timeout 180
```

`audit --env NAME` runs the baseline (and the other passive methods). `verify LEAS-DAST-002 --env NAME` runs the active scan and works only with an environment registered with `--isolated`. LEAS asks you to type the environment name and records the approval in the journal. Never point it at a shared or production system, and agree the test window with the owner of the environment. Use a `--scan-timeout` of at least 180 seconds: ZAP's plan gets the timeout minus 60 seconds of start-up reserve and 30 seconds of shutdown reserve (never less than 30 seconds).

**Data.** None to download. ZAP runs silently (`-cmd -silent`) with add-on updates off, its scope limited to the environment origin, a traditional spider (depth 5) and at most 100 alerts per rule.

**Blocked results.** `blocked` / `missing_coverage` when a configured path received no successful response, when the automation plan reported errors or warnings (LEAS explains up to four known problems in its own words, the ones you can fix at the website first, for example a configured page that answered 404, a host name that was not found or an automation add-on that is too old; it counts the other messages and never shows ZAP's own text, because it can contain private addresses or names), when ZAP reached its time budget (raise `--scan-timeout`), or, for the active scan, when no scan rule ran or a rule was stopped before it finished. `tool_failed` and `tool_unavailable` are as described in [Reading scanner results](#reading-scanner-results).

**What a result covers.** The active scan reports only what its attack rules find. Missing headers and cookie flags come from the baseline (LEAS-DAST-001), so they are not counted twice. A completed scan says "ZAP did not log in, so pages behind a login were not tested."

**Known limitations.**

- No AJAX spider and no authenticated scanning. The browser-driven DOM XSS rule (40026) is off, and OAST checks such as Log4Shell are skipped.
- The baseline never submits POST forms.
- ZAP unpacks a native helper into the per-scan work directory. Where application control blocks that, scans fail closed.
- On Linux, install ZAP root-owned with normal modes (directories 0755, files 0644, `zap.sh` 0755), because ZAP copies its `config.xml` out of the install directory and keeps the mode. Copy the JDK with every link replaced by its target (`cp -RL`) and check with `find DIR -type l`.
- ZAP covers a small part of the OWASP Web Security Testing Guide and the Application Security Verification Standard. A passing scan is not a penetration test.

## Gitleaks

**Purpose.** LEAS-SEC-001 keeps credentials and other secrets out of the source snapshot. It is a local method and fails on a finding of any severity.

**Obtain.** Download the release binary for your platform from the project and verify it against the publisher's checksums. LEAS accepts Gitleaks 8.28 up to, not including, 9; 8.30.1 was qualified.

**Register.**

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR tool register gitleaks TOOLS_DIR\gitleaks.exe
```

```sh
leas --root "$PROJECT_DIR" --state "$STATE_DIR" tool register gitleaks /opt/leas-tools/gitleaks/gitleaks
```

The adapter takes no data directory, components or settings.

**What LEAS runs.** The `dir` subcommand on a private copy of the snapshot, with LEAS's own configuration: the default rules of Gitleaks v8.30.1 with every path allowlist removed (so files in `node_modules`, lockfiles and SVG files are scanned too), plus LEAS rules and three LEAS-added value allowlists (public Stripe `pk_` publishable keys on `generic-api-key`, template or placeholder passwords on the two database URI rules, and code expressions on the Payload secret rule). It uses `--redact`, ignore files and inline `gitleaks:allow` comments are neutralized, and no Git history is read. The rules are regenerated by `tools/vendor_gitleaks_rules.py`; attribution is in [NOTICE](../NOTICE).

**Data.** None to download.

**Blocked results.** `blocked` / `missing_coverage` when the snapshot has files but Gitleaks scanned no content.

**Known limitations.**

- Expect findings in `node_modules`, lockfiles and SVG files that a default Gitleaks run would skip. Remove the secret, or record a reviewed, time-limited risk acceptance.
- **Git history is not scanned.** A key that was ever committed is still in the history, even after you delete the line. Replace such a key at the provider.
- Binary files (by MIME type) and packed archives are not scanned, and file names are not scanned for secrets. UTF-16 and UTF-32 text files, which Windows PowerShell writes, are scanned.
- Findings carry the rule, file and line. The matched value is never stored.

## OSV-Scanner

**Purpose.** LEAS-SCA-001 ships no dependency with a known vulnerability of high or critical severity. It checks the lockfiles of the snapshot against an offline copy of the OSV database. It is a local method.

**Obtain.** Download the release binary from the project and verify it against the publisher's checksums. LEAS accepts OSV-Scanner 2.3.8 up to, not including, 2.8.0; 2.3.8 was qualified. From 2.8.0 the scanner reads its offline database from `osv-scalibr/npm/all.zip` instead of `osv-scanner/npm/all.zip` (compare `docs/offline-mode.md` at the v2.7.0 and v2.8.0 tags of the project); LEAS reads and verifies only the older layout, so 2.8.0 and newer are refused at registration rather than run against a database they cannot load.

**Register.** `--data-dir` is required:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR tool register osv-scanner TOOLS_DIR\osv-scanner.exe --data-dir TOOLS_DIR\osv-db
```

```sh
leas --root "$PROJECT_DIR" --state "$STATE_DIR" tool register osv-scanner /opt/leas-tools/osv/osv-scanner --data-dir /opt/leas-tools/osv/db
```

**The offline database.** `leas setup --install` downloads it from the OSV project over HTTPS and refreshes it when it is more than a day old; `leas scan` says when it is more than 7 days old. The list has no published checksum, because it changes all day. To manage it yourself: the data directory must contain `osv-scanner/npm/all.zip`. Populate it on a machine with network access, then copy it to the operator host:

```sh
OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=DB osv-scanner scan source --offline-vulnerabilities --download-offline-databases -r ANY_NODE_PROJECT
```

In PowerShell set `$env:OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY = 'DB'` first and run the same `osv-scanner` command. Refresh the database at least daily, and no re-registration is needed because the path does not change. LEAS records the path but does not hash the contents, and it cannot attest how old the database is: freshness is your control.

**What LEAS runs.** OSV-Scanner in offline mode without dependency resolution or call analysis. The target's own `osv-scanner.toml` is removed from the private copy, and lockfiles inside `node_modules` are ignored. Severity follows the CVSS score: 9.0 and above is critical, 7.0 and above high, 4.0 and above medium, otherwise low. An unscored advisory counts as high and a malicious-package advisory (`MAL-`) as critical. The supported lockfiles are `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` and `bun.lock`.

**Blocked results.** `blocked` / `missing_coverage` when the snapshot has a binary `bun.lockb` without a text `bun.lock`, has no supported lockfile, has lockfiles that yield no packages or no versioned packages (except, next to another lockfile, the empty lockfile of a package without dependencies), or when OSV-Scanner could not load the offline database for every scanned ecosystem. What was found in the other lockfiles is still listed as current findings.

**Known limitations.**

- A database that is out of date makes `passed` mean less than it says.
- The upgrade advice names the lowest fixed release that none of the advisories found for that package in this check still affects. LEAS does not know about problems that only affect newer releases, so read the release notes too. When no such release is found, the advice says so. A jump to a new major version is marked, because it can break your code.
- Only the four lockfile formats above are read (at any depth outside `node_modules`). A dependency that a manifest declares but no lockfile locks is not checked; LEAS-DEP-001 separately asks for a root-level lockfile.

## Trivy

**Purpose.** LEAS-CTR-002 avoids insecure container build configuration. It runs Trivy's misconfiguration scanner over the Dockerfiles and infrastructure-as-code files in the snapshot. It is a local method.

**Obtain.** Download the release binary from the project and verify it against the publisher's checksums. LEAS accepts Trivy 0.77.x only (0.77 up to, not including, 0.78); 0.77.0 was qualified.

**Register.** The adapter takes no data directory, components or settings:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR tool register trivy TOOLS_DIR\trivy.exe
```

```sh
leas --root "$PROJECT_DIR" --state "$STATE_DIR" tool register trivy /opt/leas-tools/trivy/trivy
```

**What LEAS runs.** `trivy config` with only the checks embedded in the registered binary, a new private cache for every scan, `--skip-check-update`, `--disable-telemetry` and `--skip-version-check`. Ignore files are removed from the private copy. Nothing is downloaded.

**Blocked results.** `blocked` / `missing_coverage` when Trivy did not confirm that it used its embedded checks, reported errors while loading or evaluating configuration files, evaluated no checks for a Dockerfile, evaluated no Terraform module that contains a snapshot file, or found no supported file in the snapshot.

**Known limitations.**

- Trivy's standard error is an allowlist: for a scan that exits 0, every non-blank line must be a routine log line or Trivy's one expected embedded-checks notice. Any other line makes the scan incomplete. A failure that Trivy itself logs at INFO or WARN level is not detected.
- Trivy treats a file as a Dockerfile from its name alone: the name without its last extension is `dockerfile` or `containerfile` in any letter case, or the extension is `.dockerfile` or `.containerfile`. A name such as `Dockerfile.prod.bak` does not qualify. When the extension shows another file type, such as an editor's syntax file `dockerfile.js` or a note `Dockerfile.md`, LEAS leaves the file out of Trivy's copy and names it in a note on the result; YAML and JSON files are always checked, because they can be infrastructure as code. Other vendored files with such names that Trivy cannot parse make the scan incomplete: rename or remove them, or scope out the vendored directory with a new `init --exclude`. Do not exclude deployable inputs. Trivy never scans `.git` folders or the top-level `proc`, `sys` and `dev` folders.
- Scanning container images or root file systems, and host-level CIS checks, are planned and not implemented. The CIS Docker Benchmark recommendation numbers cited by the requirement have not been verified against the current benchmark; see [standards.md](standards.md).

## Syft

**Purpose.** LEAS-SBOM-001 produces a CycloneDX JSON software bill of materials for the tested snapshot. It is a local method, and the requirement fails when the SBOM is incomplete.

**Obtain.** Download the release binary from the project and verify it against the publisher's checksums. LEAS accepts Syft 1.58 up to, not including, 2; 1.58.0 was qualified.

**Register.** The adapter takes no data directory, components or settings:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR tool register syft TOOLS_DIR\syft.exe
```

```sh
leas --root "$PROJECT_DIR" --state "$STATE_DIR" tool register syft /opt/leas-tools/syft/syft
```

**What LEAS runs.** Syft with LEAS's packaged configuration and its update check off. The SBOM is retained in the state directory, bound to the application version, and recorded by SHA-256 in the evidence. Export it to a new file outside the project and the state directory:

```text
leas --root PROJECT_DIR --state STATE_DIR artifact LEAS-SBOM-001 --output SBOM_FILE
```

Without current evidence the command fails with `No artifact is bound to current evidence for this requirement; run verify first.`

**Blocked results.** `blocked` / `missing_coverage` when the snapshot has an `npm-shrinkwrap.json` or `bun.lockb` (Syft cannot read them; add a `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` or `bun.lock`), when a lockfile yields no packages, or when a manifest declares dependencies but no lockfile covers it. Syft lists locked dependencies only, so commit your package manager's lockfile.

## Playwright

**Purpose.** LEAS-E2E-001 loads every path of a registered environment in a real browser. It is a passive method and needs `--env`. Pages that cannot be loaded, HTTP errors (status 400 and above), uncaught script errors and console errors are findings, and any finding fails the requirement.

**Obtain.** The registered executable is a Node.js runtime (the tests use Node.js 20 or later). The toolchain is a directory that holds `node_modules/playwright-core` and `node_modules/axe-core`. Create it in an empty directory, review the resulting lock file, and register the directory as a component:

```text
npm install --ignore-scripts --no-bin-links playwright-core axe-core
```

LEAS accepts playwright-core 1.40 up to, not including, 2, and axe-core 4.8 up to, not including, 5. LEAS never uses Playwright's browser downloads. The browser is the Microsoft Edge (`msedge`, the default) or Google Chrome (`chrome`) already installed on the host. It is **not** hash-pinned: keep it updated through managed channels. Edge and Chrome are glibc-only, so the browser checks cannot run on musl distributions such as Alpine Linux.

**Register.** Exactly one component, `toolchain`, and the optional `channel` setting. There is no data directory:

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR tool register playwright TOOLS_DIR\node\node.exe --component toolchain=TOOLS_DIR\browser-toolchain --setting channel=msedge
```

```sh
leas --root "$PROJECT_DIR" --state "$STATE_DIR" tool register playwright /usr/local/bin/node --component toolchain=/opt/leas-tools/browser-toolchain --setting channel=chrome
```

This single registration serves both [Playwright](#playwright) and [axe-core](#axe-core).

**Run it.**

```text
leas --root PROJECT_DIR --state STATE_DIR audit --env NAME
```

**What LEAS runs.** A LEAS-authored script loads each environment path with the registered Node.js and the pinned toolchain. Requests outside the registered origin are blocked. The retained result is a JSON summary without page content, and findings carry LEAS categories and URL paths only: a page that could not be loaded (high), HTTP status 500 and above (high), status 400 to 499 (medium), uncaught script errors (medium) and console errors (low).

**Blocked results.** `blocked` / `missing_coverage` when the registered browser channel could not be started, or when no configured page of the environment could be loaded.

**Known limitations.** The browser is not pinned, and the browser version is recorded in the result artifact rather than checked. Discovery treats React, Next.js and Payload CMS as the signals for these requirements; see the monorepo caveat in [getting-started.md](getting-started.md#how-discovery-works).

## k6

**Purpose.** LEAS-PERF-001 keeps response times and error rates within limits you set under load. It is an active method: it needs an isolated environment, a typed approval for every run, and `verify`. `audit` never runs it. The requirement does not block the gate, and its results are recorded.

**Obtain.** Download the release binary from the project and verify it against the publisher's checksums. LEAS accepts k6 2.0 up to, not including, 3; 2.4.0 was qualified. k6 is AGPL-3.0 licensed. LEAS invokes it only as a separate process with usage reports disabled and never links or bundles it.

**Register.** The adapter takes no data directory or components. The settings and their limits are:

| Setting | Meaning | Allowed | Default |
| --- | --- | --- | --- |
| `vus` | Concurrent virtual users | 1 to 500 | 5 |
| `steps` | Instead of `vus`: a load in steps, for example `5,25,50`. Each step runs the full `duration_seconds` and is judged on its own | 2 to 6 increasing numbers from 1 to 500, separated by commas | not set |
| `duration_seconds` | Length of the load window (of each step) | 5 to 600 | 30 |
| `p95_ms` | Limit for the 95th percentile response time per path | 50 to 60000 | 1000 |
| `max_error_rate` | Limit for the share of failed requests per path | 0 to 0.5 | 0.01 |
| `think_ms` | Pause after each page view, so a virtual user behaves more like a person | 0 to 60000 | 0 |

```powershell
leas --root $PROJECT_DIR --state $STATE_DIR tool register k6 TOOLS_DIR\k6.exe --setting vus=5 --setting duration_seconds=30 --setting p95_ms=1000 --setting max_error_rate=0.01
```

```sh
leas --root "$PROJECT_DIR" --state "$STATE_DIR" tool register k6 /opt/leas-tools/k6/k6 --setting vus=5 --setting duration_seconds=30
```

**Run it.** Register an isolated environment, then run the check and type the environment name when asked:

```text
leas --root PROJECT_DIR --state STATE_DIR verify LEAS-PERF-001 --env NAME --scan-timeout 130
```

The scan timeout must be at least the load duration, plus a graceful stop (the request timeout, which is the larger of 60 seconds and twice `p95_ms`, plus 10 seconds), plus 30 seconds for start-up. With the defaults that is 130 seconds. With `steps`, each step needs the load duration plus the graceful stop: for `steps=5,25,50` and the other defaults that is 3 × 100 + 30 = 330 seconds. With a shorter timeout no load is sent and the result is `blocked` / `missing_coverage` with `The scan timeout is shorter than the N seconds this load check needs, so no load was sent; increase the scan timeout.`

**Findings.** `k6-error-rate` and `k6-latency-p95`, both medium: at most one of each, covering every path that crossed that limit. The title says how many paths crossed it and gives the worst value and its path, for example `Under load, too many requests failed on 2 of 3 paths (5xx: 17): worst error rate 100% on /error, the limit is 1%`; the error-rate title says which kinds of answer failed (4xx, 5xx or no answer) and how many. The finding is placed on the first of those paths in the order the environment lists them. Its identity is the exact set of paths, so the same paths failing again stay the same finding, and a different set is a new finding that no earlier risk decision covers. With `steps`, only the first step that crossed a limit gives findings; the title starts with "At N users" and names the highest earlier step that met the limits, for example `...; it met the limits at 25 users`.

**Measurements.** Every run that produced a k6 summary keeps the numbers per path (requests, requests per second, median and 95th percentile time, and answers counted as 2xx, 3xx, 4xx, 429, 5xx, other and no answer) as a JSON file, also when the result is blocked. A complete run also shows a one-line summary, for example `5 virtual users, no pause, 30 s: 1,234 requests (41.1 per second); slowest path: median 20 ms, 95th percentile 85 ms.` With `steps`, the summary says up to which step the limits were met, for example `Met the limits up to 25 users; failed at 50 users.` Export the numbers with `leas artifact LEAS-PERF-001 --output FILE`.

**Blocked results.** `blocked` / `missing_coverage` when the timeout is too short (above), when the load run ended before its configured duration, when a path received no request during the load window (increase `duration_seconds` or `vus`, or lower `think_ms`), when a path returned no HTTP response (the service may be down or slower than the request timeout), or when any request was answered with 429 (too many requests). A 429 means a rate limiter stopped the load, so the run measured the limiter and not the site: let the load check through the limiter in the test environment, or lower `vus` or raise `think_ms`. Such a run is never a pass.

**Known limitations.** Load is sent only to an environment registered with `--isolated`, whose addresses are all loopback or private. Run it only against disposable systems you own.

## axe-core

**Purpose.** LEAS-A11Y-001 runs the axe-core accessibility rules in a headless browser on every path of a registered environment. It is a passive method and needs `--env`.

**Obtain and register.** axe-core is supplied inside the browser toolchain and is registered with the `playwright` tool. Follow [Playwright](#playwright): one `tool register playwright ...` serves both requirements. LEAS accepts axe-core 4.8 up to, not including, 5. axe-core is MPL-2.0 licensed, and LEAS does not modify or bundle it.

**Run it.** `audit --env NAME` runs it together with the other passive methods. To run only this requirement:

```text
leas --root PROJECT_DIR --state STATE_DIR verify LEAS-A11Y-001 --env NAME
```

**What LEAS runs.** The rules tagged `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa` and `wcag22aa`. The axe impact maps to the LEAS severity as follows: critical to critical, serious to high, moderate to medium, minor to low and an unknown impact to medium. The requirement fails at medium or higher. Findings carry the axe rule identifier and the URL path only, never page content.

**Blocked results.** `blocked` / `missing_coverage` unless **every** configured page loaded with an HTTP status below 400 and was analysed (`N of M configured pages could not be loaded and analysed for accessibility.`). An unreachable or broken page can never pass an accessibility check.

**Known limitations.** Automated rules cover only part of WCAG. A passing LEAS-A11Y-001 does not establish WCAG 2.2 conformance, and manual evaluation is still required. The browser is not hash-pinned (see [Playwright](#playwright)).
