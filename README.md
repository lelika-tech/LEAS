# LEAS

LEAS checks a JavaScript or TypeScript project on your own computer and tells you, in order, what to fix. It needs no account and uploads nothing.

**Source-available, free for individuals and independent freelancers.** You can run LEAS for paying clients, including if you invoice through your own solo company. A client can use your report, but needs its own license to run LEAS. See [Licensing](#licensing).

LEAS runs well-known free scanners for you and turns their results into one list: what is wrong, why it matters, how to fix it, and in which file.

> **Status: 0.12.0b2, a beta for testing.** Tested on Windows x64. macOS and Linux have not been tested. It is not a finished release, so please report what goes wrong.

## Start here

**1. Install.** Download this repository (**Code**, then **Download ZIP**), unpack it, and then:

- **Windows:** double-click `install.cmd`. You do not need Python.
- **macOS and Linux (not tested):** install Python 3.12, 3.13 or 3.14, then run `sh install.sh`. Semgrep, which does the source-code check, must be added [by hand](docs/scanners.md#semgrep).

When it asks, type `yes` to download the free scanners (about 0.4 GB; 1 GB on disk).

**2. Check a project.** Double-click the **LEAS** icon on your desktop, or type `leas` in a new terminal. Drag your project folder into the window and press Enter. The first time, type `yes` to approve the scanners. Large projects can take much longer than a few minutes.

**3. Read the result.** The report opens in your browser. Fix number 1, run LEAS again, and it disappears from the list.

## What LEAS checks

| Checked | Not checked |
| --- | --- |
| Passwords and keys in the files of the project, in any language | **Git history.** A key that was ever committed is still in there, even after you delete the line |
| Risky code in JavaScript and TypeScript files; selected shell, SQL and Python patterns | General coverage of other languages, shell scripts or SQL; templates, scripts inside HTML pages, and `.vue`, `.svelte` and `.astro` files. The result names unsupported project files |
| npm, pnpm, Yarn and Bun packages with known weaknesses | Packages of other languages |
| Unsafe settings in Dockerfiles, Kubernetes and Terraform files | Your servers, your cloud account and the image you really deploy |
| With more setup (run `leas test-site` after a scan; see [the guide](docs/getting-started.md#passive-dynamic-scans-with-an-environment)): a running test copy of the website | The website, when you only run a normal check |

The code check looks for a limited set of well-known mistakes. It does not replace a review by a person.

The beta adds bounded semantic checks for authentication and authorization, session and token handling, request and tenant isolation, HTML email, security configuration, and selected database and backup patterns. It also checks some JavaScript and TypeScript regular expressions and redirect flows. Some checks cover selected shell, SQL and Python patterns only; they are not general scanners for those languages.

**Review findings manually:** the new checks can produce false positives and miss real problems. High or critical findings can block the code-check gate; they are not report-only. Identified coverage gaps leave the check incomplete.

## What the result means

| Result | Meaning |
| --- | --- |
| NOT READY | LEAS found something to fix |
| NOT CHECKED | No code scanner returned results. The lines below the result say why |
| UNKNOWN | Some checks did not finish. Do not treat this as a pass |
| CODE CHECKS PASSED | The code checks passed. The website itself was not tested |
| PARTLY CHECKED | Everything LEAS can read passed, but the project also has code that it cannot read |
| READY | Every required check passed. **It does not prove that the software is secure** |

- **React, Next.js and Payload projects do not reach READY with a normal check,** because three required checks need a running test copy of the website. CODE CHECKS PASSED is the best result without that. `leas test-site PROJECT` helps you set those checks up.
- A scanner can be wrong. Look at each place before you change it.

## Good to know

- **Private.** Your files are not changed. Results stay in your own user folder. The report never shows the value of a password or key, but it does show file names, so do not publish it.
- **If a file stops the check,** the message names it. To leave something out: `leas scan PROJECT --exclude PATH`. What to leave out is decided at the first check of a project.
- **Generated and vendored files** are left out by default: minified JavaScript filenames, Monaco/worker bundles, conventional vendor directories, and UTF-8 text with average lines over 500 characters. Package manifests and lockfiles are not excluded by line length. LEAS lists skipped files and reasons. To scan them, use `leas scan PROJECT --include-generated` with fresh state.
- **An incomplete scanner never makes a project READY.** See `ERROR` on stderr and the per-scanner skipped-file list in the report. Gitleaks reports locations and redacted spans; synthetic redaction fixtures and public Firebase client configuration are informational, not exposed private keys.
- **Big projects take longer.** Reading the files can take minutes, more in a cloud-synced folder such as OneDrive or while an antivirus program checks each file. LEAS says how far it is while it works. Without `--scan-timeout`, the code check gets more time for a large project by itself. If a check still runs out of time, give it more: `leas scan PROJECT --scan-timeout 3600` (seconds per scanner; the default is 900).
- **OSV diagnostics may be sensitive.** If the dependency scanner fails or cannot finish, LEAS retains its raw stderr in state. Export it with `leas artifact REQUIREMENT_ID --output FILE` and treat it as sensitive; it is not printed in reports.
- **Semantic checks are bounded.** The ReDoS and normalized-path redirect checks use same-file JavaScript/TypeScript analysis alongside Semgrep. Other checks follow some aliases, helpers and local imports, but cannot resolve every flow. Unsupported regex syntax, parse failures, and other identified analysis gaps are reported as incomplete coverage; a completed check is not proof that all dynamic or cross-file flows are safe.
- **If a scan was stopped,** run `leas scan PROJECT --resume` to run only the checks that did not finish. After Ctrl+C, LEAS prints this command for you.
- **"not in Git"** next to a place means Git does not track that file. It is not shared when you push, but it is still on your computer: fix it too.
- **Before a release, also check a fresh copy from Git:** `git clone <your repository> release-check`, then `leas scan release-check`. Your working folder may contain extra logs or changes that are not in the release. Revoke and replace any exposed key, even if you deleted it.
- **If Windows blocks `install.cmd`:** it is not signed. Read it first, it is short. SmartScreen offers **More info**, then **Run anyway**. Smart App Control offers no exception.
- **If Semgrep is blocked:** Smart App Control sometimes refuses its unsigned files. The other checks still work. Run `leas setup --install` again another day.
- **If the project path has `&` or `%` in it** (Windows): open a terminal in the project folder and type `leas scan .` or `leas test-site .`. Copy the commands LEAS prints exactly, including any `:win:` prefix. It keeps Windows from changing the folder name.
- **For scripts:** `leas scan PATH --json --gate` prints JSON and exits with 1 when the release gate denies release. Without `--gate`, exit 0 only means the command finished. Read `result` and `not_checked` too. A person must have approved the scanners once before.
- **Update:** run the installer of the new version. Your results are kept, but every project has to be checked again.
- **Uninstall:** delete `%LOCALAPPDATA%\LEAS` (or `~/.local/share/leas`), the desktop icon and, on Windows, the LEAS entry in your user PATH.

## Help and more

- Something does not work: open an issue with the error message and your operating system. **Never paste a report, a key or a private project.**
- You found a security problem in LEAS itself: follow [SECURITY.md](SECURITY.md).
- [Getting started](docs/getting-started.md): a tutorial with a small sample project.
- [Reference](docs/reference.md): all commands, the rules of the release gate, use with AI agents.
- [Scanners](docs/scanners.md): what each scanner does and what it can miss.
- [Architecture](docs/architecture.md), [operations](docs/operations.md) and [standards](docs/standards.md): for maintainers and reviewers.
- [Contributing](CONTRIBUTING.md) and the [changelog](CHANGELOG.md).

## Licensing

- [LEAS Community License](LICENSE.md): personal use, independent freelance work, and free sharing and forks under the same terms.
- [LEAS Business License notice](COMMERCIAL-LICENSE.md): company use, including company CI, bundling or resale requires a separate paid agreement with Le Lika AB. The notice explains how to contact us.
- [NOTICE](NOTICE): third-party credits and licenses. External tools keep their own terms.
