# Security policy

LEAS decides whether a release may proceed. A flaw that lets project content, scanner output, a web response or an AI agent change that decision, or that leaks a secret, is therefore a security issue for this project. This page explains how to report one, which versions and components are covered, and what LEAS does and does not protect against.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately**, using GitHub private vulnerability reporting:

1. Open the **Security** tab of this repository.
2. Choose **Report a vulnerability**.
3. Describe the problem as set out below.

Do not describe a suspected vulnerability in a public issue, pull request or discussion, and do not publish details before a fix is available.

If the **Report a vulnerability** button is not shown, private reporting is not enabled yet. If you were invited to a private test, write to the person who invited you instead. Otherwise: Open a public issue that asks for a private way to reach the maintainers and contains no technical detail (no description of the flaw and no reproduction), and wait for a reply that names the channel.

### What to include

- The LEAS version (`leas --version`).
- The operating system with its version, and the Python version.
- What you expected, what happened, and how to reproduce it on a **synthetic** project. A few files are usually enough.
- The impact you see: for example a gate that allows a release it should deny, a state change without a person at the terminal, or a secret that reaches a report.
- Whether the flaw needs the operator's account, or can be triggered by project content, scanner output, a web response or an agent.

### What not to include

- A state directory or database, a journal, or a report from a real project.
- A dashboard URL (it is a bearer credential), a real secret, or a real finding from a private project. Use made-up values.

Redaction does not anonymize a project. Paths, package names, URL paths, tool metadata, operator notes, journal data and screenshots may be identifying. Keep state, exports, private comparison lists and backups in protected storage outside both repositories. Do not paste them into hosted AI services or public CI logs. If private material may have been published, stop distribution, notify the owner privately and arrange replacement of any exposed credentials. Removing the latest copy alone does not retract earlier copies.

## Supported versions

Only the latest minor release line of LEAS receives security fixes. LEAS has not reached 1.0, so a minor release can change behaviour. Check that a problem reproduces on the latest release before you report it; the [changelog](CHANGELOG.md) lists the releases.

## Scope

**In scope** is LEAS itself:

- the code in `src/leas`;
- the packaged policy and scanner configuration: the release policy, the Gitleaks rules, the Semgrep rules, and the browser and load-test scripts;
- the release tooling in `tools/` and the install and qualification procedure in [docs/operations.md](docs/operations.md).

Examples of reports that belong here:

- A way for a process with `LEAS_AGENT` set, project content, scanner output or a web response to cause a change that is meant to need a person at a terminal: a tool or environment registration, an active-test approval or a risk acceptance.
- A way to make the gate allow a release that it should deny: evidence reused after the code, policy, tool or environment changed, a suppression in the target that is honoured, or an incomplete scan that counts as a pass.
- A flaw in how LEAS reads a project: links, reparse points, hard links, special files, path handling, or a change during collection that goes unnoticed.
- Unsafe handling of scanner output: unbounded reads, lax parsing, hidden characters or injected text in findings.
- A secret or matched content that reaches the state, a report, the dashboard or an MCP response.
- Script injection or another flaw in the HTML report or the local dashboard: the URL token, the Host check, the allowed methods, caching or framing.
- A way to replace a registered scanner without detection, or to get a tampered wheel past the documented hash check.
- Weak permissions on the state directory or the database.

**Out of scope:**

- Vulnerabilities in the tools LEAS drives (Semgrep, OWASP ZAP, Gitleaks, OSV-Scanner, Trivy, Syft, Playwright, axe-core and k6), in a browser, or in Node.js, Java or Python. Report those to the upstream project. Report to LEAS only when LEAS's own use of a tool, or its handling of the tool's output, is at fault. See [docs/scanners.md](docs/scanners.md).
- The residual risks that the [threat model](docs/architecture.md#threat-model) lists as documented and not mitigated. A report that shows one of them to be worse than described is welcome.
- Features that are planned and not implemented, such as deployed-artifact identity (LEAS-OPS-001).
- Findings that LEAS reports about your own projects. Those are results, not vulnerabilities in LEAS.
- A crash or hang after which LEAS fails closed (exit code 3, no decision). Report it as an ordinary issue. A failure that lets the gate allow a release is in scope.

## What LEAS protects against, and what it does not

The full analysis is in the [threat model](docs/architecture.md#threat-model), and the list of what exists today is in [Implemented versus planned](docs/architecture.md#implemented-versus-planned). In short, LEAS is designed to protect against:

- **A gate that passes by accident.** A missing, unregistered, failing or timed-out scanner, and missing, stale or incomplete evidence, never count as a pass: the gate fails closed. A person can accept a failed check, or a code check that only Semgrep's own limits keep incomplete, for a limited time; the gate then lists it under `accepted_risks`.
- **Reused evidence.** Evidence is bound to the exact source snapshot, the policy, the tool registration and the test environment, so a change makes it stale.
- **A target that hides its own findings.** Ignore files, inline comments and tool configuration in the project are not honoured, and scanners read a verified private copy of the snapshot.
- **A scanner swapped after registration.** The executable is hashed again before every run.
- **An agent approving its own failures.** The policy is packaged inside LEAS, state changes are refused while `LEAS_AGENT` is set, and a risk acceptance, a registration or an active test needs a person at a terminal typing a confirmation. Active tests run only against environments registered as isolated, and each run's approval is journaled.
- **Raw scanner matches.** Findings omit matched content, and reports show only selected fields. Do not put secrets in file names, URL paths or operator-entered text.
- **Hostile scanner output, hostile text in reports and runaway tools.** Output is bounded and strictly parsed, reports contain no scripts, and tools run under timeouts, output limits and a process-tree kill.
- **Other local users and web pages reaching the dashboard.** It binds to loopback behind a random URL token, checks the Host header and offers no write actions.

LEAS does **not** protect against:

- **A compromised operator account, operating system, clock, Python installation, LEAS installation or state directory.** Anything running with the operator's rights can forge state. The journal is append-only but is not a signed ledger.
- **A malicious or mistaken scanner.** Registered tools run with the operator's privileges and are not network-sandboxed. Run scans on a host without production network access.
- **A confirmation given by the wrong person.** Typing a name proves that someone used the terminal, not who they were. The approver name is not authenticated.
- **A process that clears `LEAS_AGENT`.** The marker is a safety catch, not a security boundary. Real separation needs a separate operating-system account (see [Separate authorities first](docs/operations.md#separate-authorities-first)).
- **Stale vulnerability data and an unpinned browser.** You refresh the OSV database yourself, and the browser used for page and accessibility checks is not hash-pinned.
- **A deployment that differs from the verified source.** LEAS checks a source snapshot and registered test environments, not the deployed artifact.
- **Code or technologies it did not look at.** Excluded paths are not verified at all, and a technology that discovery does not detect has no requirements applied to it. Compare the output of `discover` with what you ship.
- **More than a passing gate can show.** A pass means that the requirements of the packaged release policy were met for that snapshot. It is not a certification, a penetration test or an authorization to deploy, and automated accessibility rules cover only part of WCAG 2.2.

## What to expect after you report

These are targets, not guarantees, and they depend on maintainer availability.

| Step | Target |
| --- | --- |
| Acknowledge your report | Within 5 business days |
| First assessment (accepted, more information needed, or declined with reasons) | Within 15 business days |
| Fix or mitigation for a confirmed vulnerability | Within 90 days, sooner for critical issues |
| Progress updates until the report is resolved | At least every 30 days |

We will agree a disclosure date with you. When a fix is released we aim to publish a GitHub security advisory and a note in the [changelog](CHANGELOG.md), and to credit you unless you prefer to stay anonymous.

## Safe harbour

We consider good-faith security research that follows this policy to be authorized, and we will not take legal action against researchers who:

- test only against their own installations of LEAS and synthetic projects (LEAS has no hosted service, so there is none of ours to test);
- do not access, change or disclose data that belongs to someone else, and do not disrupt other people's systems;
- report promptly, and keep the details private until a fix is released or an agreed disclosure date.

This statement cannot authorize testing of systems you do not own, including the projects behind the scanners that LEAS drives, and it is not legal advice.

## Hardening your own use of LEAS

- Install only a release wheel whose SHA-256 you have checked ([Install](docs/reference.md#install)).
- Use separate operating-system accounts for the operator and for developers or agents, and keep the scanners, the LEAS installation and the state directory out of the agents' reach.
- Verify each scanner's checksum or signature against the publisher's release before you register it, and register it again after every upgrade ([docs/scanners.md](docs/scanners.md)).
- Register only disposable environments as `--isolated`, and never point an active test at a shared or production system.
- Treat the dashboard URL as a credential, and use `--no-open` on shared hosts.
- Do not put secrets, host paths or personal data in file names or in risk-acceptance text (approver and justification). They are stored as entered and appear in reports and JSON views.
- Share reports, not the state directory: it holds a per-state secret and registration records with local paths and your account identifier.

For licensing, see the [LEAS Community License](LICENSE.md) and the [Business License notice](COMMERCIAL-LICENSE.md).
