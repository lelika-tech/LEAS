# Standards, sources and licensing

LEAS Baseline 2.0 ([baseline.yaml](../src/leas/policy/baseline.yaml)) is written by LEAS. Each requirement is a LEAS control (`LEAS-<AREA>-<NNN>`) with `references` to external standards by **publisher, document, version and identifier only**. LEAS copies no requirement text from any external standard and redistributes none. A passing LEAS requirement is evidence for a narrow, automatically testable part of a referenced control. It is never a claim of conformance with, or certification against, that standard.

The editions, identifiers and licence terms below were checked against the publishers' own sources in December 2026. Re-verify before changing references or importing any external content.

## Editions and licences

| Standard | Edition cited | Authoritative source | Licence of the source | What LEAS may do |
| --- | --- | --- | --- | --- |
| OWASP ASVS | 5.0.0 (30 May 2025), cited as `v5.0.0-<chapter>.<section>[.<req>]` | https://asvs.owasp.org/ and https://github.com/OWASP/ASVS/releases | CC BY-SA 4.0 | Cite identifiers. Any copied or adapted text would have to be shared under CC BY-SA 4.0 with attribution, so none is included. |
| OWASP WSTG | v4.2 (3 Dec 2020), cited as `WSTG-<AREA>-<NN>` | https://wstg.owasp.org/v4.2/ | CC BY-SA 4.0 | Cite identifiers. The "latest" web edition is the in-development v5.0, which renumbers tests; LEAS does not cite it. |
| OWASP API Security Top 10 | 2023, cited as `API<N>:2023` | https://owasp.org/API-Security/editions/2023/en/0x11-t10/ | CC BY-SA 4.0 | Cite identifiers. |
| CWE | List 5.1 (16 Dec 2026), cited as `CWE-<N>` | https://cwe.mitre.org/ | MITRE CWE Terms of Use | Cite identifiers. LEAS uses only entries whose vulnerability mapping is ALLOWED. It does not map to CWE-937 (prohibited), and avoids CWE-693 and CWE-400 (discouraged). |
| NIST SSDF | SP 800-218 v1.1 (final, Feb 2022), cited by task (`PW.7.2`) | https://csrc.nist.gov/pubs/sp/800/218/final | U.S. Government work | Cite tasks. Rev. 1 (v1.2) is only an Initial Public Draft (17 Dec 2025) and is not cited. |
| CIS Docker Benchmark | Cited by recommendation number with version 1.6.0 | https://www.cisecurity.org/benchmark/docker | CIS non-member terms; CC BY-NC-SA 4.0 for the PDF | Cite recommendation numbers only, with no text and no compliance claim. See the CIS section below. |
| WCAG | 2.2, W3C Recommendation (current version 12 Dec 2024), cited as `SC <n.n.n>` | https://www.w3.org/TR/WCAG22/ | W3C Document License | Cite success criteria. |
| ISO/IEC 25010 | 2023 (edition 2), cited by characteristic name | https://www.iso.org/standard/78176.html | © ISO/IEC, all rights reserved | Cite characteristic names only. The standard is paid and copyrighted, so no text is included. |

### CIS Benchmarks

CIS Benchmarks® are products of the Center for Internet Security, Inc. LEAS is an independent publication and has not been authorized, sponsored or otherwise approved by CIS. LEAS does not include, paraphrase or redistribute CIS text, and does not claim compliance with any CIS Benchmark.

The Docker recommendation numbers cited by `LEAS-CTR-002` (4.1, 4.6, 4.7, 4.9 and 4.10) have these titles in the open-source `docker-bench-security` project, which implements v1.6.0:
- 4.1: non-root container user
- 4.6: HEALTHCHECK
- 4.7: update instructions not used alone
- 4.9: COPY instead of ADD
- 4.10: no secrets in Dockerfiles

Those numbers have **not** been verified against the current registration-gated v1.9.1 PDF. That is why the policy records version 1.6.0. Host-level CIS benchmark checks (Linux, Docker daemon) are not implemented.

## Requirement coverage

| LEAS requirement | Method | Blocking | External references |
| --- | --- | --- | --- |
| LEAS-REL-001 Release history | built-in `release-notes` | yes | SSDF PS.3.1 |
| LEAS-DEP-001 Lockfile for Node.js | built-in `node-lockfile` | yes | SSDF PW.4.1; ASVS v5.0.0-15.1.1 |
| LEAS-CTR-001 Container definition | built-in `container-definition` | yes | none |
| LEAS-OPS-001 Deployed identity | `deployed-identity`, **planned and unavailable** | no | SSDF PS.2.1 |
| LEAS-SEC-001 No secrets in source | Gitleaks | yes | ASVS v5.0.0-13.3.1; CWE-798; SSDF PW.7.2 |
| LEAS-SAST-001 Insecure code patterns | Semgrep with LEAS rules | yes | ASVS v5.0.0-1.2, v5.0.0-1.3.2; CWE-79, 89, 78, 95; SSDF PW.7.2 |
| LEAS-SCA-001 Vulnerable dependencies | OSV-Scanner, offline | yes | ASVS v5.0.0-15.2.1; CWE-1395; SSDF PW.4.4, RV.1.1 |
| LEAS-SBOM-001 SBOM | Syft (CycloneDX) | yes | ASVS v5.0.0-15.1.2; SSDF PS.3.2 |
| LEAS-CTR-002 Container misconfiguration | Trivy config | yes | CIS Docker 4.1, 4.6, 4.7, 4.9, 4.10 (v1.6.0 numbering); SSDF PW.9.1 |
| LEAS-DAST-001 Passive web scan | OWASP ZAP baseline | yes | WSTG-CONF-07, INFO-02, SESS-02, CLNT-09; ASVS v5.0.0-3.3, 3.4; API8:2023; CWE-614, 1004, 1021; SSDF PW.8.2 |
| LEAS-DAST-002 Active web scan | OWASP ZAP active | no | WSTG-INPV-01, INPV-05; ASVS v5.0.0-1.2; CWE-79, 89; SSDF PW.8.2 |
| LEAS-E2E-001 Pages load in a browser | Playwright | yes | ISO/IEC 25010 functional suitability, reliability; SSDF PW.8.2 |
| LEAS-A11Y-001 Automated accessibility | axe-core | yes | WCAG 2.2 SC 1.1.1, 1.3.1, 1.4.3, 2.1.1, 2.4.2, 2.4.4, 2.5.8, 3.1.1, 3.3.2, 4.1.2; ISO/IEC 25010 interaction capability |
| LEAS-PERF-001 Load behaviour | k6 | no | ISO/IEC 25010 performance efficiency |

Automated accessibility rules cover only part of WCAG. A passing `LEAS-A11Y-001` does not establish WCAG 2.2 conformance; manual evaluation is still required. Likewise, passive and active ZAP scans cover a small part of the WSTG and ASVS, and Semgrep with the LEAS rules detects only the patterns those rules encode. The LEAS Semgrep rules cover CWE-95, 78, 89, 943 and 295 at high severity (blocking) and CWE-79, 614, 1004, 338 and 942 at medium severity: medium findings are recorded and shown by `leas findings` but do not block `LEAS-SAST-001`, whose threshold is high. The rules analyse only `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts` and `.cts` files, match within single functions and do not track data across files.

## Scanner licences

The licences below belong to each tool's own publisher. They are not the LEAS licence: LEAS itself is under the [LEAS Community License](../LICENSE.md).

Operators install and register the external scanners themselves. LEAS ships its own semantic checks and configuration files: the Gitleaks rules (derived from the upstream default rules, see below), Semgrep rules, OSV-Scanner configuration, Syft configuration, k6 script and browser script. Its semantic checks use the separately installed Tree-sitter Python bindings and TypeScript grammar, both MIT-licensed.

| Tool | Licence | Notes for LEAS |
| --- | --- | --- |
| Gitleaks | MIT | LEAS ships rules derived from the Gitleaks v8.30.1 default configuration with its path allowlists removed, so that files such as `node_modules/`, `*.svg` or lockfiles are scanned too; LEAS adds value allowlists only for public Stripe `pk_` keys, placeholder database passwords and code expressions on the Payload secret rule; attribution is in NOTICE. |
| Semgrep CE | LGPL-2.1 | Semgrep Registry rules are under the Semgrep Rules License v1.0, which forbids redistribution. LEAS ships only LEAS-authored rules and runs with metrics off. |
| OSV-Scanner | Apache-2.0 | Run offline against an operator-maintained database. |
| Trivy | Apache-2.0 | Run with `--disable-telemetry`, `--skip-version-check` and `--skip-check-update`, using the checks built into the registered binary. |
| Syft | Apache-2.0 | The update check is disabled. |
| OWASP ZAP | Apache-2.0 (add-ons separately licensed) | Run with `-silent` so it makes no update or telemetry requests. |
| k6 | AGPL-3.0 | Invoked only as a separate process with usage reports disabled. Never linked or bundled. |
| Playwright | Apache-2.0 | The operator supplies the toolchain and browser. |
| axe-core | MPL-2.0 | The operator supplies it inside the browser toolchain. LEAS does not modify or bundle it. |
