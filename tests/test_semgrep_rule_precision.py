"""Semgrep: precision of the MongoDB operator-injection and command-injection rules.

leas-mongodb-operator-injection reports request data that reaches a MongoDB query filter without
type validation. The validated data of a schema's safeParse result is clean, like the value of
schema.parse(...): schema.safeParse(body).data, (await schema.safeParseAsync(body)).data and the
.data of a const that holds such a result. Everything else stays reported: the result itself, its
error, the unvalidated input, and "where" or operator keys taken from the request. Inside an object
literal with two or more spreads the data is not treated as clean, because Semgrep drops the taint
of an earlier spread when a later one is sanitized and { ...body, ...parsed.data } would be hidden.

leas-node-command-injection-exec also reports a call of a promisified exec (const execAsync =
promisify(exec)) whose command is not a literal, when the alias is defined in the same file.

Not recognised, by design: a schema that lets operator keys through (z.any(), passthrough) is
trusted like schema.parse(...); a result held in let or var, a destructured result, an alias in
another file, a class or object property that holds the alias and promisify(exec)(command).

The live tests run the real Semgrep on one project with a file per case. They are skipped unless LEAS_TEST_SEMGREP names the interpreter of the Semgrep environment.
"""

from __future__ import annotations

import os
import secrets
import shutil
import sys
from pathlib import Path

import pytest
from scanner_support import live_tool, register, requirement

from leas.discovery import collect
from leas.models import Method, Observation, ToolId, ToolRegistration
from leas.scanners import semgrep as semgrep_adapter
from leas.scanners.execute import ScanOutcome, scan

MONGO, EXEC = "leas-mongodb-operator-injection", "leas-node-command-injection-exec"
SINK = "// sink"

# Cases. Each text has one line that ends with SINK: the call whose argument or command is judged.
# A text is a file of the project; the key is its name below src/mongo or src/exec.

NEXT_HEAD = (
    "import { NextResponse } from 'next/server';\n"
    "import { z } from 'zod';\n"
    "const schema = z.object({ email: z.string().email(), name: z.string() });\n"
    "const defaults = { active: true };\n"
)
BODY = "const body = await request.json();"
PARSED = "const parsed = schema.safeParse(body);"
GUARD = "if (!parsed.success) return NextResponse.json({ error: 'bad' }, { status: 400 });"
EXPRESS_GUARD = "if (!parsed.success) return res.status(400).end();"


def route(*lines: str) -> str:
    body = "".join(f"  {line}\n" for line in lines)
    return f"{NEXT_HEAD}export async function POST(request: Request) {{\n{body}}}\n"


def express(*lines: str) -> str:
    body = "".join(f"  {line}\n" for line in lines)
    return f"module.exports = async (req, res) => {{\n{body}}};\n"


def query(call: str) -> str:
    return f"return NextResponse.json(await {call}); {SINK}"


# Validated data of a safeParse result: reported by the previous rule, not reported now.
VALIDATED = {
    "direct-chain.ts": route(query("users.findOne(schema.safeParse(await request.json()).data)")),
    "direct-field.ts": route(BODY, query("users.findOne({ email: schema.safeParse(body).data.email })")),
    "direct-non-null.ts": route(BODY, query("users.findOne(schema.safeParse(body).data!)")),
    "variable-field.ts": route(BODY, PARSED, GUARD, query("users.findOne({ email: parsed.data.email })")),
    "variable-whole.ts": route(BODY, PARSED, GUARD, query("users.findOne(parsed.data)")),
    "variable-typed.ts": route(
        BODY, "const parsed: z.SafeParseReturnType<unknown, unknown> = schema.safeParse(body);",
        GUARD, query("users.findOne({ email: parsed.data.email })"),
    ),
    "variable-in-a-filter.ts": route(
        "const result = schema.safeParse(await request.json());",
        "if (!result.success) return NextResponse.json({ error: 'bad' }, { status: 400 });",
        "const filter = { email: result.data.email };", query("users.findOne(filter)"),
    ),
    "variable-copy.ts": route(
        BODY, PARSED, GUARD, "const data = parsed.data;", query("users.findOne({ email: data.email })"),
    ),
    "variable-destructured-data.ts": route(
        BODY, PARSED, GUARD, "const { email } = parsed.data;", query("users.findOne({ email })"),
    ),
    "conditional.ts": route(
        BODY, PARSED, "const data = parsed.success ? parsed.data : {};", query("users.find(data)"),
    ),
    "branch.ts": route(
        BODY, PARSED, "if (parsed.success) {", "  " + query("users.find({ email: parsed.data.email })"), "}",
    ),
    "closure.ts": route(
        BODY, PARSED, GUARD, f"const lookup = async () => users.find({{ email: parsed.data.email }}); {SINK}",
        "return NextResponse.json(await lookup());",
    ),
    "async-variable.ts": route(
        BODY, "const parsed = await schema.safeParseAsync(body);", GUARD,
        query("users.findOne({ email: parsed.data.email })"),
    ),
    "async-direct.ts": route(BODY, query("users.findOne((await schema.safeParseAsync(body)).data)")),
    "spread.ts": route(BODY, PARSED, GUARD, query("users.find({ ...parsed.data })")),
    "spread-direct.ts": route(BODY, query("users.find({ ...schema.safeParse(body).data })")),
    "spread-copy.ts": route(BODY, PARSED, GUARD, "const filter = { ...parsed.data };", query("users.find(filter)")),
    "express-body.js": express(
        "const parsed = schema.safeParse(req.body);", EXPRESS_GUARD,
        f"res.json(await users.findOne({{ email: parsed.data.email }})); {SINK}",
    ),
    "express-query.js": express(
        "const parsed = schema.safeParse(req.query);", EXPRESS_GUARD,
        f"res.json(await users.find({{ tag: parsed.data.tag }})); {SINK}",
    ),
}

# Request data that is not validated, next to a safeParse or not: reported before and now.
REQUEST_DATA = {
    "raw-body.ts": route(BODY, PARSED, GUARD, query("users.findOne({ email: body.email })")),
    "raw-body-whole.ts": route(BODY, "schema.safeParse(body);", query("users.findOne(body)")),
    "body-field-called-data.ts": route(BODY, "schema.safeParse(body.name);", query("users.findOne(body.data)")),
    "where-from-body.ts": route(
        BODY, "schema.safeParse({ name: body.name });",
        f"const docs = await payload.find({{ collection: 'posts', where: body.where }}); {SINK}",
        "return NextResponse.json(docs);",
    ),
    "where-from-body-and-validated-limit.ts": route(
        BODY, PARSED, GUARD,
        "const docs = await payload.find({ collection: 'posts', where: body.where, limit: parsed.data.limit });"
        f" {SINK}",
        "return NextResponse.json(docs);",
    ),
    "where-method.ts": route(BODY, PARSED, GUARD, query("users.where(body.where)")),
    "operator-value-from-body.ts": route(BODY, query("users.find({ age: { $gt: body.age } })")),
    "operator-key-assigned-from-body.ts": route(
        BODY, "const filter: Record<string, unknown> = {};", "filter[body.op] = body.value;",
        query("users.find(filter)"),
    ),
    "operator-in-or.ts": route(BODY, PARSED, GUARD, query("users.find({ $or: [parsed.data, body.extra] })")),
    "body-assigned-over-validated.ts": route(
        BODY, PARSED, GUARD, "const filter = Object.assign({}, body, parsed.data);", query("users.find(filter)"),
    ),
    "raw-key-before-validated-spread.ts": route(
        BODY, PARSED, GUARD, query("users.find({ name: body.name, ...parsed.data })"),
    ),
    "raw-key-after-validated-spread.ts": route(
        BODY, PARSED, GUARD, query("users.find({ ...parsed.data, extra: body.extra })"),
    ),
    "validated-spread-before-body-spread.ts": route(
        BODY, PARSED, GUARD, query("users.find({ ...parsed.data, ...body })"),
    ),
    # A sanitized last spread makes Semgrep forget the earlier spread in the same literal.
    "body-spread-before-validated-spread.ts": route(
        BODY, PARSED, GUARD, query("users.find({ ...body, ...parsed.data })"),
    ),
    "body-filter-spread-before-validated-spread.ts": route(
        BODY, PARSED, GUARD, query("users.find({ ...body.filter, ...parsed.data })"),
    ),
    "nested-body-spread-before-validated-spread.ts": route(
        BODY, PARSED, GUARD, query("users.find({ where: { ...body, ...parsed.data } })"),
    ),
    "array-body-spread-before-validated-spread.ts": route(
        BODY, PARSED, GUARD, query("users.find({ $and: [{ ...body, ...parsed.data }] })"),
    ),
    "variable-body-spread-before-validated-spread.ts": route(
        BODY, PARSED, GUARD, "const filter = { ...body, ...parsed.data };", query("users.find(filter)"),
    ),
    "body-spread-before-direct-validated-spread.ts": route(
        BODY, query("users.find({ ...body, ...schema.safeParse(body).data })"),
    ),
    "body-spread-between-validated-spreads.ts": route(
        BODY, PARSED, GUARD, query("users.find({ ...body, ...defaults, ...parsed.data })"),
    ),
    "body-spread-before-conditional-validated-spread.ts": route(
        BODY, PARSED, GUARD, query("users.find({ ...body, ...(parsed.success ? parsed.data : {}) })"),
    ),
    "result-error.ts": route(BODY, PARSED, query("users.findOne({ note: parsed.error })")),
    "result-itself.ts": route(BODY, PARSED, query("users.findOne(parsed)")),
    "data-of-another-method.ts": route(
        BODY, "const parsed = schema.parseLoose(body);", query("users.findOne(parsed.data)"),
    ),
    "data-of-another-call.ts": route(
        BODY, "const result = await lookup(body);", query("users.findOne(result.data)"),
    ),
    "data-of-a-literal.ts": route(
        "const result = { data: await request.json() };", query("users.findOne(result.data)"),
    ),
    "result-of-another-function.ts": (
        f"{NEXT_HEAD}export function check(value: unknown) {{\n  const parsed = schema.safeParse(value);\n"
        "  return parsed.success;\n}\n"
        "export async function POST(request: Request) {\n"
        "  const parsed = { data: await request.json() };\n"
        f"  return NextResponse.json(await users.findOne(parsed.data)); {SINK}\n}}\n"
    ),
    "result-reassigned.ts": route(
        "let parsed: any = schema.safeParse({});", "parsed = { data: await request.json() };",
        query("users.find(parsed.data)"),
    ),
    "express-filter.js": express(
        "const parsed = schema.safeParse(req.body.name);", f"res.json(await users.find(req.body.filter)); {SINK}",
    ),
}

# Validated data that the sanitizer does not recognise: reported before and now, on purpose.
UNRECOGNISED = {
    "let-result.ts": route(
        BODY, "let parsed = schema.safeParse(body);", GUARD, query("users.findOne({ email: parsed.data.email })"),
    ),
    "var-result.ts": route(
        BODY, "var parsed = schema.safeParse(body);", GUARD, query("users.findOne({ email: parsed.data.email })"),
    ),
    "destructured-result.ts": route(
        "const { success, data } = schema.safeParse(await request.json());",
        "if (!success) return NextResponse.json({ error: 'bad' }, { status: 400 });",
        query("users.findOne({ email: data.email })"),
    ),
    "data-destructured-from-result.ts": route(
        BODY, PARSED, GUARD, "const { data } = parsed;", query("users.findOne({ email: data.email })"),
    ),
    "defaults-spread-before-validated-spread.ts": route(
        BODY, PARSED, GUARD, query("users.find({ ...defaults, ...parsed.data })"),
    ),
}

# Sanitized by the other sanitizers before this change: reported neither before nor now.
SANITIZED = {
    "parse.ts": route(
        "const body = schema.parse(await request.json());", query("users.findOne({ email: body.email })"),
    ),
    "string.js": express(f"res.json(await users.findOne({{ email: String(req.body.email) }})); {SINK}"),
}

COMMON = "import { exec } from 'child_process';\nimport { promisify } from 'util';\n"
ALIAS = COMMON + "const execAsync = promisify(exec);\n"

# A promisified exec with a command that is not a literal: reported now, not before.
PROMISIFIED = {
    "named-import.ts": ALIAS + f"export const log = (branch: string) => execAsync(`git log ${{branch}}`); {SINK}\n",
    "node-prefix.ts": (
        "import { exec } from 'node:child_process';\nimport { promisify } from 'node:util';\n"
        "const execAsync = promisify(exec);\n"
        f"export const log = (branch: string) => execAsync('git log ' + branch); {SINK}\n"
    ),
    "identifier-command.ts": ALIAS + f"export const run = (command: string) => execAsync(command); {SINK}\n",
    "util-namespace-promisify.ts": (
        "import { exec } from 'child_process';\nimport util from 'util';\n"
        f"const execAsync = util.promisify(exec);\nexport const run = (command: string) => execAsync(command); {SINK}\n"
    ),
    "child-process-namespace.ts": (
        "import * as cp from 'child_process';\nimport * as util from 'util';\n"
        "const execAsync = util.promisify(cp.exec);\n"
        f"export const ls = (dir: string) => execAsync(`ls ${{dir}}`); {SINK}\n"
    ),
    "child-process-default-import.ts": (
        "import childProcess from 'child_process';\nimport { promisify } from 'util';\n"
        "const execAsync = promisify(childProcess.exec);\n"
        f"export const ls = (dir: string) => execAsync(`ls ${{dir}}`); {SINK}\n"
    ),
    "require-destructured.js": (
        "const { exec } = require('child_process');\nconst { promisify } = require('util');\n"
        f"const execAsync = promisify(exec);\nmodule.exports = (dir) => execAsync(`ls ${{dir}}`); {SINK}\n"
    ),
    "require-double-quotes.js": (
        'const { exec } = require("child_process");\nconst { promisify } = require("util");\n'
        f"const execAsync = promisify(exec);\nmodule.exports = (dir) => execAsync(`ls ${{dir}}`); {SINK}\n"
    ),
    "require-namespace.js": (
        "const cp = require('child_process');\nconst util = require('util');\n"
        f"const execAsync = util.promisify(cp.exec);\nmodule.exports = (dir) => execAsync(`ls ${{dir}}`); {SINK}\n"
    ),
    "require-inline.js": (
        "const util = require('util');\n"
        "const execAsync = util.promisify(require('child_process').exec);\n"
        f"module.exports = (dir) => execAsync(`ls ${{dir}}`); {SINK}\n"
    ),
    "alias-called-exec.js": (
        "const { promisify } = require('util');\nconst exec = promisify(require('child_process').exec);\n"
        f"module.exports = (dir) => exec(`ls ${{dir}}`); {SINK}\n"
    ),
    "renamed-import.ts": (
        "import { exec as run } from 'child_process';\nimport { promisify } from 'util';\n"
        f"const runAsync = promisify(run);\nexport const ls = (dir: string) => runAsync(`ls ${{dir}}`); {SINK}\n"
    ),
    "renamed-require.js": (
        "const { exec: shell } = require('child_process');\nconst { promisify } = require('util');\n"
        f"const shellAsync = promisify(shell);\nmodule.exports = (dir) => shellAsync(`ls ${{dir}}`); {SINK}\n"
    ),
    "exported-alias.ts": (
        COMMON + "export const execAsync = promisify(exec);\n"
        f"export const ls = (dir: string) => execAsync(`ls ${{dir}}`); {SINK}\n"
    ),
    "with-options.ts": ALIAS + f"export const ls = (dir: string) => execAsync(`ls ${{dir}}`, {{ cwd: dir }}); {SINK}\n",
    "alias-in-function.ts": (
        COMMON + "export async function ls(dir: string) {\n  const run = promisify(exec);\n"
        f"  return run(`ls ${{dir}}`); {SINK}\n}}\n"
    ),
    "other-promisify.js": (
        "const { exec } = require('child_process');\nconst Promise = require('bluebird');\n"
        f"const execAsync = Promise.promisify(exec);\nmodule.exports = (dir) => execAsync(`ls ${{dir}}`); {SINK}\n"
    ),
    "dynamic-next-to-literal.ts": (
        ALIAS + "export const pwd = () => execAsync('pwd');\n"
        f"export const ls = (dir: string) => execAsync('ls ' + dir); {SINK}\n"
    ),
}

# The direct calls that the rule reported before: reported before and now.
DIRECT_EXEC = {
    "direct-template.js": (
        "const { exec } = require('child_process');\n"
        f"module.exports = (branch) => exec(`git log ${{branch}}`); {SINK}\n"
    ),
    "direct-concatenation.ts": ALIAS + f"export const log = (branch: string) => exec('git log ' + branch); {SINK}\n",
    "direct-identifier.js": f"const {{ exec }} = require('child_process');\nmodule.exports = (cmd) => exec(cmd); {SINK}\n",
    "namespace-execsync.ts": f"import * as cp from 'child_process';\nexport const ls = (dir: string) => cp.execSync(`ls ${{dir}}`); {SINK}\n",
}

# Not a shell command, or not a command that is built: reported neither before nor now.
NOT_REPORTED_EXEC = {
    "literal-command.ts": ALIAS + f"export const status = () => execAsync('git status'); {SINK}\n",
    "literal-command-with-options.ts": (
        ALIAS + f"export const status = (dir: string) => execAsync('git status', {{ cwd: dir }}); {SINK}\n"
    ),
    "execfile.ts": (
        "import { execFile } from 'child_process';\nimport { promisify } from 'util';\n"
        "const execFileAsync = promisify(execFile);\n"
        f"export const run = (program: string, dir: string) => execFileAsync(program, [dir]); {SINK}\n"
    ),
    "spawn.ts": (
        "import { spawn } from 'child_process';\n"
        f"export const run = (program: string, dir: string) => spawn(program, [dir]); {SINK}\n"
    ),
    "exec-of-another-module.ts": (
        "import { exec } from './local-exec';\nimport { promisify } from 'util';\n"
        f"const execAsync = promisify(exec);\nexport const ls = (dir: string) => execAsync(`ls ${{dir}}`); {SINK}\n"
    ),
    "exec-of-another-namespace.ts": (
        "import * as shell from 'shelljs';\nimport { promisify } from 'util';\n"
        "const execAsync = promisify(shell.exec);\n"
        f"export const ls = (dir: string) => execAsync(`ls ${{dir}}`); {SINK}\n"
    ),
    "another-promisified-function.ts": (
        "import { readFile } from 'fs';\nimport { promisify } from 'util';\n"
        "const readAsync = promisify(readFile);\n"
        f"export const read = (dir: string) => readAsync(`${{dir}}/x`); {SINK}\n"
    ),
    "call-of-another-function.ts": (
        ALIAS + "const other = (text: string) => text;\n"
        f"export const ls = (dir: string) => other(`ls ${{dir}}`); {SINK}\n"
    ),
    "exec-not-from-child-process.ts": (
        "import { promisify } from 'util';\ndeclare const exec: any;\nconst execAsync = promisify(exec);\n"
        f"export const ls = (dir: string) => execAsync(`ls ${{dir}}`); {SINK}\n"
    ),
}

GROUPS = {
    "src/mongo": (VALIDATED, REQUEST_DATA, UNRECOGNISED, SANITIZED),
    "src/exec": (PROMISIFIED, DIRECT_EXEC, NOT_REPORTED_EXEC),
}


def planted(*tables: dict[str, str]) -> dict[str, str]:
    """The project files (relative path to text) that the given tables define."""
    files: dict[str, str] = {}
    for folder, group in GROUPS.items():
        for table in group:
            if any(table is wanted for wanted in tables):
                files.update({f"{folder}/{name}": text for name, text in table.items()})
    return files


def sink_line(text: str) -> int:
    marked = [number for number, line in enumerate(text.splitlines(), 1) if line.endswith(SINK)]
    assert len(marked) == 1, "a case has exactly one sink line"
    return marked[0]


def sinks(*tables: dict[str, str]) -> dict[str, set[int]]:
    return {path: {sink_line(text)} for path, text in planted(*tables).items()}


# The packaged rules


def test_every_case_has_one_sink_line_and_its_own_file() -> None:
    every = [table for group in GROUPS.values() for table in group]
    files = planted(*every)
    assert len(files) == sum(len(table) for table in every), "a case name is used twice"
    for text in files.values():
        sink_line(text)


# Live tests against the real Semgrep installation


@pytest.fixture(scope="module")
def registration(tmp_path_factory: pytest.TempPathFactory) -> ToolRegistration:
    executable = live_tool("LEAS_TEST_SEMGREP")
    return register(ToolId.SEMGREP, executable, tmp_path_factory.mktemp("semgrep-register"))


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory) -> Path:
    live_tool("LEAS_TEST_SEMGREP")
    value = os.environ.get("LEAS_TEST_SEMGREP_RUNS")
    path = Path(value).resolve() if value else tmp_path_factory.mktemp("runs")
    if sys.platform == "win32":
        # Measure a directory shaped like a run's work directory: <runs>\<32 hex>\work.
        probe = path / secrets.token_hex(16)
        (probe / "work").mkdir(parents=True)
        try:
            length = len(semgrep_adapter._short_path(probe / "work"))
        finally:
            shutil.rmtree(probe)
        if length > semgrep_adapter.MAX_WINDOWS_TEMP:
            pytest.fail("Set LEAS_TEST_SEMGREP_RUNS to a directory with a shorter (8.3) path.")
    return path


@pytest.fixture(scope="module")
def project(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("precision-project")
    every = [table for group in GROUPS.values() for table in group]
    for name, text in planted(*every).items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(text.encode("utf-8"))
    return root


def scan_project(project: Path, registration: ToolRegistration, runs: Path) -> ScanOutcome:
    key = secrets.token_bytes(32)
    root = project.resolve()
    before = set(runs.iterdir())
    outcome = scan(
        requirement=requirement(Method.SEMGREP), policy_fingerprint="0" * 64, root=root,
        snapshot=collect(root, key, 120), key=key, registration=registration,
        environment=None, runs=runs, timeout=900, stage_timeout=120,
    )
    assert set(runs.iterdir()) == before, "the private run directory was not removed"
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED, outcome.evidence.detail
    return outcome


def reported(outcome: ScanOutcome) -> dict[str, set[int]]:
    found: dict[str, set[int]] = {}
    for finding in outcome.findings:
        if finding.rule_id in (MONGO, EXEC):
            found.setdefault(finding.location.path, set()).add(finding.location.line)
    return found


@pytest.fixture(scope="module")
def current(project: Path, registration: ToolRegistration, runs: Path) -> ScanOutcome:
    return scan_project(project, registration, runs)


def differences(found: dict[str, set[int]], expected: dict[str, set[int]]) -> dict[str, tuple[object, object]]:
    return {
        path: (sorted(found.get(path, ())), sorted(lines))
        for path, lines in expected.items() if found.get(path, set()) != lines
    }


def test_live_validated_schema_data_is_not_reported(current: ScanOutcome) -> None:
    assert sorted(set(reported(current)) & set(sinks(VALIDATED))) == []


def test_live_request_data_that_is_not_validated_is_reported_at_its_line(current: ScanOutcome) -> None:
    assert differences(reported(current), sinks(REQUEST_DATA)) == {}


def test_live_validated_data_that_the_rule_cannot_prove_clean_stays_reported(current: ScanOutcome) -> None:
    assert differences(reported(current), sinks(UNRECOGNISED)) == {}


def test_live_other_sanitizers_keep_working(current: ScanOutcome) -> None:
    assert sorted(set(reported(current)) & set(sinks(SANITIZED))) == []


def test_live_promisified_exec_with_a_built_command_is_reported(current: ScanOutcome) -> None:
    assert differences(reported(current), sinks(PROMISIFIED)) == {}
    catalog = semgrep_adapter.catalog()[EXEC]
    for finding in (finding for finding in current.findings if finding.rule_id == EXEC):
        assert (finding.severity, finding.title, finding.cwe) == (
            catalog.severity, catalog.title, tuple(sorted(catalog.cwe))
        )


def test_live_direct_exec_calls_are_reported(current: ScanOutcome) -> None:
    assert differences(reported(current), sinks(DIRECT_EXEC)) == {}


def test_live_literal_commands_and_other_functions_are_not_reported(current: ScanOutcome) -> None:
    assert sorted(set(reported(current)) & set(sinks(NOT_REPORTED_EXEC))) == []
