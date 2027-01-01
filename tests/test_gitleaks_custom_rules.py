"""Gitleaks: the LEAS rules for connection strings and the Payload secret.

leas-mongodb-uri-credentials and leas-postgres-uri-credentials report a connection string with a
literal password. They skip a password that is only a reference to a name or an obvious placeholder:
an upper-case $NAME; ${name}, {name}, {{name}} and %name% (letters and underscores, dots between
names, at most two digits at the end of a name); a call such as ${encodeURIComponent(name)};
<password> and [YOUR-PASSWORD] (words of at most 11 letters); pass, password, changeme and xxx. The
allowlist is checked against the whole match, so the username and the host never decide and the
secret stays the whole connection string. A lower-case or mixed-case $name, and a wrapper around
text with a digit between letters, is a password.

leas-payload-secret-literal reports a quoted value of 8 or more characters and an unquoted value of
16 or more characters (no whitespace, quote, backtick or parenthesis) on the line of the key. Code
is not a literal: PAYLOAD_SECRET: z.string().min(16) and a call have a parenthesis, ${...}
references are skipped, and an allowlist skips a member path (process.env.PAYLOAD_SECRET) and a
bare identifier that ends in ";" or "," after a space (PAYLOAD_SECRET = someVeryLongVariableName;).
Not matched on purpose: an empty value, 15 characters or fewer, a value that is followed by "(" and
a value with a parenthesis in it.

The live tests run the real Gitleaks and are skipped unless LEAS_TEST_GITLEAKS names the
executable. Every secret-like value is built at run time from fragments, so no file of this
repository holds a realistic secret.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from importlib.resources import files
from pathlib import Path

import pytest
from scanner_support import live_tool, register, run_method

from leas.models import Method, Observation, ToolId, ToolRegistration
from leas.scanners import gitleaks as gitleaks_adapter

ASSET = files("leas.scanners").joinpath("assets", "gitleaks", "leas-gitleaks.toml")
RULES_SOURCE = Path(__file__).resolve().parents[1] / "tools" / "gitleaks-leas-rules.toml"
ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
LOWER = "abcdefghijklmnopqrstuvwxyz"
LETTERS = LOWER + LOWER.upper()
UPPER_DIGITS = LOWER.upper() + "0123456789"
MONGO, POSTGRES, PAYLOAD = (
    "leas-mongodb-uri-credentials", "leas-postgres-uri-credentials", "leas-payload-secret-literal",
)
KEY = "PAYLOAD_" + "SECRET"
HOSTS = {
    "mongodb": (MONGO, "cluster0.example.net:27017/app"),
    "mongodb+srv": (MONGO, "cluster0.abcde.mongodb.net/?retryWrites=true&w=majority"),
    "postgres": (POSTGRES, "db.internal:5432/app"),
    "postgresql": (POSTGRES, "db.abcdefghij.supabase.co:5432/postgres"),
}

# The rules as they were before the placeholders and code expressions were excluded.
PREVIOUS_RULES = r"""
[[rules]]
id = '''leas-mongodb-uri-credentials'''
description = '''MongoDB connection string with embedded credentials'''
regex = '''mongodb(?:\+srv)?://[^\s:/@"'`]+:[^\s@"'`]+@[^\s"'`]+'''
keywords = ['''mongodb''']

[[rules]]
id = '''leas-postgres-uri-credentials'''
description = '''PostgreSQL connection string with embedded credentials'''
regex = '''postgres(?:ql)?://[^\s:/@"'`]+:[^\s@"'`]+@[^\s"'`]+'''
keywords = ['''postgres''']

[[rules]]
id = '''leas-payload-secret-literal'''
description = '''Payload CMS secret assigned a literal value'''
regex = '''(?i)PAYLOAD_SECRET\s*[=:]\s*["']?[^\s"'$\{][^\s"']{7,}'''
keywords = ['''payload_secret''']
"""


def token(label: str, length: int, alphabet: str = ALNUM) -> str:
    """A deterministic, high-entropy string that does not depend on the random module."""
    text = ""
    block = 0
    while len(text) < length:
        digest = hashlib.sha256(f"{label}/{block}".encode()).digest()
        text += "".join(alphabet[byte % len(alphabet)] for byte in digest)
        block += 1
    return text[:length]


def mid(label: str, length: int, alphabet: str = ALNUM) -> str:
    """A token with a digit between two letters, so it cannot be mistaken for a variable name."""
    letters = "".join(char for char in alphabet if char.isalpha())
    chars = list(token(label, length, alphabet))
    chars[0] = letters[ord(chars[0]) % len(letters)]
    chars[1] = str(ord(chars[1]) % 10)
    chars[2] = letters[ord(chars[2]) % len(letters)]
    return "".join(chars)


def uri(scheme: str, user: str, password: str, host: str) -> str:
    return f"{scheme}://{user}:{password}@{host}"


def key_line(text: str) -> int:
    return 1 + text[: text.lower().index(KEY.lower())].count("\n")


@pytest.mark.parametrize(("path", "rule", "lines", "expected"), [
    ("security.test.ts", "generic-api-key", ["const value = 'fixture';", "expect(redact(value));"], "fixture"),
    ("security.test.ts", "generic-api-key", ["const value = 'fixture';", "connect(value);"], "secret"),
    ("app.config.ts", "gcp-api-key", ["const firebaseApiKey = 'client';"], "firebase"),
    ("payments.ts", "generic-api-key", ["        PBKDF2_KEYLEN,"], "not-secret"),
    ("payments.ts", "generic-api-key", ["const SESSION_SALT = 'public';"], "not-secret"),
])
def test_classify_secret_context_without_retaining_the_match(path, rule, lines, expected):
    assert gitleaks_adapter._classification(path, lines, 1, 1, rule) == expected


def test_firebase_literal_on_separate_line_is_informational():
    lines = ["const defaultFirebaseAndroidApiKey =", "  // client identifier", "  'example';"]
    assert gitleaks_adapter._classification("app.config.js", lines, 3, 3, "gcp-api-key") == "firebase"


# Passwords that are references or obvious placeholders: no connection string may be reported.
PLACEHOLDERS = {
    "dollar-brace": "${DB_PASSWORD}",
    "dollar-brace-digits": "${DB_PASS1}",
    "dollar-brace-mixed-case": "${Db_Pass}",
    "dollar-brace-camel-case": "${databasePassword}",
    "dollar-brace-lower-case": "${password}",
    "dollar-brace-long": "${MONGO_INITDB_ROOT_PASSWORD}",
    "dollar-brace-numbered": "${REPLICA_1_PASSWORD}",
    "dollar-brace-property": "${process.env.DB_PASSWORD}",
    "dollar-brace-dotted": "${config.database.password}",
    "dollar-brace-call": "${encodeURIComponent(process.env.DB_PASS)}",
    "dollar-brace-nested-call": "${encodeURIComponent(getPassword())}",
    "dollar-brace-call-without-argument": "${getPassword()}",
    "brace": "{password}",
    "dollar": "$DB_PASSWORD",
    "dollar-digit": "$DB_PASS2",
    "dollar-numbered": "$DB_REPLICA_1_PASS",
    "dollar-short": "$S3_SECRET",
    "dollar-version": "$POSTGRES_PASSWORD_V2",
    "angle": "<password>",
    "angle-hyphen": "<your-password>",
    "angle-underscore": "<db_password>",
    "angle-upper-case": "<YOUR_PASSWORD>",
    "mustache": "{{DB_PASSWORD}}",
    "mustache-helm": "{{.Values.db.password}}",
    "actions-expression": "${{secrets.DB_PASS}}",
    "actions-environment": "${{env.DB_PASSWORD}}",
    "percent": "%DB_PASSWORD%",
    "percent-lower-case": "%db_password%",
    "bracket": "[YOUR-PASSWORD]",
    "bracket-lower-case": "[password]",
    "bracket-hyphens": "[your-database-password]",
    "pass": "pass",
    "password": "password",
    "password-upper": "PASSWORD",
    "changeme": "changeme",
    "changeme-mixed": "ChangeMe",
    "xxx": "xxx",
    "xxx-long": "XXXXXXXX",
}


def real_credentials() -> dict[str, tuple[str, str]]:
    """User and password pairs that must keep being reported, including near misses of a placeholder."""
    user = "app_user"
    return {
        "random": (user, token("r1", 16)),
        "symbols": (user, token("r2", 10) + "!#*-_.~" + token("r3", 6)),
        "percent-encoded": (user, token("r4", 6) + "%40" + token("r5", 6)),
        "contains-password": (user, "password123" + token("r6", 2)),
        "changeme-suffix": (user, "changeme1"),
        "pass-suffix": (user, "pass" + token("r7", 3)),
        "xxx-suffix": (user, "xxxx" + token("r8", 3)),
        "unclosed-angle": (user, "<" + token("r9", 10)),
        "unclosed-bracket": (user, "[" + token("r10", 10)),
        "literal-default": (user, "${DB_PASS:-" + token("r11", 12) + "}"),
        "two-references": (user, "${DB_A}${DB_B}"),
        "mixed-case-dollar": (user, "$uperS3cret" + token("r12", 4)),
        "starts-with-true": (user, "trueStory" + token("r13", 6)),
        "ends-with-null": (user, token("r14", 8) + "null"),
        "contains-colon": (user, token("r15", 8) + ":" + token("r16", 8)),
        "default-account": ("postgres", "postgres"),
        "admin-account": ("admin", "admin"),
        "placeholder-user": ("<username>", token("r17", 16)),
        "reference-user": ("${DB_USER}", token("r18", 16)),
        "dollar-lower-case-random": (user, "$" + token("r19", 20, LOWER)),
        "dollar-lower-case-name": (user, "$db_password"),
        "dollar-lower-case-word": (user, "$password"),
        "dollar-camel-case-name": (user, "$dbPassword"),
        "dollar-mixed-case-random": (user, "$" + mid("r20", 16)),
        "dollar-upper-case-random": (user, "$" + mid("r21", 16, UPPER_DIGITS)),
        "brace-random": (user, "{" + mid("r22", 20) + "}"),
        "dollar-brace-random": (user, "${" + mid("r23", 20) + "}"),
        "mustache-random": (user, "{{" + mid("r24", 20) + "}}"),
        "actions-random": (user, "${{" + mid("r25", 20) + "}}"),
        "percent-random": (user, "%" + mid("r26", 20) + "%"),
        "call-random": (user, "${f(" + mid("r27", 20) + ")}"),
        "angle-random": (user, "<" + mid("r28", 20) + ">"),
        "bracket-random": (user, "[" + mid("r29", 20) + "]"),
        "angle-lower-case-random": (user, "<" + token("r30", 20, LOWER) + ">"),
        "bracket-lower-case-random": (user, "[" + token("r31", 20, LOWER) + "]"),
        "angle-long-word": (user, "<" + token("r32", 13, LETTERS) + ">"),
        "bracket-long-word": (user, "[" + token("r33", 13, LETTERS) + "]"),
        "placeholder-then-literal": (user, "<password>" + token("r34", 12)),
    }


def payload_not_literals() -> dict[str, tuple[str, bool]]:
    """Text with the key name and no literal value; True when the previous rule reported it."""
    return {
        "zod-schema": (f"  {KEY}: z.string().min(16),\n", True),
        "zod-schema-describe": (f"  {KEY}: z.string().min(32).describe('the secret'),\n", True),
        "zod-schema-message": (
            f'  {KEY}: z.string().min(16, "{KEY} must be at least 16 characters"),\n', True),
        "assignment-from-variable": (f"process.env.{KEY} = newValue;\n", True),
        "assignment-from-call": (f"process.env.{KEY} = generatePayloadSecretValue();\n", True),
        "environment-read": (f"  {KEY}: process.env.{KEY},\n", True),
        "member-chain": (f"  {KEY}: config.server.environment.secretValueHolder.current,\n", True),
        "call": (f"  {KEY}: generatePayloadSecret(),\n", True),
        "empty-then-next-key": (f"{KEY}=\nDATABASE_URI=mongodb://127.0.0.1/payload\n", True),
        "empty-yaml-then-nested-key": (
            f"env:\n  {KEY}:\n    DATABASE_URI_FOR_LOCAL_DEVELOPMENT: value\n", True),
        "reference": (f"{KEY}=${{VAR}}\n", False),
        "reference-yaml": (f"    {KEY}: ${{{KEY}}}\n", False),
        "reference-quoted": (f'{KEY}="${{{KEY}}}"\n', False),
        "reference-yaml-quoted": (f'    {KEY}: "${{{KEY}}}"\n', False),
        "command-substitution": (f"{KEY}=$(openssl rand -hex 32)\n", False),
        "actions-expression": (f"        {KEY}: ${{{{ secrets.{KEY} }}}}\n", False),
        "type": (f"  {KEY}: string;\n", False),
        "fallback": (f"const secret = process.env.{KEY} || '';\n", False),
        "comparison": (f"if (process.env.{KEY} === undefined) throw new Error('missing');\n", False),
        "short-quoted": (f'process.env.{KEY} = "test";\n', False),
        "error-message": (f'throw new Error("{KEY}: is required");\n', False),
        "long-identifier-semicolon": (f"process.env.{KEY} = someVeryLongVariableName;\n", True),
        "long-identifier-comma": (f"  {KEY}: someVeryLongVariableName,\n", True),
        "long-identifier-comma-and-more": (f"  {{ {KEY}: someVeryLongVariableName, other: 1 }}\n", True),
        "long-identifier-crlf": (f"process.env.{KEY} = someVeryLongVariableName;\r\nx\r\n", True),
        "environment-read-non-null": (f"  {KEY}: process.env.{KEY}!,\n", True),
        "environment-read-semicolon": (f"{KEY}=process.env.{KEY};\n", True),
        "optional-chain": (f"  {KEY}: config?.payload?.secretValueHolder,\n", True),
        "property-assignment": (f"process.env.{KEY} = config.secrets.payload;\n", True),
        "terraform-variable": (f"{KEY} = var.payload_secret_value\n", True),
        "terraform-resource": (f"{KEY} = aws_secretsmanager_secret_version.payload.secret_string\n", True),
        "schema-chain-before-a-call": (f"  {KEY}: zodSchemaForPayloadSecretValues.string().min(16),\n", True),
        "call-with-arguments": (f"process.env.{KEY} = generatePayloadSecretValue(otherArgumentsHere);\n", True),
        "schema-with-description": (f'  {KEY}: z.string().min(16).describe("{KEY} signs the tokens"),\n', True),
    }


def payload_literals() -> dict[str, str]:
    """A literal value in each shape that is seen in real projects."""
    return {
        "double-quoted": f'{KEY}="{token("p1", 24)}"\n',
        "single-quoted": f"{KEY}='{token('p2', 12)}'\n",
        "backtick": f"  {KEY}: `{token('p3', 16)}`,\n",
        "property": f'  {KEY}: "{token("p4", 20)}",\n',
        "quoted-8-characters": f'{KEY}="{token("p5", 8)}"\n',
        "quoted-with-symbols": f'{KEY}="{token("p6", 5)}!#%^&*{token("p7", 4)}"\n',
        "quoted-base64-padding": f'{KEY}="{token("p8", 30, ALNUM + "+/")}=="\n',
        "quoted-on-the-next-line": f'const config = {{\n  {KEY}:\n    "{token("p9", 26)}",\n}};\n',
        "export-quoted": f'export {KEY}="{token("p10", 24)}"\n',
        "unquoted-16-characters": f"{KEY}={token('u1', 16)}\n",
        "unquoted-at-end-of-file": f"{KEY}={token('u2', 16)}",
        "unquoted-hex": f"{KEY}={token('u3', 32, '0123456789abcdef')}\n",
        "unquoted-base64": f"{KEY}={token('u4', 30, ALNUM + '+/')}==\n",
        "unquoted-url-safe": f"{KEY}={token('u5', 30, ALNUM + '-_')}\n",
        "unquoted-yaml": f"  {KEY}: {token('u6', 24)}\n",
        "unquoted-compose-list": f"    environment:\n      - {KEY}={token('u7', 24)}\n",
        "unquoted-export": f"export {KEY}={token('u8', 20)}\n",
        "unquoted-docker": f"ENV {KEY}={token('u9', 20)}\n",
        "unquoted-crlf": f"{KEY}={token('u10', 20)}\r\nOTHER=1\r\n",
        "unquoted-comment": f"{KEY}={token('u11', 20)} # production\n",
        "unquoted-semicolon": f"export {KEY}={token('u12', 20)}; node server.js\n",
        "unquoted-comma": f"--set-env-vars {KEY}={token('u13', 20)},NODE_ENV=production\n",
        "unquoted-spaces": f"{KEY} = {token('u14', 20)}\n",
        "unquoted-tab": f"{KEY}:\t{token('u15', 20)}\n",
        "lower-case-key": f"payload_secret={token('u16', 20)}\n",
        "unquoted-punctuation-early": f"{KEY}={token('o3', 4)}!{token('o4', 12)}\n",
        "unquoted-punctuation-inside": f"{KEY}={token('n1', 11)}!{token('n2', 7)}\n",
        "unquoted-punctuation-first": f"{KEY}=!{token('n3', 18)}\n",
        "unquoted-punctuation-last": f"{KEY}={token('n4', 18)}!\n",
        "unquoted-many-punctuation-marks": f"{KEY}={token('n5', 6)}@#%^&*~|<>[]{token('n6', 6)}\n",
        "unquoted-hash-inside-yaml": f"  {KEY}: {token('n7', 10)}#{token('n8', 8)}\n",
        "unquoted-punctuation-crlf": f"{KEY}={token('n9', 11)}!{token('n10', 7)}\r\nX=1\r\n",
        "unquoted-punctuation-at-end-of-file": f"{KEY}={token('n11', 11)}!{token('n12', 7)}",
        "unquoted-punctuation-ended-by-a-quote": f"run 'export {KEY}={token('n13', 11)}!{token('n14', 7)}'\n",
        "unquoted-dotted-with-digits": f"{KEY}={mid('n15', 9)}.{mid('n16', 9)}\n",
        "unquoted-dotted-with-digits-and-comma": f"  {KEY}: {mid('n17', 9)}.{mid('n18', 9)},\n",
        "unquoted-letters-then-semicolon": f"export {KEY}={token('n19', 20, LETTERS)}; node server.js\n",
        "unquoted-letters-yaml": f"  {KEY}: {token('n20', 20, LETTERS)}\n",
        "unquoted-letters-then-comma": f"--set-env-vars {KEY}={token('n21', 20, LETTERS)},NODE_ENV=production\n",
        "identifier-with-a-digit-then-semicolon": f"process.env.{KEY} = someVeryLongVariableName7;\n",
        "snake-case-identifier-then-semicolon": f"process.env.{KEY} = some_very_long_variable_name;\n",
    }


def payload_outside_the_rule() -> dict[str, str]:
    """Unquoted values that the rule deliberately does not match (see the module docstring)."""
    return {
        "unquoted-15-characters": f"{KEY}={token('o1', 15)}\n",
        "unquoted-10-characters": f"{KEY}={token('o2', 10)}\n",
        "unquoted-before-a-call": f"{KEY}={token('o5', 20)}(x)\n",
        "unquoted-with-parentheses": f"{KEY}={token('o6', 8)}(){token('o7', 10)}\n",
        "unquoted-dotted-letters": f"{KEY}={token('o8', 8, LETTERS)}.{token('o9', 8, LETTERS)}\n",
        "unquoted-letters-then-semicolon-after-a-space": f"process.env.{KEY} = {token('o10', 20, LETTERS)};\n",
    }


def mixed_files() -> dict[str, tuple[str, set[tuple[str, int]]]]:
    """Files with placeholders and literals together: only the literals are reported."""
    return {
        "mixed/.env": (
            f"{KEY}=\n"
            f"DATABASE_URL={uri('postgres', 'app', '${DATABASE_PASSWORD}', 'db:5432/app')}\n"
            f"MONGO_URL={uri('mongodb', 'app', token('m1', 16), 'db:27017/app')}\n"
            f"{KEY}={token('m2', 24)}\n"
            f"BACKUP_URL={uri('postgres', 'app', '<password>', 'backup:5432/app')}\n",
            {(MONGO, 3), (PAYLOAD, 4)},
        ),
        "mixed/config.ts": (
            "export const env = z.object({\n"
            f"  {KEY}: z.string().min(16),\n"
            "});\n"
            f"process.env.{KEY} = newValue;\n"
            f'const fallback = {{ {KEY}: "{token("m3", 24)}" }};\n',
            {(PAYLOAD, 5)},
        ),
        "mixed/two-urls.env": (
            f"A={uri('postgres', 'u', '${P}', 'h')} B={uri('postgres', 'u', token('m4', 16), 'h')}\n",
            {(POSTGRES, 1)},
        ),
    }


def project_files() -> dict[str, str]:
    """Every file of the live project, by relative path."""
    planted: dict[str, str] = {}
    for scheme, (_, host) in HOSTS.items():
        slug = scheme.replace("+", "-")
        for name, password in PLACEHOLDERS.items():
            planted[f"placeholder/{slug}-{name}.env"] = f"URL={uri(scheme, 'app_user', password, host)}\n"
        for name, (user, password) in real_credentials().items():
            planted[f"credential/{slug}-{name}.env"] = f"URL={uri(scheme, user, password, host)}\n"
    planted["placeholder/template-literal.ts"] = (
        "const url = `" + uri("postgres", "${user}", "${password}", "${host}:5432/${db}") + "`;\n"
    )
    planted["placeholder/atlas-template.env"] = (
        "MONGODB_URI=" + uri("mongodb+srv", "<db_username>", "<db_password>", "cluster0.abcde.mongodb.net/") + "\n"
    )
    planted["credential/quoted.ts"] = (
        f"const url = '{uri('postgres', 'app_user', token('q1', 16), 'db.internal:5432/app')}';\n"
    )
    for scheme in ("postgres", "mongodb"):
        for quote, label in (("'", "single"), ('"', "double")):
            literal = uri(scheme, "app", "$" + token(f"q-{scheme}-{label}", 20, LOWER), "db.internal/app")
            planted[f"credential/{label}-quoted-dollar-{scheme}.env"] = f"DATABASE_URL={quote}{literal}{quote}\n"
    for name, (text, _) in payload_not_literals().items():
        planted[f"payload-expression/{name}.env"] = text
    for name, text in payload_literals().items():
        planted[f"payload-literal/{name}.env"] = text
    for name, text in payload_outside_the_rule().items():
        planted[f"payload-outside/{name}.env"] = text
    planted.update({name: text for name, (text, _) in mixed_files().items()})
    return planted


def not_reported() -> set[str]:
    folders = ("placeholder/", "payload-expression/", "payload-outside/")
    return {name for name in project_files() if name.startswith(folders)}


def reported() -> dict[str, set[tuple[str, int]]]:
    expected: dict[str, set[tuple[str, int]]] = {}
    for scheme, (rule, _) in HOSTS.items():
        slug = scheme.replace("+", "-")
        for name in real_credentials():
            expected[f"credential/{slug}-{name}.env"] = {(rule, 1)}
    expected["credential/quoted.ts"] = {(POSTGRES, 1)}
    for scheme, rule in (("postgres", POSTGRES), ("mongodb", MONGO)):
        for label in ("single", "double"):
            expected[f"credential/{label}-quoted-dollar-{scheme}.env"] = {(rule, 1)}
    for name, text in payload_literals().items():
        expected[f"payload-literal/{name}.env"] = {(PAYLOAD, key_line(text))}
    return expected


def previously_reported() -> set[str]:
    """The false positives that the previous rules reported."""
    names = {name for name in project_files() if name.startswith("placeholder/")}
    names |= {f"payload-expression/{name}.env" for name, (_, old) in payload_not_literals().items() if old}
    return names


def plant(root: Path, planted: dict[str, str]) -> Path:
    for name, text in planted.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
    return root


def leas_findings(
    project: Path, registration: ToolRegistration, tmp: Path
) -> dict[str, set[tuple[str, int | None]]]:
    outcome = run_method(Method.GITLEAKS, project, registration, tmp)
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED, outcome.evidence.detail
    found: dict[str, set[tuple[str, int | None]]] = {}
    for finding in outcome.findings:
        if finding.rule_id in {MONGO, POSTGRES, PAYLOAD}:
            found.setdefault(finding.location.path, set()).add((finding.rule_id, finding.location.line))
    return found


class StaticAsset:
    """Stands in for the packaged configuration resource."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def joinpath(self, *names: str) -> StaticAsset:
        return self

    def read_bytes(self) -> bytes:
        return self.data


# The packaged configuration


def packaged_rules() -> dict[str, dict]:
    return {rule["id"]: rule for rule in tomllib.loads(ASSET.read_text("utf-8"))["rules"]}


def test_packaged_leas_rules_are_the_ones_the_source_file_defines() -> None:
    if not RULES_SOURCE.is_file():
        pytest.skip("tools/gitleaks-leas-rules.toml is not part of this checkout.")
    source = tomllib.loads(RULES_SOURCE.read_text("utf-8"))["rules"]
    assert [rule["id"] for rule in source] == [MONGO, POSTGRES, PAYLOAD]
    rules = packaged_rules()
    assert [rule["id"] for rule in tomllib.loads(ASSET.read_text("utf-8"))["rules"][-3:]] == [MONGO, POSTGRES, PAYLOAD]
    for rule in source:
        assert rules[rule["id"]] == rule, f"{rule['id']} differs from tools/gitleaks-leas-rules.toml"


def test_uri_rules_keep_the_whole_connection_string_as_the_secret_and_allowlist_the_match() -> None:
    rules = packaged_rules()
    for rule_id, prefix in ((MONGO, r"^mongodb(?:\+srv)?://"), (POSTGRES, r"^postgres(?:ql)?://")):
        rule = rules[rule_id]
        # A secretGroup would make the global allowlist, whose "true|false|null" regex is not
        # anchored, skip real passwords that start with "true" or end with "null".
        assert set(rule) == {"id", "description", "regex", "keywords", "allowlists"}
        (allowlist,) = rule["allowlists"]
        assert set(allowlist) == {"description", "regexTarget", "regexes"}
        assert allowlist["regexTarget"] == "match"
        assert allowlist["regexes"] and all(pattern.startswith(prefix) for pattern in allowlist["regexes"])


def test_payload_rule_has_one_allowlist_that_is_checked_against_the_whole_match() -> None:
    rule = packaged_rules()[PAYLOAD]
    assert set(rule) == {"id", "description", "regex", "keywords", "allowlists"}
    (allowlist,) = rule["allowlists"]
    assert set(allowlist) == {"description", "regexTarget", "regexes"}
    assert allowlist["regexTarget"] == "match"
    assert allowlist["regexes"] and all(pattern.startswith("(?i)^PAYLOAD_SECRET") for pattern in allowlist["regexes"])


def test_uri_allowlists_skip_placeholder_passwords_and_nothing_else() -> None:
    rules = packaged_rules()
    for scheme, (rule_id, host) in HOSTS.items():
        rule = rules[rule_id]
        patterns = [re.compile(pattern) for pattern in rule["allowlists"][0]["regexes"]]
        found = re.compile(rule["regex"])

        def skipped(user: str, password: str) -> bool:
            match = found.search(uri(scheme, user, password, host))
            assert match, f"{rule_id} does not match {user}:<password>"
            return any(pattern.search(match.group(0)) for pattern in patterns)

        assert [name for name, password in PLACEHOLDERS.items() if not skipped("app_user", password)] == []
        assert [name for name, (user, password) in real_credentials().items() if skipped(user, password)] == []


def test_uri_allowlists_skip_a_password_that_cannot_be_told_from_a_name() -> None:
    # The documented limit: letters alone look like a variable name, in a wrapper or after a "$".
    rules = packaged_rules()
    names = (
        "{" + token("k1", 20, LOWER) + "}",
        "%" + token("k2", 20, LOWER) + "%",
        "$" + token("k3", 20, LOWER.upper()),
    )
    for scheme, (rule_id, host) in HOSTS.items():
        rule = rules[rule_id]
        patterns = [re.compile(pattern) for pattern in rule["allowlists"][0]["regexes"]]
        for password in names:
            match = re.search(rule["regex"], uri(scheme, "app_user", password, host))
            assert match and any(pattern.search(match.group(0)) for pattern in patterns)


def test_payload_rule_matches_literals_and_skips_code_shapes() -> None:
    rule = packaged_rules()[PAYLOAD]
    skip = [re.compile(pattern) for pattern in rule["allowlists"][0]["regexes"]]

    def reported_pieces(text: str) -> list[str]:
        # Gitleaks trims the newlines around a match, then tests the allowlist against all of it.
        pieces = [match.group(0).strip("\n") for match in re.finditer(rule["regex"], text)]
        return [piece for piece in pieces if not any(pattern.search(piece) for pattern in skip)]

    assert [name for name, (text, _) in payload_not_literals().items() if reported_pieces(text)] == []
    assert [name for name, text in payload_literals().items() if not reported_pieces(text)] == []
    assert [name for name, text in payload_outside_the_rule().items() if reported_pieces(text)] == []


# Live tests against the real Gitleaks installation


@pytest.fixture(scope="module")
def registration(tmp_path_factory: pytest.TempPathFactory) -> ToolRegistration:
    executable = live_tool("LEAS_TEST_GITLEAKS")
    return register(ToolId.GITLEAKS, executable, tmp_path_factory.mktemp("gitleaks-register"))


@pytest.fixture(scope="module")
def project(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return plant(tmp_path_factory.mktemp("custom-rules-project"), project_files())


@pytest.fixture(scope="module")
def current(
    registration: ToolRegistration, project: Path, tmp_path_factory: pytest.TempPathFactory
) -> dict[str, set[tuple[str, int | None]]]:
    return leas_findings(project, registration, tmp_path_factory.mktemp("custom-rules-runs"))


@pytest.fixture(scope="module")
def previous(
    registration: ToolRegistration, project: Path, tmp_path_factory: pytest.TempPathFactory
) -> dict[str, set[tuple[str, int | None]]]:
    # Control: the same files under the packaged rules with the three LEAS rules replaced by
    # their previous definitions, so the tests below are not vacuous.
    text = ASSET.read_text("utf-8")
    start = text.index(f"[[rules]]\nid = '''{MONGO}'''")
    assert [rule["id"] for rule in tomllib.loads(text[start:])["rules"]] == [MONGO, POSTGRES, PAYLOAD]
    control = (text[:start] + PREVIOUS_RULES.lstrip("\n")).encode("utf-8")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(gitleaks_adapter, "files", lambda package: StaticAsset(control))
        return leas_findings(project, registration, tmp_path_factory.mktemp("custom-rules-control"))


def test_live_placeholders_and_code_expressions_are_not_reported(
    current: dict[str, set[tuple[str, int | None]]]
) -> None:
    assert sorted(not_reported() & set(current)) == []


def test_live_literal_credentials_are_still_reported(current: dict[str, set[tuple[str, int | None]]]) -> None:
    assert {name: current.get(name) for name in reported()} == reported()


def test_live_files_with_placeholders_and_literals_report_only_the_literals(
    current: dict[str, set[tuple[str, int | None]]]
) -> None:
    assert {name: current.get(name) for name in mixed_files()} == {
        name: expected for name, (_, expected) in mixed_files().items()
    }


def test_live_unquoted_values_outside_the_documented_shape_are_not_matched_by_the_payload_rule(
    current: dict[str, set[tuple[str, int | None]]]
) -> None:
    assert [name for name in current if name.startswith("payload-outside/")] == []


def test_live_the_previous_rules_reported_the_false_positives_and_the_same_credentials(
    previous: dict[str, set[tuple[str, int | None]]]
) -> None:
    assert sorted(previously_reported() - set(previous)) == []
    assert {name: previous.get(name) for name in reported()} == reported()


# Filler: values that are visibly made up are skipped, and the nearest real value is still reported.


def filler() -> dict[str, str]:
    local = "127.0.0.1:27017/app"
    return {
        "words": 'const apiKey = "test-api-key-for-unit-9-tests";\n',
        "your": 'const apiSecret = "your_secret_key_2_goes_here";\n',
        "counting": 'const apiToken = "1234567890' + 'abcdef";\n',
        "counting-short": "const testToken = 'ml.abc123" + "def456';\n",
        "record-id": "OK posts key-ring-2026  id=69" + token("f1", 22, "0123456789abcdef") + "\n",
        "payload-words": f"process.env.{KEY} = 'test-secret-key-that-is-32-chars-long';\n",
        "payload-counting": f"{KEY}='1234567890" + "abcdef'\n",
        "payload-angle": f"{KEY}=<NEW_RANDOM_64_CHAR_STRING>\n",
        "printf": f"printf 'URL={uri('mongodb', 'app', '%s', 'db.example.net/app')}' x\n",
        "own-computer": f"URL={uri('mongodb', 'user', 'hu12', local)}\n",
        "own-computer-words": f"URL={uri('postgres', 'testuser', 'testpass', 'localhost:5432/app')}\n",
        "stripe": "const s = 'sk_" + "live_51H" + LOWER[:16] + "';\n",
    }


def near_filler() -> dict[str, str]:
    return {
        "words-and-random": f'const apiKey = "test-{token("g1", 20)}";\n',
        "payload-your-and-random": f"{KEY}='your_{token('g2', 24)}'\n",
        "counting-and-random": f'const apiToken = "123456{token("g3", 20)}";\n',
        "hex-key": f'const apiKey = "{token("g4", 32, "0123456789abcdef")}";\n',
        "not-an-id": f'const apiKey = "69{token("g5", 22, "0123456789abcdef")}";\n',
        "payload-words-and-random": f"process.env.{KEY} = 'test-{token('g6', 24)}';\n",
        "payload-angle-random": f"{KEY}=<{mid('g7', 30)}>\n",
        "short-password-elsewhere": f"URL={uri('mongodb', 'user', 'hu12', 'db.example.net:27017/app')}\n",
        "words-elsewhere": f"URL={uri('postgres', 'testuser', 'testpass', 'db.example.net:5432/app')}\n",
        "lookalike-host": f"URL={uri('postgres', 'user', 'hu12', 'localhost.example.net:5432/app')}\n",
        "strong-password-here": f"URL={uri('mongodb', 'user', token('g8', 16), '127.0.0.1:27017/app')}\n",
        "stripe": f"const s = 'sk_" + f"live_51H{token('g9', 24)}';\n",
    }


def test_live_filler_is_skipped_and_real_looking_values_are_not(
    registration: ToolRegistration, tmp_path_factory: pytest.TempPathFactory
) -> None:
    root = plant(tmp_path_factory.mktemp("filler"), {
        **{f"filler/{name}.txt": text for name, text in filler().items()},
        **{f"near/{name}.txt": text for name, text in near_filler().items()},
        # Where a value stands never decides: a test file with a real key is reported.
        "near/__tests__/a.test.ts": f'const apiKey = "{token("g10", 32)}";\n',
    })
    outcome = run_method(Method.GITLEAKS, root, registration, tmp_path_factory.mktemp("filler-runs"))
    found = {finding.location.path for finding in outcome.findings}
    assert sorted(path for path in found if path.startswith("filler/")) == []
    expected = {f"near/{name}.txt" for name in near_filler()} | {"near/__tests__/a.test.ts"}
    assert sorted(expected - found) == []


WIDE = {
    "powershell.txt": ("utf-16", ""), "big-endian.txt": ("utf-16-be", "\ufeff"), "no-mark.txt": ("utf-16-le", ""),
    "four-bytes.txt": ("utf-32", ""),
}


def test_wide_text_loses_its_zero_bytes_and_other_files_stay_untouched(tmp_path: Path) -> None:
    source = tmp_path / "source"
    (source / "sub").mkdir(parents=True)
    text = "first\r\nsecond = value\r\n"
    for name, (encoding, mark) in WIDE.items():
        (source / "sub" / name).write_bytes((mark + text).encode(encoding))
    others = {"plain.txt": text.encode(), "image.png": b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", "empty": b""}
    for name, content in others.items():
        (source / name).write_bytes(content)
    late = b"one\0two\0" + b"x" * (1024 * 1024) + b"\r\n" + text.encode("utf-16-le")
    (source / "late.txt").write_bytes(late)
    names = frozenset([*(f"sub/{name}" for name in WIDE), *others, "late.txt", "gone.txt"])
    gitleaks_adapter.make_text_readable(source, names, tmp_path / "scratch")
    assert {(source / "sub" / name).read_bytes().strip(b"\xff\xfe\0") for name in WIDE} == {text.encode()}
    assert (source / "late.txt").read_bytes() == late[: -2 * len(text)] + text.encode()
    assert all((source / name).read_bytes() == content for name, content in others.items())


def test_live_secrets_in_wide_and_mixed_text_are_reported_on_the_right_line(
    registration: ToolRegistration, tmp_path: Path
) -> None:
    root = tmp_path / "wide"
    root.mkdir()
    line = "DATABASE_URL=" + uri("postgres", "app", mid("wide", 20), "db.internal:5432/app") + "\r\n"
    files_ = {name: (mark + "# settings\r\n" + line).encode(encoding) for name, (encoding, mark) in WIDE.items()}
    # PowerShell starts a file as UTF-16 and another program appends plain text, or the other way round.
    files_["wide-then-plain.txt"] = "# settings\r\n".encode("utf-16") + line.encode()
    files_["plain-then-wide.txt"] = b"# settings\r\n" + line.encode("utf-16-le")
    files_["separated.bin.txt"] = (
        b"# settings\r\nname\0AKIA" + token("sep", 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567").encode() + b"\0region\0"
        + "more text".encode("utf-16-le")
    )
    files_["mark-then-plain.txt"] = b"\xff\xfe# settings\r\n" + line.encode()
    for name, content in files_.items():
        (root / name).write_bytes(content)
    outcome = run_method(Method.GITLEAKS, root, registration, tmp_path)
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED
    assert {(f.location.path, f.location.line) for f in outcome.findings} == {(name, 2) for name in files_}
