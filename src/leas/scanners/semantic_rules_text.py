"""Line-oriented detectors for shell backup scripts, SQL migrations and Python key comparisons (PG11 PG8 PG13/V13)."""

from __future__ import annotations

import re

from .semantic_rules import Ctx, TEST_PATH, text

_SHELL_NAME = r"(\.(sh|bash|zsh|ksh)$|(^|/)[^/.]+$)"


def _origin(name: str) -> str:
    return "operator"


def _logical_lines(source: str) -> list[tuple[int, str]]:
    lines: list[tuple[int, str]] = []
    buffer, start = "", 0
    for number, raw in enumerate(source.splitlines(), 1):
        stripped = raw.split(" #", 1)[0] if not raw.lstrip().startswith("#") else ""
        if not buffer:
            start = number
        if stripped.rstrip().endswith("\\"):
            buffer += stripped.rstrip()[:-1] + " "
            continue
        buffer += stripped
        lines.append((start, buffer))
        buffer = ""
    if buffer:
        lines.append((start, buffer))
    return lines


def _expand_vars(lines: list[tuple[int, str]]) -> list[tuple[int, str, str]]:
    variables: dict[str, str] = {}
    result = []
    for number, line in lines:
        assign = re.match(r"^\s*(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)?)?([A-Za-z_]\w*)=(\(.*\)|\".*?\"|'.*?'|\S*)", line)
        expanded = re.sub(r"\$\{?([A-Za-z_]\w*)(?:\[@\])?\}?", lambda mt: variables.get(mt.group(1), mt.group(0)), line)
        if assign:
            variables[assign.group(1)] = re.sub(r"\$\{?([A-Za-z_]\w*)(?:\[@\])?\}?",
                                                lambda mt: variables.get(mt.group(1), mt.group(0)),
                                                assign.group(2).strip("()\"'"))
        result.append((number, line, expanded))
    return result


_SECRET_FILE = re.compile(r"(^|[\s/'\"=(])(\.env(\.[\w.-]+)?|[\w.-]*\.pem|[\w.-]*\.key|id_(rsa|ed25519|ecdsa)\w*|\.ssh|privkey\w*|"
                          r"/etc/(letsencrypt|ssl/private)|\.p12|\.pfx|credentials(\.json)?|\.netrc|\.pgpass)(?=$|[\s/'\")*])")
_ARCHIVE_OR_UPLOAD = re.compile(r"\b(tar|zip|7z|rclone|aws\s+s3|gsutil|scp|rsync|cp|s3cmd|azcopy|restic|borg|duplicity)\b")
_UPLOAD = re.compile(r"\b(rclone\s+(copy|sync|move|copyto|moveto|rcat)|aws\s+s3\s+(cp|sync|mv)|gsutil\s+(-m\s+)?(cp|rsync|mv)|scp\b|"
                     r"rsync\b[^|]*\S+@?[\w.-]+:|s3cmd\s+put|azcopy\s+(copy|sync)|curl\b[^|]*(-T|--upload-file)|lftp\b)")
_ENCRYPT = re.compile(r"(?<![\w-])(gpg|age\b|openssl\s+(enc|smime|aes)|rclone\s+\S*crypt|sops|--sse-c|ccrypt|7z\s+a\s+[^|]*-p|restic|borg)\b|"
                      r"\.(gpg|age|enc|aes)\b")
_DUMP = re.compile(r"\b(pg_dump|pg_dumpall|pg_restore|psql|mongodump|mongorestore|mongo|mongosh|mysqldump|mysql|mariadb-dump|redis-cli)\b")
_ARGV_CRED = re.compile(r"(postgres(ql)?|mongodb(\+srv)?|mysql|redis)://[^\s'\"]*|--uri[= ]|--password[= ]\S+|\s-p\S+|"
                        r"\"?\$\{?\w*(DATABASE_URL|DB_URL|MONGO\w*URI|MONGO\w*URL|\w*_URI|\w*_DSN|DB_PASS\w*|\w*PASSWORD)\}?\"?|\s-a\s+\S+")
# the script produces a backup artifact: a database dump or an archive
_BACKUP_CMD = re.compile(r"(?<![\w-])(pg_dump|pg_dumpall|mongodump|mysqldump|mariadb-dump|tar|zip|7z|restic|borg|duplicity)\b|"
                         r"redis-cli\b[^\n|]*--rdb")
_BACKUP_HINT = re.compile(r"backup|snapshot|dump|archive|\.(sql|dump|tar|tgz|gz|zip|bak|bson|7z)\b", re.I)
_URI_PASSWORD = re.compile(r"://[^/@\s'\"]*:[^@\s'\"]*@")
_DB_URI = re.compile(r"^[\"']?(postgres(ql)?|mongodb(\+srv)?|mysql|redis)://")
# the upload is refused unless the rclone remote is an encrypting (crypt) remote
_CRYPT_GUARD = re.compile(r"[!=]=?\s*[\"']?crypt[\"']?\s*\]|[\"']crypt[\"']\s*[!=]=")
_REFUSAL = re.compile(r"\bexit\s+[1-9]|\breturn\s+[1-9]|\brefus|\babort", re.I)


def _assigned(data: str, var: str) -> str | None:
    values = re.findall(rf"^\s*(?:export\s+|local\s+|readonly\s+)?{re.escape(var)}=(.*)$", data, re.M)
    return values[-1].strip() if values else None


def _passwordless_uri(data: str, segment: str, cred: re.Match) -> bool:
    """The connection argument carries no password: a URI without userinfo password, or a variable
    holding such a URI / derived from a credentialed URI by stripping its password."""
    text = cred.group(0).strip()
    if _DB_URI.match(text):
        return not _URI_PASSWORD.search(text)
    if text.startswith("-"):
        if not text.startswith("--uri"):
            return False
        following = re.match(r"[=\s]*([\"']?\S+)", segment[cred.end():])
        text = following.group(1) if following else ""
        if _DB_URI.match(text):
            return not _URI_PASSWORD.search(text)
    var = re.match(r"[\"']?\$\{?(\w+)", text)
    if var is None or "PASS" in var.group(1).upper():
        return False
    value = _assigned(data, var.group(1))
    if value is None:
        return False
    if re.search(r"\b(sed|awk|perl|cut)\b[^\n]*@", value) or re.search(r"\$\{\w+(#|%|/)[^}]*@", value):
        return True
    return bool(_DB_URI.match(value)) and not _URI_PASSWORD.search(value)


def _shell(data: str) -> bool:
    first = data.lstrip()[:80]
    return first.startswith("#!") and re.search(r"\b(sh|bash|zsh|ksh|dash)\b", first.splitlines()[0] if first else "") is not None


@text(_SHELL_NAME)
def backup_scripts(ctx: Ctx, name: str, data: str) -> None:
    if TEST_PATH.search(name) or (not re.search(r"\.(sh|bash|zsh|ksh)$", name, re.I) and not _shell(data)):
        return
    lines = _expand_vars(_logical_lines(data))
    encrypted = bool(_ENCRYPT.search(data))
    crypt_remotes = set(re.findall(r"\b(\w*crypt\w*):", data))
    code = "\n".join(line for line in data.splitlines() if not line.lstrip().startswith("#"))
    backup_context = bool(_BACKUP_CMD.search(code))
    crypt_guarded = bool(_CRYPT_GUARD.search(code) and _REFUSAL.search(code))
    for number, line, expanded in lines:
        if not line.strip():
            continue
        col = len(line) - len(line.lstrip()) + 1
        artifact = backup_context or bool(_BACKUP_HINT.search(expanded))
        tool = _ARCHIVE_OR_UPLOAD.search(line)
        if tool and (artifact or tool.group(1) in ("tar", "zip", "7z", "restic", "borg", "duplicity")):
            cleaned = re.sub(r"--exclude(=|\s+)['\"]?\S+", " ", expanded)
            cleaned = re.sub(r"(>|2>)\s*\S+", " ", cleaned)
            secret = _SECRET_FILE.search(cleaned)
            if secret and not re.search(r"^\s*(echo|printf|log|rm|chmod|test|\[|if|source|\.)\b", line):
                ctx.text_hit("leas-backup-script-exposure", name, number, col, f"file:{secret.group(2)}",
                             "backup-archive-or-upload", _origin(name))
                continue
        upload = _UPLOAD.search(expanded)
        if upload:
            if not artifact:
                continue  # deploying units/config or pushing static files is not a backup upload
            remote = re.search(r"\s([\w.-]+):(\S*)", expanded[upload.end():] + " ")
            remote_name = remote.group(1) if remote else ""
            if "crypt" in remote_name.lower() or remote_name in crypt_remotes:
                continue
            if crypt_guarded and upload.group(1).startswith("rclone"):
                continue
            if encrypted and re.search(r"\.(gpg|age|enc|aes)\b|\$\{?\w*(ENC|CRYPT|GPG|AGE)\w*", expanded, re.I):
                continue
            if encrypted and not re.search(r"\.(sql|dump|gz|tar|tgz|zip|bak|archive|bson)\b", expanded):
                continue
            if re.search(r"--sse\b|--sse-kms", expanded) and "aws" in expanded:
                continue
            ctx.text_hit("leas-backup-script-exposure", name, number, col, "file:backup-archive",
                         f"unencrypted-upload:{upload.group(1).split()[0]}", _origin(name))
            continue
        if _DUMP.search(line) and not re.match(r"^\s*(echo|printf|#|command\s+-v|which|type)\b", line):
            segment = re.split(r"\|\|?|;|&&", line[_DUMP.search(line).start():])[0]
            if re.search(r"--(defaults(-extra)?-file|login-path)\b", segment):
                continue  # credentials come from an option file, not argv
            cred = _ARGV_CRED.search(segment)
            if cred and not re.search(r"--password\s*$|-p\s*$", cred.group(0)) and not _passwordless_uri(data, segment, cred):
                ctx.text_hit("leas-backup-script-exposure", name, number, col, "env:database-credentials",
                             f"argv:{_DUMP.search(line).group(1)}", _origin(name))


@text(_SHELL_NAME)
def shell_privilege_swallow(ctx: Ctx, name: str, data: str) -> None:
    if TEST_PATH.search(name) or (not re.search(r"\.(sh|bash|zsh|ksh)$", name, re.I) and not _shell(data)):
        return
    from .semantic_rules_data import _PRIV_SQL
    for number, line in _logical_lines(data):
        if _PRIV_SQL.search(line) and re.search(r"\|\|\s*(true|:|echo\b)|;\s*true\s*$|2>\s*/dev/null\s*$", line):
            ctx.text_hit("leas-migration-swallows-privilege-errors", name, number, 1, "literal:privilege-sql",
                         "shell:error-ignored", "operator")


@text(r"\.sql$")
def sql_privilege_swallow(ctx: Ctx, name: str, data: str) -> None:
    if TEST_PATH.search(name):
        return
    from .semantic_rules_data import swallowing_do_blocks
    for offset in swallowing_do_blocks(data):
        line = data.count("\n", 0, offset) + 1
        ctx.text_hit("leas-migration-swallows-privilege-errors", name, line, 1, "literal:privilege-sql",
                     "sql:exception-swallowed", "operator")


_PY_SECRET = re.compile(r"(api_?key|apikey|secret|token|signature|password|passwd|hmac|digest|x-api-key|x-\w+-(token|signature))",
                        re.I)
# an assigned expression that yields a secret: a secret-named header/env/key lookup or a MAC/digest computation
_PY_SECRET_VALUE = re.compile(r"(\.get|environ|getenv|headers|\[)\s*\(?\s*['\"][^'\"]*(api[_-]?key|apikey|secret|token|signature|"
                              r"password|hmac)[^'\"]*['\"]|\bhmac\.(new|digest)\(|\.(hex)?digest\(\)", re.I)


@text(r"\.py$")
def python_key_compare(ctx: Ctx, name: str, data: str) -> None:
    if TEST_PATH.search(name) or re.search(r"(^|/)test_\w+\.py$|_test\.py$", name):
        return
    assigned: dict[str, str] = {}
    for line in data.splitlines():
        assign = re.match(r"^\s*([A-Za-z_]\w*)\s*(?::\s*[\w\[\], |.]+)?=(?!=)\s*(.+)$", line.split("#", 1)[0])
        if assign:
            assigned[assign.group(1)] = assign.group(2)
    for number, line in enumerate(data.splitlines(), 1):
        code = line.split("#", 1)[0]
        for match in re.finditer(r"([\w.\[\]'\"()-]+)\s*(==|!=)\s*([\w.\[\]'\"()-]+)", code):
            left, right = match.group(1), match.group(3)
            if any(re.fullmatch(r"(None|True|False|\d+|['\"].*['\"]|len\(.*\))", side) for side in (left, right)):
                continue
            # a bare variable is judged by the expression it was assigned from
            evidence = [assigned.get(side, "") if re.fullmatch(r"[A-Za-z_]\w*", side) else "" for side in (left, right)]
            if not (_PY_SECRET.search(left) or _PY_SECRET.search(right) or any(_PY_SECRET_VALUE.search(e) for e in evidence)):
                continue
            if re.search(r"(type|kind|name|len|count|status|header_name|_id)\b", left + " " + right, re.I):
                continue
            if "compare_digest" in line:
                continue
            ctx.text_hit("leas-python-key-compare", name, number, match.start() + 1, "header:api-key",
                         f"compare:{match.group(2)}", "public")
