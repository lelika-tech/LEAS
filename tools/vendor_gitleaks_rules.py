"""Regenerate the packaged Gitleaks rules from the upstream default configuration.

LEAS cannot extend the Gitleaks default configuration (``[extend] useDefault = true``)
because that also inherits its path allowlists: files such as ``node_modules/``,
``bootstrap*.js`` or ``*.svg`` would be skipped, so the scanned application could keep a
secret out of the scan by where it places it. This script copies the upstream rules and
keeps only content-based allowlists (placeholder regexes and stopwords). Every allowlist
that refers to paths is removed whole, so no AND-condition allowlist becomes broader.

LEAS_ALLOWLISTS adds the few LEAS-authored allowlists on top. Each one is scoped to a single
rule and matches the secret value only, never a path, and it must stay narrower than the rule.
The LEAS rules in tools/gitleaks-leas-rules.toml may carry allowlists of their own (the
connection-string rules skip placeholder passwords, the Payload secret rule skips code-shaped
values). They are copied the same way, and the script refuses one that refers to paths instead
of dropping it silently.

Usage (networked machine, then review the diff):
    python tools/vendor_gitleaks_rules.py UPSTREAM_GITLEAKS_TOML
where UPSTREAM_GITLEAKS_TOML is config/gitleaks.toml from the pinned Gitleaks tag.
"""

from __future__ import annotations

import hashlib
import sys
import tomllib
from pathlib import Path

UPSTREAM_TAG = "v8.30.1"
UPSTREAM_SHA256 = "e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf"
ASSETS = Path(__file__).resolve().parents[1] / "src" / "leas" / "scanners" / "assets" / "gitleaks"
LEAS_RULES = Path(__file__).resolve().parent / "gitleaks-leas-rules.toml"
OUTPUT = ASSETS / "leas-gitleaks.toml"

# Stripe publishable keys are public by design (they ship in client code). The generic rule
# reports them when they are assigned to a key-like name such as STRIPE_KEY; the Stripe
# secret and restricted keys (sk_ and rk_) are matched by their own rule and stay reported.
LEAS_ALLOWLISTS: dict[str, list[dict[str, object]]] = {
    "generic-api-key": [
        {
            "description": "Stripe publishable keys (pk_live_, pk_test_) are public by design",
            "regexes": ["^pk_(?:live|test)_[A-Za-z0-9]+$"],
        },
        {
            # The whole value must be made of ordinary words and one of them must say that it is not
            # real. A single part with random characters, such as test-9fK2xQ, keeps it reported.
            "description": "Values that say they are made up, such as test-secret-key or your_api_key",
            "regexes": ["(?i)^(?:[a-z]{1,14}[-_])*(?:test|testing|example|sample|dummy|fake|mock|changeme|placeholder|your)(?:[-_](?:[a-z]{1,14}|[0-9]{1,3}))*$"],
        },
        {
            "description": "Counting sequences such as 1234567890abcdef and abc123def456",
            "regexes": [
                "(?i)^(?:[a-z]{1,4}[._-])?(?:abcdefghijklmnopqrstuvwxyz|abcdefghijklmnop|abcdefghij|abcdefgh|abcdef|abcd|abc|def|ghi|0123456789|1234567890|123456789|12345678|1234567|123456|12345|1234|123|456|789)+$",
                "(?i)^a1b2c3d4e5f6[0-9a-f]*$",
            ],
        },
        {
            # 24 hexadecimal digits that start with a time from 2004 to 2038, after the name "id".
            "description": "MongoDB record IDs are not keys",
            "regexTarget": "match",
            "regexes": ["(?i)[^a-z0-9_]_?id[\"']?\\s*[:=]\\s*[\"']?[4-7][0-9a-f]{23}[\\s\"';]?$"],
        },
    ],
    "stripe-access-token": [
        {
            "description": "Counting sequences and filler in place of a key",
            "regexes": ["(?i)^(?:sk|rk)_(?:test|live)_[0-9a-z]{0,4}(?:abcdefgh[a-z]{0,18}|1234567890[0-9a-z]{0,20}|x{8,}|0{8,})$"],
        },
    ],
}


def _string(value: str) -> str:
    if "'''" in value or "\n" in value:
        raise SystemExit(f"Cannot emit {value!r} as a literal string.")
    return f"'''{value}'''"


def _value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return "[\n" + "".join(f"    {_string(item)},\n" for item in value) + "]"
    raise SystemExit(f"Unsupported value {value!r}.")


def _table(lines: list[str], header: str, table: dict[str, object]) -> None:
    lines.append(header)
    nested = []
    for key, value in table.items():
        if isinstance(value, list) and value and all(isinstance(item, dict) for item in value):
            nested.append((key, value))
        else:
            lines.append(f"{key} = {_value(value)}")
    for key, items in nested:
        for item in items:
            _table(lines, f"[[{header.strip('[]')}.{key}]]", item)
    lines.append("")


def build(upstream: bytes) -> str:
    if hashlib.sha256(upstream).hexdigest() != UPSTREAM_SHA256:
        raise SystemExit("The upstream file does not match the pinned Gitleaks configuration.")
    config = tomllib.loads(upstream.decode("utf-8"))
    leas = tomllib.loads(LEAS_RULES.read_text(encoding="utf-8"))
    if set(config) - {"title", "minVersion", "allowlist", "rules"}:
        raise SystemExit("The upstream configuration has unexpected top-level keys.")
    for rule in leas["rules"]:
        if any("paths" in entry for entry in rule.get("allowlists", [])):
            raise SystemExit(f"The LEAS rule {rule['id']} has a path allowlist.")
    lines = [
        "# Generated by tools/vendor_gitleaks_rules.py; do not edit by hand.",
        f"# Rules from the Gitleaks {UPSTREAM_TAG} default configuration",
        "# (https://github.com/gitleaks/gitleaks, MIT License, Copyright (c) 2019 Zachary Rice),",
        "# with every path-based allowlist removed, followed by the LEAS rules. LEAS adds one",
        "# allowlist to generic-api-key for public Stripe publishable keys (LEAS_ALLOWLISTS), and",
        "# the LEAS connection-string and Payload secret rules carry allowlists for placeholder",
        "# passwords and code-shaped values (tools/gitleaks-leas-rules.toml).",
        "",
        f"title = {_string('LEAS secret detection rules')}",
        f"minVersion = {_string(config['minVersion'])}",
        "",
    ]
    glob = {k: v for k, v in config["allowlist"].items() if k in ("description", "regexes", "stopwords")}
    if set(config["allowlist"]) - {"description", "paths", "regexes", "stopwords"}:
        raise SystemExit("The upstream global allowlist has unexpected keys.")
    _table(lines, "[allowlist]", glob)
    ids = set()
    for rule in config["rules"] + leas["rules"]:
        if rule["id"] in ids:
            raise SystemExit(f"Duplicate rule {rule['id']}.")
        ids.add(rule["id"])
        rule = dict(rule)
        allowlists = [entry for entry in rule.pop("allowlists", []) if "paths" not in entry]
        allowlists.extend(LEAS_ALLOWLISTS.get(rule["id"], []))
        if allowlists:
            rule["allowlists"] = allowlists
        _table(lines, "[[rules]]", rule)
    if set(LEAS_ALLOWLISTS) - ids:
        raise SystemExit("A LEAS allowlist refers to a rule that does not exist.")
    return "\n".join(lines)


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    text = build(Path(sys.argv[1]).read_bytes())
    parsed = tomllib.loads(text)
    if "paths" in parsed["allowlist"] or any(
        "paths" in entry for rule in parsed["rules"] for entry in rule.get("allowlists", [])
    ):
        raise SystemExit("A path allowlist survived generation.")
    OUTPUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"Wrote {OUTPUT.name}: {len(parsed['rules'])} rules.")


if __name__ == "__main__":
    main()
