"""Gitleaks and public Stripe publishable keys.

A Stripe publishable key (pk_live_..., pk_test_...) is public by design: it ships in client
code. The generic-api-key rule used to report one that was assigned to a key-like name such as
STRIPE_PUBLISHABLE_KEY. The packaged configuration now allowlists exactly the secret shape
^pk_(live|test)_<alphanumerics>$ on that one rule. Secret and restricted keys (sk_, rk_), every
other secret and the LEAS rules are reported as before.

The live tests run the real Gitleaks and are skipped unless LEAS_TEST_GITLEAKS names the
executable. Every secret-like value is built at run time from fragments, so no file of this
repository holds a realistic secret.
"""

from __future__ import annotations

import hashlib
import re
import runpy
import tomllib
from importlib.resources import files
from pathlib import Path

import pytest
from scanner_support import live_tool, register, run_method

from leas.models import Method, Observation, ToolId, ToolRegistration
from leas.scanners import gitleaks as gitleaks_adapter

ASSET = files("leas.scanners").joinpath("assets", "gitleaks", "leas-gitleaks.toml")
GENERATOR = Path(__file__).resolve().parents[1] / "tools" / "vendor_gitleaks_rules.py"
ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
PK, SK, RK = "pk" + "_", "sk" + "_", "rk" + "_"
LIVE, TEST = "live" + "_", "test" + "_"
STRIPE_ALLOWLIST = re.compile(
    r"\[\[rules\.allowlists\]\]\ndescription = '''Stripe publishable keys[^\n]*'''\n"
    r"regexes = \[\n    '''[^\n]*''',\n\]\n"
)


def token(label: str, length: int, alphabet: str = ALNUM) -> str:
    """A deterministic, high-entropy string that does not depend on the random module."""
    text = ""
    block = 0
    while len(text) < length:
        digest = hashlib.sha256(f"{label}/{block}".encode()).digest()
        text += "".join(alphabet[byte % len(alphabet)] for byte in digest)
        block += 1
    return text[:length]


def publishable_files() -> dict[str, str]:
    """Public keys in the shapes seen in real projects; none of them may be reported."""
    return {
        ".env": f"STRIPE_PUBLISHABLE_KEY={PK}{LIVE}{token('p1', 24)}\n",
        "web/.env.production": f"NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY={PK}{LIVE}{token('p2', 99)}\n",
        "web/.env.local": f"STRIPE_PUBLISHABLE_KEY={PK}{TEST}{token('p3', 99)}\n",
        "api/.env.example": f'STRIPE_PUBLISHABLE_KEY="{PK}{LIVE}{token("p4", 99)}"\n',
        "web/src/stripe.js": f'const config = {{ publishableKey: "{PK}{LIVE}{token("p5", 99)}" }};\n',
        "web/config.json": f'{{"stripeKey": "{PK}{TEST}{token("p6", 24)}"}}\n',
        "deploy/values.yml": f"stripe_api_key: {PK}{LIVE}{token('p7', 24)}\n",
        "web/.env.development": f"VITE_STRIPE_KEY={PK}{TEST}{token('p8', 24)}\n",
    }


def secret_files() -> dict[str, str]:
    """Values that must keep being reported, including near misses of the allowlisted shape."""
    return {
        "secrets/sk-live.env": f"STRIPE_SECRET_KEY={SK}{LIVE}{token('s1', 99)}\n",
        "secrets/sk-test.env": f"STRIPE_SECRET_KEY={SK}{TEST}{token('s2', 99)}\n",
        "secrets/rk-live.env": f"STRIPE_RESTRICTED_KEY={RK}{LIVE}{token('s3', 99)}\n",
        "secrets/sk-bare.txt": f"{SK}{LIVE}{token('s4', 99)}\n",
        "secrets/sk-generic-name.env": f"API_KEY={SK}{LIVE}{token('s5', 24)}\n",
        "secrets/whsec.env": f"STRIPE_WEBHOOK_SECRET=whsec{'_'}{token('s6', 40)}\n",
        "secrets/pk-other.env": f"API_KEY={PK}other{'_'}{token('s7', 24)}\n",
        "secrets/pk-punctuation.env": f"API_KEY={PK}{LIVE}{token('s8', 12)}-{token('s9', 12)}\n",
        "secrets/pk-underscore.env": f"PASSWORD={PK}{LIVE}{token('s10', 12)}_{token('s11', 12)}\n",
        "secrets/pk-uppercase.env": f"API_KEY={PK.upper()}{LIVE.upper()}{token('s12', 24)}\n",
        "secrets/generic.env": f"API_KEY={token('s13', 40)}\n",
        "secrets/aws.env": f"AWS_ACCESS_KEY_ID=AK{'IA'}{token('s14', 16, BASE32)}\n",
        "secrets/github.env": f"GITHUB_TOKEN=gh{'p_'}{token('s15', 36)}\n",
        "secrets/leas-postgres.env": f"DATABASE_URL=postgres{'://'}app:{token('s16', 10)}@db.internal/app\n",
        "secrets/leas-mongodb.env": f"MONGO_URL=mongodb{'://'}app:{token('s17', 10)}@db.internal/app\n",
        "secrets/leas-payload.env": f"PAYLOAD_{'SECRET'}={token('s18', 16)}\n",
        # A public key next to real secrets: only the public key (line 1) is suppressed.
        "secrets/mixed.env": (
            f"STRIPE_PUBLISHABLE_KEY={PK}{LIVE}{token('s19', 24)}\n"
            f"DB_PASSWORD={token('s20', 24)}\n"
            f"STRIPE_SECRET_KEY={SK}{LIVE}{token('s21', 24)}\n"
        ),
    }


EXPECTED = {
    "secrets/sk-live.env": {("stripe-access-token", 1)},
    "secrets/sk-test.env": {("stripe-access-token", 1)},
    "secrets/rk-live.env": {("stripe-access-token", 1)},
    "secrets/sk-bare.txt": {("stripe-access-token", 1)},
    "secrets/sk-generic-name.env": {("stripe-access-token", 1)},
    "secrets/whsec.env": {("generic-api-key", 1)},
    "secrets/pk-other.env": {("generic-api-key", 1)},
    "secrets/pk-punctuation.env": {("generic-api-key", 1)},
    "secrets/pk-underscore.env": {("generic-api-key", 1)},
    "secrets/pk-uppercase.env": {("generic-api-key", 1)},
    "secrets/generic.env": {("generic-api-key", 1)},
    "secrets/aws.env": {("aws-access-token", 1)},
    "secrets/github.env": {("github-pat", 1)},
    "secrets/leas-postgres.env": {("leas-postgres-uri-credentials", 1)},
    "secrets/leas-mongodb.env": {("leas-mongodb-uri-credentials", 1)},
    "secrets/leas-payload.env": {("leas-payload-secret-literal", 1)},
    "secrets/mixed.env": {("generic-api-key", 2), ("stripe-access-token", 3)},
}


def plant(root: Path, planted: dict[str, str]) -> Path:
    for name, text in planted.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def reported(
    project: Path, registration: ToolRegistration, tmp: Path
) -> dict[str, set[tuple[str, int | None]]]:
    outcome = run_method(Method.GITLEAKS, project, registration, tmp)
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED, outcome.evidence.detail
    found: dict[str, set[tuple[str, int | None]]] = {}
    for finding in outcome.findings:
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


def test_publishable_key_allowlist_is_scoped_to_the_generic_rule_and_the_secret_value() -> None:
    config = tomllib.loads(ASSET.read_text("utf-8"))
    holders = {
        rule["id"]: [
            entry for entry in rule.get("allowlists", [])
            if any(PK in pattern for pattern in entry.get("regexes", []))
        ]
        for rule in config["rules"]
    }
    assert {rule: entries for rule, entries in holders.items() if entries}.keys() == {"generic-api-key"}
    assert not any(PK in pattern for pattern in config["allowlist"].get("regexes", []))
    (entry,) = holders["generic-api-key"]
    # No regexTarget (the secret value itself), stopwords, paths, commits or condition.
    assert set(entry) == {"description", "regexes"}
    (pattern,) = entry["regexes"]
    allowed = re.compile(pattern)
    for value in (
        PK + LIVE + token("a1", 24), PK + TEST + token("a2", 99), PK + LIVE + "A", PK + TEST + "0",
    ):
        assert allowed.search(value), "a publishable key shape is no longer allowlisted"
    for value in (
        SK + LIVE + token("a3", 24), SK + TEST + token("a4", 24), RK + LIVE + token("a5", 24),
        PK + "other_" + token("a6", 24), PK + LIVE, PK + TEST,
        PK + LIVE + token("a7", 12) + "-" + token("a8", 12),
        PK + LIVE + token("a9", 12) + "_" + token("a10", 12),
        PK + LIVE + token("a11", 12) + "=",
        PK.upper() + LIVE.upper() + token("a12", 24),
        "x" + PK + LIVE + token("a13", 24), PK + LIVE + token("a14", 24) + " ",
    ):
        assert allowed.search(value) is None, "the allowlist became broader than a publishable key"


def test_packaged_asset_carries_the_allowlists_the_generator_defines() -> None:
    if not GENERATOR.is_file():
        pytest.skip("tools/vendor_gitleaks_rules.py is not part of this checkout.")
    # run_path never runs main(): the generator only does that as __main__.
    defined = runpy.run_path(str(GENERATOR))["LEAS_ALLOWLISTS"]
    rules = {rule["id"]: rule for rule in tomllib.loads(ASSET.read_text("utf-8"))["rules"]}
    assert defined and set(defined) <= set(rules)
    for rule_id, entries in defined.items():
        assert rules[rule_id]["allowlists"][-len(entries):] == entries
        assert all("paths" not in entry for entry in entries)


# Live tests against the real Gitleaks installation


@pytest.fixture(scope="module")
def registration(tmp_path_factory: pytest.TempPathFactory) -> ToolRegistration:
    executable = live_tool("LEAS_TEST_GITLEAKS")
    return register(ToolId.GITLEAKS, executable, tmp_path_factory.mktemp("gitleaks-register"))


def test_live_publishable_keys_are_not_reported_and_every_other_secret_still_is(
    registration: ToolRegistration, tmp_path_factory: pytest.TempPathFactory
) -> None:
    project = plant(tmp_path_factory.mktemp("stripe-project"), publishable_files() | secret_files())
    found = reported(project, registration, tmp_path_factory.mktemp("stripe-runs"))
    leaked = sorted(set(found) & set(publishable_files()))
    assert not leaked, f"publishable keys were reported: {leaked}"
    assert found == EXPECTED


def test_live_the_publishable_key_cases_are_reported_without_the_allowlist(
    registration: ToolRegistration, tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Control: the same files under the packaged rules minus the one LEAS allowlist. Without
    # it each publishable key is reported by the generic rule, so the test above is not vacuous.
    control, removed = STRIPE_ALLOWLIST.subn("", ASSET.read_text("utf-8"))
    assert removed == 1
    monkeypatch.setattr(gitleaks_adapter, "files", lambda package: StaticAsset(control.encode("utf-8")))
    project = plant(tmp_path_factory.mktemp("stripe-control"), publishable_files())
    found = reported(project, registration, tmp_path_factory.mktemp("stripe-control-runs"))
    assert found == {name: {("generic-api-key", 1)} for name in publishable_files()}
