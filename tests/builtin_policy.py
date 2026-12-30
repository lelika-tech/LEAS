"""Test harness: run LEAS with the packaged policy restricted to its built-in checks.

Built-in check semantics are tested in isolation from scanner requirements, which are
covered with the full packaged policy elsewhere. Production code has no policy override;
this module replaces the loader only inside test processes.
"""

import sys
from importlib.resources import files

import yaml

from leas import engine


def builtin_policy() -> engine.Policy:
    raw = files("leas").joinpath("policy", "baseline.yaml").read_bytes()
    scanners = {method.value for method in engine.SCANNERS}
    items = [item for item in yaml.safe_load(raw) if item["method"] not in scanners]
    return engine.parse_policy(yaml.safe_dump(items, sort_keys=False).encode())


def install() -> engine.Policy:
    policy = builtin_policy()
    engine.load_policy = lambda: policy
    return policy


if __name__ == "__main__":
    install()
    from leas.cli import main

    sys.argv = ["leas", *sys.argv[1:]]
    main()
