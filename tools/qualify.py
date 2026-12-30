"""Check a fresh installation against reviewed inputs, not the application tree."""

import argparse
import hashlib
import json
import platform
import sqlite3
import subprocess
import sys
import sysconfig
import tomllib
from importlib import metadata
from pathlib import Path
from zipfile import ZipFile


def digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--wheel-sha256", required=True)
    parser.add_argument("--policy-fingerprint", required=True)
    args = parser.parse_args()
    if not sys.flags.isolated or sys.prefix == sys.base_prefix:
        parser.error("Run with the isolated virtual environment interpreter and -I.")
    if digest(args.wheel) != args.wheel_sha256:
        parser.error("Wheel digest does not match the reviewed artifact.")

    repo = Path(__file__).resolve().parents[1]
    project = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    site = Path(sysconfig.get_path("purelib")).resolve()
    launcher = Path(sysconfig.get_path("scripts")) / ("leas.exe" if sys.platform == "win32" else "leas")
    dist = metadata.distribution("leas")
    if (
        not site.is_relative_to(Path(sys.prefix).resolve())
        or dist.locate_file("").resolve() != site
        or not launcher.resolve(strict=True).is_relative_to(Path(sys.prefix).resolve())
        or dist.version != project["version"]
        or [e.value for e in dist.entry_points if e.group == "console_scripts" and e.name == "leas"]
        != [project["scripts"]["leas"]]
    ):
        parser.error("Unexpected LEAS installation or entry point.")

    src = repo / "src"
    inputs = {
        path.relative_to(src).as_posix(): path
        for path in (src / "leas").rglob("*")
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    }
    with ZipFile(args.wheel) as wheel:
        info = f"leas-{dist.version}.dist-info/"
        notices = ("LICENSE.md", "COMMERCIAL-LICENSE.md", "NOTICE")
        metadata_files = ("METADATA", "entry_points.txt", "WHEEL", "top_level.txt",
                          *(f"licenses/{name}" for name in notices))
        expected = set(inputs) | {info + name for name in (*metadata_files, "RECORD")}
        if sorted(wheel.namelist()) != sorted(expected):
            parser.error("Unexpected wheel contents.")
        for name, source in inputs.items():
            installed = (site / name).resolve(strict=True)
            if not installed.is_relative_to(site) or not (
                source.read_bytes() == wheel.read(name) == installed.read_bytes()
            ):
                parser.error("Source, wheel and installed package do not match.")
        for name in metadata_files:
            if wheel.read(info + name) != (site / info / name).read_bytes():
                parser.error("Installed distribution metadata differs from the wheel.")
        for name in notices:
            if wheel.read(info + "licenses/" + name) != (repo / name).read_bytes():
                parser.error("Packaged license or attribution differs from the source.")

    from leas import engine

    if Path(engine.__file__).resolve() != site / "leas" / "engine.py":
        parser.error("Unexpected LEAS import location.")
    policy = engine.load_policy()
    if policy.fingerprint != args.policy_fingerprint:
        parser.error("Unexpected policy fingerprint.")
    try:
        doctor = subprocess.run([launcher, "doctor"], capture_output=True, timeout=30, check=True)
        result = json.loads(doctor.stdout)
    except OSError as error:
        if getattr(error, "winerror", None) == 4551:
            parser.error("Windows Application Control blocked the launcher (4551); do not promote.")
        parser.error("The operating system could not start the installed launcher; do not promote.")
    except (subprocess.SubprocessError, ValueError):
        parser.error("Installed launcher failed or returned invalid JSON; do not promote.")
    if not isinstance(result, dict) or result.get("built_in_methods") != list(engine.CHECKS):
        parser.error("Installed launcher and engine disagree.")
    integrations = result.get("scanner_integrations")
    if not integrations or any(item.get("status") != "implemented" for item in integrations):
        parser.error("An installed scanner integration is unavailable.")
    print(json.dumps({
        "leas": dist.version, "wheel_sha256": args.wheel_sha256,
        "policy_fingerprint": policy.fingerprint, "package_files": len(inputs),
        "launcher_sha256": digest(launcher), "python": platform.python_version(),
        "system": platform.system(), "architecture": platform.machine(), "sqlite": sqlite3.sqlite_version,
        "locks": {p.name: digest(p) for p in (repo / "requirements").glob("*.txt")},
        "installed": {d.name: d.version for d in metadata.distributions(path=[str(site)])},
    }, sort_keys=True))


if __name__ == "__main__":
    main()
