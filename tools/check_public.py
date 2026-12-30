"""Check a clean LEAS release tree and optional wheel against private identifiers on stdin."""

import argparse
import re
import stat
import sys
import tomllib
from pathlib import Path
from zipfile import BadZipFile, ZipFile

ROOT = Path(__file__).resolve().parents[1]
MAX_FILE = 4 * 1024 * 1024
# The bundled rules also contain a regex group immediately after the profile prefix.
PROFILE = re.compile(r"[a-z]:/users(?=/)|/(?:home|users)/(?!\(\?)[^/\r\n]+/", re.IGNORECASE)


class Rejected(Exception):
    """Safe diagnostic: do not print private paths, identifiers or file contents."""


def normalize(text: str) -> str:
    return text.casefold().replace("\\\\", "/").replace("\\", "/")


def check_text(text: str, markers: tuple[str, ...]) -> None:
    folded = normalize(text)
    if "\0" in text or PROFILE.search(folded) or any(term in folded for term in markers):
        raise Rejected("Binary data, a user profile path or a private identifier was found.")


def check_tree(root: Path, markers: tuple[str, ...]) -> tuple[int, str, set[str]]:
    names: set[str] = set()
    pending = [root]
    while pending:
        folder = pending.pop()
        for entry in folder.iterdir():
            if folder == root and entry.name == ".git":
                continue
            relative = entry.relative_to(root).as_posix()
            check_text(relative, markers)
            info = entry.lstat()
            if stat.S_ISLNK(info.st_mode) or (
                getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            ):
                raise Rejected("Linked entries are not release inputs.")
            if stat.S_ISDIR(info.st_mode):
                pending.append(entry)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_FILE:
                names.add(relative)
            else:
                raise Rejected("Unexpected file type, link count or size.")

    inventory = "tools/public-files.txt"
    if inventory not in names:
        raise Rejected("Missing publication inventory.")
    expected: list[str] = []
    for line in (root / inventory).read_text("utf-8").splitlines():
        directory, *files = line.split()
        expected.extend(name if directory == "." else f"{directory}/{name}" for name in files)
    if sorted(expected) != sorted(names):
        raise Rejected("Missing or unexpected release files. Compare the clean tree to the inventory.")
    for name in names:
        check_text((root / name).read_bytes().decode("utf-8"), markers)
    config = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))
    runtime = {name.removeprefix("src/") for name in names if name.startswith("src/")}
    return len(names), config["project"]["version"], runtime


def check_wheel(wheel: Path, version: str, runtime: set[str], markers: tuple[str, ...]) -> int:
    metadata = {"METADATA", "WHEEL", "RECORD", "entry_points.txt", "top_level.txt",
                "licenses/LICENSE.md", "licenses/COMMERCIAL-LICENSE.md", "licenses/NOTICE"}
    expected = runtime | {f"leas-{version}.dist-info/{item}" for item in metadata}
    check_text(wheel.name, markers)
    with ZipFile(wheel) as archive:
        if archive.comment or sorted(archive.namelist()) != sorted(expected):
            raise Rejected("Wheel members do not match the expected runtime and metadata.")
        for entry in archive.infolist():
            if entry.file_size > MAX_FILE or entry.comment or entry.extra:
                raise Rejected("Unexpected wheel member size or auxiliary data.")
            check_text(entry.filename, markers)
            check_text(archive.read(entry).decode("utf-8"), markers)
    return len(expected)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel", type=Path, help="Also check this wheel outside the checkout.")
    args = parser.parse_args()
    try:
        if sys.stdin.isatty():
            raise Rejected("Pipe a nonempty UTF-8 list of private identifiers, one per line.")
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536:
            raise Rejected("Identifier list exceeds 64 KiB.")
        markers = tuple(normalize(line.strip()) for line in raw.decode("utf-8-sig").splitlines()
                        if line.strip())
        if not markers:
            raise Rejected("No private identifiers supplied.")
        count, version, runtime = check_tree(ROOT, markers)
        members = check_wheel(args.wheel, version, runtime, markers) if args.wheel else None
    except Rejected as error:
        parser.error(str(error))
    except (OSError, ValueError, KeyError, TypeError, BadZipFile, RuntimeError):
        parser.error("Cannot validate all release inputs. Check the source, encoding and wheel.")
    print(f"Checked {count} source files; wheel members: {members if members is not None else 'not checked'}.")


if __name__ == "__main__":
    main()
