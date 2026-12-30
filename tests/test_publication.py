"""Run the offline publication check on disposable sources and wheel members."""

import shutil
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "checkout"
    tools = root / "tools"
    tools.mkdir(parents=True)
    shutil.copyfile(Path(__file__).parents[1] / "tools" / "check_public.py", tools / "check_public.py")
    (root / "pyproject.toml").write_bytes(b'[project]\nversion = "1.0"\n')
    (root / "README.md").write_bytes(b"Public examples")
    (tools / "public-files.txt").write_bytes(
        b". README.md pyproject.toml\ntools check_public.py public-files.txt\n"
    )
    return root


def check(
    tree: Path, *args: str, markers: bytes = b"sample-tenant\n",
) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(
        [sys.executable, "-I", "-B", str(tree / "tools" / "check_public.py"), *args],
        input=markers, capture_output=True, timeout=15,
    )
    assert b"sample-tenant" not in (result.stdout + result.stderr).lower()
    return result


def test_requires_identifiers_and_checks_existing_text(tree: Path) -> None:
    assert check(tree).returncode == 0
    assert check(tree, markers=b"\n ").returncode == 2
    profile = b"\\".join((b"Z:", b"Users", b"demo", b"project"))
    for content in (b"Sample-Tenant", profile, b"binary\0", b"\xff"):
        (tree / "README.md").write_bytes(content)
        assert check(tree).returncode == 2


def test_rejects_unlisted_modules_and_fixture_output_and_missing_files(tree: Path) -> None:
    for name in ("src/leas/notes.py", "tests/fixtures/extra.json", "reports/sample-tenant.html"):
        extra = tree / name
        extra.parent.mkdir(parents=True)
        extra.write_bytes(b"unreviewed")
        assert check(tree).returncode == 2
        extra.unlink()
    (tree / "README.md").unlink()
    assert check(tree).returncode == 2


def test_rejects_linked_source(tree: Path) -> None:
    (tree.parent / "alias").hardlink_to(tree / "README.md")
    assert check(tree).returncode == 2


def test_checks_archive_metadata_members_and_contents(tree: Path) -> None:
    wheel = tree.parent / "example.whl"
    prefix = "leas-1.0.dist-info/"
    for body, extra, omit_notice, code in ((b"public", None, False, 0), (b"sample-tenant", None, False, 2),
                                          (b"public", "audit.json", False, 2), (b"public", None, True, 2)):
        with ZipFile(wheel, "w") as archive:
            for name in ("WHEEL", "RECORD", "top_level.txt", "entry_points.txt",
                         "licenses/LICENSE.md", "licenses/NOTICE"):
                archive.writestr(prefix + name, b"")
            if not omit_notice:
                archive.writestr(prefix + "licenses/COMMERCIAL-LICENSE.md", b"")
            archive.writestr(prefix + "METADATA", body)
            if extra:
                archive.writestr(prefix + extra, b"{}")
        assert check(tree, "--wheel", str(wheel)).returncode == code
