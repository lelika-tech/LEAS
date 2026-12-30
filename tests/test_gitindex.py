"""Tracked files read from .git/index without running Git.

Every index here is built byte by byte, so the tests need neither Git nor a real repository.
"""

from __future__ import annotations

import hashlib
import random
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from leas import gitindex
from leas.gitindex import GitIndex, read_index

DAMAGED = "The Git index is damaged or in a format LEAS cannot read."
TOO_LARGE = "The Git index is larger than LEAS reads."
NOT_FILE = "The Git index is not a regular file."
FORMAT = "The object format of this Git repository could not be confirmed."
LINKED = "The .git folder is a link; LEAS does not follow links."
WORKTREE = "This is a Git worktree or submodule; LEAS cannot read its index."
SPLIT = "This Git repository uses a split index, which LEAS cannot read."
SPARSE = "This Git repository uses a sparse index, which LEAS cannot read."
REASONS = {DAMAGED, TOO_LARGE, NOT_FILE, FORMAT, LINKED, WORKTREE, SPLIT, SPARSE}
SHA256_CONFIG = b"[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n"
MARKER = "LEAS_TEST_MARKER"


@dataclass(frozen=True)
class Entry:
    name: bytes
    mode: int = 0o100644
    stage: int = 0
    # The 16-bit extended flags of version 3 and 4; None writes an entry without them.
    extended: int | None = None
    # Overrides for writing deliberately inconsistent entries.
    length: int | None = None
    strip: int | None = None


def varint(value: int) -> bytes:
    """Git's offset varint, as encode_varint in Git's varint.c writes it."""
    groups = [value & 0x7F]
    value >>= 7
    while value:
        value -= 1
        groups.append(0x80 | (value & 0x7F))
        value >>= 7
    return bytes(reversed(groups))


def build(
    entries: list[Entry],
    *,
    version: int = 2,
    hash_size: int = 20,
    extensions: tuple[tuple[bytes, bytes], ...] = (),
    count: int | None = None,
    signature: bytes = b"DIRC",
) -> bytes:
    body = bytearray(signature + struct.pack(">II", version, len(entries) if count is None else count))
    previous = b""
    for entry in entries:
        start = len(body)
        length = min(len(entry.name), 0xFFF) if entry.length is None else entry.length
        flags = entry.stage << 12 | length
        if entry.extended is not None:
            flags |= 0x4000
        body += struct.pack(">10I", 1, 2, 3, 4, 0, 0, entry.mode, 0, 0, 5)
        body += bytes(range(1, hash_size + 1))
        body += struct.pack(">H", flags)
        if entry.extended is not None:
            body += struct.pack(">H", entry.extended)
        if version == 4:
            common = 0
            while common < min(len(previous), len(entry.name)) and previous[common] == entry.name[common]:
                common += 1
            strip = len(previous) - common if entry.strip is None else entry.strip
            body += varint(strip) + entry.name[common:] + b"\0"
        else:
            body += entry.name
            body += bytes(8 - (len(body) - start) % 8)
        previous = entry.name
    for name, payload in extensions:
        body += name + struct.pack(">I", len(payload)) + payload
    digest = hashlib.sha1 if hash_size == 20 else hashlib.sha256
    return bytes(body) + digest(body).digest()


@pytest.fixture
def root(tmp_path: Path) -> Path:
    (tmp_path / ".git").mkdir()
    return tmp_path


def read(root: Path, data: bytes, **options: int) -> GitIndex:
    (root / ".git" / "index").write_bytes(data)
    return read_index(root, **options)


def unknown(reason: str) -> GitIndex:
    return GitIndex("unknown", frozenset(), reason)


def tracked(*names: str) -> GitIndex:
    return GitIndex("read", frozenset(names))


def test_without_git_folder_the_index_is_absent(tmp_path: Path) -> None:
    assert read_index(tmp_path) == GitIndex("absent", frozenset())
    assert read_index(tmp_path / "missing") == GitIndex("absent", frozenset())


def test_only_paths_git_does_not_track_are_listed(root: Path) -> None:
    # vendor/lib is a submodule: Git lists the folder itself, and its own repository decides about its files.
    index = read(root, build([Entry(b"src/app.ts"), Entry(b"vendor/lib", mode=0o160000)]))
    paths = ["src/app.ts", ".env", "src/app.ts.bak", "vendor/lib/key.js", "vendor/library.js"]
    assert gitindex.not_tracked(index, paths) == {".env", "src/app.ts.bak", "vendor/library.js"}


@pytest.mark.parametrize(("platform", "outside"), [("win32", set()), ("darwin", set()), ("linux", {"SRC/App.ts"})])
def test_names_compare_without_case_where_git_does(
    monkeypatch: pytest.MonkeyPatch, platform: str, outside: set[str],
) -> None:
    monkeypatch.setattr(sys, "platform", platform)
    assert gitindex.not_tracked(tracked("src/app.ts"), ["SRC/App.ts"]) == outside


@pytest.mark.parametrize("index", [GitIndex("absent", frozenset()), unknown(DAMAGED)])
def test_nothing_is_marked_without_a_readable_index(index: GitIndex) -> None:
    assert gitindex.not_tracked(index, [".env"]) == frozenset()


def test_a_repository_without_index_tracks_nothing(root: Path) -> None:
    assert read_index(root) == tracked()


def test_version_2_lists_every_kind_of_tracked_entry(root: Path) -> None:
    long_name = "deep/" + "x" * 5000 + ".js"
    entries = [
        Entry(b".gitignore"),
        Entry(b"README.md"),
        Entry(long_name.encode()),
        Entry("docs/\u00f6versikt.md".encode()),
        Entry(b"link", mode=0o120000),
        Entry(b"run.sh", mode=0o100755),
        Entry(b"src/app.js"),
        Entry(b"vendor/lib", mode=0o160000),
    ]
    # Optional extensions (an upper-case first letter) are skipped.
    extensions = ((b"TREE", b"\x01" * 37), (b"UNTR", b""), (b"EOIE", bytes(24)))
    assert read(root, build(entries, extensions=extensions)) == tracked(
        ".gitignore", "README.md", long_name, "docs/\u00f6versikt.md", "link", "run.sh", "src/app.js", "vendor/lib"
    )


def test_version_3_keeps_skip_worktree_and_intent_to_add_entries(root: Path) -> None:
    entries = [Entry(b"a.txt"), Entry(b"new.txt", extended=0x2000), Entry(b"skip.txt", extended=0x4000)]
    assert read(root, build(entries, version=3)) == tracked("a.txt", "new.txt", "skip.txt")


@pytest.mark.parametrize(
    ("version", "extended"), [(2, 0x4000), (3, 0x8000), (3, 0x0001), (4, 0x1000)]
)
def test_extended_flags_git_would_refuse_are_unknown(root: Path, version: int, extended: int) -> None:
    assert read(root, build([Entry(b"a.txt", extended=extended)], version=version)) == unknown(DAMAGED)


def test_version_4_expands_prefix_compressed_names(root: Path) -> None:
    # Values of 128 and more take a second byte, which carries Git's offset of one.
    assert varint(127) == b"\x7f"
    assert varint(128) == b"\x80\x00"
    first = "src/" + "a" * 200 + ".js"
    names = [first, "src/b.js", "src/b.jsx", "src/components/Button.tsx", "tests/x.test.js"]
    entries = [Entry(name.encode(), extended=0x4000 if name == "src/b.jsx" else None) for name in names]
    assert read(root, build(entries, version=4)) == tracked(*names)


@pytest.mark.parametrize(
    "entries",
    [
        [Entry(b"a.txt", strip=1)],
        [Entry(b"ab.txt"), Entry(b"ac.txt", strip=7)],
        [Entry(b"a.txt", length=4)],
        [Entry(b"a.txt", length=0xFFF)],
    ],
)
def test_inconsistent_version_4_names_are_unknown(root: Path, entries: list[Entry]) -> None:
    assert read(root, build(entries, version=4)) == unknown(DAMAGED)


def test_a_name_length_that_misses_the_terminator_is_unknown(root: Path) -> None:
    assert read(root, build([Entry(b"abcdefgh.txt", length=4)])) == unknown(DAMAGED)


@pytest.mark.parametrize(
    "config",
    [
        SHA256_CONFIG,
        b'\xef\xbb\xbf[Extensions]\r\n  ObjectFormat = "SHA256" ; comment\r\n',
        b"[core]\n\tbare = false\n[extensions] objectformat=sha256\n",
    ],
)
def test_a_sha256_repository_is_read(root: Path, config: bytes) -> None:
    (root / ".git" / "config").write_bytes(config)
    entries = [Entry(b"a.txt"), Entry(b"src/b.js")]
    assert read(root, build(entries, hash_size=32)) == tracked("a.txt", "src/b.js")
    assert read(root, build(entries, version=4, hash_size=32)) == tracked("a.txt", "src/b.js")


def test_object_format_and_index_must_agree(root: Path) -> None:
    entries = [Entry(b"a.txt")]
    assert read(root, build(entries, hash_size=32)) == unknown(DAMAGED)
    (root / ".git" / "config").write_bytes(SHA256_CONFIG)
    assert read(root, build(entries)) == unknown(DAMAGED)
    (root / ".git" / "config").write_bytes(b"[extensions]\n\tobjectformat = sha512\n")
    assert read(root, build(entries)) == unknown(FORMAT)


def test_a_checksum_mismatch_is_unknown_without_repeating_the_file(root: Path) -> None:
    data = build([Entry(f"{MARKER}.txt".encode())])
    for position in (len(data) - 1, data.index(MARKER.encode())):
        damaged = bytearray(data)
        damaged[position] ^= 0x01
        result = read(root, bytes(damaged))
        assert result == unknown(DAMAGED)
        assert MARKER not in repr(result)


def test_an_index_written_with_skip_hash_is_read(root: Path) -> None:
    # index.skipHash, which feature.manyFiles turns on, writes zeros instead of the checksum.
    data = build([Entry(b"a.txt")])
    assert read(root, data[:-20] + bytes(20)) == tracked("a.txt")


def test_a_truncated_index_is_unknown(root: Path) -> None:
    data = build([Entry(b"a.txt"), Entry(b"src/b.js")], extensions=((b"TREE", b"\x01" * 9),))
    for size in (0, 76, len(data) - 1):
        assert read(root, data[:size]) == unknown(DAMAGED)
    # Every other cut through the byte-level parser behind read_index, without disk writes.
    for size in range(len(data)):
        assert gitindex._parse(data[:size], 20) == unknown(DAMAGED)


@pytest.mark.parametrize("count", [3, 0xFFFFFFFF])
def test_an_impossible_entry_count_is_unknown(root: Path, count: int) -> None:
    assert read(root, build([Entry(b"a.txt"), Entry(b"b.txt")], count=count)) == unknown(DAMAGED)


@pytest.mark.parametrize(("signature", "version"), [(b"DIRX", 2), (b"DIRC", 1), (b"DIRC", 5)])
def test_a_wrong_signature_or_version_is_unknown(root: Path, signature: bytes, version: int) -> None:
    assert read(root, build([Entry(b"a.txt")], signature=signature, version=version)) == unknown(DAMAGED)


@pytest.mark.parametrize(
    ("extension", "reason"),
    [((b"link", bytes(20)), SPLIT), ((b"sdir", b""), SPARSE), ((b"abcd", b""), DAMAGED)],
)
def test_required_extensions_are_unknown(root: Path, extension: tuple[bytes, bytes], reason: str) -> None:
    data = build([Entry(b"a.txt")], extensions=((b"TREE", b""), extension))
    assert read(root, data) == unknown(reason)


def test_a_sparse_directory_entry_is_unknown(root: Path) -> None:
    entries = [Entry(b"a.txt"), Entry(b"lib/", mode=0o040000)]
    assert read(root, build(entries, version=3)) == unknown(SPARSE)


def test_extensions_that_overrun_the_index_are_unknown(root: Path) -> None:
    data = build([Entry(b"a.txt")], extensions=((b"TREE", b""),))
    body = bytearray(data[:-20])
    body[-4:] = struct.pack(">I", 1)
    assert read(root, bytes(body) + hashlib.sha1(body).digest()) == unknown(DAMAGED)
    body = data[:-20] + b"TRE"
    assert read(root, body + hashlib.sha1(body).digest()) == unknown(DAMAGED)


def test_conflict_stages_are_not_tracked(root: Path) -> None:
    entries = [Entry(b"merge.txt", stage=stage) for stage in (1, 2, 3)] + [Entry(b"ok.txt")]
    assert read(root, build(entries)) == tracked("ok.txt")


@pytest.mark.parametrize("version", [2, 4])
def test_unsafe_names_are_skipped(root: Path, version: int) -> None:
    unsafe = [
        b"", b"/abs.txt", b"a//b.txt", b"./a.txt", b"a/./b.txt", b"../up.txt", b"a/../b.txt", b"a/b/..",
        b"a\\b.txt", b"dir/\xff.txt", b"dir/\xed\xa0\x80.txt",
    ]
    if version == 2:
        unsafe.append(b"nul\0inside.txt")
    # In version 4 the safe name is compressed against an unsafe one before it.
    entries = [Entry(name) for name in unsafe] + [Entry(b"dir/keep.txt")]
    assert read(root, build(entries, version=version)) == tracked("dir/keep.txt")


def test_a_git_file_is_a_worktree_or_submodule(tmp_path: Path) -> None:
    (tmp_path / ".git").write_bytes(b"gitdir: ../elsewhere\n")
    assert read_index(tmp_path) == unknown(WORKTREE)


def test_a_linked_git_folder_is_not_followed(tmp_path: Path) -> None:
    target = tmp_path / "real"
    target.mkdir()
    (target / "index").write_bytes(build([Entry(b"a.txt")]))
    project = tmp_path / "project"
    project.mkdir()
    try:
        if sys.platform == "win32":
            import _winapi

            _winapi.CreateJunction(str(target), str(project / ".git"))
        else:
            (project / ".git").symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("This account cannot create links.")
    assert read_index(project) == unknown(LINKED)


def test_an_index_that_is_not_a_file_is_unknown(root: Path) -> None:
    (root / ".git" / "index").mkdir()
    assert read_index(root) == unknown(NOT_FILE)


def test_an_index_above_the_size_cap_is_unknown(root: Path) -> None:
    data = build([Entry(b"a.txt")])
    assert read(root, data, max_bytes=len(data) - 1) == unknown(TOO_LARGE)
    assert read(root, data, max_bytes=len(data)) == tracked("a.txt")


@pytest.mark.parametrize("version", [2, 4])
def test_names_above_the_name_cap_are_unknown(root: Path, version: int) -> None:
    # In format 4 each name here repeats the one before plus one byte, so the names add up to
    # far more than the file itself; they are counted before they are built.
    names = [b"a" * size for size in range(1, 2001)]
    data = build([Entry(name) for name in names], version=version)
    total = sum(map(len, names))
    if version == 4:
        assert total > 10 * len(data)
    assert read(root, data, max_names=total - 1) == unknown(TOO_LARGE)
    assert read(root, data, max_names=total) == tracked(*(name.decode() for name in names))


@pytest.mark.parametrize("version", [2, 3, 4])
def test_corrupted_entries_never_raise(version: int) -> None:
    entries = [Entry(b"a.txt"), Entry(b"src/b.js", extended=0x4000 if version > 2 else None), Entry(b"src/c.js")]
    body = bytearray(build(entries, version=version, extensions=((b"TREE", b"\x01" * 9),))[:-20])
    generator = random.Random(version)
    # The byte-level parser behind read_index, so that many variants need no disk writes.
    for _ in range(2000):
        damaged = bytearray(body)
        for _ in range(generator.randint(1, 3)):
            damaged[generator.randrange(12, len(damaged))] = generator.randrange(256)
        result = gitindex._parse(bytes(damaged) + hashlib.sha1(damaged).digest(), 20)
        assert result.state in ("read", "unknown")
        if result.state == "unknown":
            assert result.reason in REASONS and not result.paths
        for path in result.paths:
            assert "\\" not in path and "\0" not in path
            assert all(part not in ("", ".", "..") for part in path.split("/"))
