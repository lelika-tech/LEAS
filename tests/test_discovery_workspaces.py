"""Workspace-aware technology discovery and advisory exclusion suggestions.

A pnpm or npm workspace keeps its dependencies and configuration in nested packages. Discovery
reads every package.json outside node_modules in the single collection pass and fails closed when
one cannot be trusted, so a technology-conditioned requirement is never silently not_applicable.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import random
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from test_workflow import project, run, states

from leas import discovery, engine
from leas.discovery import (
    Snapshot, clean_path, collect, is_checked_code, suggest_exclusions, unchecked_code,
)
from leas.models import DiscoveryResult, LeasError, State, Technology

# The bounds promised to operators are spelled out here instead of imported, so that moving one of
# them in the implementation fails these tests rather than silently changing the contract.
MIB = 1024**2
MANIFEST_LIMIT = MIB
MANIFEST_COUNT = 512
MANIFEST_BUDGET = 16 * MIB
SIGNAL_PATHS = 5
SUGGESTIONS = 10
DIRECTORY_FILES = 2000
DISPLAY_PATH = 200
KEY = b"k" * 32
MARKER = "LEAS_TEST_SECRET_MARKER"
SECTIONS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
PACKAGES = (
    "next", "react", "payload", "mongodb", "mongoose", "@payloadcms/db-mongodb", "pg", "postgres",
    "@payloadcms/db-postgres", "left-pad", "lodash",
)
TITLE = "Suggested exclusions (advisory; scope is fixed at init, a different scope needs a new state directory)"
ROOT_MESSAGE = "The root package.json is not a supported JSON manifest."
# Version of the tree in test_snapshot_version_is_unchanged_by_workspace_discovery, computed by the
# release that read only the root manifest, so evidence from before workspace discovery stays comparable.
GOLDEN_VERSION = "451e3bf68796f9bd9783193987e79edecccd9ae4553a48fea15c94f182649193"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    target.mkdir()
    return target


def test_generated_skips_are_exact_and_can_be_included(root: Path) -> None:
    normal = {"src/vendor/route.ts": "return value;\n", "edge.txt": "a" * 500 + "\r\n"}
    generated = {
        "app.min.js": "1;\n", "assets/monaco/source.js": "1;\n",
        "workers/tsWorker.js": "1;\n", "assets/bundle.js": "x" * 501 + "\n",
    }
    for name, content in (normal | generated).items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode())
    default = collect(root, KEY, 30)
    included = collect(root, KEY, 30, include_generated=True)
    assert set(default.digests) == normal.keys()
    assert default.skipped_files.keys() == generated.keys()
    assert all(default.skipped_files.values())
    assert included.digests.keys() == (normal | generated).keys() and not included.skipped_files
    assert default.version != included.version


def deps(*names: str, section: str = "dependencies") -> dict[str, object]:
    return {section: dict.fromkeys(names, "1.0.0")}


def build(root: Path, files: dict[str, object]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, (dict, list)):
            content = json.dumps(content)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
    return root


def detect(root: Path, *excludes: str) -> Snapshot:
    return collect(root.resolve(), KEY, 120, excludes)


def failure(root: Path, *excludes: str) -> str:
    with pytest.raises(LeasError) as raised:
        detect(root, *excludes)
    return str(raised.value)


def padded(body: bytes, size: int) -> bytes:
    return body + b" " * (size - len(body))


def canonical(technologies) -> tuple[Technology, ...]:
    wanted = set(technologies)
    return tuple(technology for technology in Technology if technology in wanted)


def watch_reads(monkeypatch: pytest.MonkeyPatch, root: Path) -> list[str]:
    """Record every file the collection opens, as a root-relative path."""
    opened: list[str] = []
    real = Path.open
    base = root.resolve()

    def spy(self, *args, **kwargs):
        if base in self.parents:
            opened.append(self.relative_to(base).as_posix())
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", spy)
    return opened


def root_only_technologies(files: set[str], manifest: bytes | None) -> tuple[Technology, ...]:
    """Detection as it was before workspaces: root-level names and the root manifest only."""
    dependencies: set[str] = set()
    if manifest is not None:
        data = json.loads(manifest)
        assert isinstance(data, dict)
        for section in SECTIONS:
            dependencies.update(data.get(section, {}))
    lockfiles = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"}
    containers = {"Dockerfile", "compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}
    signals = {
        Technology.NEXT: "next" in dependencies or bool(files & {
            "next.config.js", "next.config.mjs", "next.config.ts", "next.config.cjs"
        }),
        Technology.REACT: "react" in dependencies,
        Technology.PAYLOAD: "payload" in dependencies or bool(files & {"payload.config.ts", "payload.config.js"}),
        Technology.NODE: bool(files & (lockfiles | {"package.json", ".nvmrc", ".node-version"})),
        Technology.JAVASCRIPT: any(is_checked_code(name) and "node_modules/" not in name for name in files),
        Technology.MONGO: bool(dependencies & {"mongodb", "mongoose", "@payloadcms/db-mongodb"}),
        Technology.POSTGRES: bool(dependencies & {"pg", "postgres", "@payloadcms/db-postgres"}),
        Technology.LINUX: bool(files & {"etc/os-release", "os-release", "debian/control"}),
        Technology.DOCKER: bool(files & (containers | {".dockerignore"})),
    }
    return tuple(technology for technology, found in signals.items() if found)


def root_only(snapshot: Snapshot, root: Path) -> tuple[Technology, ...]:
    manifest = root / "package.json"
    return root_only_technologies(set(snapshot.sizes), manifest.read_bytes() if manifest.is_file() else None)


@pytest.mark.parametrize("section", SECTIONS)
@pytest.mark.parametrize(
    ("package", "technology"),
    [
        ("next", Technology.NEXT), ("react", Technology.REACT), ("payload", Technology.PAYLOAD),
        ("mongodb", Technology.MONGO), ("mongoose", Technology.MONGO),
        ("@payloadcms/db-mongodb", Technology.MONGO), ("pg", Technology.POSTGRES),
        ("postgres", Technology.POSTGRES), ("@payloadcms/db-postgres", Technology.POSTGRES),
    ],
)
def test_nested_manifest_dependencies_are_detected(root, package, technology, section):
    build(root, {"package.json": {"private": True}, "apps/web/package.json": deps(package, section=section)})
    snapshot = detect(root)
    assert snapshot.technologies == canonical({technology, Technology.NODE})
    assert snapshot.signals[technology] == ("apps/web/package.json",)


def test_pnpm_workspace_monorepo_is_detected_from_its_nested_manifests(root):
    build(root, {
        "pnpm-workspace.yaml": "packages:\n  - apps/*\n  - packages/*\n",
        "package.json": {"name": "monorepo", "private": True, "devDependencies": {"typescript": "5"}},
        "apps/web/package.json": deps("next", "react", "payload", "@payloadcms/db-postgres"),
        "apps/web/payload.config.ts": "export default {}",
        "packages/db/package.json": deps("mongoose", "pg"),
        "packages/ui/package.json": deps("react", section="peerDependencies"),
    })
    snapshot = detect(root)
    assert snapshot.technologies == canonical({
        Technology.NEXT, Technology.REACT, Technology.PAYLOAD, Technology.NODE, Technology.MONGO,
        Technology.POSTGRES, Technology.JAVASCRIPT,
    })
    assert snapshot.signals[Technology.NEXT] == ("apps/web/package.json",)
    assert snapshot.signals[Technology.REACT] == ("apps/web/package.json", "packages/ui/package.json")
    assert snapshot.signals[Technology.PAYLOAD] == ("apps/web/package.json", "apps/web/payload.config.ts")
    assert snapshot.signals[Technology.MONGO] == ("packages/db/package.json",)
    assert snapshot.signals[Technology.POSTGRES] == ("apps/web/package.json", "packages/db/package.json")
    assert snapshot.signals[Technology.NODE] == (
        "apps/web/package.json", "package.json", "packages/db/package.json", "packages/ui/package.json",
    )


@pytest.mark.parametrize(
    ("name", "technology"),
    [
        *((f"apps/web/next.config.{extension}", Technology.NEXT) for extension in ("js", "mjs", "ts", "cjs")),
        *((f"apps/cms/payload.config.{extension}", Technology.PAYLOAD) for extension in ("ts", "js")),
        *(
            (f"services/api/{name}", Technology.DOCKER)
            for name in ("Dockerfile", "compose.yaml", "compose.yml", "docker-compose.yaml",
                         "docker-compose.yml", ".dockerignore")
        ),
        *(
            (f"services/api/{name}", Technology.NODE)
            for name in ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock",
                         "bun.lock", "bun.lockb", ".nvmrc", ".node-version")
        ),
        ("images/base/rootfs/etc/os-release", Technology.LINUX),
        ("images/base/os-release", Technology.LINUX),
        ("packaging/debian/control", Technology.LINUX),
    ],
)
def test_nested_file_names_are_detected(root, name, technology):
    build(root, {"README.md": "docs", name: "content"})
    snapshot = detect(root)
    expected = canonical({technology, *([Technology.JAVASCRIPT] if is_checked_code(name) else [])})
    assert snapshot.technologies == expected
    assert snapshot.signals == {item: (name,) for item in expected}


@pytest.mark.parametrize(
    "name",
    [
        "apps/web/next.config.json", "apps/cms/payload.config.json", "services/api/Dockerfile.dev",
        "services/api/docker-compose.override.yaml", "services/api/pnpm-lock.yml", "images/etc/os-release.bak",
        "images/debian/controls", "images/release",
    ],
)
def test_similar_file_names_are_not_signals(root, name):
    build(root, {name: "content"})
    snapshot = detect(root)
    assert snapshot.technologies == () and snapshot.signals == {}


def test_dependencies_below_node_modules_are_not_workspaces(root):
    build(root, {
        "package.json": {"private": True},
        "apps/web/package.json": deps("react"),
        "node_modules/dep/package.json": deps("payload", "pg", "next"),
        "node_modules/dep/Dockerfile": "FROM scratch",
        "node_modules/dep/next.config.js": "module.exports = {}",
        "node_modules/dep/.nvmrc": "22",
        "node_modules/dep/etc/os-release": "Linux",
        "apps/web/node_modules/pkg/package.json": deps("mongoose"),
        "apps/web/node_modules/pkg/payload.config.ts": "export default {}",
        "node_modules/package.json": deps("postgres"),
    })
    snapshot = detect(root)
    assert snapshot.technologies == canonical({Technology.REACT, Technology.NODE})
    assert snapshot.signals[Technology.NODE] == ("apps/web/package.json", "package.json")
    assert not any("node_modules" in path for paths in snapshot.signals.values() for path in paths)


def test_node_modules_manifests_are_neither_parsed_nor_counted(root):
    files: dict[str, object] = {
        "package.json": {},
        "apps/web/package.json": deps("next"),
        "node_modules/broken/package.json": b"not json " + MARKER.encode(),
        "apps/web/node_modules/huge/package.json": padded(b"{}", MANIFEST_LIMIT + 1),
        "node_modules/null/package.json": b"null",
    }
    files.update({f"node_modules/p{index:03d}/package.json": {} for index in range(MANIFEST_COUNT + 1)})
    build(root, files)
    snapshot = detect(root)
    assert snapshot.technologies == canonical({Technology.NEXT, Technology.NODE})


def test_only_a_whole_node_modules_component_hides_a_manifest(root):
    build(root, {
        "apps/my_node_modules/package.json": deps("next"),
        "node_modules_backup/package.json": deps("payload"),
        "apps/node_modules.old/package.json": deps("pg"),
    })
    snapshot = detect(root)
    assert snapshot.technologies == canonical(
        {Technology.NEXT, Technology.PAYLOAD, Technology.POSTGRES, Technology.NODE}
    )


@pytest.mark.skipif(sys.platform != "win32", reason="Only Windows folds the case of names")
def test_node_modules_is_matched_without_case_on_windows(root):
    build(root, {"apps/web/package.json": deps("react"), "apps/web/Node_Modules/pkg/package.json": b"not json"})
    assert detect(root).technologies == canonical({Technology.REACT, Technology.NODE})


def test_operator_excluded_directories_are_not_read(root, monkeypatch):
    build(root, {
        "package.json": {},
        "apps/web/package.json": deps("react"),
        "apps/mobile/package.json": b"not json " + MARKER.encode(),
        "apps/web/generated/package.json": b"[]",
        "tools/legacy/package.json": b"{",
    })
    assert "apps/mobile/package.json" in failure(root)
    opened = watch_reads(monkeypatch, root)
    snapshot = detect(root, "apps/mobile", "generated", "tools/legacy")
    assert sorted(opened) == ["apps/web/package.json", "package.json"]
    assert snapshot.technologies == canonical({Technology.REACT, Technology.NODE})
    assert snapshot.excluded == ("apps/mobile", "generated", "tools/legacy")


def test_excluded_manifests_do_not_count_toward_the_limits(root):
    files: dict[str, object] = {f"archived/p{index:03d}/package.json": {} for index in range(MANIFEST_COUNT + 1)}
    files["apps/web/package.json"] = deps("next")
    build(root, files)
    assert "more than" in failure(root)
    assert detect(root, "archived").technologies == canonical({Technology.NEXT, Technology.NODE})


@pytest.mark.parametrize("seed", range(30))
def test_detection_never_loses_what_root_only_detection_found(tmp_path, seed):
    rng = random.Random(seed)

    def random_files(directory: str) -> dict[str, object]:
        prefix = f"{directory}/" if directory else ""
        names = (
            "Dockerfile", "compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml",
            ".dockerignore", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock",
            "bun.lock", "bun.lockb", ".nvmrc", ".node-version", "next.config.js", "next.config.mjs",
            "next.config.ts", "next.config.cjs", "payload.config.ts", "payload.config.js", "os-release",
            "etc/os-release", "debian/control", "README.md", "src/index.ts", "Dockerfile.dev",
        )
        files: dict[str, object] = {prefix + name: "content" for name in rng.sample(names, rng.randint(0, 6))}
        if rng.random() < 0.75:
            manifest: dict[str, object] = {}
            for section in rng.sample(SECTIONS, rng.randint(0, 4)):
                manifest[section] = dict.fromkeys(rng.sample(PACKAGES, rng.randint(0, 5)), "1.0.0")
            files[prefix + "package.json"] = manifest
        return files

    base = random_files("")
    for clutter in ("node_modules/dep", "apps/web/node_modules/pkg"):
        base.update(random_files(clutter))
    nested: dict[str, object] = {}
    for workspace in rng.sample(("apps/web", "apps/cms", "packages/ui", "packages/db/src", "a/b/c"), rng.randint(1, 3)):
        nested.update(random_files(workspace))
    plain = build(tmp_path / "plain", base)
    extended = build(tmp_path / "extended", {**base, **nested})
    before, after = detect(plain), detect(extended)

    # Nothing but the root and node_modules content: the result is exactly the previous one.
    assert before.technologies == root_only(before, plain)
    # Nested content can only add technologies.
    assert set(root_only(after, extended)) <= set(after.technologies)
    assert set(before.technologies) <= set(after.technologies)
    for snapshot in (before, after):
        assert snapshot.technologies == canonical(snapshot.technologies)
        assert snapshot.signals.keys() == set(snapshot.technologies)
        for paths in snapshot.signals.values():
            assert 1 <= len(paths) <= SIGNAL_PATHS
            assert list(paths) == sorted(paths) and set(paths) <= set(snapshot.sizes)


BAD_MANIFESTS = {
    "invalid-json": b"not json " + MARKER.encode(),
    "truncated": b'{"dependencies": {"next": "15"',
    "empty": b"",
    "array": b"[]",
    "string": b'"text"',
    "null": b"null",
    "invalid-utf8": b'{"name": "\xff"}',
    "deeply-nested": b"[" * 100_000,
    "dependencies-list": b'{"dependencies": []}',
    "dev-dependencies-string": b'{"devDependencies": "next"}',
    "peer-dependencies-null": b'{"peerDependencies": null}',
    "optional-dependencies-number": b'{"optionalDependencies": 3}',
}


@pytest.mark.parametrize("content", BAD_MANIFESTS.values(), ids=BAD_MANIFESTS.keys())
def test_a_bad_nested_manifest_fails_closed_naming_only_its_path(root, content):
    build(root, {"package.json": {}, "apps/web/package.json": deps("next"), "a/b/c/d/package.json": content})
    message = failure(root)
    assert message == (
        "The package.json at 'a/b/c/d/package.json' is not a supported JSON manifest. "
        "Fix the manifest or exclude that directory with 'leas init --exclude' in a new state directory."
    )
    assert MARKER not in message and "apps/web" not in message and str(root) not in message


def test_a_bad_nested_manifest_can_only_be_resolved_by_fixing_or_excluding_it(root):
    build(root, {"apps/web/package.json": deps("next"), "apps/old/package.json": b"{"})
    assert "apps/old/package.json" in failure(root)
    assert detect(root, "apps/old").technologies == canonical({Technology.NEXT, Technology.NODE})
    (root / "apps" / "old" / "package.json").write_bytes(b"{}")
    assert detect(root).technologies == canonical({Technology.NEXT, Technology.NODE})


def test_only_the_first_offending_manifest_is_named_in_a_stable_order(root):
    paths = ["zzz/package.json", "apps/web/package.json", "apps/api/package.json", "a/b/package.json", "a/package.json"]
    build(root, {path: b"[" for path in paths})
    message = failure(root)
    assert "'a/package.json'" in message
    assert not any(f"'{path}'" in message for path in paths if path != "a/package.json")
    assert failure(root) == message


def test_the_first_offender_is_chosen_the_same_way_on_every_platform(root):
    # Plain code-point order of names, not the case folding of Windows: upper case sorts first.
    build(root, {"a/package.json": b"[", "B/package.json": b"[", "c/package.json": b"["})
    assert "'B/package.json'" in failure(root)


def test_the_first_offender_does_not_depend_on_creation_order(tmp_path):
    names = ["apps/web", "apps/api", "tools/lint", "docs/site"]
    messages = set()
    for index, order in enumerate((names, names[::-1], sorted(names))):
        target = build(tmp_path / f"order-{index}", {f"{name}/package.json": b"null" for name in order})
        messages.add(failure(target))
    assert messages == {
        "The package.json at 'apps/api/package.json' is not a supported JSON manifest. "
        "Fix the manifest or exclude that directory with 'leas init --exclude' in a new state directory."
    }


def test_an_oversized_nested_manifest_fails_closed_without_being_read(root, monkeypatch):
    build(root, {"package.json": {}, "apps/web/package.json": padded(b'{"name": "web"}', MANIFEST_LIMIT + 1)})
    opened = watch_reads(monkeypatch, root)
    message = failure(root)
    assert message == (
        "The package.json at 'apps/web/package.json' exceeds the discovery size limit. "
        "Fix the manifest or exclude that directory with 'leas init --exclude' in a new state directory."
    )
    assert "apps/web/package.json" not in opened


def test_a_nested_manifest_of_exactly_the_size_limit_is_accepted(root):
    body = b'{"dependencies": {"next": "1"}}'
    build(root, {"apps/web/package.json": padded(body, MANIFEST_LIMIT)})
    assert (root / "apps" / "web" / "package.json").stat().st_size == MANIFEST_LIMIT
    assert detect(root).technologies == canonical({Technology.NEXT, Technology.NODE})


def test_exactly_the_manifest_count_limit_is_accepted_and_one_more_is_not(root):
    build(root, {f"pkg{index:03d}/package.json": deps("react") for index in range(MANIFEST_COUNT)})
    assert detect(root).technologies == canonical({Technology.REACT, Technology.NODE})
    build(root, {f"pkg{MANIFEST_COUNT:03d}/package.json": {}})
    assert failure(root) == (
        f"The target has more than {MANIFEST_COUNT} package.json manifests; the first one beyond the limit "
        f"is 'pkg{MANIFEST_COUNT:03d}/package.json'. "
        "Fix the manifest or exclude that directory with 'leas init --exclude' in a new state directory."
    )


def test_the_root_manifest_counts_toward_the_manifest_limit(root):
    build(root, {"package.json": {}, **{f"pkg{index:03d}/package.json": {} for index in range(MANIFEST_COUNT - 1)}})
    assert Technology.NODE in detect(root).technologies
    build(root, {f"pkg{MANIFEST_COUNT - 1:03d}/package.json": {}})
    assert f"'pkg{MANIFEST_COUNT - 1:03d}/package.json'" in failure(root)


def test_the_total_manifest_budget_is_bounded(root):
    count = MANIFEST_BUDGET // MANIFEST_LIMIT
    build(root, {f"pkg{index:02d}/package.json": padded(b"{}", MANIFEST_LIMIT) for index in range(count)})
    assert detect(root).technologies == (Technology.NODE,)
    build(root, {f"pkg{count:02d}/package.json": b"{}"})
    assert failure(root) == (
        f"The package.json manifests exceed the discovery limit of {MANIFEST_BUDGET} bytes at "
        f"'pkg{count:02d}/package.json'. "
        "Fix the manifest or exclude that directory with 'leas init --exclude' in a new state directory."
    )


@pytest.mark.parametrize(
    "content", [b"not json " + MARKER.encode(), b"[]", b'{"dependencies": []}', b'{"optionalDependencies": null}']
)
def test_a_bad_root_manifest_keeps_its_message_and_precedes_nested_ones(root, content):
    build(root, {"package.json": content, "apps/web/package.json": b"{"})
    assert failure(root) == ROOT_MESSAGE


def test_an_oversized_root_manifest_keeps_its_message(root):
    build(root, {"package.json": padded(b"{}", MANIFEST_LIMIT + 1)})
    assert failure(root) == "The root package.json exceeds the discovery size limit."


def test_error_messages_show_clean_bounded_paths():
    assert clean_path("apps/web/package.json") == "apps/web/package.json"
    assert clean_path("café/ü/package.json") == "café/ü/package.json"
    assert clean_path("a\x00b\x1b[31m\nc\x7fd") == "ab[31mcd"
    assert clean_path("\x01\x02") == "?"
    long = clean_path("x" * 500)
    assert len(long) == DISPLAY_PATH and long.endswith("...")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows rejects control characters in names")
def test_a_hostile_directory_name_cannot_inject_control_characters_or_length(root):
    build(root, {"apps/we\x1b[2Jb\nx/package.json": b"{"})
    message = failure(root)
    assert "'apps/we[2Jbx/package.json'" in message
    assert not any(ord(char) < 32 or ord(char) == 127 for char in message)
    long = f"{'d' * 120}/{'e' * 120}"
    build(root, {f"aaa/{long}/package.json": b"{"})
    named = failure(root).split("'")[1]
    assert len(named) == DISPLAY_PATH and named.endswith("...") and named.startswith("aaa/ddd")


def test_only_the_hashed_bytes_are_parsed_and_each_manifest_is_opened_once(root, monkeypatch):
    build(root, {"package.json": deps("react"), "apps/web/package.json": deps("next"), "apps/web/readme.md": "x"})
    parsed: list[bytes] = []
    real = json.loads

    def recording(data, *args, **kwargs):
        parsed.append(bytes(data))
        return real(data, *args, **kwargs)

    monkeypatch.setattr(discovery, "json", SimpleNamespace(loads=recording, dumps=json.dumps))
    opened = watch_reads(monkeypatch, root)
    snapshot = detect(root)
    manifests = ("apps/web/package.json", "package.json")
    assert sorted(hashlib.sha256(content).digest() for content in parsed) == sorted(
        snapshot.digests[name] for name in manifests
    )
    assert [opened.count(name) for name in manifests] == [1, 1]
    assert Technology.NEXT in snapshot.technologies and Technology.REACT in snapshot.technologies


def test_signals_are_bounded_sorted_and_free_of_content(root):
    files: dict[str, object] = {"package.json": {"private": True}}
    for index in reversed(range(8)):
        files[f"apps/w{index}/package.json"] = {**deps("react"), "scripts": {"build": MARKER}}
    build(root, files)
    snapshot = detect(root)
    expected = tuple(f"apps/w{index}/package.json" for index in range(SIGNAL_PATHS))
    assert snapshot.signals[Technology.REACT] == expected
    assert snapshot.signals[Technology.NODE] == expected
    assert MARKER not in repr(snapshot.signals) and str(root) not in repr(snapshot.signals)


def test_the_five_smallest_paths_are_kept_whatever_the_walk_order(root):
    # The walk meets a/package.json before a-1/package.json, but plain ordering puts it last.
    names = ["a", *(f"a-{index}" for index in range(1, 7))]
    build(root, {f"{name}/package.json": deps("react") for name in names})
    snapshot = detect(root)
    expected = tuple(sorted(f"{name}/package.json" for name in names))[:SIGNAL_PATHS]
    assert snapshot.signals[Technology.REACT] == expected
    assert "a/package.json" not in expected


def test_snapshot_signals_default_to_empty_and_old_constructors_still_work():
    snapshot = Snapshot("1" * 64, {}, (), {})
    assert snapshot.signals == {} and snapshot.excluded == ()
    assert Snapshot("1" * 64, {}, (), {}, ("dist",)).excluded == ("dist",)
    assert snapshot.signals is not Snapshot("1" * 64, {}, (), {}).signals
    with pytest.raises(dataclasses.FrozenInstanceError):
        snapshot.signals = {}


def test_snapshot_version_is_unchanged_by_workspace_discovery(root):
    build(root, {
        "package.json": b'{"name": "root", "private": true}',
        "apps/web/package.json": b'{"dependencies": {"next": "15", "payload": "3"}}',
        "apps/web/Dockerfile": b"FROM scratch\n",
        "apps/web/dist/out.js": b"x",
        "packages/ui/package.json": b'{"peerDependencies": {"react": "19"}}',
        "README.md": b"# demo\n",
    })
    snapshot = detect(root, "dist")
    assert snapshot.version == GOLDEN_VERSION
    assert Technology.PAYLOAD in snapshot.technologies and "apps/web/dist/out.js" not in snapshot.sizes


@pytest.mark.parametrize("prefix", ["", "apps/web/", "a/b/c/d/e/"])
@pytest.mark.parametrize(
    "directory",
    ["node_modules", ".next", ".nuxt", "dist", "build", "coverage", ".turbo", ".cache", ".venv", "venv",
     "__pycache__", "vendor", "target"],
)
def test_dependency_build_and_cache_directories_are_suggested(prefix, directory):
    sizes = {f"{prefix}{directory}/one.js": 3, f"{prefix}{directory}/deep/two.js": 4, "src/app.ts": 5}
    (item,) = suggest_exclusions(sizes)
    assert item.keys() == {"path", "reason", "files"}
    assert item["path"] == f"{prefix}{directory}" and item["files"] == 2
    assert isinstance(item["reason"], str) and item["reason"].startswith("Directory name suggests")


def test_similar_names_files_and_root_level_names_are_not_suggested():
    sizes = {
        "distribution/a.js": 1, "my_vendor/a.js": 1, "builder/a.js": 1, "rebuild/a.js": 1, "src/targets/a.js": 1,
        "coverage.txt": 1, "apps/dist": 1, "venv": 1,
    }
    assert suggest_exclusions(sizes) == []


def test_a_suggestion_covers_everything_below_its_outermost_match():
    sizes = {
        "node_modules/a/x.js": 1, "node_modules/a/dist/y.js": 1, "node_modules/b/build/z.js": 1,
        "apps/web/.next/cache/w.js": 1,
    }
    assert [(item["path"], item["files"]) for item in suggest_exclusions(sizes)] == [
        ("node_modules", 3), ("apps/web/.next", 1),
    ]


@pytest.mark.parametrize(
    ("directory", "files", "suggested"),
    [
        ("big", DIRECTORY_FILES, False), ("big", DIRECTORY_FILES + 1, True),
        ("a/big", DIRECTORY_FILES + 1, True), ("a/b/big", DIRECTORY_FILES + 1, True),
        ("a/b/c/big", DIRECTORY_FILES + 1, False),
    ],
)
def test_a_directory_holding_more_than_2000_files_is_suggested_to_depth_three(directory, files, suggested):
    sizes = {f"{directory}/f{index}.dat": 1 for index in range(files)}
    expected = [{"path": directory, "reason": f"Directory directly holds more than {DIRECTORY_FILES} files",
                 "files": files}] if suggested else []
    assert suggest_exclusions(sizes) == expected


def test_files_directly_in_the_root_are_never_suggested():
    assert suggest_exclusions({f"f{index}.dat": 1 for index in range(DIRECTORY_FILES + 500)}) == []


def test_suggestions_are_bounded_ordered_and_deterministic():
    sizes: dict[str, int] = {}
    for index in range(25):
        sizes.update({f"pkg{index:02d}/node_modules/f{number}.js": 1 for number in range(index + 1)})
    result = suggest_exclusions(sizes)
    assert len(result) == SUGGESTIONS
    assert [item["files"] for item in result] == list(range(25, 15, -1))
    shuffled = list(sizes.items())
    random.Random(5).shuffle(shuffled)
    assert suggest_exclusions(dict(shuffled)) == result
    ties = {f"d{index:02d}/dist/x.js": 1 for index in range(12)}
    assert [item["path"] for item in suggest_exclusions(ties)] == [f"d{index:02d}/dist" for index in range(10)]


def test_excluded_paths_are_not_suggested():
    sizes = {"node_modules/a.js": 1, "apps/web/dist/b.js": 1, "apps/api/dist/c.js": 1, "packages/x/build/d.js": 1}
    assert [item["path"] for item in suggest_exclusions(sizes, ("node_modules", "apps/web/dist"))] == [
        "apps/api/dist", "packages/x/build",
    ]
    assert [item["path"] for item in suggest_exclusions(sizes, ("dist",))] == ["node_modules", "packages/x/build"]


def test_suggestions_read_only_the_collected_mapping(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("suggestions must not touch the file system")

    sizes = {"node_modules/a.js": 1, "apps/web/dist/b.js": 2}
    before = dict(sizes)
    with monkeypatch.context() as patch:
        for name in ("scandir", "listdir", "walk", "stat", "lstat"):
            patch.setattr(os, name, forbidden)
        patch.setattr(Path, "open", forbidden)
        assert len(suggest_exclusions(sizes, ())) == 2
    assert sizes == before


def test_suggestions_never_alter_the_snapshot_or_its_scope(root):
    build(root, {"package.json": {}, "node_modules/x/index.js": "x", "dist/out.js": "x", "src/app.ts": "x"})
    first = detect(root)
    suggestions = suggest_exclusions(first.sizes, first.excluded)
    second = detect(root)
    assert [item["path"] for item in suggestions] == ["dist", "node_modules"]
    assert first.version == second.version and first.sizes == second.sizes and first.excluded == ()
    assert first.version != detect(root, "dist", "node_modules").version


def test_discover_json_adds_keys_and_keeps_the_existing_ones(root):
    build(root, {
        "package.json": deps("react"),
        "apps/web/package.json": deps("payload", "pg"),
        "apps/web/Dockerfile": "FROM scratch\n",
        "node_modules/x/index.js": "x",
    })
    result = run("--root", str(root), "discover")
    output = json.loads(result.stdout)
    assert list(output) == [
        "schema_version", "technologies", "files_scanned", "excluded", "signals", "suggested_exclusions",
    ]
    assert output["schema_version"] == 2
    assert output["technologies"] == ["React", "Payload CMS", "Node.js", "PostgreSQL", "Docker"]
    assert output["files_scanned"] == 4 and output["excluded"] == []
    assert output["signals"] == {
        "React": ["package.json"],
        "Payload CMS": ["apps/web/package.json"],
        "Node.js": ["apps/web/package.json", "package.json"],
        "PostgreSQL": ["apps/web/package.json"],
        "Docker": ["apps/web/Dockerfile"],
    }
    assert output["suggested_exclusions"] == [
        {"path": "node_modules", "reason": "Directory name suggests installed dependencies", "files": 1}
    ]
    assert result.stdout.count("\n") == 1 and str(root) not in result.stdout


def test_discover_human_shows_provenance_and_the_advisory_section(root):
    build(root, {
        "package.json": {"private": True, "scripts": {"build": MARKER}},
        "apps/web/package.json": deps("next", "payload"),
        "apps/web/Dockerfile": "FROM scratch\n",
        "apps/web/.next/cache/a.js": "x",
        "apps/old/package.json": b"not json",
    })
    text = run("--root", str(root), "discover", "--exclude", "apps/old", "--human").stdout
    lines = text.splitlines()
    assert lines[0] == "Files scanned: 4"
    assert "  Next.js: apps/web/package.json" in lines
    assert "  Payload CMS: apps/web/package.json" in lines
    assert "  Node.js: apps/web/package.json, package.json" in lines
    assert "  Docker: apps/web/Dockerfile" in lines
    assert "Excluded from the snapshot and not verified: apps/old" in lines
    assert lines[lines.index(TITLE) + 1] == "  apps/web/.next (1 file): Directory name suggests build output"
    assert not text.startswith("{") and MARKER not in text and str(root) not in text


def test_discover_human_reports_an_empty_tree_and_still_shows_the_advisory_section(root):
    build(root, {"README.md": "docs"})
    lines = run("--root", str(root), "discover", "--human").stdout.splitlines()
    assert lines == [
        "Files scanned: 1", "Technologies detected: none", "Excluded from the snapshot: none", TITLE, "  none",
    ]


def test_discover_cleans_hostile_collected_paths_on_every_platform(root, monkeypatch):
    from typer.testing import CliRunner

    from leas import cli

    hostile = "apps/we\x1b[2Jb\n/package.json"
    sizes = {hostile: 1, "apps/we\x1b[2Jb\n/dist/out.js": 1, f"{'d' * 150}/{'e' * 150}/node_modules/x.js": 1}
    snapshot = Snapshot("1" * 64, sizes, (Technology.NODE,), {}, (), {Technology.NODE: (hostile,)})
    monkeypatch.setattr(cli, "collect", lambda *args, **kwargs: snapshot)

    def invoke(*extra: str) -> str:
        result = CliRunner().invoke(cli.app, ["--root", str(root), "discover", *extra])
        assert result.exit_code == 0, result.output
        return result.output

    data = json.loads(invoke())
    assert data["signals"] == {"Node.js": ["apps/we[2Jb/package.json"]}
    paths = [item["path"] for item in data["suggested_exclusions"]]
    assert "apps/we[2Jb/dist" in paths and all(len(path) <= DISPLAY_PATH for path in paths)
    text = invoke("--human")
    assert "  Node.js: apps/we[2Jb/package.json" in text.splitlines()
    assert not any((ord(char) < 32 and char != "\n") or ord(char) == 127 for char in text)


def test_discover_fails_closed_on_a_bad_nested_manifest_and_honours_exclusions(root):
    build(root, {"apps/web/package.json": deps("next"), "apps/legacy/package.json": b"not json " + MARKER.encode()})
    result = run("--root", str(root), "discover", code=3)
    assert not result.stdout and MARKER not in result.stderr and str(root) not in result.stderr
    error = json.loads(result.stderr)["error"]
    assert "apps/legacy/package.json" in error and "leas init --exclude" in error and "new state directory" in error
    output = json.loads(run("--root", str(root), "discover", "--exclude", "apps/legacy").stdout)
    assert output["technologies"] == ["Next.js", "Node.js"] and output["excluded"] == ["apps/legacy"]


def test_discovery_output_cannot_carry_control_characters():
    accepted = DiscoveryResult(
        technologies=(), files_scanned=0, signals={Technology.NODE: ("apps/web/package.json",)}
    )
    assert accepted.signals == {Technology.NODE: ("apps/web/package.json",)}
    with pytest.raises(ValidationError):
        DiscoveryResult(technologies=(), files_scanned=0, signals={Technology.NODE: ("a\x1b[2Jb/package.json",)})
    with pytest.raises(ValidationError):
        DiscoveryResult(technologies=(), files_scanned=0, signals={Technology.NODE: ("x" * 201,)})


def test_a_technology_found_only_in_a_nested_manifest_makes_requirements_applicable(root):
    build(root, {
        "CHANGELOG.md": "notes", "package.json": {"private": True}, "apps/web/package.json": deps("next", "react"),
    })
    policy = engine.load_policy()
    current = detect(root)
    previous = dataclasses.replace(current, technologies=root_only(current, root), signals={})
    assert previous.technologies == (Technology.NODE,)
    assert Technology.NEXT in current.technologies and Technology.REACT in current.technologies

    def assess(snapshot: Snapshot):
        assessment = engine.assess(policy, snapshot, {})
        return {item.requirement.id: item.state for item in assessment.requirements}, engine.gate(assessment)

    before, old_gate = assess(previous)
    after, new_gate = assess(current)
    web = ("LEAS-DAST-001", "LEAS-DAST-002", "LEAS-E2E-001", "LEAS-A11Y-001", "LEAS-PERF-001")
    assert all(before[requirement] == State.NOT_APPLICABLE for requirement in web)
    assert all(after[requirement] not in (State.NOT_APPLICABLE, State.PASSED) for requirement in web)
    assert after["LEAS-DAST-001"] == State.NOT_TESTED
    assert "LEAS-DAST-001" not in old_gate.blockers and "LEAS-DAST-001" in new_gate.blockers


def test_nested_only_technologies_no_longer_open_the_gate_through_the_cli(project):
    root, _, cli = project
    build(root, {
        "CHANGELOG.md": "Initial release.",
        "apps/api/package.json": {"name": "api"},
        "apps/api/Dockerfile": "FROM scratch\n",
    })
    assessment = states(cli("audit"))
    assert assessment["LEAS-REL-001"] == "passed"
    assert assessment["LEAS-DEP-001"] == "failed" and assessment["LEAS-CTR-001"] == "failed"
    decision = json.loads(cli("gate", code=1).stdout)
    assert decision["allowed"] is False and decision["blockers"] == ["LEAS-DEP-001", "LEAS-CTR-001"]


def test_code_and_packages_that_no_check_reads_are_named():
    names = [
        "app.py", "tools/a.PY", "web/App.vue", "requirements.txt", "api/Api.csproj", "src/index.ts", "README.md",
        "node_modules/native/build.py", "node_modules/native/requirements.txt",
    ]
    assert unchecked_code(names) == (
        "Python code (2 files)", "Vue code (1 file)", ".NET packages", "Python packages",
    )
    assert unchecked_code(["src/index.ts", "package.json", "Dockerfile"]) == ()


@pytest.mark.parametrize(("name", "found"), [
    ("site/app.js", True), ("src/a.MTS", True), ("a.test.js", False), ("__mocks__/a.ts", False),
    ("node_modules/x/index.js", False),
])
def test_javascript_without_a_manifest_is_a_signal(root, name, found):
    build(root, {name: "x"})
    assert (Technology.JAVASCRIPT in detect(root).technologies) is found


def test_a_slow_read_says_how_far_it_is_and_a_fast_one_stays_quiet(root, monkeypatch):
    build(root, {f"src/{number}.js": "x" * 100 for number in range(3)})
    quiet: list[tuple[int, int]] = []
    expected = collect(root.resolve(), KEY, 120, (), lambda files, size: quiet.append((files, size))).version
    monkeypatch.setattr(discovery, "PROGRESS_SECONDS", 0.0)
    seen: list[tuple[int, int]] = []
    snapshot = collect(root.resolve(), KEY, 120, (), lambda files, size: seen.append((files, size)))
    assert quiet == [] and snapshot.version == expected
    assert seen == sorted(seen) and seen[0] == (0, 0) and seen[-1] == (3, 300)
