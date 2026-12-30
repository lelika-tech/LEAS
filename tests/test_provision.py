"""The scanner installer: only checked HTTPS downloads, one named file per archive, and nothing half done."""

import hashlib
import importlib.util
import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from leas import provision, quickstart
from leas.models import LeasError, ToolId


class Response(io.BytesIO):
    def __init__(self, body, length=None):
        super().__init__(body)
        self.headers = {"Content-Length": str(len(body) if length is None else length)}


@pytest.fixture
def serve(monkeypatch):
    pages = {}

    class Opener:
        def open(self, request, timeout):
            return pages[request.full_url]()

    monkeypatch.setattr(provision.urllib.request, "build_opener", lambda *handlers: Opener())
    return pages


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("LEAS_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def digest(body):
    return hashlib.sha256(body).hexdigest()


def test_a_download_that_differs_is_deleted(serve, tmp_path):
    target = tmp_path / "file"
    serve["https://example.test/a"] = lambda: Response(b"program")
    provision.fetch("https://example.test/a", target, digest(b"program"))
    assert target.read_bytes() == b"program"
    target.unlink()
    for url, checksum, body, message in (
        ("https://example.test/a", digest(b"other"), None, "checksum"),
        ("http://example.test/a", digest(b"program"), None, "HTTPS"),
        ("https://example.test/b", None, lambda: Response(b"half", 99), "cut off"),
    ):
        if body:
            serve[url] = body
        with pytest.raises(LeasError, match=message):
            provision.fetch(url, target, checksum)
        assert not target.exists()
    with pytest.raises(LeasError, match="larger"):
        provision.fetch("https://example.test/a", target, None, limit=3)
    assert not target.exists()


def test_redirects_must_stay_on_https():
    with pytest.raises(LeasError, match="insecure"):
        provision._HttpsOnly().redirect_request(None, None, 302, "", {}, "http://example.test/")


def test_only_the_named_program_leaves_an_archive(tmp_path):
    archive = tmp_path / "a.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        for name, body in (("../escape", b"bad"), ("tool", b"good")):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            bundle.addfile(info, io.BytesIO(body))
        link = tarfile.TarInfo("link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        bundle.addfile(link)
    provision.take_member(archive, "tool", tmp_path / "out")
    assert (tmp_path / "out").read_bytes() == b"good" and not (tmp_path.parent / "escape").exists()
    for name in ("link", "absent"):
        with pytest.raises(LeasError):
            provision.take_member(archive, name, tmp_path / "other")
        assert not (tmp_path / "other").exists()


def test_the_python_package_cannot_write_outside_its_folder(tmp_path):
    package = tmp_path / "p.zip"
    with zipfile.ZipFile(package, "w") as bundle:
        bundle.writestr("tools/python.exe", b"x")
        bundle.writestr("tools/../../escape", b"bad")
    with pytest.raises(LeasError, match="unexpected"):
        provision.unpack_python(package, tmp_path / "deep" / "python")
    assert not (tmp_path / "escape").exists()


def test_one_failed_tool_does_not_stop_the_others_and_a_bad_list_keeps_the_old_one(serve, home, monkeypatch):
    good = b"syft"
    monkeypatch.setitem(provision.PROGRAMS, provision.current_platform(), {
        ToolId.GITLEAKS: provision.Download("https://example.test/g", digest(b"expected")),
        ToolId.SYFT: provision.Download("https://example.test/s", digest(good)),
    })
    old = provision.database_path()
    old.parent.mkdir(parents=True)
    old.write_bytes(b"old list")
    serve["https://example.test/g"] = lambda: Response(b"tampered")
    serve["https://example.test/s"] = lambda: Response(good)
    serve[provision.DATABASE_URL] = lambda: Response(b"<html>error</html>")
    lines = []
    problems = provision.install((ToolId.GITLEAKS, ToolId.SYFT), database=True, log=lines.append)
    assert len(problems) == 2 and "checksum" in problems[0] and "old one was kept" in problems[1]
    assert old.read_bytes() == b"old list"
    names = {path.stem for path in (home / "tools").iterdir() if path.is_file()}
    assert names == {"syft"} and not list(home.glob("setup-*"))
    assert ToolId.SYFT in quickstart.find_candidates(Path(home.parent / "app"))


@pytest.mark.parametrize("failure", [provision.BLOCKED_BY_WINDOWS - 2**32, "winerror"])
def test_a_scanner_that_windows_blocks_is_explained_and_not_offered_again(home, monkeypatch, failure):
    def refuse(*args, **kwargs):
        if failure == "winerror":
            error = OSError("blocked")
            error.winerror = 4551
            raise error
        return provision.subprocess.CompletedProcess(args, failure)

    (home / "tools").mkdir(parents=True)
    monkeypatch.setattr(provision.subprocess, "run", refuse)
    with pytest.raises(LeasError, match="Smart App Control"):
        provision._check_semgrep(home / "tools" / "semgrep")
    status = {s.tool: s for s in quickstart.plan_tools({}, {})}[ToolId.SEMGREP]
    assert status.state == "blocked" and "all other checks work" in status.detail
    monkeypatch.setattr(provision.subprocess, "run", lambda *a, **k: provision.subprocess.CompletedProcess(a, 0))
    provision._check_semgrep(home / "tools" / "semgrep")
    assert {s.tool: s for s in quickstart.plan_tools({}, {})}[ToolId.SEMGREP].state == "missing"


def test_a_failed_semgrep_reinstall_keeps_the_working_copy(home, tmp_path, monkeypatch):
    working = home / "tools" / "semgrep" / "working"
    working.parent.mkdir(parents=True)
    working.write_bytes(b"kept")
    monkeypatch.setattr(provision, "private_python", lambda work: Path("python.exe"))

    def fail(command, what):
        raise LeasError("no internet")

    monkeypatch.setattr(provision, "_run", fail)
    (tmp_path / "work").mkdir()
    with pytest.raises(LeasError, match="no internet"):
        provision._install_semgrep(tmp_path / "work")
    assert working.read_bytes() == b"kept"


def test_an_update_keeps_the_old_program_until_the_new_one_is_in_place(tmp_path, monkeypatch):
    path = Path(__file__).parents[1] / "install.py"
    spec = importlib.util.spec_from_file_location("leas_installer", path)
    installer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(installer)
    app, fresh = tmp_path / "app", tmp_path / "app-new"
    app.mkdir()
    (app / "v").write_text("old")
    with pytest.raises(SystemExit):
        installer.swap_in(fresh, app)
    assert (app / "v").read_text() == "old"
    fresh.mkdir()
    (fresh / "v").write_text("new")
    installer.swap_in(fresh, app)
    assert (app / "v").read_text() == "new" and [p.name for p in tmp_path.iterdir()] == ["app"]
    monkeypatch.setenv("LEAS_AGENT", "assistant")
    with pytest.raises(SystemExit):
        installer.main()


def test_every_supported_platform_has_all_four_programs_and_distinct_checksums():
    for programs in provision.PROGRAMS.values():
        assert set(programs) == {ToolId.GITLEAKS, ToolId.SYFT, ToolId.TRIVY, ToolId.OSV_SCANNER}
    checksums = [d.sha256 for programs in provision.PROGRAMS.values() for d in programs.values()]
    assert len(checksums) == len(set(checksums)) and all(len(c) == 64 for c in checksums)
