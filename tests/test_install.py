"""Check the installer's 'leas' command, desktop icon and messages without touching the real PATH or desktop."""

import ast
import base64
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from leas import cli, websetup

windows = pytest.mark.skipif(sys.platform != "win32", reason="the Windows command")
FAKE_LEAS = """\
import os, sys, time
try:
    print("fake leas", sys.flags.isolated, sys.flags.dont_write_bytecode, sys.flags.utf8_mode, sys.argv[1:], flush=True)
    if os.environ.get("FAKE_LEAS_WAIT"):
        time.sleep(60)
except KeyboardInterrupt:
    print("stopped", flush=True)
    sys.exit(130)
sys.exit(int(sys.argv[-1]) if sys.argv[-1].isdigit() else 0)
"""
# Runs in its own hidden console, so that its Ctrl+C reaches only the command under test.
PRESS_CTRL_C = """\
import ctypes, signal, subprocess, sys
signal.signal(signal.SIGINT, signal.SIG_IGN)
child = subprocess.Popen(sys.argv[1], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
first = child.stdout.readline()
ctypes.windll.kernel32.GenerateConsoleCtrlEvent(0, 0)
sys.stdout.buffer.write(first + child.communicate(timeout=60)[0])
sys.exit(child.returncode)
"""


@pytest.fixture(scope="module")
def installer():
    spec = importlib.util.spec_from_file_location("leas_installer", Path(__file__).parents[1] / "install.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def command(installer, tmp_path_factory) -> Path:
    """The real bin\\leas.cmd of an installation whose LEAS is a fake that reports how it was started."""
    base = tmp_path_factory.mktemp("install") / "LEAS test (1)"
    subprocess.run([sys.executable, "-I", "-m", "venv", "--without-pip", str(base / "app")], check=True, timeout=120)
    package = base / "app" / "Lib" / "site-packages" / "leas"
    package.mkdir()
    (package / "__init__.py").write_bytes(b"")
    (package / "cli.py").write_text(FAKE_LEAS, encoding="utf-8")
    return installer.add_command(base, base / "app" / "Scripts" / "python.exe")


def cmd() -> str:
    return str(Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe")


@windows
def test_the_command_starts_leas_isolated_in_utf8_mode_and_keeps_arguments_and_exit_codes(command):
    assert sorted(path.name for path in command.parent.iterdir()) == ["leas-window.cmd", "leas.cmd"]
    for code in (0, 3, 130):
        # As typed in a terminal, in a folder whose name has spaces and brackets.
        result = subprocess.run(f'"{cmd()}" /c ""{command}" "a b" "c(d)&e" {code}"', capture_output=True, timeout=60)
        assert result.returncode == code
        assert f"fake leas 1 1 1 ['a b', 'c(d)&e', '{code}']".encode() in result.stdout


@windows
@pytest.mark.parametrize("shell", ["cmd", "powershell"])
def test_copied_commands_keep_literal_paths_through_the_installed_launcher(command, tmp_path, monkeypatch, shell):
    system = Path(cmd()).parent
    powershell = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if shell == "powershell" and not powershell.is_file():
        pytest.skip("Windows PowerShell is not installed.")
    root = tmp_path / "it's a test" / "%OS%"
    state = tmp_path / "state&%OS%~0025"
    root.mkdir(parents=True)
    env = {**os.environ, "PATH": os.pathsep.join([str(command.parent), str(system)]), "OS": "another-folder"}
    monkeypatch.delenv("LEAS_AGENT", raising=False)

    def arguments(line: str) -> list[str]:
        if shell == "cmd":
            invocation = f'"{cmd()}" /d /s /c "{line}"'
        else:
            encoded = base64.b64encode(line.encode("utf-16-le")).decode("ascii")
            invocation = [str(powershell), "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
        result = subprocess.run(invocation, cwd=tmp_path, env=env, capture_output=True, timeout=60, check=True)
        return ast.literal_eval(result.stdout.decode("utf-8").removeprefix("fake leas 1 1 1 ").strip())

    values = ["C:\\it's a (test) & Åsa", "C:\\my shop\\", "a \u2019 b ! c", "C:\\a $HOME `b 100%", "D:\\a&b"]
    words = arguments("leas " + " ".join(map(websetup.shell_word, values)))
    assert [websetup.read_word(word) for word in words] == values

    # Feed exactly what the batch launcher gave Python into the real CLI, stopping before any work or approval.
    received = []

    def capture(target, *args):
        received.append((target.root, target.state, *args))
        raise cli.typer.Exit()

    monkeypatch.setattr(cli, "_register_environment", capture)
    monkeypatch.setattr(cli, "_report_destination", capture)
    monkeypatch.setenv("LEAS_HOME", str(tmp_path / "home"))
    steps = websetup.next_steps(root, state, [], {}, managed=False)
    commands = [line.strip() for line in steps.splitlines() if line.strip().startswith("leas ")]
    assert len(commands) == 2
    target = cli.service.Target.resolve(root, state, 900)
    assert cli._stopped(target, managed=False).endswith(commands[-1])
    for line in commands:
        result = CliRunner().invoke(cli.app, arguments(line))
        assert result.exit_code == 0, result.output
    assert received == [
        (root, state, "local", websetup.DEFAULT_SITE, ["/"], False, root),
        (root, state, None),
    ]


@windows
@pytest.mark.parametrize("start", ["command", "desktop icon", "desktop icon of older versions"])
def test_ctrl_c_stops_leas_without_asking_terminate_batch_job(installer, command, tmp_path, start):
    if start == "command":
        line = f'"{cmd()}" /c ""{command}""'
    elif start == "desktop icon":
        target, arguments = installer.shortcut(command)
        line = f'"{target}" {arguments}'
    else:
        line = f'"{cmd()}" /c ""{command.with_name("leas-window.cmd")}""'
    hidden = subprocess.STARTUPINFO(dwFlags=subprocess.STARTF_USESHOWWINDOW, wShowWindow=0)
    result = subprocess.run(
        [sys.executable, "-I", "-c", PRESS_CTRL_C, line], capture_output=True, timeout=120, cwd=tmp_path,
        env={**os.environ, "FAKE_LEAS_WAIT": "1"}, creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=hidden,
    )
    assert result.stdout.startswith(b"fake leas 1 1 1 []") and b"stopped" in result.stdout, result
    after = result.stdout.split(b"stopped", 1)[1]
    # "Terminate batch job (Y/N)?" ends with a question mark in every language.
    assert b"?" not in after, result
    assert result.returncode == (130 if start == "command" else 0)


def test_the_desktop_icon_opens_a_window_that_stays_open(installer):
    launcher = Path("C:/LEAS test (1)/bin/leas.cmd")
    target, arguments = installer.shortcut(launcher)
    assert Path(target).name.lower() == "cmd.exe"
    assert arguments == f'/k title LEAS & "{launcher}"'
    # cmd.exe would read %...% as a variable.
    odd = Path("C:/100%/bin/leas.cmd")
    assert installer.shortcut(odd) == (str(odd.with_name("leas-window.cmd")), "")


@pytest.mark.parametrize("shortcuts", [True, False])
def test_the_messages_promise_only_what_was_made(installer, tmp_path, monkeypatch, capsys, shortcuts):
    base = tmp_path / "home"
    monkeypatch.setenv("LEAS_HOME", str(base))
    monkeypatch.delenv("LEAS_AGENT", raising=False)
    monkeypatch.setattr(sys, "argv", ["install.py"] if shortcuts else ["install.py", "--no-shortcuts"])
    monkeypatch.setattr(sys, "stdin", None)
    monkeypatch.setattr(installer, "install_program", lambda base: base / "app" / "python")
    monkeypatch.setattr(installer, "add_command", lambda base, python: base / "bin" / "leas")
    made = []
    monkeypatch.setattr(installer, "windows_shortcuts", lambda base, launcher: made.append(launcher))
    monkeypatch.setattr(installer, "posix_command", made.append)
    installer.main()
    out = capsys.readouterr().out
    assert made == ([base / "bin" / "leas"] if shortcuts else [])
    assert ("icon" in out) == (shortcuts and installer.WINDOWS)
    assert (f"Start it with: {base / 'bin' / 'leas'}" in out) != shortcuts
