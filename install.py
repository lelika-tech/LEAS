"""Install LEAS for the current user. Start it with install.cmd (Windows) or install.sh (macOS, Linux).

Everything goes into one private folder: %LOCALAPPDATA%\\LEAS on Windows, ~/.local/share/leas elsewhere.
Running it again updates LEAS and keeps your results.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
WINDOWS = sys.platform == "win32"


def stop(message: str) -> None:
    print(f"\nLEAS was not installed: {message}")
    raise SystemExit(1)


def home() -> Path:
    chosen = os.environ.get("LEAS_HOME")
    if chosen:
        if not Path(chosen).is_absolute():
            stop("LEAS_HOME must be a full path.")
        return Path(chosen)
    if WINDOWS:
        return Path(os.environ["LOCALAPPDATA"]) / "LEAS"
    data = os.environ.get("XDG_DATA_HOME", "")
    return (Path(data) if os.path.isabs(data) else Path.home() / ".local" / "share") / "leas"


def run(command: list[str], what: str) -> None:
    environment = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "PIP_"))}
    if subprocess.run(command, env=environment, check=False).returncode != 0:
        stop(f"{what} failed. The lines above say why.")


def install_program(base: Path) -> Path:
    """Put LEAS and its checksum-verified libraries in their own environment, then swap it in."""
    fresh, app = base / "app-new", base / "app"
    shutil.rmtree(fresh, ignore_errors=True)
    python = fresh / ("Scripts/python.exe" if WINDOWS else "bin/python")
    pip = ["-I", "-m", "pip", "--disable-pip-version-check", "install", "--quiet", "--no-input"]
    run([sys.executable, "-I", "-B", "-m", "venv", str(fresh)], "Creating the LEAS environment")
    run([str(python), *pip, "--only-binary", ":all:", "--require-hashes", "--index-url",
         "https://pypi.org/simple", "-r", str(SOURCE / "requirements" / "install.txt")], "Downloading the libraries")
    with tempfile.TemporaryDirectory(dir=base, prefix="build-", ignore_cleanup_errors=True) as build:
        # Build from a copy so that nothing is written into the folder you downloaded.
        for name in ("pyproject.toml", "README.md", "LICENSE.md", "COMMERCIAL-LICENSE.md", "NOTICE"):
            shutil.copy2(SOURCE / name, build)
        shutil.copytree(SOURCE / "src", Path(build) / "src", ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"))
        run([str(python), *pip, "--no-index", "--no-deps", "--no-build-isolation", str(build)], "Installing LEAS")
    swap_in(fresh, app)
    return app / python.relative_to(fresh)


def swap_in(fresh: Path, app: Path) -> None:
    """Replace the old version only once the new one is complete; put the old one back if that fails."""
    old = app.with_name(app.name + "-old")
    if old.exists() and not app.exists():
        old.rename(app)
    shutil.rmtree(old, ignore_errors=True)
    try:
        if app.exists():
            app.rename(old)
        try:
            fresh.rename(app)
        except OSError:
            if old.exists():
                old.rename(app)
            raise
    except OSError:
        stop("the old version is still in use, and it was kept. Close all LEAS windows and try again.")
    shutil.rmtree(old, ignore_errors=True)


def add_command(base: Path, python: Path) -> Path:
    folder = base / "bin"
    folder.mkdir(exist_ok=True)
    if WINDOWS:
        launcher = folder / "leas.cmd"
        # "(goto)" ends the batch file before LEAS starts; the rest of the line has already been read and still runs.
        # So Ctrl+C stops LEAS without the question "Terminate batch job (Y/N)?", and the exit code is kept.
        launcher.write_bytes(
            b"@echo off\r\n"
            b"(goto) 2>nul & \"%~dp0..\\app\\Scripts\\python.exe\" -I -B -X utf8 -m leas.cli %*\r\n"
        )
        # Desktop icons of older versions start this file. It keeps its window open, so that the result can be read.
        # It also uses "(goto)", and it is the icon when the folder name has a % in it.
        (folder / "leas-window.cmd").write_bytes(
            b"@echo off\r\ntitle LEAS\r\n(goto) 2>nul & call \"%~dp0leas.cmd\" & echo. & pause\r\n"
        )
    else:
        launcher = folder / "leas"
        quoted = str(python).replace("'", "'\\''")
        launcher.write_text(f"#!/bin/sh\nexec '{quoted}' -I -B -m leas.cli \"$@\"\n", encoding="utf-8")
        launcher.chmod(0o755)
    return launcher


def shortcut(launcher: Path) -> tuple[str, str]:
    """The program and arguments of the desktop icon. Its window stays open, so that the result can be read."""
    if "%" in str(launcher):
        # cmd.exe would read %...% in the folder name as a variable.
        return str(launcher.with_name("leas-window.cmd")), ""
    system = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    return str(system / "System32" / "cmd.exe"), f'/k title LEAS & "{launcher}"'


def windows_shortcuts(base: Path, launcher: Path) -> None:
    import ctypes
    import winreg

    folder = str(base / "bin")
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
        try:
            current, kind = winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            current, kind = "", winreg.REG_EXPAND_SZ
        entries = [item for item in current.split(";") if item]
        if folder.lower() not in (item.lower().rstrip("\\") for item in entries):
            winreg.SetValueEx(key, "Path", 0, kind, ";".join([folder, *entries]))
            # Tell Windows, so that newly opened terminals find the command.
            ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x1A, 0, "Environment", 2, 5000, None)
    script = (
        "$s = (New-Object -ComObject WScript.Shell).CreateShortcut("
        "[IO.Path]::Combine([Environment]::GetFolderPath('Desktop'), 'LEAS.lnk'));"
        "$s.TargetPath = $env:LEAS_WINDOW; $s.Arguments = [string]$env:LEAS_ARGUMENTS;"
        "$s.WorkingDirectory = $env:LEAS_FOLDER;"
        "$s.Description = 'Check a project with LEAS'; $s.Save()"
    )
    target, arguments = shortcut(launcher)
    powershell = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    result = subprocess.run(
        [str(powershell), "-NoProfile", "-NonInteractive", "-Command", script], check=False,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={**os.environ, "LEAS_WINDOW": target, "LEAS_ARGUMENTS": arguments, "LEAS_FOLDER": folder},
    )
    if result.returncode != 0:
        print("  The desktop icon could not be made. You can still type: leas")


def posix_command(launcher: Path) -> None:
    folder = Path.home() / ".local" / "bin"
    folder.mkdir(parents=True, exist_ok=True)
    link = folder / "leas"
    if link.is_symlink() or not link.exists():
        link.unlink(missing_ok=True)
        link.symlink_to(launcher)
    else:
        print(f"  {link} already exists and was left alone. Start LEAS with: {launcher}")
    if str(folder) not in os.environ.get("PATH", "").split(os.pathsep):
        print(f"  Add {folder} to your PATH to be able to type: leas")


def main() -> None:
    if "LEAS_AGENT" in os.environ:
        stop("AI agents cannot install LEAS. A person must run the installer.")
    if not (3, 12) <= sys.version_info[:2] <= (3, 14):
        stop("Python 3.12, 3.13 or 3.14 is needed. Get it from https://www.python.org/downloads/")
    base = home()
    if SOURCE == base or SOURCE.is_relative_to(base) or base.is_relative_to(SOURCE):
        stop("the download folder and the LEAS folder must be different.")
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    print(f"Installing LEAS in {base}")
    print("  step 1 of 3: LEAS itself (about a minute) ...")
    python = install_program(base)
    shortcuts = "--no-shortcuts" not in sys.argv[1:]
    print("  step 2 of 3: the 'leas' command and the desktop icon ..." if WINDOWS and shortcuts
          else "  step 2 of 3: the 'leas' command ...")
    launcher = add_command(base, python)
    if shortcuts:
        windows_shortcuts(base, launcher) if WINDOWS else posix_command(launcher)
    print("  step 3 of 3: the scanners ...\n")
    if sys.stdin is not None and sys.stdin.isatty():
        subprocess.run([str(python), "-I", "-B", "-m", "leas.cli", "--root", str(base / "bin"), "setup", "--install"],
                       check=False)
    else:
        print("  Skipped, because nobody can answer here. Run: leas setup --install")
    print("\nLEAS is installed.")
    if not shortcuts:
        print(f"Start it with: {launcher}")
    elif WINDOWS:
        print("Start it with the LEAS icon on your desktop, or open a new terminal and type: leas")
    else:
        print("Start it by opening a new terminal and typing: leas")


if __name__ == "__main__":
    main()
