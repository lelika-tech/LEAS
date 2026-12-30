"""Local operator identity and owner-only storage. A terminal is not an identity."""

import os
import sys
from pathlib import Path

from .models import LeasError

if sys.platform == "win32":
    import pywintypes
    import win32api
    import win32con
    import win32console
    import win32file
    import win32security
    import winerror


def is_agent() -> bool:
    return "LEAS_AGENT" in os.environ


def require_operator() -> None:
    if is_agent():
        raise LeasError("State changes are refused while LEAS_AGENT is set.")


def principal() -> str:
    if sys.platform != "win32":
        return f"uid:{os.geteuid()}"
    try:
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        try:
            sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
            return "sid:" + win32security.ConvertSidToStringSid(sid)
        finally:
            token.Close()
    except pywintypes.error:
        raise LeasError("The local operator identity could not be established.") from None


def interactive_stdin() -> bool:
    if sys.stdin is None or not sys.stdin.isatty():
        return False
    if sys.platform == "win32":
        # The Windows NUL device also reports isatty().
        try:
            handle = win32console.GetStdHandle(win32console.STD_INPUT_HANDLE)
            if handle is None:
                return False
            handle.GetConsoleMode()
        except pywintypes.error:
            return False
    return True


def require_external_storage(directory: Path) -> None:
    """Keep operator data out of source checkouts, including when running an installed wheel."""
    try:
        resolved = directory.resolve()
        if resolved.is_relative_to(Path(__file__).resolve().parent):
            raise LeasError("Choose a private location outside the LEAS installation.")
        for parent in (resolved, *resolved.parents):
            for marker in (parent / "tools" / "public-files.txt", parent / "src" / "leas" / "cli.py"):
                try:
                    marker.lstat()
                except (FileNotFoundError, NotADirectoryError):
                    continue
                raise LeasError("Choose a private location outside the LEAS checkout.")
    except (OSError, RuntimeError):
        raise LeasError("The private storage location could not be verified.") from None


if sys.platform == "win32":
    def _private_attributes(owner: str) -> pywintypes.SECURITY_ATTRIBUTES:
        sid = owner.removeprefix("sid:")
        attrs = pywintypes.SECURITY_ATTRIBUTES()
        attrs.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            f"O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)", win32security.SDDL_REVISION_1
        )
        return attrs


def create_private_state(directory: Path, database: Path, owner: str) -> None:
    if sys.platform != "win32":
        directory.mkdir(mode=0o700)
        # A setgid parent (for example a home created with mode 2755) is inherited by mkdir;
        # set the exact mode so the state directory carries no special bits.
        os.chmod(directory, 0o700)
        os.close(os.open(database, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600))
        return
    # Set the protected DACL at creation, not after creating a public directory.
    try:
        attrs = _private_attributes(owner)
        win32file.CreateDirectory(str(directory), attrs)
        handle = win32file.CreateFile(
            str(database), win32con.GENERIC_WRITE, 0, attrs, win32con.CREATE_NEW,
            win32con.FILE_ATTRIBUTE_NORMAL, None,
        )
        handle.Close()
    except pywintypes.error as exc:
        if exc.winerror in (winerror.ERROR_ALREADY_EXISTS, winerror.ERROR_FILE_EXISTS):
            raise FileExistsError from None
        raise LeasError("Private state could not be created on this filesystem.") from None


def write_private_export(path: Path, content: bytes) -> None:
    """Create a new file with private permissions before writing any project data."""
    require_external_storage(path.parent)
    owner = principal()
    if sys.platform != "win32":
        with os.fdopen(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), "wb") as handle:
            check_private(path, owner)
            handle.write(content)
        return
    reserved = os.path.isreserved(path.name) if sys.version_info >= (3, 13) else path.is_reserved()
    if ":" in path.name or reserved or path.name.endswith((" ", ".")):
        raise LeasError("Choose a regular output file name.")
    try:
        file = win32file.CreateFile(
            str(path), win32con.GENERIC_WRITE, 0, _private_attributes(owner),
            win32con.CREATE_NEW, win32con.FILE_ATTRIBUTE_NORMAL, None,
        )
        try:
            check_private(path, owner)
            status, written = win32file.WriteFile(file, content)
            if status or written != len(content):
                raise OSError("Incomplete export.")
        finally:
            file.Close()
    except pywintypes.error as exc:
        if exc.winerror in (winerror.ERROR_ALREADY_EXISTS, winerror.ERROR_FILE_EXISTS):
            raise FileExistsError from None
        raise LeasError("The private output file could not be written.") from None


def check_private(path: Path, owner: str) -> None:
    if sys.platform != "win32":
        info = path.lstat()
        if owner != f"uid:{info.st_uid}" or info.st_mode & 0o077:
            raise LeasError("State must remain private to its operator.")
        return
    try:
        descriptor = win32security.GetNamedSecurityInfo(
            str(path), win32security.SE_FILE_OBJECT,
            win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION,
        )
        sid = owner.removeprefix("sid:")
        acl = descriptor.GetSecurityDescriptorDacl()
        actual = win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner())
        protected = descriptor.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED
        if actual != sid or acl is None or not protected:
            raise LeasError("State must remain private to its operator.")
        for i in range(acl.GetAceCount()):
            ace = acl.GetAce(i)
            if ace[0][0] != win32security.ACCESS_ALLOWED_ACE_TYPE or (
                win32security.ConvertSidToStringSid(ace[2]) not in {sid, "S-1-5-18"}
            ):
                raise LeasError("State permissions do not match the private operator ACL.")
    except pywintypes.error:
        raise LeasError("State permissions could not be verified.") from None
