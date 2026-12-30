"""SQLite connection and explicit schema initialization for the v2 ledger."""

from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
from typing import Iterator

SCHEMA_VERSION = 2
SCHEMA_PATH = Path(__file__).with_name("schema.sql")
_REQUIRED_TABLES = {
    "users", "policies", "settings", "requests", "audit_ledger",
    "benchmark_runs", "benchmark_results",
}


class SchemaVersionError(RuntimeError):
    """The database is not a known, safely usable v2 database."""


def _windows_private_storage(path: Path, *, directory_only: bool = False) -> None:
    """Create and verify a protected current-user/SYSTEM ACL on DB and parent.

    Never rewrite permissions on an existing directory or file. Existing paths
    must already satisfy the ACL contract; otherwise initialization fails.
    """
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    ptr = ctypes.c_void_p
    dword = wintypes.DWORD
    BOOL = wintypes.BOOL
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.argtypes = [ptr]
    kernel.LocalFree.restype = ptr
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, dword, ctypes.POINTER(wintypes.HANDLE)]
    advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, dword, ptr, dword, ctypes.POINTER(dword)]
    advapi.ConvertSidToStringSidW.argtypes = [ptr, ctypes.POINTER(wintypes.LPWSTR)]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [wintypes.LPCWSTR, dword, ctypes.POINTER(ptr), ctypes.POINTER(dword)]
    advapi.GetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, dword, dword, ctypes.POINTER(ptr), ptr, ctypes.POINTER(ptr), ptr, ctypes.POINTER(ptr)]
    advapi.GetNamedSecurityInfoW.restype = dword
    advapi.GetSecurityDescriptorControl.argtypes = [ptr, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(dword)]
    advapi.GetAclInformation.argtypes = [ptr, ptr, dword, dword]
    advapi.GetAce.argtypes = [ptr, dword, ctypes.POINTER(ptr)]

    def check(ok: BOOL) -> None:
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())

    def sid_string(sid: ptr) -> str:
        result = wintypes.LPWSTR()
        check(advapi.ConvertSidToStringSidW(sid, ctypes.byref(result)))
        try:
            return result.value
        finally:
            kernel.LocalFree(ctypes.cast(result, ptr))

    token = wintypes.HANDLE()
    check(advapi.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)))
    try:
        size = dword()
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        if not size.value:
            raise ctypes.WinError(ctypes.get_last_error())
        user_info = ctypes.create_string_buffer(size.value)
        check(advapi.GetTokenInformation(token, 1, user_info, size, ctypes.byref(size)))
        user_sid = sid_string(ctypes.cast(user_info, ctypes.POINTER(ptr))[0])
    finally:
        kernel.CloseHandle(token)

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("nLength", dword), ("lpSecurityDescriptor", ptr), ("bInheritHandle", BOOL)]

    class AclSize(ctypes.Structure):
        _fields_ = [("ace_count", dword), ("used", dword), ("free", dword)]

    kernel.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(SecurityAttributes)]
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, dword, dword, ctypes.POINTER(SecurityAttributes), dword, dword, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    descriptor = ptr()
    # OICI makes SQLite's WAL and SHM sidecars inherit the same safe DACL.
    sddl = f"O:{user_sid}D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)"
    check(advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None))
    attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)

    def verify(target: Path, directory: bool, protected: bool = True) -> None:
        if target.is_symlink() or target.stat().st_file_attributes & 0x400:
            raise SchemaVersionError("Database storage must not be a reparse point")
        owner, dacl, sd = ptr(), ptr(), ptr()
        result = advapi.GetNamedSecurityInfoW(str(target), 1, 5, ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(sd))
        if result:
            raise ctypes.WinError(result)
        try:
            control, revision = wintypes.WORD(), dword()
            check(advapi.GetSecurityDescriptorControl(sd, ctypes.byref(control), ctypes.byref(revision)))
            if not owner.value or sid_string(owner) != user_sid or not dacl.value or (protected and not control.value & 0x1000):
                raise SchemaVersionError("Database storage must have a protected user-owned ACL")
            info = AclSize()
            check(advapi.GetAclInformation(dacl, ctypes.byref(info), ctypes.sizeof(info), 2))
            allowed = set()
            for index in range(info.ace_count):
                ace = ptr()
                check(advapi.GetAce(dacl, index, ctypes.byref(ace)))
                header = ctypes.string_at(ace, 4)
                if header[0] != 0 or (protected and header[1] & 0x10):
                    raise SchemaVersionError("Database storage ACL contains an unsupported ACE")
                sid = sid_string(ptr(ace.value + 8))
                mask = dword.from_address(ace.value + 4).value
                # Directory grants must propagate to WAL/SHM child files.
                if sid not in {user_sid, "S-1-5-18"} or mask & 0x001F01FF != 0x001F01FF or (directory and header[1] & 3 != 3):
                    raise SchemaVersionError("Database storage ACL grants unexpected access")
                allowed.add(sid)
            if allowed != {user_sid, "S-1-5-18"} or info.ace_count != 2:
                raise SchemaVersionError("Database storage ACL must grant only the user and SYSTEM")
        finally:
            kernel.LocalFree(sd)

    def create_directory(target: Path) -> None:
        if target.exists():
            return
        if not target.parent.exists():
            create_directory(target.parent)
        if not kernel.CreateDirectoryW(str(target), ctypes.byref(attributes)):
            error = ctypes.get_last_error()
            if error != 183:  # ERROR_ALREADY_EXISTS, checked below
                raise ctypes.WinError(error)

    try:
        # Check each existing path component before any normalization or I/O;
        # a junction or symbolic link must not redirect private storage.
        current = Path(path.anchor) if path.anchor else Path.cwd()
        components = path.parent.parts[1:] if path.anchor else path.parent.parts
        for part in components:
            current = current / part
            try:
                metadata = current.lstat()
            except FileNotFoundError:
                continue
            if current.is_symlink() or metadata.st_file_attributes & 0x400:
                raise SchemaVersionError("Private storage path contains a reparse point")
        create_directory(path.parent)
        verify(path.parent, True)
        if directory_only:
            return
        if not path.exists():
            handle = kernel.CreateFileW(str(path), 0x40000000, 7, ctypes.byref(attributes), 1, 0x80, None)
            if handle == ctypes.c_void_p(-1).value:
                error = ctypes.get_last_error()
                if error != 80:  # ERROR_FILE_EXISTS
                    raise ctypes.WinError(error)
            else:
                kernel.CloseHandle(handle)
        verify(path, False)
        # SQLite creates WAL/SHM sidecars by inheriting the protected directory
        # ACL. Existing sidecars must be private too, though inheritance itself
        # means their DACL need not be marked protected.
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(path) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
                try:
                    verify(sidecar, False, protected=False)
                except FileNotFoundError:
                    # SQLite may remove a sidecar when its last connection
                    # closes while another connection is being opened.
                    pass
    finally:
        kernel.LocalFree(descriptor)


def _private_storage(db_path: Path) -> None:
    if os.name == "nt":
        _windows_private_storage(db_path)
    else:
        db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if db_path.is_symlink():
            raise SchemaVersionError("Database path must not be a symlink")
        parent_stat = db_path.parent.stat()
        if parent_stat.st_uid != os.getuid() or parent_stat.st_mode & 0o022:
            raise SchemaVersionError("Database directory must only be writable by the service identity")
        try:
            fd = os.open(db_path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        file_stat = db_path.stat()
        if file_stat.st_uid != os.getuid() or file_stat.st_mode & 0o022:
            raise SchemaVersionError("Database file must only be writable by the service identity")
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(db_path) + suffix)
            if sidecar.is_symlink():
                raise SchemaVersionError("Database sidecar must not be a symlink")
            if sidecar.exists():
                stat = sidecar.stat()
                if stat.st_uid != os.getuid() or stat.st_mode & 0o022:
                    raise SchemaVersionError("Database sidecar must only be writable by the service identity")


def connect(path: str | Path) -> sqlite3.Connection:
    """Open one connection; transaction boundaries are controlled by its caller."""
    _private_storage(Path(path))
    conn = sqlite3.connect(str(path), timeout=5, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA synchronous=FULL")
    except BaseException:
        conn.close()
        raise
    return conn


def extend_audit_events(conn: sqlite3.Connection) -> None:
    # SQLite cannot widen an existing CHECK in place. Copy only the known v2
    # layout inside the startup transaction, preserving signed bytes and IDs.
    if not conn.in_transaction:
        raise RuntimeError('audit extension requires a transaction')
    old = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='audit_ledger'").fetchone()[0]
    if "'PAYMENT_VERIFY'" in old:
        return
    schema = SCHEMA_PATH.read_text(encoding='utf-8')
    ddl = schema[schema.index('CREATE TABLE IF NOT EXISTS audit_ledger'):schema.index('CREATE TABLE IF NOT EXISTS benchmark_runs')]
    table, indexes = ddl.split(';', 1)
    expected = table.replace(" IF NOT EXISTS", "").replace(",'PAYMENT_ISSUE','PAYMENT_VERIFY','PAYMENT_REVIEW'", "")
    if old.split() != expected.split() or conn.execute(
        "SELECT 1 FROM sqlite_master WHERE tbl_name='audit_ledger' AND type IN ('trigger','index') "
        "AND sql IS NOT NULL AND name NOT IN ('idx_audit_request','idx_audit_event')"
    ).fetchone():
        raise SchemaVersionError('Unrecognized v2 audit layout')
    conn.execute(table.replace('IF NOT EXISTS audit_ledger', 'audit_ledger_extended'))
    conn.execute('INSERT INTO audit_ledger_extended SELECT * FROM audit_ledger')
    conn.execute('DROP TABLE audit_ledger')
    conn.execute('ALTER TABLE audit_ledger_extended RENAME TO audit_ledger')
    for statement in indexes.split(';'):
        if statement.strip():
            conn.execute(statement)


def initialize(path: str | Path) -> None:
    """Initialize a new v2 DB; refuse unknown or partially initialized schemas.

    No legacy database is imported, changed, or removed. A version-zero DB is
    only initialized when it contains no application objects. DDL and version
    assignment share a transaction, preventing a partial schema on failure.
    """
    db_path = Path(path)
    conn = connect(db_path)
    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        objects = conn.execute(
            "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
        ).fetchall()
        if version == SCHEMA_VERSION:
            tables = {row["name"] for row in objects if row["type"] == "table"}
            if not _REQUIRED_TABLES.issubset(tables):
                raise SchemaVersionError("Version 2 database is missing required tables")
            if conn.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
                raise SchemaVersionError("Version 2 database is not in WAL mode")
            return
        if version != 0 or objects:
            raise SchemaVersionError("Refusing to modify an existing or unknown schema")
        if conn.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() != "wal":
            raise SchemaVersionError("Could not enable WAL mode")
        # The initial four PRAGMAs are applied outside the write transaction:
        # journal_mode cannot be changed from within a transaction in SQLite.
        schema = SCHEMA_PATH.read_text(encoding="utf-8")
        ddl = schema.split("CREATE TABLE IF NOT EXISTS users", 1)
        if len(ddl) != 2:
            raise SchemaVersionError("Invalid schema file")
        conn.executescript("BEGIN IMMEDIATE;\nCREATE TABLE IF NOT EXISTS users" + ddl[1] + "\nCOMMIT;")
        if conn.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
            raise SchemaVersionError("Schema did not set expected version")
    except BaseException:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


@contextmanager
def transaction(path: str | Path) -> Iterator[sqlite3.Connection]:
    """Serialize a write and atomically commit business state and audit rows."""
    conn = connect(path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()
