"""Foundation checks use temporary SQLite files and synthetic secrets only."""

from contextlib import closing
import base64
import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.config import Settings
from app.db import SchemaVersionError, connect, initialize, transaction


@pytest.fixture
def jwt_secret():
    return base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")


def test_fresh_database_and_restart(tmp_path):
    path = tmp_path / "private" / "ledger.sqlite3"
    initialize(path)
    initialize(path)
    with closing(connect(path)) as conn:
        values = [conn.execute("PRAGMA " + name).fetchone()[0] for name in
                  ("user_version", "journal_mode", "synchronous", "foreign_keys", "busy_timeout")]
    assert values == [2, "wal", 2, 1, 5000]


def test_transaction_rolls_back_on_error(tmp_path):
    path = tmp_path / "private" / "ledger.sqlite3"
    initialize(path)
    with pytest.raises(RuntimeError), transaction(path) as conn:
        conn.execute("INSERT INTO users (id,email,password_hash,role,created_at_ms) VALUES (?,?,?,?,?)",
                     ("user", "synthetic@example.com", "hash", "EMPLOYEE", 0))
        raise RuntimeError("abort transaction")
    with closing(connect(path)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0


def test_second_connection_with_live_wal_sidecars(tmp_path):
    path = tmp_path / "private" / "ledger.sqlite3"
    initialize(path)
    with closing(connect(path)) as first:
        first.execute("CREATE TABLE sidecar_probe (value INTEGER)")
        assert Path(str(path) + "-wal").exists()
        assert Path(str(path) + "-shm").exists()
        with closing(connect(path)) as second:
            assert second.execute("SELECT COUNT(*) FROM sidecar_probe").fetchone()[0] == 0


def test_legacy_database_is_not_migrated(tmp_path):
    path = tmp_path / "private" / "legacy.sqlite3"
    # Create the secure parent and file without creating the v2 schema.
    if os.name == "nt":
        from app.db import _windows_private_storage
        _windows_private_storage(path)
    else:
        path.parent.mkdir(mode=0o700)
    with closing(connect(path)) as conn:
        conn.execute("CREATE TABLE legacy (value TEXT)")
        conn.execute("INSERT INTO legacy VALUES ('untouched')")
    with pytest.raises(SchemaVersionError):
        initialize(path)
    with closing(connect(path)) as conn:
        assert conn.execute("SELECT value FROM legacy").fetchone()[0] == "untouched"
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 0


@pytest.mark.parametrize("override", [
    {"kavach_enable_tamper_demo": True},
    {"ollama_base_url": "http://example.com:11434"},
    {"ui_origins": "*"},
    {"gemini_model": "../unsafe"},
    {"kavach_key_path": "runtime/keys/test.pem"},
    {"kavach_host": "192.0.2.1"},
    {"kavach_host": "0.0.0.0"},
])
def test_unsafe_configuration_rejected_without_echoing_secret(jwt_secret, override):
    with pytest.raises(ValidationError) as error:
        Settings(jwt_secret=jwt_secret, _env_file=None, **override)
    assert jwt_secret not in str(error.value)


def test_explicit_internal_ollama_host(jwt_secret):
    settings = Settings(jwt_secret=jwt_secret, ollama_base_url="http://ollama:11434",
                        ollama_allowed_hosts="ollama", _env_file=None)
    assert len(settings.jwt_secret_bytes) == 32


def test_container_bind_requires_explicit_opt_in(jwt_secret):
    settings = Settings(jwt_secret=jwt_secret, kavach_host="0.0.0.0",
                        kavach_allow_container_bind=True, _env_file=None)
    assert settings.kavach_host == "0.0.0.0"


def test_key_path_rejects_symlink_ancestor(jwt_secret, tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"OS disallowed symlink creation: {exc.winerror if os.name == 'nt' else exc.errno}")
    with pytest.raises(ValidationError):
        Settings(jwt_secret=jwt_secret, kavach_key_path=link / "key.pem", _env_file=None)


def test_key_path_checks_each_unresolved_component(jwt_secret, tmp_path, monkeypatch):
    directory = tmp_path / "directory"
    directory.mkdir()
    original = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == directory or original(self))
    with pytest.raises(ValidationError):
        Settings(jwt_secret=jwt_secret, kavach_key_path=directory / "key.pem", _env_file=None)


@pytest.mark.skipif(os.name != "nt", reason="Windows ACL validation")
def test_windows_directory_only_provisions_no_file(tmp_path):
    from app.db import _windows_private_storage
    key_path = tmp_path / "key-parent" / "key.pem"
    _windows_private_storage(key_path, directory_only=True)
    assert key_path.parent.is_dir()
    assert not key_path.exists()
    _windows_private_storage(key_path, directory_only=True)
    assert not key_path.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows ACL validation")
def test_windows_acl_rejects_inherited_unprotected_directory(tmp_path):
    directory = tmp_path / "inherited"
    directory.mkdir()
    with pytest.raises(SchemaVersionError):
        initialize(directory / "ledger.sqlite3")


@pytest.mark.skipif(os.name != "nt", reason="Windows ACL validation")
def test_windows_acl_rejects_unprotected_database_file(tmp_path):
    private = tmp_path / "private"
    initialize(private / "first.sqlite3")
    unsafe = private / "unsafe.sqlite3"
    unsafe.touch()
    with pytest.raises(SchemaVersionError):
        initialize(unsafe)


@pytest.mark.skipif(os.name != "nt", reason="Windows ACL validation")
def test_windows_acl_rejects_explicit_everyone_grant(tmp_path):
    import ctypes
    from ctypes import wintypes

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("descriptor", ctypes.c_void_p),
                    ("inherit", wintypes.BOOL)]

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD)]
    kernel.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(SecurityAttributes)]
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    descriptor = ctypes.c_void_p()
    assert advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        "D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;SY)", 1, ctypes.byref(descriptor), None)
    attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
    unsafe = tmp_path / "everyone"
    try:
        assert kernel.CreateDirectoryW(str(unsafe), ctypes.byref(attributes))
    finally:
        kernel.LocalFree(descriptor)
    with pytest.raises(SchemaVersionError):
        initialize(unsafe / "ledger.sqlite3")
