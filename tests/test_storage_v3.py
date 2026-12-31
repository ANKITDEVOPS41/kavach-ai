"""Scratch SQLite and optional private PostgreSQL schema integration checks."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from app import db


def test_v2_migration_preserves_data_and_is_repeatable(tmp_path):
    path = tmp_path / "private" / "db.sqlite"
    with closing(db.connect(path)) as conn:
        conn.executescript(db.SCHEMA_PATH.read_text(encoding="utf8"))
        conn.execute("INSERT INTO users(id,email,password_hash,role,created_at_ms) "
                     "VALUES ('id','original@example.test','disabled','EMPLOYEE',0)")
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
    db.initialize(path)
    db.initialize(path)
    with closing(db.connect(path)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
        assert conn.execute("SELECT email FROM users").fetchone()[0] == "original@example.test"
        assert not conn.execute("PRAGMA foreign_key_check").fetchall()
        for table in ("tenants", "api_keys"):
            conn.execute(f"SELECT * FROM {table} LIMIT 0")


def test_database_url_selection_and_secret_redaction(tmp_path):
    path = tmp_path / "default.db"
    assert db.target(path, None) == path
    assert db.target(path, "sqlite:///" + path.as_posix()) == path
    pg = db.target(path, "postgresql://service:private@localhost/db")
    assert "private" not in repr(pg)
    assert pg.parent == tmp_path
    with pytest.raises(ValueError):
        db.target(path, "mysql://localhost/db")


def test_failed_migration_never_marks_database_ready(tmp_path, monkeypatch):
    from app import enterprise

    def fail_migration(conn):
        conn.execute("CREATE TABLE interrupted (id TEXT)")
        raise RuntimeError("simulated interruption")

    path = tmp_path / "private" / "db.sqlite"
    with closing(db.connect(path)) as conn:
        conn.executescript(db.SCHEMA_PATH.read_text(encoding="utf8"))
    monkeypatch.setattr(enterprise, "migrate", fail_migration)
    with pytest.raises(RuntimeError, match="simulated interruption"):
        db.initialize(path)
    with closing(db.connect(path)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
        assert not conn.execute("SELECT 1 FROM sqlite_master WHERE name='interrupted'").fetchone()


def test_concurrent_startup_and_serialized_read_modify_write(database):
    def increment(_):
        db.initialize(database)
        with db.transaction(database) as conn:
            conn.execute("INSERT INTO users(id,email,password_hash,role,created_at_ms) "
                         "VALUES ('id','u@example.test','disabled','EMPLOYEE',?) "
                         "ON CONFLICT(id) DO NOTHING", (1_800_000_000_000,))
            row = conn.execute("SELECT created_at_ms FROM users WHERE id=?", ("id",)).fetchone()
            assert row["created_at_ms"] == row[0]
            conn.execute("UPDATE users SET created_at_ms=? WHERE id=?", (row[0]+1, "id"))

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(increment, range(16)))
    with closing(db.connect(database)) as conn:
        assert conn.execute("SELECT created_at_ms FROM users").fetchone()[0] == 1_800_000_000_016
        assert conn.execute("SELECT json_extract(canonical_body, '$.tenant_id') FROM audit_ledger").fetchone() is None
