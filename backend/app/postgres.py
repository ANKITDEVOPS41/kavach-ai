"""psycopg adapter for the ledger's fixed, parameterized SQL vocabulary."""
from __future__ import annotations

import re
import sqlite3

import psycopg
from psycopg.pq import TransactionStatus


class _Row(dict):
    """Support both positional and named columns as for sqlite3.Row."""
    def __getitem__(self, key):
        if isinstance(key, int):
            return tuple(self.values())[key]
        return super().__getitem__(key)


def _rows(cursor):
    names = [col.name for col in cursor.description or ()]
    return lambda values: _Row(zip(names, values))


def _sql(statement: str) -> str:
    # Keep the same canonical JSON *text* bytes in both stores.
    if statement.lstrip().startswith("CREATE TABLE"):
        statement = statement.replace(" COLLATE NOCASE", "").replace(" INTEGER", " BIGINT")
        statement = re.sub(r"json_valid\((\w+)\)", r"(\1::json IS NOT NULL)", statement)
    statement = re.sub(r"json_extract\(([\w.]+),\s*'\$\.(\w+)'\)", r"(\1::json ->> '\2')", statement)
    return statement.replace("?", "%s")


class PostgresConnection:
    def __init__(self, url: str):
        try:
            self._conn = psycopg.connect(url, autocommit=True, row_factory=_rows, connect_timeout=10)
        except psycopg.Error:
            raise sqlite3.OperationalError("PostgreSQL connection failed") from None

    @property
    def in_transaction(self):
        return self._conn.info.transaction_status != TransactionStatus.IDLE

    def execute(self, statement, args=()):
        try:
            if statement == "BEGIN IMMEDIATE":
                # All tenants currently share one signed audit chain. Serialize
                # writers across workers before reading its head or spend history.
                # READ COMMITTED sees a preceding writer's commit after waiting.
                self._conn.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
                return self._conn.execute("SELECT pg_advisory_xact_lock(1263944520, 3)")
            if statement == "BEGIN":
                return self._conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            return self._conn.execute(_sql(statement), args or None)
        except psycopg.IntegrityError:
            raise sqlite3.IntegrityError("PostgreSQL constraint violation") from None
        except psycopg.Error as exc:
            raise sqlite3.DatabaseError(f"PostgreSQL operation failed ({exc.sqlstate})") from None

    def commit(self):
        self.execute("COMMIT")

    def rollback(self):
        if self.in_transaction:
            self.execute("ROLLBACK")

    def close(self):
        self._conn.close()
