"""Disposable backend for dual-engine tests. PostgreSQL is opt-in."""
import os
from uuid import uuid4

import pytest

from app import db


@pytest.fixture(params=["sqlite"] + (["postgres"] if os.getenv("KAVACH_TEST_POSTGRES_URL") else []))
def database(request, tmp_path):
    path = tmp_path / "private" / "db.sqlite"
    if request.param == "sqlite":
        yield path
        return
    import psycopg
    from psycopg import sql

    url = os.environ["KAVACH_TEST_POSTGRES_URL"]
    schema = "test_kavach_" + uuid4().hex
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        try:
            yield db.target(path, url + ("&" if "?" in url else "?") + "options=-csearch_path%3D" + schema)
        finally:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
