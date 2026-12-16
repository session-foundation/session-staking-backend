import pathlib
import sqlite3
import subprocess
import sys

import pytest

from .migrate import _startup_lock, init_or_migrate_db


@pytest.fixture()
def schema(tmp_path):
    path = tmp_path / "schema.sql"
    path.write_text("CREATE TABLE t (a INTEGER, b TEXT);")
    return str(path)


def user_version(db):
    with sqlite3.connect(db) as conn:
        return conn.execute("PRAGMA user_version").fetchone()[0]


def columns(db, table="t"):
    with sqlite3.connect(db) as conn:
        return [row[1] for row in conn.execute(f"PRAGMA table_info({table})")]


def add_column(name):
    def migration(conn):
        conn.execute(f"ALTER TABLE t ADD COLUMN {name} TEXT")
    return migration


def test_new_database_gets_the_schema_at_the_latest_version(tmp_path, schema):
    db = str(tmp_path / "new.db")
    init_or_migrate_db(db, schema, [add_column("c"), add_column("d")])
    assert columns(db) == ["a", "b"]
    assert user_version(db) == 2


def test_applies_only_pending_migrations_in_order(tmp_path, schema):
    db = str(tmp_path / "old.db")
    init_or_migrate_db(db, schema, [add_column("c")])
    init_or_migrate_db(db, schema, [add_column("c"), add_column("d"), add_column("e")])
    assert columns(db) == ["a", "b", "d", "e"]
    assert user_version(db) == 3


def test_up_to_date_database_is_left_alone(tmp_path, schema):
    db = str(tmp_path / "db.db")
    init_or_migrate_db(db, schema, [add_column("c")])

    def must_not_run(conn):
        raise AssertionError("ran")

    init_or_migrate_db(db, schema, [must_not_run])
    assert user_version(db) == 1


def test_failed_migration_rolls_back_every_step(tmp_path, schema):
    db = str(tmp_path / "db.db")
    init_or_migrate_db(db, schema, [])

    def fails(conn):
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        init_or_migrate_db(db, schema, [add_column("c"), fails])
    assert columns(db) == ["a", "b"]
    assert user_version(db) == 0


def test_refuses_a_database_newer_than_the_code(tmp_path, schema):
    db = str(tmp_path / "db.db")
    init_or_migrate_db(db, schema, [add_column("c"), add_column("d")])
    with pytest.raises(RuntimeError, match="newer"):
        init_or_migrate_db(db, schema, [add_column("c")])


def test_a_process_waits_while_another_creates_the_database(tmp_path, schema):
    db = str(tmp_path / "new.db")
    start = "import sys; from src.db.migrate import init_or_migrate_db; init_or_migrate_db(sys.argv[1], sys.argv[2], [])"

    with _startup_lock(db):
        process = subprocess.Popen([sys.executable, "-c", start, db, schema], cwd=pathlib.Path(__file__).parents[2])
        try:
            with pytest.raises(subprocess.TimeoutExpired):
                process.wait(timeout=1)
        except BaseException:
            process.kill()
            raise

    assert process.wait(timeout=30) == 0
    assert columns(db) == ["a", "b"]


def test_a_failed_creation_leaves_no_tables_behind(tmp_path, schema):
    db = str(tmp_path / "new.db")
    broken = tmp_path / "broken.sql"
    broken.write_text("CREATE TABLE t (a INTEGER, b TEXT); CREATE TABLE t (again TEXT);")

    with pytest.raises(sqlite3.OperationalError, match="already exists"):
        init_or_migrate_db(db, str(broken), [add_column("c")])

    init_or_migrate_db(db, schema, [add_column("c")])
    assert columns(db) == ["a", "b"]
    assert user_version(db) == 1


def test_the_schema_sets_the_journal_mode(tmp_path):
    db = str(tmp_path / "new.db")
    schema = tmp_path / "wal.sql"
    schema.write_text("-- PRAGMA journal_mode=DELETE;\nPRAGMA journal_mode=WAL;\nCREATE TABLE t (a INTEGER);")

    init_or_migrate_db(db, str(schema), [])

    with sqlite3.connect(db) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert columns(db) == ["a"]


def test_newer_database_raises_unless_newer_ok(tmp_path, schema):
    db = str(tmp_path / "db.db")
    init_or_migrate_db(db, schema, [add_column("c"), add_column("d")])
    with pytest.raises(RuntimeError, match="newer than this code"):
        init_or_migrate_db(db, schema, [add_column("c")])
    init_or_migrate_db(db, schema, [add_column("c")], newer_ok=True)
    assert user_version(db) == 2
