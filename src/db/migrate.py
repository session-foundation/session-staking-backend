import fcntl
import logging
import os
import re
import sqlite3
from contextlib import contextmanager
from typing import Callable

Migration = Callable[[sqlite3.Connection], None]


def init_or_migrate_db(db_path: str, schema_path: str, migrations: list[Migration], newer_ok: bool = False):
    """
    Creates the database from `schema_path` if it has no tables, otherwise applies the migrations it
    hasn't had yet. `PRAGMA user_version` holds how many migrations a database has had; the schema
    file is always the latest version, so a new database starts at `len(migrations)`.

    A database newer than `migrations` raises, unless `newer_ok`: for a process that only reads it,
    which a later release's migrations keep readable.
    """
    assert db_path is not None and len(db_path) > 0
    assert schema_path is not None and len(schema_path) > 0
    with _startup_lock(db_path):
        _init_or_migrate(db_path, schema_path, migrations, newer_ok)


@contextmanager
def _startup_lock(db_path: str):
    """
    Several processes start against the same database: one of them creates or migrates it while the
    others wait here, then find nothing left to do.
    """
    # SQLite's write lock can't cover creating a database: journal_mode is set outside any transaction.
    # Read-only, so a process running as another user can take the lock on a file it didn't create.
    fd = os.open(f"{db_path}.migrate-lock", os.O_RDONLY | os.O_CREAT, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _init_or_migrate(db_path: str, schema_path: str, migrations: list[Migration], newer_ok: bool):
    latest = len(migrations)

    # One transaction: a failed migration rolls back every step before it.
    conn = sqlite3.connect(db_path, isolation_level=None, timeout=600)
    try:
        conn.execute("BEGIN IMMEDIATE")
        has_tables = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' LIMIT 1").fetchone()
        if has_tables is None:
            conn.execute("COMMIT")
            logging.info(f"Initializing database {db_path} with schema {schema_path}")
            with open(schema_path, "r") as file:
                schema = file.read()
            # journal_mode can't change inside a transaction, so the schema's pragmas also run before it.
            for pragma in re.findall(r"^\s*PRAGMA\b[^;]*;", schema, flags=re.IGNORECASE | re.MULTILINE):
                conn.execute(pragma).fetchall()
            # One transaction with the version: a process killed midway leaves no tables.
            conn.executescript("BEGIN IMMEDIATE;\n" + schema)
            conn.execute(f"PRAGMA user_version = {latest}")
            conn.execute("COMMIT")
            return

        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version > latest:
            conn.execute("ROLLBACK")
            if newer_ok:
                logging.warning(f"Database {db_path} is at version {version}, newer than this code's {latest}")
                return
            raise RuntimeError(
                f"Database {db_path} is at version {version}, newer than this code's {latest}"
            )
        if version == latest:
            conn.execute("COMMIT")
            return

        for number in range(version + 1, latest + 1):
            logging.info(f"Migrating database {db_path} to version {number}")
            migrations[number - 1](conn)
        conn.execute(f"PRAGMA user_version = {latest}")
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()
