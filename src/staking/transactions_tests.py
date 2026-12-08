import pathlib
import sqlite3
import threading

from ..db.migrate import init_or_migrate_db
from . import write
from .dataclasses import VestingContract
from .migrations import MIGRATIONS
from .write import DBWriterStaking

SCHEMA = str(pathlib.Path(__file__).parent / "schema.sql")


def test_a_write_that_reads_first_waits_for_another_writer_instead_of_failing(tmp_path, monkeypatch):
    db = str(tmp_path / "ssb.db")
    init_or_migrate_db(db, SCHEMA, MIGRATIONS)
    writer = DBWriterStaking(db_path=db, log_level="ERROR")
    other_commits = threading.Event()

    def fetcher_writes():
        with sqlite3.connect(db, timeout=5) as conn:
            conn.execute("INSERT INTO arbitrum_info (block, balance_service_node_rewards, balance_reward_rate_pool) VALUES (1, '0', '0')")
        other_commits.set()

    # The fetcher commits between the listener's read and its write.
    class InterleavingCursor(sqlite3.Cursor):
        def execute(self, sql, *args):
            result = super().execute(sql, *args)
            if "SELECT COUNT(*) FROM vesting_contracts" in sql:
                threading.Thread(target=fetcher_writes).start()
                # It waits for the listener's transaction rather than committing in the middle of it.
                assert not other_commits.wait(0.5)
            return result

    class InterleavingConnection(sqlite3.Connection):
        def cursor(self, factory=InterleavingCursor):
            return super().cursor(factory)

    monkeypatch.setattr(write, "sql_connect_in_write_mode", lambda path: sqlite3.connect(path, factory=InterleavingConnection))

    writer.write_vesting_contracts([VestingContract("0x01", "0x02", 1, "0x02", "0x03", 2, 1, True)])

    assert other_commits.wait(5)
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM vesting_contracts").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM arbitrum_info").fetchone()[0] == 1
