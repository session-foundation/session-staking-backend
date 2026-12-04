import pathlib
import sqlite3

from .. import config
from ..db.migrate import init_or_migrate_db
from .dataclasses import RewardsInfo
from .migrations import AMOUNT_COLUMNS, MIGRATIONS
from .read import DBReaderStaking
from .write import DBWriterStaking

HERE = pathlib.Path(__file__).parent
SCHEMA = str(HERE / "schema.sql")
SCHEMA_V0 = (HERE / "testdata" / "schema_v0.sql").read_text()

BIG = 2**63 - 1


def shape(db):
    """Every table's columns and every named index, which a migrated database must share with a new one."""
    with sqlite3.connect(db) as conn:
        tables = [n for (n,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
        result = {t: list(conn.execute(f"PRAGMA table_info({t})")) for t in tables}
        for (name, table) in conn.execute(
            "SELECT name, tbl_name FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL ORDER BY name"
        ):
            result[f"index {name}"] = (table, list(conn.execute(f"PRAGMA index_xinfo({name})")))
        return result


def make_v0(path):
    with sqlite3.connect(path) as conn:
        conn.executescript(SCHEMA_V0)
        conn.execute(
            "INSERT INTO rewards_info VALUES ('0xaa', ?, 1, 2, ?, 3, 4, 5, 6, 7)", (BIG, BIG - 1)
        )
        conn.execute(
            "INSERT INTO contribution_contracts_contributions VALUES ('0xbb', ?, NULL, '0xcc', NULL)", (BIG,)
        )
        conn.execute("INSERT INTO vesting_contracts VALUES ('0xdd', '0xee', 123, '0xee', '0xff', 2, 1, 0)")
        conn.execute("INSERT INTO daily_rewards_info VALUES ('0xaa', 7, ?, 1.5)", (BIG,))


def test_migrated_database_matches_a_new_one(tmp_path):
    new, old = str(tmp_path / "new.db"), str(tmp_path / "old.db")
    init_or_migrate_db(new, SCHEMA, MIGRATIONS)
    make_v0(old)

    init_or_migrate_db(old, SCHEMA, MIGRATIONS)

    assert shape(old) == shape(new)


def test_a_new_database_is_in_wal_mode(tmp_path):
    db = str(tmp_path / "new.db")

    init_or_migrate_db(db, SCHEMA, MIGRATIONS)

    with sqlite3.connect(db) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_migration_keeps_every_amount_exactly(tmp_path, monkeypatch):
    sesh = "0x42C2E650D8DBc8B04756417be2445EaD4185EDE5"
    monkeypatch.setattr(config.backend, "addr_token", sesh.lower())
    db = str(tmp_path / "old.db")
    make_v0(db)

    init_or_migrate_db(db, SCHEMA, MIGRATIONS)

    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT * FROM rewards_info").fetchall() == [
            ("0xaa", str(BIG), "1", "2", str(BIG - 1), "3", "4", "5", "6", "7", sesh)
        ]
        assert conn.execute("SELECT * FROM contribution_contracts_contributions").fetchall() == [
            ("0xbb", str(BIG), None, "0xcc", None)
        ]
        assert conn.execute("SELECT initial_amount FROM vesting_contracts").fetchall() == [("123",)]
        assert conn.execute("SELECT * FROM daily_rewards_info").fetchall() == [("0xaa", 7, str(BIG), 1.5, sesh)]
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS)


def test_every_amount_column_is_text_in_the_schema(tmp_path):
    db = str(tmp_path / "new.db")
    init_or_migrate_db(db, SCHEMA, MIGRATIONS)
    with sqlite3.connect(db) as conn:
        for table, amount_columns in AMOUNT_COLUMNS.items():
            types = {row[1]: row[2] for row in conn.execute(f"PRAGMA table_info({table})")}
            assert all(types[c] == "TEXT" for c in amount_columns), table


def test_amounts_beyond_sqlite_integers_round_trip(tmp_path):
    db = str(tmp_path / "new.db")
    init_or_migrate_db(db, SCHEMA, MIGRATIONS)
    fold = 123_456 * 10**18
    writer = DBWriterStaking(db_path=db, log_level="ERROR")
    reader = DBReaderStaking(db_path=db, log_level="ERROR")

    writer.write_rewards_info_to_db([RewardsInfo("0xaa", fold, 1, fold + 1, fold + 2, 3, 4, 5, token="0xbb")])
    writer.write_update_rewards_claim_amounts("0xaa", "0xbb", fold + 3, 6)

    assert reader.get_rewards_info_for_address("0xaa", "0xbb") == RewardsInfo(
        "0xaa", fold, 1, fold + 1, fold + 2, 3, 4, 5, fold + 3, 6, "0xbb"
    )


def test_events_with_amounts_past_sqlite_integers_are_stored(tmp_path):
    from ..web3client.event_scanner import ProcessedEvent

    db = str(tmp_path / "new.db")
    init_or_migrate_db(db, SCHEMA, MIGRATIONS)
    writer = DBWriterStaking(db_path=db, log_level="ERROR")
    fold = 16_000 * 10**18
    event = ProcessedEvent(name="StakingRequirementUpdated", args={"newRequirement": fold}, log_index=0,
                           block=1, main_arg=fold, tx="0x01")

    writer.write_arbitrum_event_to_db(event)
    writer.write_arbitrum_events_to_db([ProcessedEvent(**{**event.__dict__, "log_index": 1})])

    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT main_arg FROM arbitrum_events").fetchall() == [(str(fold),), (str(fold),)]


def test_daily_rewards_are_kept_per_token(tmp_path):
    db = str(tmp_path / "new.db")
    init_or_migrate_db(db, SCHEMA, MIGRATIONS)
    writer = DBWriterStaking(db_path=db, log_level="ERROR")
    reader = DBReaderStaking(db_path=db, log_level="ERROR")
    fold = 32_000 * 10**18
    rewards = [RewardsInfo("0xaa", 5, 0, 0, 5, 0, 0, 0, token="0xse"), RewardsInfo("0xaa", fold, 0, 0, fold, 0, 0, 0, token="0xfo")]

    writer.update_daily_rolling_rewards(rewards, block=10, timestamp=1_000_000)

    by_token = reader.get_daily_rewards_info_for_address("0xaa")
    assert {token: [(n.block, n.lifetime_rewards) for n in nodes] for token, nodes in by_token.items()} == {
        "0xse": [(10, 5)],
        "0xfo": [(10, fold)],
    }


def test_nodes_stored_before_the_upgrade_are_sesh_stakes(tmp_path, monkeypatch):
    sesh = "0x42C2E650D8DBc8B04756417be2445EaD4185EDE5"
    monkeypatch.setattr(config.backend, "addr_token", sesh.lower())
    db = str(tmp_path / "old.db")
    make_v0(db)
    tables = ("service_nodes_staging", "service_nodes_main")
    with sqlite3.connect(db) as conn:
        for table in tables:
            columns = list(conn.execute(f"PRAGMA table_info({table})"))
            conn.execute(f"INSERT INTO {table} VALUES ({', '.join('?' * len(columns))})", [0] * len(columns))

    init_or_migrate_db(db, SCHEMA, MIGRATIONS)

    with sqlite3.connect(db) as conn:
        for table in tables:
            assert conn.execute(f"SELECT staking_token FROM {table}").fetchall() == [(sesh,)], table
