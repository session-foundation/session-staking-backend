import pathlib
import sqlite3

from ..db.migrate import init_or_migrate_db
from . import read
from .migrations import MIGRATIONS
from .read import DBReaderStaking
from .write import DBWriterStaking

SCHEMA = str(pathlib.Path(__file__).parent / "schema.sql")


def node(contract_id):
    """A service node as the fetcher parses it from oxend, with what the tables require."""
    return {
        "active": True,
        "contract_id": contract_id,
        "decommission_count": 0,
        "earned_downtime_blocks": 0,
        "funded": True,
        "is_liquidatable": False,
        "is_removable": False,
        "last_reward_block_height": 1,
        "last_uptime_proof": 1,
        "operator_address": "0x01",
        "operator_fee": 0,
        "payable": True,
        "pubkey_bls": f"{contract_id:02x}" * 64,
        "pubkey_ed25519": f"{contract_id:02x}" * 32,
        "registration_height": 1,
        "registration_hf_version": 23,
        "requested_unlock_height": 0,
        "service_node_pubkey": f"{contract_id:02x}" * 32,
        "staking_requirement": 25_000,
        "state_height": 1,
        "swarm": "0",
        "swarm_id": "0",
        "total_contributed": 25_000,
    }


def contribution(contract_id):
    return {"address": "0x01", "amount": 25_000, "beneficiary": "0x01", "contract_id": contract_id}


def racing_reads(monkeypatch, between_query, write):
    """Has `write` commit right before the reader runs its first query on `between_query`."""

    class RacingCursor(sqlite3.Cursor):
        written = False

        def execute(self, sql, *args):
            if between_query in sql and not RacingCursor.written:
                RacingCursor.written = True
                write()
            return super().execute(sql, *args)

    class RacingConnection(sqlite3.Connection):
        def cursor(self, factory=RacingCursor):
            return super().cursor(factory)

    connect = read.sql_connect_in_read_mode
    monkeypatch.setattr(read, "sql_connect_in_read_mode", lambda path: connect(path, factory=RacingConnection))
    return RacingCursor


def test_contribution_contracts_are_read_from_one_snapshot_while_the_fetcher_writes(tmp_path, monkeypatch):
    db = str(tmp_path / "ssb.db")
    init_or_migrate_db(db, SCHEMA, MIGRATIONS)

    # A contract written between the reader's contract and contributor queries.
    def new_contract():
        with sqlite3.connect(db) as conn:
            conn.execute("INSERT INTO contribution_contracts (address, status) VALUES ('0xc1', 1)")
            conn.execute(
                "INSERT INTO contribution_contracts_contributions (address, amount, contract_address) VALUES ('0x01', '1', '0xc1')"
            )

    cursor = racing_reads(monkeypatch, "contribution_contracts_contributions", new_contract)
    reader = DBReaderStaking(db_path=db, log_level="ERROR")

    assert len(reader.get_contribution_contracts()) == 0
    assert cursor.written


def test_nodes_are_read_from_one_snapshot_while_the_fetcher_writes(tmp_path, monkeypatch):
    db = str(tmp_path / "ssb.db")
    init_or_migrate_db(db, SCHEMA, MIGRATIONS)
    writer = DBWriterStaking(db_path=db, log_level="ERROR")
    writer.write_nodes_to_staging_db(10, [node(7)], [contribution(7)])

    # A node registered between the reader's node and contribution queries: its contribution must not be
    # read without the node.
    cursor = racing_reads(
        monkeypatch,
        "service_nodes_contributions_main",
        lambda: writer.write_nodes_to_staging_db(11, [node(7), node(8)], [contribution(7), contribution(8)]),
    )

    nodes = DBReaderStaking(db_path=db, log_level="ERROR").get_nodes()

    assert cursor.written
    assert [n["contract_id"] if isinstance(n, dict) else n.contract_id for n in nodes] == [7]
