import logging
import pathlib
import sqlite3
from unittest.mock import MagicMock

from ..db.migrate import init_or_migrate_db
from .dataclasses import DBNodeExit
from .fetcher import App, exit_events_from
from .migrations import MIGRATIONS
from .write import DBWriterStaking

SCHEMA = str(pathlib.Path(__file__).parent / "schema.sql")
BLS = "aa" * 64


def node(requested_unlock_height=0):
    """A service node as the fetcher parses it from oxend, with what the tables require."""
    return {
        "active": True,
        "contract_id": 7,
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
        "pubkey_bls": BLS,
        "pubkey_ed25519": "bb" * 32,
        "registration_height": 1,
        "registration_hf_version": 23,
        "requested_unlock_height": requested_unlock_height,
        "service_node_pubkey": "bb" * 32,
        "staking_requirement": 25_000,
        "state_height": 1,
        "swarm": "0",
        "swarm_id": "0",
        "total_contributed": 25_000,
    }


def new_db(tmp_path):
    db = str(tmp_path / "ssb.db")
    init_or_migrate_db(db, SCHEMA, MIGRATIONS)
    return db, DBWriterStaking(db_path=db, log_level="ERROR")


def unlock_height_in_main(db):
    with sqlite3.connect(db) as conn:
        return conn.execute("SELECT requested_unlock_height FROM service_nodes_main WHERE contract_id = 7").fetchone()[0]


def test_a_node_keeps_the_state_of_the_last_height_it_was_seen_at(tmp_path):
    db, writer = new_db(tmp_path)
    writer.write_nodes_to_staging_db(10, [node()], [])
    # Its unlock height comes with its last block in oxend's list: it is gone from the next.
    writer.write_nodes_to_staging_db(11, [node(requested_unlock_height=11)], [])
    writer.write_nodes_to_staging_db(12, [], [])

    # The immutable height the fetcher sees can skip heights.
    writer.write_nodes_to_main_db(12)

    assert unlock_height_in_main(db) == 11
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM service_nodes_staging").fetchone()[0] == 0


def test_the_newest_staged_height_wins(tmp_path):
    db, writer = new_db(tmp_path)
    writer.write_nodes_to_staging_db(10, [node(requested_unlock_height=30)], [])
    writer.write_nodes_to_staging_db(11, [node(requested_unlock_height=31)], [])

    writer.write_nodes_to_main_db(11)

    assert unlock_height_in_main(db) == 31


def test_the_exit_list_gives_a_node_that_unlocked_its_unlock_height(tmp_path):
    db, writer = new_db(tmp_path)
    # The fetcher never saw the block where the node had its unlock height.
    writer.write_nodes_to_staging_db(10, [node()], [])
    writer.write_nodes_to_main_db(10)

    writer.write_exit_list_to_db(exit_events_from(
        [{"type": "exit", "height": 12, "liquidation_height": 40, "info": {"bls_public_key": BLS, "requested_unlock_height": 11}}],
        logging.getLogger(),
    ))

    assert unlock_height_in_main(db) == 11


def test_a_deregistered_node_keeps_the_unlock_height_it_had(tmp_path):
    db, writer = new_db(tmp_path)
    writer.write_nodes_to_staging_db(10, [node(requested_unlock_height=50)], [])
    writer.write_nodes_to_main_db(10)

    writer.write_exit_list_to_db(exit_events_from(
        [{"type": "deregister", "height": 12, "liquidation_height": 40, "info": {"bls_public_key": BLS}}],
        logging.getLogger(),
    ))

    assert unlock_height_in_main(db) == 50


def test_exit_events_fall_back_to_the_height_the_node_left_at():
    events = exit_events_from(
        [
            {"type": "exit", "height": 12, "liquidation_height": 40, "info": {"bls_public_key": BLS}},
            {"type": "deregister", "height": 13, "liquidation_height": 41, "info": {"pubkey_bls": BLS}},
        ],
        logging.getLogger(),
    )

    assert events == [
        DBNodeExit(pubkey_bls=BLS, deregistration_height=None, exit_type="exit", liquidation_height=40, requested_unlock_height=12),
        DBNodeExit(pubkey_bls=BLS, deregistration_height=13, exit_type="deregister", liquidation_height=41),
    ]


def test_the_exit_list_reaches_a_node_that_is_only_staged(tmp_path):
    db, writer = new_db(tmp_path)
    # No immutable height yet, or ever: the node's last staged list predates its unlock.
    writer.write_nodes_to_staging_db(10, [node()], [])
    writer.write_nodes_to_staging_db(11, [node()], [])

    writer.write_exit_list_to_db(exit_events_from(
        [{"type": "exit", "height": 13, "liquidation_height": 40, "info": {"bls_public_key": BLS, "requested_unlock_height": 12}}],
        logging.getLogger(),
    ))

    with sqlite3.connect(db) as conn:
        staged = conn.execute("SELECT requested_unlock_height FROM service_nodes_staging ORDER BY fetched_block_height").fetchall()
    assert staged == [(12,), (12,)]
    writer.write_nodes_to_main_db(11)
    assert unlock_height_in_main(db) == 12


def test_the_exit_list_read_after_each_node_list_is_written_only_when_it_changed():
    exit_list = [{"type": "exit", "height": 13, "liquidation_height": 40, "info": {"bls_public_key": BLS}}]
    app = App.__new__(App)  # its constructor connects to oxend and the chain
    app.log = MagicMock()
    app.rpc = MagicMock()
    app.rpc.bls_exit_liquidation_list.return_value.get.side_effect = lambda: exit_list
    app.db_writer = MagicMock()
    app.written_exit_events = None

    app.update_exit_list(only_if_changed=True)
    app.update_exit_list(only_if_changed=True)
    assert app.db_writer.write_exit_list_to_db.call_count == 1

    exit_list = exit_list + [{"type": "deregister", "height": 14, "liquidation_height": 41, "info": {"bls_public_key": "cc" * 64}}]
    app.update_exit_list(only_if_changed=True)
    assert app.db_writer.write_exit_list_to_db.call_count == 2

    # After the immutable height moves, it fills in the rows just copied to the main table: always written.
    app.update_exit_list()
    assert app.db_writer.write_exit_list_to_db.call_count == 3
