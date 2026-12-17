import copy
import logging
from types import SimpleNamespace

import pytest

from .. import config
from ..db.migrate import init_or_migrate_db
from ..log import Log
from .contract_nodes import ContractIdLookup
from ..util.parse import parse_amount
from .fetcher import App, rewards_by_token
from .migrations import MIGRATIONS
from .read import DBReaderStaking
from .write import DBWriterStaking

SESH = "0x42C2E650D8DBc8B04756417be2445EaD4185EDE5"
FOLD = "0xbA8348828e7Ba0B9b914c50CF8B81C2A539243f7"
OPERATOR = "0x00979F83287a7eD917faA37bB1DA51f9f7aEb767"
FOLD_REQUIREMENT = 16_000 * 10**18
SESH_REQUIREMENT = 25_000 * 10**9


def node(bls_x: int, **fields):
    result = {
        "active": True,
        "decommission_count": 0,
        "earned_downtime_blocks": 0,
        "funded": True,
        "is_liquidatable": False,
        "is_removable": False,
        "last_reward_block_height": 1,
        "last_uptime_proof": 2,
        "lokinet_version": [0, 0, 0],
        "operator_address": OPERATOR,
        "operator_fee": 0,
        "payable": True,
        "portions_for_operator": 18446744073709551612,
        "pubkey_bls": f"{bls_x:064x}{1:064x}",
        "pubkey_ed25519": f"{bls_x:064x}",
        "public_ip": "127.0.0.1",
        "pulse_votes": {"missed": [], "voted": []},
        "quorumnet_port": 1,
        "registration_height": 3,
        "registration_hf_version": 23,
        "requested_unlock_height": 0,
        "service_node_pubkey": f"{bls_x:064x}",
        "service_node_version": [12, 0, 0],
        "state_height": 3,
        "storage_lmq_port": 0,
        "storage_port": 0,
        "storage_server_version": [0, 0, 0],
        "swarm": "0x0",
        "swarm_id": 13835058055282163711,
    }
    result.update(fields)
    return result


# oxend 12: hex amounts and a staking token per node.
FOLD_NODE = node(
    1,
    staking_requirement=hex(FOLD_REQUIREMENT),
    staking_token=FOLD,
    total_contributed=hex(FOLD_REQUIREMENT),
    contributors=[{"address": OPERATOR, "beneficiary": OPERATOR, "amount": hex(FOLD_REQUIREMENT)}],
)
# oxend 11: integer amounts and no staking token.
SESH_NODE = node(
    2,
    staking_requirement=SESH_REQUIREMENT,
    total_contributed=SESH_REQUIREMENT,
    contributors=[{"address": OPERATOR, "beneficiary": OPERATOR, "amount": SESH_REQUIREMENT}],
)


class FakeRPC:
    def __init__(self, **responses):
        self.responses = responses

    def __getattr__(self, name):
        return lambda *args: SimpleNamespace(get=lambda: copy.deepcopy(self.responses[name]))


class FakeReader:
    def __init__(self, events):
        self.events = events

    def get_arbitrum_events_by_name(self, name):
        return []

    def get_arbitrum_events_by_names(self, names):
        return self.events


def new_sn_event(bls_x: int, contract_id: int):
    return SimpleNamespace(args={
        "pubkey": {"X": bls_x, "Y": 1},
        "serviceNode": {"serviceNodePubkey": bls_x},
        "serviceNodeID": contract_id,
    }, block=10)


@pytest.fixture
def sesh_config(monkeypatch):
    monkeypatch.setattr(config.backend, "addr_token", SESH)


def fetcher(rpc, events=()):
    app = object.__new__(App)
    app.log = Log("fetcher_tests", logging.INFO).logger
    app.rpc = rpc
    app.db_reader = FakeReader(list(events))
    app.contract_ids = ContractIdLookup()
    return app


@pytest.mark.parametrize(
    "value, expected",
    [(None, None), (0, 0), (12, 12), ("0x0", 0), ("0x3635c9adc5dea000000", 16_000 * 10**18), ("42", 42)],
)
def test_parse_amount(value, expected):
    assert parse_amount(value) == expected


def test_rewards_of_both_oxend_versions_by_token():
    old = {"address": OPERATOR, "amount": 5, "lifetime_rewards": 7}
    assert rewards_by_token(old, SESH.lower()) == {SESH: {**old, "claimable": 5}}

    sesh, fold = {"claimable": "0x5"}, {"claimable": "0x9"}
    new = {"address": OPERATOR, "amounts": {SESH.lower(): sesh, FOLD: fold}}
    assert rewards_by_token(new, SESH) == {SESH: sesh, FOLD: fold}


def test_rewards_info_has_a_row_per_wallet_and_token(sesh_config):
    fold_only = "0xB0CefD61ddB88176Fb972955341adC6c1d05230e"
    rpc = FakeRPC(get_accrued_rewards={"status": "OK", "balances": [
        {"address": OPERATOR, "amounts": {
            SESH: {"claimable": "0x10", "lifetime_liquidated_stakes": "0x0", "lifetime_locked_stakes": "0x20",
                   "lifetime_rewards": "0x30", "lifetime_unlocked_stakes": "0x0", "locked_stakes": "0x20",
                   "timelocked_stakes": "0x0"},
            FOLD.lower(): {"claimable": hex(10**21), "lifetime_rewards": hex(10**21)},
        }},
        {"address": fold_only, "amounts": {FOLD: {"claimable": "0x1"}}},
    ]})

    rows = {(i.address, i.token): i for i in fetcher(rpc).get_rewards_info()}

    assert set(rows) == {(OPERATOR, SESH), (OPERATOR, FOLD), (fold_only, FOLD)}
    sesh = rows[(OPERATOR, SESH)]
    assert (sesh.amount, sesh.lifetime_rewards, sesh.locked_stakes) == (16, 48, 32)
    assert rows[(OPERATOR, FOLD)].amount == 10**21


def test_nodes_of_both_formats_are_stored_with_their_token(tmp_path, sesh_config):
    rpc = FakeRPC(get_service_nodes={"height": 100, "service_node_states": [FOLD_NODE, SESH_NODE]})
    app = fetcher(rpc, [new_sn_event(1, 11), new_sn_event(2, 12)])

    nodes, contributions, height, count, staked_by_token, active = app.fetch_service_node_list()

    assert count == 2
    assert staked_by_token == {FOLD: FOLD_REQUIREMENT, SESH: SESH_REQUIREMENT}
    assert sorted(c["amount"] for c in contributions) == [SESH_REQUIREMENT, FOLD_REQUIREMENT]

    db = str(tmp_path / "ssb.db")
    init_or_migrate_db(db, "src/staking/schema.sql", MIGRATIONS)
    writer = DBWriterStaking(db, logging.INFO)
    writer.write_nodes_to_staging_db(height, nodes, contributions)
    staged = DBReaderStaking(db, logging.INFO).get_nodes()
    writer.write_nodes_to_main_db(height)
    committed = DBReaderStaking(db, logging.INFO).get_nodes()

    for stored in (staged, committed):
        by_id = {n.contract_id: n for n in stored}
        assert by_id[11].staking_token == FOLD
        assert by_id[11].staking_requirement == FOLD_REQUIREMENT
        assert by_id[11].contributors[0].amount == FOLD_REQUIREMENT
        assert by_id[12].staking_token == SESH
        assert by_id[12].total_contributed == SESH_REQUIREMENT
