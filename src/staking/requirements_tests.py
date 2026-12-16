import logging
from types import SimpleNamespace

import pytest
from web3.exceptions import ContractLogicError

from .. import config
from ..db.migrate import init_or_migrate_db
from ..log import Log
from ..oxen.rpc import NetworkInfo
from ..web3client.contracts.service_node_rewards import ServiceNodeRewardsInterface, StakingRequirements
from .fetcher import App
from .migrations import MIGRATIONS
from .read import DBReaderStaking
from .write import DBWriterStaking

SESH = "0x" + "11" * 20
FOLD = "0x" + "22" * 20
SESH_REQUIREMENT = 25_000 * 10**9
FOLD_REQUIREMENT = 16_000 * 10**18


def oxend12_network():
    """What get_info gives under oxend 12: no requirements, so 0."""
    return NetworkInfo(
        block_hash="h",
        block_height=100,
        hard_fork=23,
        immutable_block_hash="i",
        immutable_block_height=90,
        max_stakers=0,
        min_operator_contribution=0,
        nettype="devnet",
        pulse_target_timestamp=0,
        staking_requirement=0,
        version="12.0.0",
    )


class Rewards:
    def __init__(self, requirements: StakingRequirements | None):
        self.requirements = requirements

    def staking_requirements(self):
        if self.requirements is None:
            raise ConnectionError("L2 RPC unreachable")
        return self.requirements


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(config.backend, "addr_token", SESH)
    path = str(tmp_path / "ssb.db")
    init_or_migrate_db(path, "src/staking/schema.sql", MIGRATIONS)
    return path


def fetcher(db: str, requirements: StakingRequirements | None):
    app = object.__new__(App)
    app.log = Log("requirements_tests", logging.INFO).logger
    app.db_reader = DBReaderStaking(db, logging.INFO)
    writer = DBWriterStaking(db, logging.INFO)
    # Only the network info is under test: the rewards writes are left out.
    app.db_writer = SimpleNamespace(
        write_nodes_to_staging_db=lambda *args: None,
        write_network_info_to_db=writer.write_network_info_to_db,
        write_rewards_info_to_db=lambda *args: None,
        update_daily_rolling_rewards=lambda *args: None,
    )
    app.service_node_rewards = Rewards(requirements)
    app.fetch_service_node_list = lambda: ([], [], 100, 2, {SESH: SESH_REQUIREMENT, FOLD: FOLD_REQUIREMENT}, 2)
    app.get_rewards_info = lambda: []
    return app


READ = StakingRequirements(
    staking_requirement=SESH_REQUIREMENT,
    max_contributors=10,
    new_token=FOLD,
    new_token_staking_requirement=FOLD_REQUIREMENT,
)


def test_the_contract_requirements_are_stored(db):
    fetcher(db, READ).update_network_details_and_nodes(oxend12_network())

    stored = DBReaderStaking(db, logging.INFO).get_network_info()
    assert int(stored.staking_requirement) == SESH_REQUIREMENT
    assert stored.max_stakers == 10
    assert int(stored.min_operator_contribution) == (SESH_REQUIREMENT - 1) // 4 + 1
    assert int(stored.new_token_staking_requirement) == FOLD_REQUIREMENT
    assert int(stored.new_token_total_staked) == FOLD_REQUIREMENT


def test_a_failed_read_keeps_the_last_requirements_and_updates_the_rest(db):
    fetcher(db, READ).update_network_details_and_nodes(oxend12_network())
    later = oxend12_network()
    later.block_height = 101

    fetcher(db, None).update_network_details_and_nodes(later)

    stored = DBReaderStaking(db, logging.INFO).get_network_info()
    assert stored.block_height == 101
    assert int(stored.staking_requirement) == SESH_REQUIREMENT
    assert stored.max_stakers == 10
    assert int(stored.min_operator_contribution) == (SESH_REQUIREMENT - 1) // 4 + 1
    assert int(stored.new_token_staking_requirement) == FOLD_REQUIREMENT
    assert int(stored.new_token_total_staked) == FOLD_REQUIREMENT


def test_nothing_is_written_before_a_read_has_worked(db):
    fetcher(db, None).update_network_details_and_nodes(oxend12_network())

    assert DBReaderStaking(db, logging.INFO).get_network_info_if_any() is None


def rewards_contract(**getters):
    """The rewards contract interface over getters that return, or raise, the given values."""
    def getter(value):
        def call():
            if isinstance(value, Exception):
                raise value
            return value
        return lambda: SimpleNamespace(call=call)

    functions = SimpleNamespace(**{name: getter(value) for name, value in getters.items()})
    interface = object.__new__(ServiceNodeRewardsInterface)
    interface.contract_address = SESH
    interface.web3_client = SimpleNamespace(
        web3=SimpleNamespace(eth=SimpleNamespace(contract=lambda address, abi: SimpleNamespace(functions=functions)))
    )
    return interface


@pytest.mark.parametrize("new_token, new_requirement, expected", [
    (FOLD, FOLD_REQUIREMENT, (FOLD, FOLD_REQUIREMENT)),
    ("0x" + "00" * 20, 0, (None, None)),
    (ContractLogicError("execution reverted"), ContractLogicError("execution reverted"), (None, None)),
])
@pytest.mark.parametrize("token_getter, requirement_getter, other_token_getter, other_requirement_getter", [
    ("foldToken", "foldStakingRequirement", "newToken", "newTokenStakingRequirement"),
    ("newToken", "newTokenStakingRequirement", "foldToken", "foldStakingRequirement"),
], ids=["bls381 contracts", "contracts before them"])
def test_the_new_token_is_none_until_the_contract_has_one(
    new_token, new_requirement, expected, token_getter, requirement_getter, other_token_getter,
    other_requirement_getter,
):
    missing = ContractLogicError("execution reverted")
    read = rewards_contract(
        stakingRequirement=SESH_REQUIREMENT,
        maxContributors=10,
        **{token_getter: new_token, requirement_getter: new_requirement,
           other_token_getter: missing, other_requirement_getter: missing},
    ).staking_requirements()

    assert (read.staking_requirement, read.max_contributors) == (SESH_REQUIREMENT, 10)
    assert (read.new_token, read.new_token_staking_requirement) == expected
