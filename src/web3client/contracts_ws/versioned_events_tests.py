import asyncio
import logging

from eth_abi import encode
from eth_utils import keccak, to_checksum_address
from hexbytes import HexBytes
from web3 import AsyncWeb3
from web3._utils.events import get_event_data
from web3.datastructures import AttributeDict

from src.db.migrate import init_or_migrate_db
from src.staking.dataclasses import RewardsInfo
from src.staking.migrations import MIGRATIONS
from src.staking.read import DBReaderStaking
from src.staking.write import DBWriterStaking
from src.web3client.contracts_ws.reward_rate_pool import RewardRatePool
from src.web3client.contracts_ws.service_node_contribution import ServiceNodeContribution
from src.web3client.contracts_ws.service_node_rewards import ServiceNodeRewards

ADDRESS = to_checksum_address("0x" + "11" * 20)
WALLET = to_checksum_address("0x" + "22" * 20)
SESH = to_checksum_address("0x" + "33" * 20)
FOLD = to_checksum_address("0x" + "44" * 20)
LOG = logging.getLogger("test")


def topic(signature: str) -> str:
    return "0x" + keccak(text=signature).hex()


def topics_of(events) -> dict[str, list[str]]:
    result = {}
    for event in events:
        result.setdefault(event.event_name, []).append(event().topic)
    return result


def rewards(db=":memory:"):
    return ServiceNodeRewards(
        w3=AsyncWeb3(), db_writer=DBWriterStaking(db_path=db, log_level="ERROR"),
        db_reader=DBReaderStaking(db_path=db, log_level="ERROR"), log=LOG, sesh_token=SESH,
    )


def test_rewards_listens_to_both_versions_of_changed_events():
    topics = topics_of(rewards().get_events(ADDRESS))

    assert sorted(topics["RewardsClaimed"]) == sorted([
        topic("RewardsClaimed(address,uint256)"), topic("RewardsClaimed(address,address,uint256)")
    ])
    assert sorted(topics["ClaimThresholdUpdated"]) == sorted([
        topic("ClaimThresholdUpdated(uint256)"), topic("ClaimThresholdUpdated(address,uint256)")
    ])
    assert len(topics["NewServiceNodeV2"]) == 1
    assert len(topics["NewServiceNodeV3"]) == 1
    assert len(topics["ServiceNodeExit"]) == 1


def test_pool_listens_to_both_versions_of_funds_released():
    rrp = RewardRatePool(w3=AsyncWeb3(), db_writer=None, log=LOG)
    assert sorted(topics_of(rrp.get_events(ADDRESS))["FundsReleased"]) == sorted([
        topic("FundsReleased(uint256)"), topic("FundsReleased(address,uint256)")
    ])


def test_contribution_contract_listens_to_refunded_not_grandfathered():
    snc = ServiceNodeContribution(w3=AsyncWeb3(), db_writer=None, db_reader=None, log=LOG)
    topics = topics_of(snc.get_events(ADDRESS))
    assert topics["RefundedNotGrandfathered"] == [topic("RefundedNotGrandfathered(uint256)")]
    assert all(len(t) == 1 for t in topics.values())


def raw_log(topics: list, amount: int, block: int):
    """A log from the rewards contract whose only unindexed argument is `amount`."""
    return AttributeDict({
        "address": ADDRESS, "topics": topics, "data": HexBytes(encode(["uint256"], [amount])),
        "logIndex": 0, "transactionIndex": 0, "transactionHash": HexBytes(block.to_bytes(32, "big")),
        "blockHash": HexBytes(bytes(32)), "blockNumber": block,
    })


def claim_log(token: str | None, amount: int, block: int):
    def indexed(address):
        return HexBytes(bytes(12) + HexBytes(address))

    if token is None:
        topics = [HexBytes(keccak(text="RewardsClaimed(address,uint256)")), indexed(WALLET)]
    else:
        topics = [HexBytes(keccak(text="RewardsClaimed(address,address,uint256)")), indexed(WALLET), indexed(token)]
    return raw_log(topics, amount, block)


def test_each_claim_version_decodes_and_counts_against_its_token(tmp_path):
    db = str(tmp_path / "db.db")
    init_or_migrate_db(db, "src/staking/schema.sql", MIGRATIONS)
    snr = rewards(db)
    abis = {event().topic: event._get_event_abi() for event in snr.get_events(ADDRESS)}
    snr.db_writer.write_rewards_info_to_db([
        RewardsInfo(WALLET, 0, 0, 1000, 1000, 0, 0, 0, token=SESH),
        RewardsInfo(WALLET, 0, 0, 10**22, 10**22, 0, 0, 0, token=FOLD),
    ])

    for log in (claim_log(None, 10, 1), claim_log(SESH, 20, 2), claim_log(FOLD, 10**21, 3)):
        data = get_event_data(AsyncWeb3().codec, abis[log["topics"][0].to_0x_hex()], log)
        asyncio.run(snr.handle_event(data))

    sesh = snr.db_reader.get_rewards_info_for_address(WALLET, SESH)
    fold = snr.db_reader.get_rewards_info_for_address(WALLET, FOLD)
    assert (sesh.claimed_stakes, sesh.claimed_rewards) == (0, 30)
    assert (fold.claimed_stakes, fold.claimed_rewards) == (0, 10**21)
    claims = snr.db_reader.get_arbitrum_events_by_names(["RewardsClaimed"])
    assert [e.args.get("amount") for e in claims] == [10, 20, 10**21]
    assert [e.args.get("token") for e in claims] == [None, SESH, FOLD]


def test_a_new_token_requirement_update_is_stored_under_its_amount(tmp_path):
    db = str(tmp_path / "db.db")
    init_or_migrate_db(db, "src/staking/schema.sql", MIGRATIONS)
    snr = rewards(db)
    abis = {event().topic: event._get_event_abi() for event in snr.get_events(ADDRESS)}
    requirement = 16_000 * 10**18
    log = raw_log([HexBytes(keccak(text="NewTokenStakingRequirementUpdated(uint256)"))], requirement, 1)

    asyncio.run(snr.handle_event(get_event_data(AsyncWeb3().codec, abis[log["topics"][0].to_0x_hex()], log)))

    (stored,) = snr.db_reader.get_arbitrum_events_by_names(["NewTokenStakingRequirementUpdated"])
    assert (stored.main_arg, stored.args["newRequirement"]) == (str(requirement), requirement)
