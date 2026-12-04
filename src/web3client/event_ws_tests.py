import asyncio
import logging
from types import SimpleNamespace

from eth_abi import encode
from eth_utils import keccak, to_checksum_address
from hexbytes import HexBytes
from web3 import AsyncWeb3
from web3.datastructures import AttributeDict

from src.db.migrate import init_or_migrate_db
from src.staking.migrations import MIGRATIONS
from src.staking.read import DBReaderStaking
from src.staking.write import DBWriterStaking
from src.web3client import event_ws
from src.web3client.contracts_ws.service_node_contribution_factory import ServiceNodeContributionFactory

FACTORY = to_checksum_address("0x" + "11" * 20)
CONTRACT = to_checksum_address("0x" + "22" * 20)
OPERATOR = to_checksum_address("0x" + "33" * 20)
STAKE = 4_000 * 10**18


def raw_log(address: str, block: int, index: int, signature: str, indexed: list[str], types: list[str], values: list):
    topics = [HexBytes(keccak(text=signature))] + [HexBytes(bytes(12) + HexBytes(a)) for a in indexed]
    return AttributeDict({
        "address": address, "topics": topics, "data": HexBytes(encode(types, values)),
        "logIndex": index, "transactionIndex": 0, "transactionHash": HexBytes(block.to_bytes(32, "big")),
        "blockHash": HexBytes(bytes(32)), "blockNumber": block,
    })


class Chain:
    """eth.get_logs over a fixed list of logs, by address and block range as a node answers it."""

    def __init__(self, logs):
        self.logs = logs

    async def get_logs(self, query):
        addresses = query["address"] if isinstance(query["address"], list) else [query["address"]]
        return [
            log for log in self.logs
            if log["address"] in addresses and query["fromBlock"] <= log["blockNumber"] <= query["toBlock"]
        ]


def test_a_scan_reads_what_a_new_contract_emitted_after_its_deployment_block(tmp_path, monkeypatch):
    db = str(tmp_path / "db.db")
    init_or_migrate_db(db, "src/staking/schema.sql", MIGRATIONS)
    reader = DBReaderStaking(db_path=db, log_level="ERROR")
    topic_map, addresses = {}, {FACTORY}
    factory = ServiceNodeContributionFactory(
        w3=AsyncWeb3(), db_writer=DBWriterStaking(db_path=db, log_level="ERROR"), db_reader=reader,
        log=logging.getLogger("test"), topic_map=topic_map, event_addresses=addresses,
    )
    for event in factory.get_events(FACTORY):
        topic_map[event().topic] = (event._get_event_abi(), factory.handle_event)
    monkeypatch.setattr(event_ws, "sn_contrib_factory", factory)
    monkeypatch.setattr(event_ws, "topic_map", topic_map)
    monkeypatch.setattr(event_ws, "event_addresses", addresses)
    monkeypatch.setattr(event_ws, "last_block", 100)
    monkeypatch.setattr(event_ws, "next_block", 108)

    # The operator stakes in the block after the deployment: one scan covers both.
    chain = Chain([
        raw_log(FACTORY, 101, 0, "NewServiceNodeContributionContract(address,uint256,address)", [CONTRACT],
                ["uint256", "address"], [7, OPERATOR]),
        raw_log(CONTRACT, 102, 0, "OpenForPublicContribution()", [], [], []),
        raw_log(CONTRACT, 102, 1, "NewContribution(address,address,uint256)", [OPERATOR],
                ["address", "uint256"], [OPERATOR, STAKE]),
    ])
    config = SimpleNamespace(addr_sn_contrib_factory=FACTORY, get_logs_cap=100_000, refresh_block_interval=8)
    context = SimpleNamespace(result={"number": 108}, async_w3=SimpleNamespace(eth=chain))

    asyncio.run(event_ws.new_heads_handler(config, context))

    contract = reader.get_contribution_contracts()[CONTRACT]
    assert contract.status == 1
    assert [(c.address, int(c.amount)) for c in contract.contributors] == [(OPERATOR, STAKE)]
    recorded = reader.get_arbitrum_events_by_names(["OpenForPublicContribution", "NewContribution"])
    assert sorted(e.name for e in recorded) == ["NewContribution", "OpenForPublicContribution"]
    assert (event_ws.last_block, event_ws.next_block) == (108, 116)
