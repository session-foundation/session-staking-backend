import logging

from eth_typing import ChecksumAddress
from web3 import AsyncWeb3
from web3.contract.async_contract import AsyncContractEvent
from web3.types import EventData

from src.staking.write import DBWriterStaking
from src.web3client.contract_factory import ContractFactory
from src.web3client.contracts_ws.contract_utils import write_event_to_db
from src.web3client.event_queue_manager import EventQueueManager


class ContractWS:
    def __init__(self, name: str, w3: AsyncWeb3, db_writer: DBWriterStaking, log: logging,
                 event_queue: EventQueueManager | None = None):
        self.w3 = w3
        self.log = log
        self.factories = ContractFactory(w3).versions(name)
        self.factory = self.factories[-1]
        self.db_writer = db_writer
        self.event_queue = event_queue

    def versioned_events(self, address: ChecksumAddress, names: list[str]) -> list[AsyncContractEvent]:
        """Each named event as declared by every contract version, once per distinct signature."""
        events, topics = [], set()
        for factory in self.factories:
            declared = {item["name"] for item in factory.abi if item["type"] == "event"}
            for name in names:
                if name not in declared:
                    continue
                event = factory(address).events[name]
                if event().topic not in topics:
                    topics.add(event().topic)
                    events.append(event)
        missing = set(names) - {event.event_name for event in events}
        assert not missing, f"No contract version declares {missing}"
        return events

    async def _handle_event(self, event: EventData, main_arg: str | None = None):
        self.log.debug(f"New {event.event}: {event.args}")
        if main_arg is None:
            main_arg = event.address
        write_event_to_db(self.db_writer, event, main_arg=main_arg)
