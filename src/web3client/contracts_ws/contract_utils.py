from collections.abc import Callable

from web3.contract.async_contract import AsyncContractEvent
from web3.types import EventData

from src.staking.write import DBWriterStaking
from src.web3client.event_queue_manager import EventQueueManager
from src.web3client.event_scanner import ProcessedEvent


def queue_past_events_for_scanning(
        events: list[AsyncContractEvent],
        event_queue: EventQueueManager,
        handler_past: Callable = None,
        start_block: int = None,
):
    assert isinstance(event_queue, EventQueueManager), "event_queue must be an instance of EventQueueManager"
    for event in events:
        event_queue.add_event(
            event=event,
            handler=handler_past,
            start_block=start_block,
        )


def create_processed_event(event: EventData, main_arg: str | None = None):
    return ProcessedEvent(
        name=event.event,
        args=event.args,
        log_index=event.logIndex,
        block=event.blockNumber,
        main_arg=main_arg,
        tx=event.transactionHash.hex()
    )


def write_event_to_db(db_writer: DBWriterStaking, event: EventData, main_arg: str | None = None):
    event = create_processed_event(event, main_arg=main_arg)
    db_writer.write_arbitrum_event_to_db(event)
