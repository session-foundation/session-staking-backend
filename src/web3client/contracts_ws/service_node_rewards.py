import logging

from eth_typing import ChecksumAddress
from web3 import AsyncWeb3
from web3.contract.async_contract import AsyncContractEvent
from web3.types import EventData

from src.staking.read import DBReaderStaking
from src.staking.write import DBWriterStaking
from src.util.parse import eth_format
from src.web3client.contracts_ws.contract_ws import ContractWS
from src.web3client.contracts_ws.contract_utils import queue_past_events_for_scanning
from src.web3client.event_queue_manager import EventQueueManager

def handle_claim(event: EventData, token: str, db_writer: DBWriterStaking, db_reader: DBReaderStaking, log: logging):
    address = event.args.recipientAddress
    amount = event.args.amount

    reward_info = db_reader.get_rewards_info_for_address(address, token)
    if reward_info is None:
        # The fetcher hasn't stored this wallet's rewards in that token yet.
        return

    claimed_stakes = reward_info.claimed_stakes
    claimed_rewards = reward_info.claimed_rewards

    remaining = amount
    stakes_avail = reward_info.lifetime_unlocked_stakes - reward_info.lifetime_liquidated_stakes - claimed_stakes
    if remaining > stakes_avail:
        remaining -= stakes_avail
        claimed_stakes += stakes_avail
    else:
        claimed_stakes += remaining
        remaining = 0

    rewards_avail = reward_info.lifetime_rewards - claimed_rewards
    if remaining > rewards_avail:
        remaining -= rewards_avail
        claimed_rewards += rewards_avail
    else:
        claimed_rewards += remaining
        remaining = 0

    #    assert remaining == 0, f"Remaining rewards {remaining} is not equal to 0"

    db_writer.write_update_rewards_claim_amounts(address, token, claimed_stakes, claimed_rewards)


class ServiceNodeRewards(ContractWS):
    name = "ServiceNodeRewards"

    def __init__(self, w3: AsyncWeb3, db_writer: DBWriterStaking, db_reader: DBReaderStaking, log: logging,
                 event_queue: EventQueueManager | None = None, sesh_token: ChecksumAddress | None = None):
        super().__init__(self.name, w3, db_writer, log, event_queue)
        self.db_reader = db_reader
        self.sesh_token = sesh_token

    @staticmethod
    def get_main_arg(event: EventData):
        match event.event:
            case "RewardsClaimed":
                return event.args.recipientAddress
            case "StakingRequirementUpdated" | "FoldStakingRequirementUpdated":
                return event.args.newRequirement
            case "ClaimThresholdUpdated":
                return event.args.newThreshold
            case "ClaimCycleUpdated":
                return event.args.newValue
            case "LiquidationRatiosUpdated":
                return event.args.liquidatorRatio
            case "BLSNonSignerThresholdMaxUpdated":
                return event.args.newMax
            case "BLS381Activated":
                return event.args.totalNodes
            case _:
                return event.args.serviceNodeID

    async def handle_event(self, event: EventData):
        main_arg = ServiceNodeRewards.get_main_arg(event)
        assert main_arg is not None

        if event.event == "RewardsClaimed":
            handle_claim(event, self.claim_token(event), self.db_writer, self.db_reader, self.log)

        return await self._handle_event(event, main_arg=main_arg)

    def claim_token(self, event: EventData) -> str:
        # Claims from before the upgrade name no token: they paid SESH.
        return eth_format(event.args.get("token") or self.sesh_token)

    def get_events(self, address: ChecksumAddress) -> list[AsyncContractEvent]:
        return self.versioned_events(address, [
            "NewSeededServiceNode",
            "NewServiceNodeV2",
            "NewServiceNodeV3",
            "ServiceNodeExitRequest",
            "ServiceNodeExitRequestV2",
            "ServiceNodeExit",
            "ServiceNodeExitV2",
            "ServiceNodeLiquidated",
            "ServiceNodeLiquidatedV2",
            "RewardsClaimed",
            "StakingRequirementUpdated",
            "FoldStakingRequirementUpdated",
            "BLS381Activated",
            "ClaimThresholdUpdated",
            "ClaimCycleUpdated",
            "LiquidationRatiosUpdated",
            "BLSNonSignerThresholdMaxUpdated",
        ])

    def queue_past_events_for_scanning(self, address: ChecksumAddress):
        return queue_past_events_for_scanning(
            events=self.get_events(address),
            event_queue=self.event_queue,
            handler_past=self.handle_event,
        )
