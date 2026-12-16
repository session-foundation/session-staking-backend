from dataclasses import dataclass

from web3.exceptions import BadFunctionCallOutput, ContractLogicError

from ..client import Web3Client
from ..contracts.contract import ContractInterface
from ..event_scanner import EventScanner

# Only these getters: the contract's bundled JSON ABI predates the new token.
REQUIREMENTS_ABI = [
    {"type": "function", "name": name, "stateMutability": "view", "inputs": [],
     "outputs": [{"name": "", "type": output}]}
    for name, output in (
        ("stakingRequirement", "uint256"),
        ("maxContributors", "uint256"),
        ("foldToken", "address"),
        ("foldStakingRequirement", "uint256"),
        ("newToken", "address"),
        ("newTokenStakingRequirement", "uint256"),
    )
]

# The BLS12-381 contracts name the new token FOLD; the contracts before them (devnets only) don't.
NEW_TOKEN_GETTERS = (("foldToken", "foldStakingRequirement"), ("newToken", "newTokenStakingRequirement"))


@dataclass
class StakingRequirements:
    staking_requirement: int
    max_contributors: int
    new_token: str | None = None
    new_token_staking_requirement: int | None = None


class ServiceNodeRewardsRecipient:
    def __init__(self):
        self.rewards = 0
        self.claimed = 0


class ServiceNodeRewardsMapEntry:
    def __init__(self):
        self.value = ServiceNodeRewardsRecipient()
        self.height = 0


class ServiceNodeRewardsInterface(ContractInterface):
    abi_name = "ServiceNodeRewards"

    def __init__(self, web3_client: Web3Client, contract_address: str, scanner_safety_blocks: int, scan_start_chunk_size: int):
        super().__init__(web3_client, contract_address, ServiceNodeRewardsInterface.abi_name)
        self.event_scanner = EventScanner(
            provider_url=web3_client.provider_url,
            events=[
                self.contract.events.NewServiceNodeV2,
                self.contract.events.ServiceNodeExitRequest,
                self.contract.events.ServiceNodeExit,
                self.contract.events.ServiceNodeLiquidated,
                self.contract.events.RewardsClaimed,
            ],
            filters={"address": self.contract_address},
            # How many maximum blocks at the time we request from JSON-RPC
            # and we are unlikely to exceed the response size limit of the JSON-RPC server
            max_chunk_scan_size=10_000_000,
            safety_blocks=scanner_safety_blocks,
            optimal_chunk_size=scan_start_chunk_size
        )

    def get_all_service_node_contract_ids(self):
        """
        Calls the allServiceNodeIds function to get the `id` and `bls_key` lists

        :return: The `id` and `bls_key` lists
        """
        return self.contract.functions.allServiceNodeIDs().call()

    def recipients(self, eth_address: bytes) -> ServiceNodeRewardsRecipient:
        """
        Calls the view function to get 'Recipient'

        :return: The recipient struct containing the 'rewards' and 'claimed' amount in the smart contract
        """

        # Validate the eth address
        result = ServiceNodeRewardsRecipient()
        if len(eth_address) != 20:
            return result

        # Create a recipient entry in our cache if it doesn't exist yet
        if eth_address not in self.address_map:
            self.address_map[eth_address] = ServiceNodeRewardsMapEntry()

        # Snap the current height
        height = self.web3.eth.block_number

        # Retrieve the recipient entry and check if enough time has elapsed to
        # update the entry, otherwise return the cached entry
        entry = self.address_map[eth_address]
        result = entry.value
        if entry.height >= height:
            return result

        # NOTE: Assuming a block time of 0.25s, we want a 30s block buffer.
        # TODO: This value is copied from oxen-core of the same name
        # `SAFE_BLOCKS`
        SAFE_BLOCKS = 30 / 0.25
        blocks_since_last_update = height - entry.height
        if blocks_since_last_update < SAFE_BLOCKS:
            return result

        # Enough blocks has elapsed, query the rewards from the contract
        call_result = self.contract.functions.recipients(eth_address).call(block_identifier=height)
        result.rewards = call_result[0]
        result.claimed = call_result[1]

        assert (
            result.claimed <= result.rewards
        ), "Contract returned that wallet '{}' claimed {} more than the rewards {} allocated to it!".format(
            eth_address.decode("utf-8"), result.rewards, result.claimed
        )

        # Assign the updated entry back into the cache
        entry.height = height
        entry.value = result
        self.address_map[eth_address] = entry

        return result

    def staking_requirements(self) -> StakingRequirements:
        """The requirements the rewards contract enforces; the new token's are None until the contract has one."""
        contract = self.web3_client.web3.eth.contract(address=self.contract_address, abi=REQUIREMENTS_ABI)
        result = StakingRequirements(
            staking_requirement=contract.functions.stakingRequirement().call(),
            max_contributors=contract.functions.maxContributors().call(),
        )
        for token_getter, requirement_getter in NEW_TOKEN_GETTERS:
            try:
                new_token = getattr(contract.functions, token_getter)().call()
            except (ContractLogicError, BadFunctionCallOutput):
                continue
            # The upgraded contract reports the zero address until it is given a new token.
            if int(new_token, 16) != 0:
                result.new_token = new_token
                result.new_token_staking_requirement = getattr(contract.functions, requirement_getter)().call()
            break
        return result
