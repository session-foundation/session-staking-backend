import json
from dataclasses import dataclass
from typing import Optional

from ..db.util import amount_from_db
from ..util.parse import eth_format
from ..web3client.event_scanner import ProcessedEvent


def _amounts_from_db(obj, *fields: str):
    for field in fields:
        setattr(obj, field, amount_from_db(getattr(obj, field)))


@dataclass
class DBNode:
    active: bool
    contract_id: int
    decommission_count: int
    earned_downtime_blocks: int
    fetched_block_height: int
    funded: bool
    is_liquidatable: bool
    is_removable: bool
    last_reward_block_height: int
    last_uptime_proof: int
    lokinet_version: dict | None
    operator_address: str
    operator_fee: int
    payable: bool
    pubkey_bls: str | None
    pubkey_ed25519: str
    public_ip: str | None
    pulse_votes: dict | None
    quorumnet_port: int | None
    registration_height: int
    registration_hf_version: str
    requested_unlock_height: int
    service_node_pubkey: str
    service_node_version: dict | None
    staking_requirement: int
    state_height: int
    storage_lmq_port: int | None
    storage_port: int | None
    storage_server_version: dict | None
    swarm: str
    swarm_id: str
    total_contributed: int
    staking_token: str
    # The 96-byte form the rewards contract holds; None until oxend has a key for the node.
    pubkey_bls381: str | None

    # Not in staging db, optional in main db
    deregistration_height: int | None
    exit_type: str | None
    liquidation_height: int | None

    # Not in db but added after select
    contributors: list | None
    events: list[ProcessedEvent] | None

    def __post_init__(self):
        _amounts_from_db(self, "staking_requirement", "total_contributed")
        self.lokinet_version = json.loads(self.lokinet_version) if self.lokinet_version else None
        self.service_node_version = (
            json.loads(self.service_node_version) if self.service_node_version else None
        )
        self.storage_server_version = (
            json.loads(self.storage_server_version) if self.storage_server_version else None
        )
        self.pulse_votes = json.loads(self.pulse_votes) if self.pulse_votes else None


@dataclass
class DBNodeExit:
    service_node_pubkey: str
    deregistration_height: int | None
    exit_type: str
    liquidation_height: int
    # Of a node that unlocked: a fetcher that missed its last block in the list has no other source for it.
    requested_unlock_height: int | None = None


@dataclass
class DBContributionMain:
    address: str
    amount: int
    beneficiary: str | None
    contract_id: str
    fetched_block_height: int

    def __post_init__(self):
        _amounts_from_db(self, "amount")
        # We don't need the contract_id or fetched_block_height fields when its a dict
        self.__dataclass_fields__ = {
            k: v
            for k, v in self.__dataclass_fields__.items()
            if k != "contract_id" and k != "fetched_block_height"
        }


@dataclass
class VestingContract:
    address: str
    beneficiary: str
    initial_amount: int
    initial_beneficiary: str
    revoker: str
    time_end: int
    time_start: int
    transferable_beneficiary: bool

    def __post_init__(self):
        _amounts_from_db(self, "initial_amount")


@dataclass
class DBNetworkInfo:
    id: Optional[int]
    active_node_count: int
    block_hash: str
    block_height: int
    block_timestamp: float
    hard_fork: int
    immutable_block_hash: str
    immutable_block_height: int
    max_stakers: int
    min_operator_contribution: int
    nettype: str
    node_count: int
    pulse_target_timestamp: int
    staking_requirement: int
    total_staked: int
    version: str
    fold_staking_requirement: int | None
    fold_total_staked: int | None
    bls381_active: bool = False

    def __post_init__(self):
        self.bls381_active = bool(self.bls381_active)
        _amounts_from_db(
            self,
            "min_operator_contribution",
            "staking_requirement",
            "total_staked",
            "fold_staking_requirement",
            "fold_total_staked",
        )
        if self.immutable_block_height is None:
            self.immutable_block_height = 0
        # We don't need the id field when its a dict
        self.__dataclass_fields__ = {
            k: v for k, v in self.__dataclass_fields__.items() if k != "id"
        }


@dataclass
class DBContributionContract:
    address: str
    fee: int
    manual_finalize: bool
    operator_address: str
    pubkey_bls: str
    service_node_pubkey: str
    status: int
    # A contract's BLS key is BN254 (`pubkey_bls`) before the switch to BLS12-381, BLS12-381 after it.
    pubkey_bls381: str | None
    # Not in db but added after select
    contributors: list | None
    events: list | None


@dataclass
class DBContributionContractContribution:
    address: str
    amount: int
    beneficiary_address: str
    contract_address: str
    reserved: int

    def __post_init__(self):
        _amounts_from_db(self, "amount", "reserved")
        # We don't need the contract_address field when its a dict
        self.__dataclass_fields__ = {
            k: v for k, v in self.__dataclass_fields__.items() if k != "contract_address"
        }


@dataclass
class ArbitrumEvent:
    block: int
    tx: str
    name: str
    args: str

    def __post_init__(self):
        self.args = json.loads(self.args)

@dataclass
class ArbitrumInfo:
    block: int
    timestamp: float
    balance_reward_rate_pool: int
    balance_service_node_rewards: int

    def __post_init__(self):
        _amounts_from_db(self, "balance_reward_rate_pool", "balance_service_node_rewards")

@dataclass
class RewardsInfo:
    # Address of the wallet this object is for.
    address: str
    # Total amount of claimable tokens for the given address. This includes the earnt rewards as well as unlocked
    # stakes that are available to be claimed.
    amount: int
    # Total amount of tokens in the lifetime of the network that have been liquidated from the stakes for this address.
    lifetime_liquidated_stakes: int
    # Total amount of tokens in the lifetime of the network that has been staked into nodes for this address.
    lifetime_locked_stakes: int
    # Total amount of tokens in the lifetime of the network that has been earnt from staking into nodes for this address.
    lifetime_rewards: int
    # Total amount of tokens in the lifetime of the network that has been unlocked from the nodes this address has
    # staked into.
    lifetime_unlocked_stakes: int
    # Amount of tokens currently locked into nodes on the network. This is `lifetime locked - lifetime unlocked`.
    locked_stakes: int
    # Amount of tokens that have been unstaked from nodes but cannot be claimed until the time lock on those
    # individual stakes have been unlocked.
    timelocked_stakes: int
    # Amount of tokens that have been claimed from the nodes this address has staked into.
    claimed_stakes: int  = 0
    # Amount of tokens that have been claimed from the rewards that have been earned from the nodes this address has
    # staked into.
    claimed_rewards: int = 0
    # The token all these amounts are in.
    token: str | None = None

    def __post_init__(self):
        _amounts_from_db(
            self,
            "amount",
            "lifetime_liquidated_stakes",
            "lifetime_locked_stakes",
            "lifetime_rewards",
            "lifetime_unlocked_stakes",
            "locked_stakes",
            "timelocked_stakes",
            "claimed_stakes",
            "claimed_rewards",
        )

@dataclass
class DailyRewardInfoNode:
    block: int
    lifetime_rewards: int
    timestamp: int

    def __post_init__(self):
        _amounts_from_db(self, "lifetime_rewards")

@dataclass
class Registration:
    operator: bytes
    pubkey_bls: bytes
    pubkey_ed25519: bytes
    sig_bls: bytes
    sig_ed25519: bytes
    timestamp: float
    # None for a registration from an oxend before its BLS12-381 release.
    pubkey_bls381: bytes | None = None
    sig_bls381: bytes | None = None
    sig_ed25519_v2: bytes | None = None

    def __post_init__(self):
        self.operator = eth_format(self.operator)
        self.pubkey_bls = self.pubkey_bls.hex()
        self.pubkey_ed25519 = self.pubkey_ed25519.hex()
        self.sig_bls = self.sig_bls.hex()
        self.sig_ed25519 = self.sig_ed25519.hex()
        for field in ("pubkey_bls381", "sig_bls381", "sig_ed25519_v2"):
            if getattr(self, field) is not None:
                setattr(self, field, getattr(self, field).hex())

