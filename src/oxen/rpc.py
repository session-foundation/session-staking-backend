import logging
from typing import TypedDict
from dataclasses import dataclass

from ..oxen.omq import FutureJSON, omq_connection, RPCUsageTracker


class ServiceNodeContributor(TypedDict):
    address: str
    amount: int | str
    beneficiary: str
    locked_contributions: list[int]


class ServiceNode(TypedDict):
    active: bool
    contract_id: int
    # In separate table
    contributors: list[ServiceNodeContributor]
    decommission_count: int
    earned_downtime_blocks: int
    funded: bool
    is_liquidatable: bool
    is_removable: bool
    last_reward_block_height: int
    last_reward_transaction_index: int
    last_uptime_proof: int
    lokinet_version: list[int]
    operator_address: str
    operator_fee: int
    payable: bool
    portions_for_operator: int
    pubkey_bls: str
    pubkey_ed25519: str
    pubkey_x25519: str
    public_ip: str
    pulse_votes: dict[str, list[int]] | None
    quorumnet_port: int
    registration_height: int
    registration_hf_version: int
    requested_unlock_height: int
    service_node_pubkey: str
    service_node_version: list[int]
    staking_requirement: int | str
    staking_token: str
    state_height: int
    storage_lmq_port: int
    storage_port: int
    storage_server_version: list[int]
    swarm: str
    swarm_id: int
    total_contributed: int | str


@dataclass
class NetworkInfo:
    block_hash: str
    block_height: int
    hard_fork: int
    immutable_block_hash: str
    immutable_block_height: int
    max_stakers: int
    min_operator_contribution: int
    nettype: str
    pulse_target_timestamp: int
    staking_requirement: int
    version: str
    fold_staking_requirement: int | None = None
    bls381_active: bool = False


class OxenRPC:
    def __init__(self, logger: logging, rpc_url: str, cache_seconds: float | None = None, usage_tracking: bool = False):
        self.log = logger
        self.rpc_url = rpc_url
        self.cache_seconds = cache_seconds
        self.usage_tracker = RPCUsageTracker(usage_tracking, self.log)

    def FutureJSON(self,endpoint: str, args: dict | None = None, cache_seconds: float | None = None, timeout: int | None = None):
        omq, oxend = omq_connection(self.rpc_url)
        return FutureJSON(
            omq=omq,
            oxend=oxend,
            endpoint=endpoint,
            args=args,
            cache_seconds=cache_seconds if cache_seconds is not None else self.cache_seconds,
            timeout=timeout,
            rpc_usage_tracker=self.usage_tracker,
        )

    def get_accrued_rewards(self) -> FutureJSON:
        return self.FutureJSON(
            "rpc.get_accrued_rewards",
            args={"addresses": []},
        )

    def bls_rewards_request(self, eth_address: str) -> FutureJSON:
        eth_address_for_rpc = eth_address.lower()
        if eth_address_for_rpc.startswith("0x"):
            eth_address_for_rpc = eth_address_for_rpc[2:]
        result = self.FutureJSON(
            "rpc.bls_rewards_request",
            args={"address": eth_address_for_rpc, "height": 0},
            timeout=30,
        )
        return result

    def bls381_rewards_request(self, eth_address: str) -> FutureJSON:
        """Signs every reward currency's lifetime balance for the BLS12-381 contract. oxend's default
        height (the block before its top one) lets nodes that haven't seen the top block sign."""
        return self.FutureJSON(
            "rpc.bls381_rewards_request",
            args={"address": eth_address.lower().removeprefix("0x")},
            timeout=30,
        )

    def bls381_exit_request(self, ed25519_pubkey: bytes, liquidate: bool) -> FutureJSON:
        return self.FutureJSON(
            "rpc.bls381_exit_request",
            args={"pubkey": ed25519_pubkey.hex(), "liquidate": liquidate},
            timeout=30,
        )

    def bls_exit_liquidation_request(self, ed25519_pubkey: bytes, liquidate: bool) -> FutureJSON:
        return self.FutureJSON(
            "rpc.bls_exit_liquidation_request",
            args={"pubkey": ed25519_pubkey.hex(), "liquidate": liquidate},
            timeout=30,
        )

    def bls_exit_liquidation_list(self) -> FutureJSON:
        return self.FutureJSON(
            "rpc.bls_exit_liquidation_list",
        )

    def get_info(self) -> FutureJSON:
        return self.FutureJSON(
            "rpc.get_info",
        )

    def get_last_block_header(self) -> FutureJSON:
        return self.FutureJSON(
            "rpc.get_last_block_header",
            args={"fill_pow_hash": False, "get_tx_hashes": False},
        )

    def get_block_headers_range(self, start_height, end_height):
        return self.FutureJSON(
            "rpc.get_block_headers_range",
            args={
                "start_height": start_height,
                "end_height": end_height,
                "get_tx_hashes": False,
                "fill_pow_hash": False,
            },
        )
    def get_block_rewards(self) -> FutureJSON:
        # oxend has it from its BLS12-381 release: before, the request fails and get() gives None.
        return self.FutureJSON("rpc.get_block_rewards")

    def get_hard_fork_info(self, height: int) -> FutureJSON:
        return self.FutureJSON(
            "rpc.hard_fork_info",
            args={"height": height}
        )


    def get_service_nodes(self) -> FutureJSON:
        return self.FutureJSON(
            "rpc.get_service_nodes",
            args={
                "all": True,
                # TODO: decide if we want to reduce the number of fields returned, this needs to match the database too
                # "fields": {
                #     x: True
                #     for x in (
                #         "service_node_pubkey",
                #         "requested_unlock_height",
                #         "last_reward_block_height",
                #         "active",
                #         "pubkey_bls",
                #         "funded",
                #         "earned_downtime_blocks",
                #         "service_node_version",
                #         "contributors",
                #         "total_contributed",
                #         "total_reserved",
                #         "staking_requirement",
                #         "portions_for_operator",
                #         "operator_address",
                #         "pubkey_ed25519",
                #         "last_uptime_proof",
                #         "state_height",
                #         "swarm_id",
                #         "is_removable",
                #         "is_liquidatable",
                #         "operator_fee"
                #     )
                # },
            },
        )

    def get_network_info_from_network(self):
        info = self.get_info().get()
        self.log.silly("get_network_info_from_network info: {}".format(info))

        return NetworkInfo(
            block_hash=info.get("top_block_hash", "NA"),
            block_height=info.get("height", 0),
            hard_fork=info.get("hard_fork", "NA"),
            immutable_block_hash=info.get("immutable_block_hash", "NA"),
            immutable_block_height=info.get("immutable_height", 0),
            max_stakers=info.get("max_contributors", 0),
            min_operator_contribution=info.get("min_operator_contribution", 0),
            nettype=info.get("nettype", "NA"),
            pulse_target_timestamp=info.get("pulse_target_timestamp", 0),
            staking_requirement=info.get("staking_requirement", 0),
            version=info.get("version", "NA"),
            bls381_active=bool(info.get("bls381_active", False)),
        )
