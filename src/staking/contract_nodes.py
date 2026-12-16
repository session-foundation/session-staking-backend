from dataclasses import dataclass

from src.util.parse import parse_ed25519_pubkey, parse_event_bls_pubkeys

NEW_NODE_EVENTS = ["NewServiceNodeV2", "NewServiceNodeV3"]
EXIT_EVENTS = ["ServiceNodeExit", "ServiceNodeExitV2"]


@dataclass
class ContractNode:
    contract_id: int
    ed25519: str
    bls: str | None
    bls381: str | None


def contract_nodes_from_events(seed_events, new_node_events) -> dict[int, ContractNode]:
    """Every node the rewards contract registered, by contract id, from its NewSeededServiceNode and
    NewServiceNodeV2/V3 events."""
    nodes = {}
    for event in seed_events:
        sn_id = event.args["serviceNodeID"]
        bls, bls381 = parse_event_bls_pubkeys(event.args.get("blsPubkey"))
        nodes[sn_id] = ContractNode(sn_id, parse_ed25519_pubkey(event.args["ed25519Pubkey"]), bls, bls381)
    for event in new_node_events:
        sn_id = event.args["serviceNodeID"]
        bls, bls381 = parse_event_bls_pubkeys(event.args.get("pubkey"))
        ed25519 = parse_ed25519_pubkey(event.args["serviceNode"]["serviceNodePubkey"])
        nodes[sn_id] = ContractNode(sn_id, ed25519, bls, bls381)
    return nodes


class ContractIdLookup:
    """Finds an oxend node's contract id. Nodes registered after the switch to BLS12-381 have no BN254
    key, so the Ed25519 key is tried first; the BN254 key covers a contract record whose Ed25519 key
    differs from oxend's."""

    def __init__(self):
        self.by_ed25519: dict[str, int] = {}
        self.by_bls: dict[str, int] = {}

    def update(self, nodes: dict[int, ContractNode]):
        # A node that re-registers gets a new, higher id, and events aren't stored in block order.
        for node in sorted(nodes.values(), key=lambda n: n.contract_id):
            self.by_ed25519[node.ed25519] = node.contract_id
            if node.bls is not None:
                self.by_bls[node.bls] = node.contract_id

    def get(self, oxend_node: dict) -> int | None:
        found = self.by_ed25519.get(oxend_node.get("service_node_pubkey"))
        if found is None and oxend_node.get("pubkey_bls"):
            found = self.by_bls.get(oxend_node["pubkey_bls"])
        return found
