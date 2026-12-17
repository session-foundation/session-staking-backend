from types import SimpleNamespace

from .contract_nodes import ContractIdLookup, contract_nodes_from_events

ED_SEEDED = 0xAA << 248
ED_BN254 = 0xBB << 248
ED_BLS381 = 0xCC << 248
BLS381_WORDS = ["0x" + "11" * 32, "0x" + "22" * 32, "0x" + "33" * 32]


def event(**args):
    return SimpleNamespace(args=args)


def seeded():
    return event(serviceNodeID=1, blsPubkey={"X": 5, "Y": 6}, ed25519Pubkey=ED_SEEDED)


def bn254_node():
    return event(serviceNodeID=2, pubkey={"X": 7, "Y": 8}, serviceNode={"serviceNodePubkey": ED_BN254})


def bls381_node_as_stored():
    """A BLS12-381 registration as the database gives it back: the bytes32 words as hex strings."""
    return event(serviceNodeID=3, pubkey=BLS381_WORDS, serviceNode={"serviceNodePubkey": ED_BLS381})


def test_each_registration_keeps_the_key_of_its_curve():
    nodes = contract_nodes_from_events([seeded()], [bn254_node(), bls381_node_as_stored()])

    assert nodes[1].bls == f"{5:064x}{6:064x}" and nodes[1].bls381 is None
    assert nodes[2].bls == f"{7:064x}{8:064x}" and nodes[2].bls381 is None
    assert nodes[3].bls is None
    assert nodes[3].bls381 == "11" * 32 + "22" * 32 + "33" * 32
    assert nodes[3].ed25519 == f"{ED_BLS381:064x}"


def test_a_bls381_registration_read_from_the_chain_gives_the_same_key():
    from_chain = event(serviceNodeID=3, pubkey=[bytes.fromhex(w[2:]) for w in BLS381_WORDS],
                       serviceNode={"serviceNodePubkey": ED_BLS381})

    (node,) = contract_nodes_from_events([], [from_chain]).values()

    assert node.bls381 == contract_nodes_from_events([], [bls381_node_as_stored()])[3].bls381


def test_oxend_nodes_are_found_by_ed25519_whatever_their_bls_key():
    ids = ContractIdLookup()
    ids.update(contract_nodes_from_events([seeded()], [bn254_node(), bls381_node_as_stored()]))

    assert ids.get({"service_node_pubkey": f"{ED_SEEDED:064x}", "pubkey_bls": None}) == 1
    assert ids.get({"service_node_pubkey": f"{ED_BLS381:064x}"}) == 3


def test_a_node_whose_contract_ed25519_differs_is_still_found_by_its_bn254_key():
    ids = ContractIdLookup()
    ids.update(contract_nodes_from_events([], [bn254_node()]))

    assert ids.get({"service_node_pubkey": "ff" * 32, "pubkey_bls": f"{7:064x}{8:064x}"}) == 2
    assert ids.get({"service_node_pubkey": "ff" * 32, "pubkey_bls": None}) is None


def test_a_node_that_registered_again_is_found_under_its_new_id_whatever_the_event_order():
    again = event(serviceNodeID=20, pubkey=BLS381_WORDS, serviceNode={"serviceNodePubkey": ED_BN254})
    ids = ContractIdLookup()
    ids.update(contract_nodes_from_events([], [again, bn254_node()]))

    assert ids.get({"service_node_pubkey": f"{ED_BN254:064x}"}) == 20
