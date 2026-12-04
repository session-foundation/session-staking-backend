from dataclasses import dataclass

from .api_amounts import amounts_as_text
from .dataclasses import RewardsInfo

FOLD = 22_795_422_631_493_348_102_575


@dataclass
class Contribution:
    address: str
    amount: int


def test_amounts_become_strings_and_nothing_else_does():
    vals = {
        "network": {"staking_requirement": 25_000 * 10**9, "block_height": 7, "hard_fork": 23},
        "nodes": [{"total_contributed": 16_000 * 10**18, "active": True, "contract_id": 3,
                   "contributors": [Contribution("0xaa", 4_000 * 10**18)],
                   "events": [{"name": "RewardsClaimed", "args": {"amount": FOLD, "serviceNodeID": 3}}]}],
        "rewards": RewardsInfo("0xaa", FOLD, 0, 1, FOLD, 2, 3, 4, token="0xbb"),
    }

    out = amounts_as_text(vals)

    assert out["network"] == {"staking_requirement": "25000000000000", "block_height": 7, "hard_fork": 23}
    node = out["nodes"][0]
    assert (node["total_contributed"], node["active"], node["contract_id"]) == ("16000000000000000000000", True, 3)
    assert node["contributors"] == [{"address": "0xaa", "amount": "4000000000000000000000"}]
    assert node["events"][0]["args"] == {"amount": str(FOLD), "serviceNodeID": 3}
    assert out["rewards"]["amount"] == str(FOLD)
    assert out["rewards"]["lifetime_rewards"] == str(FOLD)
    assert out["rewards"]["token"] == "0xbb"


def test_missing_amounts_stay_null():
    assert amounts_as_text({"amount": None, "reserved": 0}) == {"amount": None, "reserved": "0"}


def test_event_amounts_become_strings():
    events = [
        {"name": "NewServiceNodeV2", "args": {"serviceNode": {"fee": 0}, "contributors": [
            {"staker": {"addr": "0xaa", "beneficiary": "0xaa"}, "stakedAmount": 25_000 * 10**9}]}},
        {"name": "ServiceNodeExit", "args": {"serviceNodeID": 3, "returnedAmount": 25_000 * 10**9}},
    ]

    out = amounts_as_text(events)

    assert out[0]["args"]["contributors"][0]["stakedAmount"] == "25000000000000"
    assert out[0]["args"]["serviceNode"]["fee"] == 0
    assert out[1]["args"] == {"serviceNodeID": 3, "returnedAmount": "25000000000000"}
