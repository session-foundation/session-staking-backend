from types import SimpleNamespace

from .bls381_signatures_tests import staking_app  # noqa: F401 (a fixture)

SESH = "0x10Ea9E5303670331Bdddfa66A4cEA47dae4fcF3b"
FOLD = "0x0123456789abcdef0123456789ABCDEF01234567"


class BlockRewardsOxend:
    def __init__(self, reply):
        self.reply = reply

    def get_block_rewards(self):
        return SimpleNamespace(get=lambda: self.reply)


def test_block_rewards_are_each_currency_s_total_as_a_decimal_string(staking_app):  # noqa: F811
    app = staking_app(True)
    app.rpc = BlockRewardsOxend({"height": 2300000, "status": "OK", "rewards": [
        {"token": SESH, "pool_emission": "0x0", "pool_reward": "0x0", "total_reward": "0x0"},
        {"token": FOLD, "pool_emission": "0x0", "pool_reward": "0x0", "fixed_reward": "0xde0b6b3a7640000",
         "total_reward": "0xde0b6b3a7640000"},
    ]})

    reply = app.test_client().get("/block_rewards").get_json()

    assert reply["block_rewards"] == {"height": 2300000, "rewards": {SESH: "0", FOLD: str(10**18)}}


def test_block_rewards_are_null_from_an_oxend_without_the_request(staking_app):  # noqa: F811
    app = staking_app(False)
    app.rpc = BlockRewardsOxend(None)

    assert app.test_client().get("/block_rewards").get_json()["block_rewards"] is None

