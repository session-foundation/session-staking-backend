import json
import subprocess
from solcx import compile_source, install_solc
import pathlib

SOLC_VERSION = "0.8.26"
install_solc(SOLC_VERSION)

CONTRACTS = pathlib.Path(__file__).parent.parent.parent.joinpath("session-token-contracts")

# The pre-upgrade signatures of events the upgrade changed: logs emitted before the upgrade block only decode with these.
LEGACY_EVENTS = json.loads(pathlib.Path(__file__).with_name("legacy_events.json").read_text())

IMPORTS = [
    "ServiceNodeRewards.sol",
    "RewardRatePool.sol",
    "SESH.sol",
    "ServiceNodeContribution.sol",
    "ServiceNodeContributionFactory.sol",
    "utils/TokenVestingStaking.sol",
    "utils/TokenVestingNoStaking.sol",
    "@openzeppelin/contracts-upgradeable/access/Ownable2StepUpgradeable.sol",
    "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol",
    "@openzeppelin/contracts/interfaces/IERC1967.sol",
]


def _compile(base_path: pathlib.Path) -> dict[str, list]:
    """Each contract's ABI, keyed by contract name."""
    subprocess.run(["pnpm", "install"], cwd=base_path)
    compiled = compile_source(
        "\n".join(f'import "{path}";' for path in IMPORTS),
        base_path=base_path,
        include_path=base_path.joinpath("contracts"),
        solc_version=SOLC_VERSION,
        import_remappings={
            "@openzeppelin/contracts": "node_modules/@openzeppelin/contracts",
            "@openzeppelin/contracts-upgradeable": "node_modules/@openzeppelin/contracts-upgradeable",
        },
        output_values=["abi"],
    )
    abis = {}
    for key, output in compiled.items():
        name = key.rsplit(":", 1)[1]
        assert name not in abis or abis[name] == output["abi"], f"Two different contracts named {name}"
        abis[name] = output["abi"]
    return abis


compiled_abis = _compile(CONTRACTS)

factories = {}
legacy_factories = {}


class ContractFactory:
    def __init__(self, w3):
        """
        Creates factories for the contracts in the session-token-contracts repo.

        Factories can be used to instantiate contracts with the same ABI by calling them with the address
        of the contract.

        Example:
            factory = ContractFactory(w3)
            sesh_contract = factory.SESH(address)
        """
        self.w3 = w3

    def get(self, name: str):
        if name not in factories:
            factories[name] = self.w3.eth.contract(abi=compiled_abis[name])
        return factories[name]

    def versions(self, name: str) -> list:
        """The contract's factory, preceded by one holding its legacy events if it has any."""
        if name not in LEGACY_EVENTS:
            return [self.get(name)]
        if name not in legacy_factories:
            legacy_factories[name] = self.w3.eth.contract(abi=LEGACY_EVENTS[name])
        return [legacy_factories[name], self.get(name)]

    @property
    def SESH(self):
        return self.get("SESH")

    @property
    def RewardRatePool(self):
        return self.get("RewardRatePool")

    @property
    def ServiceNodeRewards(self):
        return self.get("ServiceNodeRewards")

    @property
    def ServiceNodeContributionFactory(self):
        return self.get("ServiceNodeContributionFactory")

    @property
    def ServiceNodeContribution(self):
        return self.get("ServiceNodeContribution")

    @property
    def TokenVestingStaking(self):
        return self.get("TokenVestingStaking")

    @property
    def TokenVestingNoStaking(self):
        return self.get("TokenVestingNoStaking")

    @property
    def Ownable2StepUpgradeable(self):
        return self.get("Ownable2StepUpgradeable")

    @property
    def PausableUpgradeable(self):
        return self.get("PausableUpgradeable")
