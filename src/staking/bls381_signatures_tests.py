import dataclasses
import logging
import sys
from types import SimpleNamespace

import pytest

# uwsgi provides this module only inside its workers; the app uses it only for usage logging, off here.
sys.modules.setdefault("uwsgidecorators", SimpleNamespace(timer=None))

from ..db.migrate import init_or_migrate_db
from ..oxen.rpc import NetworkInfo
from ..registration.migrations import MIGRATIONS as REGISTRATION_MIGRATIONS
from .app import StakingAppConfig, create_app
from .migrations import MIGRATIONS
from .read import DBReaderStaking
from .write import DBWriterStaking

WALLET = "0x" + "ab" * 20
NODE = "cd" * 32


class FakeOxend:
    """Answers each signing request with its own name, and lists NODE as exitable."""

    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def request(*args):
            self.calls.append(name)
            reply = [{"service_node_pubkey": NODE}] if name == "bls_exit_liquidation_list" else {"signed_by": name}
            return SimpleNamespace(get=lambda: reply)
        return request


def network(bls381_active: bool):
    return NetworkInfo(
        block_hash="h", block_height=100, hard_fork=23, immutable_block_hash="i", immutable_block_height=90,
        max_stakers=10, min_operator_contribution=1, nettype="devnet", pulse_target_timestamp=0,
        staking_requirement=1, version="12.0.0", bls381_active=bls381_active,
    )


@pytest.fixture
def staking_app(tmp_path):
    def make(bls381_active: bool):
        db, registrations = str(tmp_path / "ssb.db"), str(tmp_path / "registrations.db")
        init_or_migrate_db(db, "src/staking/schema.sql", MIGRATIONS)
        init_or_migrate_db(registrations, "src/registration/schema.sql", REGISTRATION_MIGRATIONS)
        DBWriterStaking(db, logging.INFO).write_network_info_to_db(
            network=network(bls381_active), node_count=0, total_staked=0, active_node_count=0)
        app = create_app(StakingAppConfig(
            name="bls381_signatures_tests", log_level=logging.INFO, sqlite_db=db,
            sqlite_schema="src/staking/schema.sql", sqlite_db_registrations=registrations,
            sqlite_schema_registrations="src/registration/schema.sql", rpc_shared="ipc:///nonexistent",
        ))
        app.rpc = FakeOxend()
        return app
    return make


@pytest.mark.parametrize("bls381_active, request_name", [
    (False, "bls_rewards_request"),
    (True, "bls381_rewards_request"),
])
def test_a_claim_is_signed_for_the_curve_the_contract_takes(staking_app, bls381_active, request_name):
    app = staking_app(bls381_active)

    reply = app.test_client().post(f"/rewards/{WALLET}")

    assert reply.status_code == 200
    assert reply.json["rewards"] == {"signed_by": request_name}
    assert reply.json["network"]["bls381_active"] is bls381_active


@pytest.mark.parametrize("bls381_active, request_name", [
    (False, "bls_exit_liquidation_request"),
    (True, "bls381_exit_request"),
])
@pytest.mark.parametrize("route", ["exit", "liquidation"])
def test_an_exit_is_signed_for_the_curve_the_contract_takes(staking_app, bls381_active, request_name, route):
    app = staking_app(bls381_active)

    reply = app.test_client().get(f"/{route}/{NODE}")

    assert reply.status_code == 200
    assert reply.json["result"] == {"signed_by": request_name}


def test_the_switch_is_stored_from_oxend_info(tmp_path):
    db = str(tmp_path / "ssb.db")
    init_or_migrate_db(db, "src/staking/schema.sql", MIGRATIONS)
    writer = DBWriterStaking(db, logging.INFO)

    for active in (False, True):
        writer.write_network_info_to_db(network=network(active), node_count=0, total_staked=0, active_node_count=0)
        assert dataclasses.asdict(DBReaderStaking(db, logging.INFO).get_network_info())["bls381_active"] is active
