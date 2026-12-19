import logging

from ..db.migrate import init_or_migrate_db
from .migrations import MIGRATIONS
from .read import DBReaderStaking
from .write import DBWriterStaking

CONTRACT = "0x" + "11" * 20


def test_a_contract_keeps_its_bls12_381_key(tmp_path):
    db = str(tmp_path / "ssb.db")
    init_or_migrate_db(db, "src/staking/schema.sql", MIGRATIONS)
    key = "ab" * 96
    DBWriterStaking(db, logging.INFO).write_update_contribution_contract_pubkeys(CONTRACT, None, key, "cd" * 32)

    contract = DBReaderStaking(db, logging.INFO).get_contribution_contracts()[CONTRACT]

    assert (contract.pubkey_bls, contract.pubkey_bls381) == (None, key)
