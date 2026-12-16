import os
import sqlite3

import pytest
from nacl.signing import SigningKey

from ..registration.app import RegistrationAppConfig, create_app
from ..registration.read import DBReaderRegistrations

SCHEMA = os.path.join(os.path.dirname(__file__), "schema.sql")
OPERATOR = bytes.fromhex("11" * 20)


@pytest.fixture()
def db(tmp_path):
    return str(tmp_path / "registrations.db")


def make_app(db):
    return create_app(
        RegistrationAppConfig(
            name="registration_api",
            log_level=30,
            enable_perf=False,
            sqlite_db=db,
            sqlite_schema=SCHEMA,
            api_rate_limit=1000,
            api_rate_limit_period=60,
        )
    )


def registration(key: SigningKey, bls381=True, **overrides):
    pubkey = bytes(key.verify_key)
    pubkey_bls = bytes(range(64))
    fields = {
        "network": "mainnet",
        "pubkey_bls": pubkey_bls.hex(),
        "sig_ed25519": key.sign(pubkey + pubkey_bls).signature.hex(),
        "sig_bls": "22" * 128,
        "operator": "0x" + OPERATOR.hex(),
    }
    if bls381:
        pubkey_bls381 = bytes(range(96))
        fields |= {
            "pubkey_bls381": pubkey_bls381.hex(),
            "sig_bls381": "33" * 192,
            "sig_ed25519_v2": key.sign(pubkey + pubkey_bls381).signature.hex(),
        }
    return pubkey, fields | overrides


def stored(db, pubkey):
    return DBReaderRegistrations(db, 30).get_registrations_by_pubkey(pubkey)


def test_stores_and_returns_the_bls381_keys(db):
    client = make_app(db).test_client()
    pubkey, fields = registration(SigningKey.generate())
    r = client.post(f"/store/{pubkey.hex()}", data=fields)
    assert r.json["success"], r.json
    assert r.json["registration"]["pubkey_bls381"] == fields["pubkey_bls381"]
    [reg] = stored(db, pubkey)
    assert (reg.pubkey_bls381, reg.sig_bls381, reg.sig_ed25519_v2) == (
        fields["pubkey_bls381"],
        fields["sig_bls381"],
        fields["sig_ed25519_v2"],
    )


def test_a_registration_without_them_is_stored_as_before(db):
    client = make_app(db).test_client()
    pubkey, fields = registration(SigningKey.generate(), bls381=False)
    assert client.post(f"/store/{pubkey.hex()}", data=fields).json["success"]
    [reg] = stored(db, pubkey)
    assert reg.pubkey_bls381 is None and reg.sig_bls381 is None and reg.sig_ed25519_v2 is None


def test_storing_again_without_them_drops_the_ones_signed_before(db):
    client = make_app(db).test_client()
    key = SigningKey.generate()
    pubkey, fields = registration(key)
    assert client.post(f"/store/{pubkey.hex()}", data=fields).json["success"]
    _, fields = registration(key, bls381=False)
    assert client.post(f"/store/{pubkey.hex()}", data=fields).json["success"]
    [reg] = stored(db, pubkey)
    assert reg.pubkey_bls381 is None


@pytest.mark.parametrize("missing", ["pubkey_bls381", "sig_bls381", "sig_ed25519_v2"])
def test_one_missing_is_refused(db, missing):
    client = make_app(db).test_client()
    pubkey, fields = registration(SigningKey.generate())
    del fields[missing]
    r = client.post(f"/store/{pubkey.hex()}", data=fields)
    assert r.status_code == 400
    assert "come together" in r.json["error"]
    assert stored(db, pubkey) == []


def test_a_v2_signature_of_another_key_is_refused(db):
    client = make_app(db).test_client()
    key = SigningKey.generate()
    pubkey, fields = registration(key, sig_ed25519_v2=key.sign(b"another key").signature.hex())
    r = client.post(f"/store/{pubkey.hex()}", data=fields)
    assert r.status_code == 400
    assert "Ed25519 v2 signature is invalid" in r.json["error"]
    assert stored(db, pubkey) == []


def test_a_key_of_the_wrong_length_is_refused(db):
    client = make_app(db).test_client()
    pubkey, fields = registration(SigningKey.generate(), pubkey_bls381="44" * 48)
    assert "error" in client.post(f"/store/{pubkey.hex()}", data=fields).json
    assert stored(db, pubkey) == []


# The table as the release before this one created it, at user_version 0.
PREVIOUS_SCHEMA = """
CREATE TABLE registrations (
    operator BLOB NOT NULL,
    pubkey_bls BLOB NOT NULL,
    pubkey_ed25519 BLOB NOT NULL,
    sig_bls BLOB NOT NULL,
    sig_ed25519 BLOB NOT NULL,
    timestamp FLOAT NOT NULL DEFAULT ((julianday('now') - 2440587.5)*86400.0),
    PRIMARY KEY(pubkey_bls, pubkey_ed25519)
);
"""


def test_a_database_from_the_previous_release_is_migrated_and_still_reads_by_its_six_columns(db):
    with sqlite3.connect(db) as conn:
        conn.executescript(PREVIOUS_SCHEMA)
        key = SigningKey.generate()
        pubkey = bytes(key.verify_key)
        conn.execute(
            "INSERT INTO registrations (operator, pubkey_bls, pubkey_ed25519, sig_bls, sig_ed25519)"
            " VALUES (?, ?, ?, ?, ?)",
            (OPERATOR, bytes(range(64)), pubkey, bytes(128), bytes(64)),
        )
    client = make_app(db).test_client()
    [reg] = stored(db, pubkey)
    assert reg.pubkey_bls381 is None

    _, fields = registration(key)
    assert client.post(f"/store/{pubkey.hex()}", data=fields).json["success"]
    with sqlite3.connect(db) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
        # How the previous release reads it, once patched to name its columns.
        rows = conn.execute(
            "SELECT operator, pubkey_bls, pubkey_ed25519, sig_bls, sig_ed25519, timestamp FROM registrations"
        ).fetchall()
    assert len(rows) == 1 and rows[0][2] == pubkey
    [reg] = stored(db, pubkey)
    assert reg.pubkey_bls381 == fields["pubkey_bls381"]
