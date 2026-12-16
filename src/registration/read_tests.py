import os
import sqlite3

from ..registration.read import DBReaderRegistrations

SCHEMA = os.path.join(os.path.dirname(__file__), "schema.sql")


def test_reads_a_registrations_table_with_columns_added_after_it(tmp_path):
    db = str(tmp_path / "registrations.db")
    with sqlite3.connect(db) as conn:
        with open(SCHEMA) as file:
            conn.executescript(file.read())
        conn.execute("ALTER TABLE registrations ADD COLUMN added_later BLOB")
        conn.execute(
            "INSERT INTO registrations (operator, pubkey_bls, pubkey_ed25519, sig_bls, sig_ed25519, added_later)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (bytes(20), bytes(64), bytes(32), bytes(128), bytes(64), b"x"),
        )
    reader = DBReaderRegistrations(db, 30)
    [reg] = reader.get_registrations()
    assert reg.pubkey_ed25519 == "00" * 32
    assert len(reader.get_registrations_for_operator(bytes(20))) == 1
    assert len(reader.get_registrations_by_pubkey(bytes(32))) == 1
