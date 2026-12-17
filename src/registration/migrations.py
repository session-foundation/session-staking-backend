import sqlite3


def _bls381_keys(conn: sqlite3.Connection):
    conn.execute("ALTER TABLE registrations ADD COLUMN pubkey_bls381 BLOB CHECK(length(pubkey_bls381) == 96)")
    conn.execute("ALTER TABLE registrations ADD COLUMN sig_bls381 BLOB CHECK(length(sig_bls381) == 192)")
    conn.execute("ALTER TABLE registrations ADD COLUMN sig_ed25519_v2 BLOB CHECK(length(sig_ed25519_v2) == 64)")


# Append only: a migration's position is its version number.
MIGRATIONS = [
    _bls381_keys,
]
