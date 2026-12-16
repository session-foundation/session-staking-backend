import sqlite3


def _bls381_keys(conn: sqlite3.Connection):
    conn.execute(
        """
        CREATE TABLE registrations_bls381 (
            pubkey_bls BLOB NOT NULL,
            pubkey_ed25519 BLOB NOT NULL,
            pubkey_bls381 BLOB NOT NULL,
            sig_bls381 BLOB NOT NULL,
            sig_ed25519_v2 BLOB NOT NULL,

            CHECK(length(pubkey_bls381) == 96),
            CHECK(length(sig_bls381) == 192),
            CHECK(length(sig_ed25519_v2) == 64),
            PRIMARY KEY(pubkey_bls, pubkey_ed25519)
        )
        """
    )


# Append only: a migration's position is its version number.
MIGRATIONS = [
    _bls381_keys,
]
