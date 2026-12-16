
PRAGMA journal_mode=WAL;

CREATE TABLE registrations (
    operator BLOB NOT NULL,
    pubkey_bls BLOB NOT NULL,
    pubkey_ed25519 BLOB NOT NULL,
    sig_bls BLOB NOT NULL,
    sig_ed25519 BLOB NOT NULL,
    timestamp FLOAT NOT NULL DEFAULT ((julianday('now') - 2440587.5)*86400.0), /* unix epoch */

    CHECK(length(pubkey_ed25519) == 32),
    CHECK(length(pubkey_bls) == 64),
    CHECK(length(sig_ed25519) == 64),
    CHECK(length(sig_bls) == 128),
    CHECK(length(operator) == 20),
    PRIMARY KEY(pubkey_bls, pubkey_ed25519)
);

CREATE INDEX registrations_timestamp_idx ON registrations(timestamp DESC);
CREATE INDEX registrations_operator_idx ON registrations(operator, timestamp DESC);

-- The BLS12-381 keys a registration from oxend's BLS12-381 release adds. A table of its own: a release
-- before this one reads `registrations` with SELECT * into a fixed number of fields.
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
);
