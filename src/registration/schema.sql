
PRAGMA journal_mode=WAL;

CREATE TABLE registrations (
    operator BLOB NOT NULL,
    pubkey_bls BLOB NOT NULL,
    pubkey_ed25519 BLOB NOT NULL,
    sig_bls BLOB NOT NULL,
    sig_ed25519 BLOB NOT NULL,
    timestamp FLOAT NOT NULL DEFAULT ((julianday('now') - 2440587.5)*86400.0), /* unix epoch */
    /* From oxend's BLS12-381 release, all three or none; null before it. */
    pubkey_bls381 BLOB CHECK(length(pubkey_bls381) == 96),
    sig_bls381 BLOB CHECK(length(sig_bls381) == 192),
    sig_ed25519_v2 BLOB CHECK(length(sig_ed25519_v2) == 64),

    CHECK(length(pubkey_ed25519) == 32),
    CHECK(length(pubkey_bls) == 64),
    CHECK(length(sig_ed25519) == 64),
    CHECK(length(sig_bls) == 128),
    CHECK(length(operator) == 20),
    PRIMARY KEY(pubkey_bls, pubkey_ed25519)
);

CREATE INDEX registrations_timestamp_idx ON registrations(timestamp DESC);
CREATE INDEX registrations_operator_idx ON registrations(operator, timestamp DESC);
