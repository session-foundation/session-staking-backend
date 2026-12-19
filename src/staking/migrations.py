import re
import sqlite3

from .. import config
from ..util.parse import eth_format

# Token amounts, stored as decimal TEXT: an 18-decimal token overflows SQLite's 64-bit INTEGER at
# about 9.2 tokens.
AMOUNT_COLUMNS = {
    "service_nodes_staging": ["staking_requirement", "total_contributed"],
    "service_nodes_contributions_staging": ["amount"],
    "service_nodes_main": ["staking_requirement", "total_contributed"],
    "service_nodes_contributions_main": ["amount"],
    "network_info": ["min_operator_contribution", "staking_requirement", "total_staked"],
    "rewards_info": [
        "amount",
        "lifetime_liquidated_stakes",
        "lifetime_locked_stakes",
        "lifetime_rewards",
        "lifetime_unlocked_stakes",
        "locked_stakes",
        "timelocked_stakes",
        "claimed_stakes",
        "claimed_rewards",
    ],
    "daily_rewards_info": ["lifetime_rewards"],
    "arbitrum_info": ["balance_reward_rate_pool", "balance_service_node_rewards"],
    "contribution_contracts_contributions": ["amount", "reserved"],
    "vesting_contracts": ["initial_amount"],
}


def _amounts_as_text(conn: sqlite3.Connection):
    # SQLite can't change a column's type in place: each table is rebuilt from its own CREATE
    # statement with only the amount columns changed, then its indexes are recreated.
    for table, amount_columns in AMOUNT_COLUMNS.items():
        columns = {row[1]: row[2] for row in conn.execute(f"PRAGMA table_info({table})")}
        pending = [c for c in amount_columns if columns[c].upper() != "TEXT"]
        if not pending:
            continue

        for column in pending:
            (bad,) = conn.execute(
                f"SELECT COUNT(*) FROM {table} WHERE typeof({column}) NOT IN ('integer', 'null')"
            ).fetchone()
            assert bad == 0, f"{table}.{column} holds {bad} non-integer values"

        (create_sql,) = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
        ).fetchone()
        index_sqls = [
            sql
            for (sql,) in conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND sql IS NOT NULL",
                (table,),
            )
        ]

        new_sql, count = re.subn(
            rf"^CREATE TABLE \"?{table}\"?(?=\s*\()", f"CREATE TABLE {table}_new", create_sql
        )
        assert count == 1, f"Unexpected CREATE statement for {table}"
        for column in pending:
            new_sql, count = re.subn(
                rf"^(\s*{column}\s+)INTEGER\b", r"\1TEXT", new_sql, flags=re.MULTILINE
            )
            assert count == 1, f"Column {table}.{column} not found in its CREATE statement"

        names = list(columns)
        select = ", ".join(f"CAST({c} AS TEXT)" if c in pending else c for c in names)
        conn.execute(new_sql)
        conn.execute(f"INSERT INTO {table}_new ({', '.join(names)}) SELECT {select} FROM {table}")
        conn.execute(f"DROP TABLE {table}")
        conn.execute(f"ALTER TABLE {table}_new RENAME TO {table}")
        for sql in index_sqls:
            conn.execute(sql)


def _staking_tokens(conn: sqlite3.Connection):
    for table in ("service_nodes_staging", "service_nodes_main"):
        conn.execute(f"ALTER TABLE {table} ADD COLUMN staking_token TEXT")
        # Every node stored until this version is a SESH stake.
        conn.execute(f"UPDATE {table} SET staking_token = ?", (eth_format(config.backend.addr_token),))
    conn.execute("ALTER TABLE network_info ADD COLUMN new_token_staking_requirement TEXT")
    conn.execute("ALTER TABLE network_info ADD COLUMN new_token_total_staked TEXT")


def _rewards_per_token(conn: sqlite3.Connection):
    conn.execute("""
        CREATE TABLE rewards_info_new (
            address BLOB NOT NULL,
            amount TEXT NOT NULL,
            lifetime_liquidated_stakes TEXT NOT NULL,
            lifetime_locked_stakes TEXT NOT NULL,
            lifetime_rewards TEXT NOT NULL,
            lifetime_unlocked_stakes TEXT NOT NULL,
            locked_stakes TEXT NOT NULL,
            timelocked_stakes TEXT NOT NULL,
            claimed_stakes TEXT NOT NULL DEFAULT 0,
            claimed_rewards TEXT NOT NULL DEFAULT 0,
            token TEXT NOT NULL,

            PRIMARY KEY (address, token)
        )
    """)
    # Rewards were paid in SESH only until the upgrade.
    conn.execute(
        "INSERT INTO rewards_info_new SELECT *, ? FROM rewards_info", (eth_format(config.backend.addr_token),)
    )
    conn.execute("DROP TABLE rewards_info")
    conn.execute("ALTER TABLE rewards_info_new RENAME TO rewards_info")


def _daily_rewards_per_token(conn: sqlite3.Connection):
    conn.execute("""
        CREATE TABLE daily_rewards_info_new (
            address BLOB NOT NULL,
            block INTEGER NOT NULL,
            lifetime_rewards TEXT NOT NULL,
            timestamp FLOAT NOT NULL,
            token TEXT NOT NULL,

            PRIMARY KEY (address, token, block)
        )
    """)
    # Until this version only SESH's lifetime rewards were recorded.
    conn.execute(
        "INSERT INTO daily_rewards_info_new SELECT address, block, lifetime_rewards, timestamp, ? FROM daily_rewards_info",
        (eth_format(config.backend.addr_token),),
    )
    conn.execute("DROP TABLE daily_rewards_info")
    conn.execute("ALTER TABLE daily_rewards_info_new RENAME TO daily_rewards_info")
    conn.execute("CREATE INDEX daily_rewards_info_timestamp_asc ON daily_rewards_info(timestamp ASC)")
    conn.execute("CREATE INDEX daily_rewards_info_timestamp_desc ON daily_rewards_info(timestamp DESC)")


def _bls381(conn: sqlite3.Connection):
    conn.execute("ALTER TABLE network_info ADD COLUMN bls381_active BOOLEAN NOT NULL DEFAULT 0")
    # oxend omits pubkey_bls for a node registered with a BLS12-381 key.
    for table in ("service_nodes_staging", "service_nodes_main"):
        _rebuild(conn, table, lambda sql: _replace_once(sql, r"^(\s*pubkey_bls\s+BLOB) NOT NULL\b", r"\1"))
        # Last in staging: write_nodes_to_main_db copies its rows by position.
        conn.execute(f"ALTER TABLE {table} ADD COLUMN pubkey_bls381 BLOB")


def _replace_once(sql: str, pattern: str, replacement: str) -> str:
    new_sql, count = re.subn(pattern, replacement, sql, flags=re.MULTILINE)
    assert count == 1, f"{pattern} not found once in {sql}"
    return new_sql


def _rebuild(conn: sqlite3.Connection, table: str, change_create_sql):
    """Rebuilds a table from its CREATE statement as `change_create_sql` changes it, keeping its rows
    and indexes: SQLite can't change a column's constraints in place."""
    (create_sql,) = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    ).fetchone()
    index_sqls = [
        sql
        for (sql,) in conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND sql IS NOT NULL", (table,)
        )
    ]
    new_sql = _replace_once(change_create_sql(create_sql), rf"^CREATE TABLE \"?{table}\"?(?=\s*\()",
                            f"CREATE TABLE {table}_new")
    names = ", ".join(row[1] for row in conn.execute(f"PRAGMA table_info({table})"))
    conn.execute(new_sql)
    conn.execute(f"INSERT INTO {table}_new ({names}) SELECT {names} FROM {table}")
    conn.execute(f"DROP TABLE {table}")
    conn.execute(f"ALTER TABLE {table}_new RENAME TO {table}")
    for sql in index_sqls:
        conn.execute(sql)


def _fold_names(conn: sqlite3.Connection):
    for old, new in (("new_token_staking_requirement", "fold_staking_requirement"),
                     ("new_token_total_staked", "fold_total_staked")):
        conn.execute(f"ALTER TABLE network_info RENAME COLUMN {old} TO {new}")


def _contract_bls381(conn: sqlite3.Connection):
    # A contract of the BLS12-381 contracts has only this key; reads take the table's columns by position.
    conn.execute("ALTER TABLE contribution_contracts ADD COLUMN pubkey_bls381 BLOB")


# Append only: a migration's position is its version number.
MIGRATIONS = [
    _amounts_as_text,
    _staking_tokens,
    _rewards_per_token,
    _daily_rewards_per_token,
    _bls381,
    _fold_names,
    _contract_bls381,
]
