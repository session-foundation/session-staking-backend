
PRAGMA journal_mode=WAL;

CREATE TABLE service_nodes_staging (
    active BOOLEAN NOT NULL,
    contract_id INTEGER NOT NULL,
    decommission_count INTEGER NOT NULL,
    earned_downtime_blocks INTEGER NOT NULL,
    fetched_block_height INTEGER NOT NULL,
    funded BOOLEAN NOT NULL,
    is_liquidatable BOOLEAN NOT NULL,
    is_removable BOOLEAN NOT NULL,
    last_reward_block_height INTEGER NOT NULL,
--     last_reward_transaction_index INTEGER NOT NULL,
    last_uptime_proof INTEGER NOT NULL,
    lokinet_version TEXT,
    operator_address BLOB NOT NULL,
    operator_fee INTEGER NOT NULL,
    payable BOOLEAN NOT NULL,
--     portions_for_operator TEXT NOT NULL, -- too large to be an int
    pubkey_bls BLOB,
    pubkey_ed25519 BLOB NOT NULL,
--     pubkey_x25519 BLOB NOT NULL,
    public_ip TEXT,
    pulse_votes TEXT, -- JSON encoded dict
    quorumnet_port INTEGER,
    registration_height INTEGER NOT NULL,
    registration_hf_version INTEGER NOT NULL,
    requested_unlock_height INTEGER NOT NULL,
    service_node_pubkey BLOB NOT NULL,
    service_node_version TEXT, -- JSON encoded list of integers
    staking_requirement TEXT NOT NULL,
    state_height INTEGER NOT NULL,
    storage_lmq_port INTEGER,
    storage_port INTEGER,
    storage_server_version TEXT, -- JSON encoded list of integers
    swarm TEXT NOT NULL,
    swarm_id TEXT NOT NULL, -- too large to be an int
    total_contributed TEXT NOT NULL,
    staking_token TEXT,
    pubkey_bls381 BLOB,

    PRIMARY KEY(contract_id, fetched_block_height)
);


CREATE INDEX service_nodes_staging_contract_id_idx ON service_nodes_staging(contract_id);
CREATE INDEX service_nodes_staging_fetched_block_height_desc_idx
    ON service_nodes_staging(fetched_block_height DESC);

CREATE TABLE service_nodes_contributions_staging (
    address BLOB NOT NULL,
    amount TEXT NOT NULL,
    beneficiary BLOB,
    contract_id INTEGER NOT NULL,
    fetched_block_height INTEGER NOT NULL,

    FOREIGN KEY (contract_id, fetched_block_height) REFERENCES service_nodes_staging(contract_id, fetched_block_height),
    PRIMARY KEY (contract_id, address, fetched_block_height)
);

CREATE INDEX service_nodes_contributions_staging_contract_id_idx ON service_nodes_contributions_staging(contract_id);
CREATE INDEX service_nodes_contributions_staging_fetched_block_height_desc_idx ON service_nodes_contributions_staging(fetched_block_height DESC);
CREATE INDEX service_nodes_contributions_staging_fetched_block_height_asc_idx ON service_nodes_contributions_staging(fetched_block_height ASC);


CREATE TABLE service_nodes_main (
    active BOOLEAN NOT NULL,
    contract_id INTEGER NOT NULL,
    decommission_count INTEGER NOT NULL,
    earned_downtime_blocks INTEGER NOT NULL,
    fetched_block_height INTEGER NOT NULL,
    funded BOOLEAN NOT NULL,
    is_liquidatable BOOLEAN NOT NULL,
    is_removable BOOLEAN NOT NULL,
    last_reward_block_height INTEGER NOT NULL,
--     last_reward_transaction_index INTEGER NOT NULL,
    last_uptime_proof INTEGER NOT NULL,
    lokinet_version TEXT,
    operator_address BLOB NOT NULL,
    operator_fee INTEGER NOT NULL,
    payable BOOLEAN NOT NULL,
--     portions_for_operator TEXT NOT NULL, -- too large to be an int
    pubkey_bls BLOB,
    pubkey_ed25519 BLOB NOT NULL,
--     pubkey_x25519 BLOB NOT NULL,
    public_ip TEXT,
    pulse_votes TEXT, -- JSON encoded dict
    quorumnet_port INTEGER,
    registration_height INTEGER NOT NULL,
    registration_hf_version INTEGER NOT NULL,
    requested_unlock_height INTEGER NOT NULL,
    service_node_pubkey BLOB NOT NULL,
    service_node_version TEXT, -- JSON encoded list of integers
    staking_requirement TEXT NOT NULL,
    state_height INTEGER NOT NULL,
    storage_lmq_port INTEGER,
    storage_port INTEGER,
    storage_server_version TEXT,-- JSON encoded list of integers
    swarm TEXT NOT NULL,
    swarm_id TEXT NOT NULL, -- too large to be an int
    total_contributed TEXT NOT NULL,
    /** NOTE: The exit details below are unique to the main db */
    deregistration_height INTEGER,
    exit_type TEXT,
    liquidation_height INTEGER,
    staking_token TEXT,
    pubkey_bls381 BLOB,

    PRIMARY KEY(contract_id)
);


CREATE INDEX service_nodes_main_contract_id_idx ON service_nodes_main(contract_id);
CREATE INDEX service_nodes_main_fetched_block_height_desc_idx
    ON service_nodes_main(fetched_block_height DESC);

CREATE TABLE service_nodes_contributions_main (
    address BLOB NOT NULL,
    amount TEXT NOT NULL,
    beneficiary BLOB,
    contract_id INTEGER NOT NULL,
    fetched_block_height INTEGER NOT NULL,

    FOREIGN KEY (contract_id) REFERENCES service_nodes_main(contract_id),
    PRIMARY KEY (contract_id, address)
);

CREATE INDEX service_nodes_contributions_main_contract_id_idx ON service_nodes_contributions_main(contract_id);
CREATE INDEX service_nodes_contributions_main_fetched_block_height_desc_idx ON service_nodes_contributions_main(fetched_block_height DESC);

CREATE TABLE network_info (
    id INTEGER PRIMARY KEY NOT NULL,
    active_node_count INTEGER NOT NULL,
    block_hash TEXT NOT NULL,
    block_height INTEGER NOT NULL,
    block_timestamp FLOAT NOT NULL,
    hard_fork INTEGER NOT NULL,
    immutable_block_hash TEXT NOT NULL,
    immutable_block_height INTEGER NOT NULL,
    max_stakers INTEGER NOT NULL,
    min_operator_contribution TEXT NOT NULL,
    nettype TEXT NOT NULL,
    node_count INTEGER NOT NULL,
    pulse_target_timestamp INTEGER NOT NULL,
    staking_requirement TEXT NOT NULL,
    total_staked TEXT NOT NULL,
    version TEXT NOT NULL,
    fold_staking_requirement TEXT,
    fold_total_staked TEXT,
    bls381_active BOOLEAN NOT NULL DEFAULT 0
);

CREATE INDEX network_info_block_height_idx ON network_info(block_height DESC);

CREATE TABLE rewards_info (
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
);

CREATE TABLE daily_rewards_info (
    address BLOB NOT NULL,
    block INTEGER NOT NULL,
    lifetime_rewards TEXT NOT NULL,
    timestamp FLOAT NOT NULL,
    token TEXT NOT NULL,

    PRIMARY KEY (address, token, block)
);

CREATE INDEX daily_rewards_info_timestamp_asc ON daily_rewards_info(timestamp ASC);
CREATE INDEX daily_rewards_info_timestamp_desc ON daily_rewards_info(timestamp DESC);

CREATE TABLE arbitrum_info (
    block INTEGER PRIMARY KEY NOT NULL,
    timestamp FLOAT NOT NULL DEFAULT ((julianday('now') - 2440587.5)*86400.0), /* unix epoch */
    balance_reward_rate_pool TEXT NOT NULL,
    balance_service_node_rewards TEXT NOT NULL
);

CREATE INDEX arbitrum_info_block_idx ON arbitrum_info(block DESC);

CREATE TABLE arbitrum_events (
    args TEXT NOT NULL,
    block INTEGER NOT NULL,
    log_index INTEGER NOT NULL,
    main_arg TEXT,
    name TEXT NOT NULL,
    tx TEXT NOT NULL,
    PRIMARY KEY (log_index, tx)
);

CREATE INDEX arbitrum_events_block_idx ON arbitrum_events(block DESC);
CREATE INDEX arbitrum_events_main_arg_idx ON arbitrum_events(main_arg, block DESC);

CREATE TABLE contribution_contracts (
    address TEXT NOT NULL,
    fee INTEGER,
    manual_finalize BOOLEAN,
    operator_address TEXT,
    pubkey_bls BLOB,
    service_node_pubkey BLOB,
    status INTEGER NOT NULL DEFAULT 0,
    pubkey_bls381 BLOB,

    PRIMARY KEY (address)
);

CREATE INDEX contribution_contracts_address_idx ON contribution_contracts(address);

CREATE TABLE contribution_contracts_contributions (
    address             BLOB    NOT NULL,
    amount              TEXT NOT NULL DEFAULT 0,
    beneficiary_address BLOB,
    contract_address    BLOB    NOT NULL,
    reserved            TEXT,

    FOREIGN KEY (contract_address) REFERENCES contribution_contracts (address),
    PRIMARY KEY (contract_address, address)
);

CREATE INDEX contribution_contracts_contributions_contract_address_address ON contribution_contracts_contributions(contract_address, address);
CREATE INDEX contribution_contracts_contributions_contract_address_address_amount ON contribution_contracts_contributions(contract_address, address, amount);

CREATE TABLE smart_contract_abis (
    name TEXT NOT NULL,
    abi TEXT NOT NULL,
    bytecode BLOB NOT NULL,
    deployed_bytecode BLOB NOT NULL,
    PRIMARY KEY (name)
);

CREATE TABLE smart_contracts (
    address TEXT NOT NULL,
    name TEXT NOT NULL,
    PRIMARY KEY (address),

    foreign key (name) references smart_contract_abis(name)
);

CREATE TABLE vesting_contracts (
    address TEXT NOT NULL,
    beneficiary TEXT NOT NULL,
    initial_amount TEXT NOT NULL,
    initial_beneficiary TEXT NOT NULL,
    revoker TEXT NOT NULL,
    time_end INTEGER NOT NULL,
    time_start INTEGER NOT NULL,
    transferable_beneficiary BOOLEAN NOT NULL,

    PRIMARY KEY (address)
);

CREATE INDEX vesting_contracts_beneficiary_idx ON vesting_contracts(beneficiary);
