# Deploying the oxend 12 and new token release

How to take a production backend from the release before the token upgrade to this one.

## Order

1. This backend.
2. oxend 12 on the backend's host.
3. The contract upgrade on mainnet.
4. HF23.

- **The backend before oxend 12.** The previous backend can't read oxend 12's responses (hex amounts,
  rewards per token, no staking requirements). This one reads oxend 11.7.3's and oxend 12's.
- **The backend before the contract upgrade.** On start the listener scans from the block after the last
  event it stored. The previous backend keeps storing the events the upgrade leaves unchanged, so that
  block keeps advancing. A backend deployed after the upgrade starts past the events emitted in between
  and never fetches them: a `NewServiceNodeV3` registration never appears in `/nodes`, its claims are
  never counted, and nothing is logged.
- **Deploying early is safe.** The listener decodes the events of both contract versions, and the
  fetcher reports no new token until the contract has one.

## Before deploying

- **Submodule.** `session-token-contracts` has to point at a repository the server can fetch, at a commit
  whose event signatures are those of the contracts that will be deployed: the listener matches events
  by the signatures compiled from it.
- **The contracts are not upgraded yet.** `SELECT block FROM arbitrum_events WHERE name = 'Upgraded'`
  returns three rows, blocks 336104182 to 336104207 (2025-05-13). A newer row means the upgrade already
  happened and the events since then would be missed: stop.
- **Back up the database.** The first start migrates it from `user_version` 0 to 4, and the previous
  release can't run on a migrated database.
- **Local config edits.** This release adds to `src/config_defaults.py` (an import, the `Token` class,
  the `tokens` setting, `get_tokens`) and leaves `src/config.py` alone, so local edits to other lines
  come back with `git stash pop`. No setting has to be added.
- **Toolchain.** No change in the Python dependencies, solc or pnpm.

## The backend

With more than one checkout on the host, start with the one that doesn't serve the site. Each has its
own database.

    git stash
    git pull
    git stash pop
    git submodule sync && git submodule update

Then reload the uwsgi vassal (touch its ini file).

Check:

- `PRAGMA user_version` is 4.
- The log has no startup error. `No contract version declares {...}` means the submodule wasn't updated.
- `SELECT max(block) FROM arbitrum_events` keeps advancing.
- `/info` answers, with `new_token_staking_requirement` null.

The fetcher exits with `UNIQUE constraint failed: service_nodes_staging.contract_id,
service_nodes_staging.fetched_block_height` when it restarts in the same oxend block as its last fetch.
uwsgi starts it again, and it stays up from the next block (about 2 minutes).

## oxend 12

Upgrade oxend on the host. The backend needs no restart and no config change: it reads the staking
requirement, the maximum number of contributors and the operator minimum from the rewards contract,
which oxend 12 no longer reports.

Check `/info`: `version` is oxend 12's, and `staking_requirement`, `max_stakers` and
`min_operator_contribution` are what they were.

## The contract upgrade

Only once every checkout runs this release. The contracts are proxies upgraded in place: no address
changes in the config, and the new token's address is read from the rewards contract.

Afterwards:

- `arbitrum_events` has new `Upgraded` rows.
- `/info` has a `new_token_staking_requirement`.
- After HF23, a node registered in the new token (`NewServiceNodeV3`) appears in `/nodes` with its
  `staking_token`.

`tokens` can stay empty: nothing reads it yet, and empty means SESH at `addr_token`. If set, it has to
include SESH and use checksum addresses, or the fetcher refuses to start.

## Rollback

Before the contract upgrade: restore the database backup, check out the previous release, reload.
After it, the previous release can't decode the new events: fix forward.
