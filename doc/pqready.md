# PQREADY: the upgrade slot before Vault

Status: in development on `upgrade/pqready`. No public network has a PQREADY height of its own; the
branch IDs below are proposed values. This note covers the slot and the gating split in this node.
The coinbase rules that belong to PQREADY, and Sapling's change at Yugen, are not implemented here.

## Order

    ... Canopy  ->  PQREADY  ->  VAULT  ->  YUGEN

`UPGRADE_PQREADY` sits directly before `UPGRADE_VAULT` in `Consensus::UpgradeIndex`
(`src/consensus/params.h`). NU5 to NU6.2 and the testnet shadow slot keep their places below it and,
as before, never activate on a network that schedules these upgrades.

| Upgrade | Branch ID | Carries |
|---|---|---|
| PQREADY | `50515231` (testnet-yb-slow: `ca64035f`) | `OP_CHECKPQSIG` (0xc2) with both schemes, `TX_PQPKH`, `TX_PQCHANNEL`, the post-quantum addresses, the v4-only rule (R-A3) |
| Vault | `6d5b7a31` (testnet-yb-slow: `e1f1cc08`) | `OP_CHECKSETSIG`, `OP_CHECKSETDORMANT`, `OP_CHECKSEQUENCEVERIFY` and BIP68, the vault templates, the YED module, price tags, fee payees |
| Yugen | `59474e30` | the Yugen pool |

The constants are `PQREADY_BRANCH_ID` and `SLOW_PQREADY_BRANCH_ID` in `src/consensus/upgrades.h`;
librustzcash6 knows them as `BranchId::PqReady` and `BranchId::SlowPqReady`.

FN-DSA-512 (scheme 2) keeps its own height, `pqFalconHeight`: it is admitted from
max(PQREADY height, `pqFalconHeight`), with or without a Vault height.

## Script flags

| Flag | Bit | Set from | Admits |
|---|---|---|---|
| `SCRIPT_VERIFY_PQ` | 13 | PQREADY | `OP_CHECKPQSIG` |
| `SCRIPT_VERIFY_PQ_FALCON` | 12 | PQREADY and `pqFalconHeight` | scheme 2 under `OP_CHECKPQSIG` |
| `SCRIPT_VERIFY_VAULT` | 11 | Vault | `OP_CHECKSETSIG`, `OP_CHECKSETDORMANT` |
| `SCRIPT_VERIFY_CHECKSEQUENCEVERIFY` | 10 | Vault | BIP112 |

`OP_CHECKPQSIG` is a bad opcode without `SCRIPT_VERIFY_PQ`; `SCRIPT_VERIFY_VAULT` does not admit it.
`GetVaultScriptFlags(height)` returns the union for the height, so code that asks it needs no change.
A hand-built flag set that stands for "Vault active" must name all four.

## Schedules

Checked at start-up on every network (`src/init.cpp`):

- Vault requires PQREADY at or below its height. A Vault height with no PQREADY height is refused.
- PQREADY requires Sapling at or below its height and cannot be scheduled with NU5 to NU6.2.
- Yugen requires Vault at or below its height, as before.

**The same height is a schedule.** `CurrentEpoch()` takes the highest active slot, so where PQREADY and
Vault share a height the epoch from that block is Vault's: transactions sign for `6d5b7a31`, the
chain-history tree is the Vault epoch's, and the PQREADY ID is in force at no height. A chain mined
with a Vault height alone is valid, block for block, under PQREADY at that same height. This is the
fast testnet's schedule (both at 510,400). A PQREADY height below an existing chain's Vault height is
not: it opens an epoch those blocks were not mined under.

**One after the other.** With PQREADY at `h` and Vault at `h' > h`, blocks `h` to `h' - 1` are an
epoch of their own under `50515231`. A signature made for one epoch is refused in the next
(`old-consensus-branch-id`). A signer reads the ID to use from `getblockchaininfo`'s
`consensus.nextblock`. Leave more than three blocks between two activation heights: the wallet caps
a transaction's expiry below the next activation and the mempool refuses a transaction within three
blocks of its expiry.

## Regtest

    -nuparams=50515231:<h>                          PQREADY alone
    -nuparams=50515231:<h> -nuparams=6d5b7a31:<h'>  PQREADY, then Vault (h <= h')
    -nuparams=6d5b7a31:<h>                          Vault; PQREADY is implied at <h>

The last form is regtest's only (the `-nuparams` path): a Vault height with no PQREADY height implies
PQREADY at the same height, so command lines and harness files written before the split keep their
meaning. Compiled chain parameters get no such help.

## RPC

`getblockchaininfo.upgrades` gains the `50515231` entry (`PQReady`) wherever PQREADY has a height. `getnewaddress pq`, payments to
and from post-quantum addresses and a `pq` payout in `getcoinbasetemplatefor` are available from
PQREADY; their refusals say "the PQREADY upgrade" where they said "the vault upgrade". `vault_*`,
`set_*` and `yed_*` are unchanged and stay on Vault. The reject reason of the v4-only rule keeps its
name, `bad-vault-tx-version-group-id`.

## Tests

`qa/rpc-tests/pqready_same_height.py`, `qa/rpc-tests/pqready_then_vault.py` (`--gap=10`, `--gap=1`),
`qa/rpc-tests/vault_pq_reorg.py --pqready-only`; gtest `PQReadyUpgrade.*`; `pq_script_tests`
(`pqready_flags_by_height`, `pq_v5_invalid_from_pqready`), `pq_channel_tests`
(`pq_standardness_from_pqready`), `vault_policy_tests` (`templates_not_standard_at_pqready_only`).
