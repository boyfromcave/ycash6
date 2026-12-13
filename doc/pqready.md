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
| PQREADY | `50515231` (testnet-yb-slow: `ca64035f`) | `OP_CHECKPQSIG` (0xc2) with both schemes, `TX_PQPKH`, `TX_PQCHANNEL`, the post-quantum addresses, the v4-only rule (R-A3; "The v4-only rule" below) |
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

The helper composes the two parts independently: the PQREADY bits from PQREADY's height, the Vault
bits from Vault's. In every schedule a node accepts the Vault bits never appear without
`SCRIPT_VERIFY_PQ`. Were Vault ever active without PQREADY (start-up refuses it, below), CSV and the
set opcodes would stay in step with the other Vault rules (BIP68, the vault state), which read the
Vault height directly, and only `OP_CHECKPQSIG` would be refused. Code that means "Vault is active"
tests `SCRIPT_VERIFY_VAULT`, not a non-zero result.

## The v4-only rule

The post-quantum signatures are defined over the ZIP-243 sighash of v4 transactions only (quantum
spec R-A3, U-26), so from PQREADY a transaction whose version group is not Sapling's must be invalid.
It is, and it was before PQREADY: on every schedule a node accepts the reject reason is

    bad-sapling-tx-version-group-id

from the rule `ContextualCheckTransaction` has applied in every epoch since Sapling ("Rules that
became inactive after NU5 activation", `src/main.cpp`): while NU5 is not active, only the Sapling
version group (and, from Yugen, Yugen's own) is valid. Mempool and block alike; `submitblock` answers
with the same reason. PQREADY cannot be scheduled with NU5 to NU6.2 (start-up refuses it, below), so
NU5 is never active on a chain with PQREADY and this is the only rule that runs.

The rule that names `bad-vault-tx-version-group-id` sits under `if (nu5Active)` in the same
function. It tests `UPGRADE_PQREADY` since the split (it tested `UPGRADE_VAULT` before), and it is
unreachable in every accepted schedule: it would decide only on a chain where NU5 and PQREADY are
both active. It stays as the guard for that case, should the start-up rule ever be lifted without a
ZIP-244 message for these signatures being defined. A client that matches on a reject reason matches
`bad-sapling-tx-version-group-id`; no node on any network answers with the other.

`pqready_then_vault.py` sends a v5 transaction in the PQREADY epoch, to the mempool and in a block,
and asserts the reason. The unit test `pq_v5_invalid_from_pqready` asserts it at PQREADY-only
heights with no NU5 height; `pq_v5_invalid_from_pqready_nu5_scheduled_arm` and
`pq_v5_invalid_under_vault` reach the other arm by setting NU5 in the parameters by hand, which no
node can be started with.

## Schedules

Checked at start-up on every network (`src/init.cpp`):

- Vault requires PQREADY at or below its height. A Vault height with no PQREADY height is refused.
  The release tooling refuses the same schedules before a binary runs (R11 in
  `qa/yellowback-vault-params.py`, applied by `qa/yellowback-release-heights.sh` at every stage).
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

**A vault-shaped output before Vault.** An output with the V template's bytes created in the PQREADY
epoch is a plain script there, as before Vault on any chain: no template rule and no set state apply.
Its OWNER branch (`OP_CHECKLOCKTIMEVERIFY`, `OP_CHECKPQSIG`) spends with the owner's signature for
the PQREADY branch ID, which it could not before the split, and its APP branch
(`OP_CHECKLOCKTIMEVERIFY` alone) spends with no signature at all, as it always could before Vault;
UNLOCK and OWNER-RELEASED are bad opcodes (0xc0, 0xc1). From the Vault block every branch of such an
output is refused, in the mempool and in a block, with `bad-txns-vault-preactivation` (the
activation floor, `src/vault/state.cpp`): what was not spent in the PQREADY epoch stays unspent.
Nothing is to be locked in a vault before Vault is active. `pqready_vault_reorg.py` asserts all of it.

The same holds for an output with the intent (I) template's bytes. Below Vault its RELEASE branch
(`<delay> OP_CHECKSEQUENCEVERIFY`) is `<delay> OP_NOP3`: a block may hold a spend of it with no
signature and no relative lock, as before the split and before Vault on any chain (relay policy
refuses the spend as a discouraged NOP, so it takes a miner). The split does not widen it: CANCEL
(`OP_CHECKSETSIG`) and the third branch (`OP_CHECKSETDORMANT`) stay bad opcodes until Vault, and from
the Vault block the activation floor refuses every branch of an intent-shaped output made earlier.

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
`set_*` and `yed_*` are unchanged and stay on Vault. A v5 transaction is refused with
`bad-sapling-tx-version-group-id`, in the PQREADY epoch as in every epoch since Sapling ("The v4-only
rule" above); `bad-vault-tx-version-group-id` is not a reason a node gives.

## Tests

`qa/rpc-tests/pqready_same_height.py`, `qa/rpc-tests/pqready_then_vault.py` (`--gap=10`, `--gap=1`),
`qa/rpc-tests/vault_pq_reorg.py --pqready-only`, `qa/rpc-tests/pqready_vault_reorg.py` (reorgs across
both boundaries, the vault-shaped and the intent-shaped output, `-reindex`), `qa/rpc-tests/pqready_mixed.py` (one chain
shared with a koganyd; needs `KOGANY_BIN`); Rust `history::tests::pqready_takes_the_v1_arm`; gtest `PQReadyUpgrade.*`; `pq_script_tests`
(`pqready_flags_by_height`, `pq_v5_invalid_from_pqready`, `pq_v5_invalid_from_pqready_nu5_scheduled_arm`), `pq_channel_tests`
(`pq_standardness_from_pqready`), `vault_policy_tests` (`templates_not_standard_at_pqready_only`).

Blocks refused by ycashd alone, built in Python and given to `submitblock` (`pqready_then_vault.py`,
both gaps): a `TX_PQPKH` spend in the last block before PQREADY; a spend that executes
`OP_CHECKSETDORMANT` and a spend signed for Vault's ID in a block of the PQREADY epoch; a v5
transaction there; an `OP_CHECKSEQUENCEVERIFY` spend with a final nSequence in the Vault block.
For a script failure `submitblock` says `rejected` and the node names no script error (the checks run
in the script-check queue); the test asserts that the block is marked invalid and that the mempool
refuses the same transaction with the script error.

In CI (`.github/workflows/yellowback-tests.yml`, the push tier's functional shards):
`pqready_same_height`, `pqready_then_vault` (gap 10) and `pqready_vault_reorg` are in
`YELLOWBACK_SCRIPTS`; `pqready_then_vault.py --gap=1` and `vault_pq_reorg.py --pqready-only` are the
`YELLOWBACK_PQREADY_GAP1` and `YELLOWBACK_PQREADY_ONLY` entries, run by the last yellowback shard. All
five are registered in `qa/pull-tester/rpc-tests.py`. In the mixed-line manifest
(`qa/kogany-mixed-shards.txt`) the three scripts are `excluded`, and `pqready_mixed.py` is run by
hand (`REGISTRATION_EXCLUDE` in `qa/yellowback-audit.sh`): the koganyd the mixed tier pins
(`KOGANY_COMMIT`) has no PQREADY slot. They join the mixed tier, `pqready_mixed.py` as a `direct`
row like `kogany_mixed_smoke`, when that pin moves to a kogany commit with the slot.

Not tested: the start-up refusal of a compiled schedule with a Vault height and no PQREADY height
(regtest cannot reach it: `-nuparams` implies PQREADY), and a sync of the fast testnet through
510,400 and 513,488 with this binary.

## Follow with ycash-dd

The slot is a shared change (the shared-defect rule): ycash-dd takes it in one change set with the
items below.

Comments on the module's Falcon mirror that the split made inexact, now rewritten on both lines
(`src/yellowback/index.h` and `index.cpp`; the pins in `qa/yellowback-cross-line.manifest` and
`qa/yellowback-cross-line-allow.txt` are the same on both). The code is safe (every reader
of the mirror is module policy that acts from Vault, and below Vault the mirror is the later,
stricter height); the files are cross-line shims whose hashes are pinned, so the text moved on both
lines at once:

- `src/yellowback/index.h`, the comment on `PQFalconHeightOf`: said the mirror equals
  `::IsPQFalconActive` "at every h".
- `src/yellowback/index.cpp`, the comment in `PQFalconHeightOf`: said `::IsPQFalconActive` is
  "UPGRADE_VAULT active at h && h >= pqFalconHeight".
- `src/vault/node.cpp`, the audit 04/F-4 comment on the template run ("TemplateRun exists only where
  UPGRADE_VAULT is active"): still true; listed because the PQREADY-only epoch has no such run.

The text now: equal from the Vault height on; below it the mirror is the later (stricter) one.

Files that are byte-identical on the two C++ lines and changed here:

- `qa/rpc-tests/wallet_address_matrix.py`
- `qa/rpc-tests/wallet_getnewaddress_type.py`
- `src/test/testnet_params_tests.cpp`
- `qa/yellowback-cross-line.manifest`
- `qa/yellowback-cross-line-allow.txt`

## Note: the four-part check of the schedule rules

The commit that added the start-up schedule rules (`init: schedule rules for PQREADY (T2)`,
`src/init.cpp`) carries no four-part check. `init.cpp` is outside the review gate's directories, but
the rules decide which schedules exist, so the check is recorded here.

DigiByte activates DigiDollar as one deployment, `DEPLOYMENT_DIGIDOLLAR` in
`src/consensus/params.h` (v9.26.5), using BIP9 versionbits (bit 23, `src/versionbits.cpp`), buried
afterwards as `DigiDollarHeight`: a deployment has its own bit and signalling window, and no start-up
rule orders one deployment against another. The Ycash equivalent is a height-gated network upgrade with a
branch ID, checked once at start-up in `src/init.cpp`, which lacks versionbits. So the adaptation is
a start-up check beside the one Vault already has (Yugen requires Vault at or below its height):
Vault requires PQREADY at or below its height, PQREADY requires Sapling at or below its height, and
PQREADY is not scheduled with NU5 to NU6.2.

In-tier answer: no opcode, template, transaction field or state; a refusal to start, on the lowest
rung there is. Enforcing the order inside validation instead would add a consensus path for a
schedule no network has. Given up: the order is not re-checked after start-up, so
`GetVaultScriptFlags` composes its two parts independently instead of relying on it.
