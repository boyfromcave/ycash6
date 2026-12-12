# PQREADY: the upgrade slot before Vault

Status: in development on `upgrade/pqready`. No public network has a PQREADY height of its own; the
branch IDs below are proposed values. This note covers the slot and the gating split in this node.
The coinbase rule that belongs to PQREADY is "The coinbase rule" below. Sapling's change at Yugen
(withdraw-only) is not implemented here.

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

## The coinbase rule

Mining rewards move to post-quantum addresses in two steps, each at a height of its own per network
(PQREADY plan PQ-D3..PQ-D6, PQ-D11..PQ-D13, PQ-D22; the decision record
`docs/plans/pqready/decision-coinbase-to-pq-2026-12-12.md`). The heights are consensus parameters,
`nPQCoinbaseHeight` and `nPQCoinbaseOnlyHeight` (`src/consensus/params.h`), not upgrades: no branch
ID, no epoch. **No public network has either height.** A network with no step 2 height never
enforces step 2. The span between the two is the grace period.

**A coinbase-eligible post-quantum script** (`IsPQCoinbaseScript`, `src/main.cpp`) is one of a short
explicit list of shapes. The list has one entry, `TX_PQPKH`: exactly 35 bytes,
`0x20 <keyHash:32> OP_n OP_CHECKPQSIG`, where `n` is a scheme the registry knows
(`pq::IsKnownScheme`, `src/crypto/pq/scheme.h`). The predicate asks the registry, so a scheme
registered later qualifies with no change to the rule; a new shape is added to the list by the
upgrade that brings it. Whether the scheme is active yet (`pqFalconHeight`) is not asked: such an
output is exempt and still cannot be spent until its scheme is admitted.

| | Coinbase outputs | Spending a coinbase output where coinbase must be shielded |
|---|---|---|
| before step 1 | as before: any script, Sapling from Heartwood | no transparent output (`bad-txns-coinbase-spend-has-transparent-outputs`), whatever the coin's script |
| from step 1 (the grace period) | unchanged: legacy, Sapling and post-quantum coinbases are all valid | an input that spends a coinbase-eligible post-quantum output is exempt; every other coinbase input keeps the rule, so one legacy and one post-quantum coinbase input with a transparent output is refused |
| from step 2 | no Sapling (or Orchard) output: `bad-cb-pq-only-shielded-output`; every output with a value other than zero pays a coinbase-eligible post-quantum script: `bad-cb-pq-only-output-not-pq`. An output of value zero (a data output) is not examined | no coinbase coin is under the rule, whenever it was mined |

Maturity (100 blocks, `bad-txns-premature-spend-of-coinbase`) is unchanged throughout. The
exemption is decided by the height of the spend and the script of the coin, never by the coin's
height: a post-quantum coinbase mined before step 1 is free from step 1 (PQ-D18 is open; this is the
reading both node maps took). Shielding a coinbase stays valid at every height.

Step 2 has no exception (PQ-D11, PQ-D12). What it binds, and what this node does about each:

- **The miner's payout.** `-mineraddress` takes a post-quantum address on a network with a step 1
  height. A template pays it from step 1 and not before; from step 2 a template is built only for
  one. Otherwise `getblocktemplate`, `generate` and the built-in miner answer
  `pq-coinbase-miner-address: ...` with the height, and a node whose next block is under step 2
  refuses to start with a `-mineraddress` that is not post-quantum. A wallet's default mining
  address is P2PKH, so from step 2 a mining node needs `-mineraddress`.
- **The development fund.** The mandate's output pays a P2SH script, so start-up refuses a step 2
  height below the end of the mandate (`GetYdfMandateEndHeight`). After the mandate nothing in
  consensus reads the fund output; the node's own coinbase adds it only under `-ydf=<n>`, and from
  step 2 leaves it out (the fund has no post-quantum address; `getcoinbasetemplatefor` then says
  `"fund": 0`, `"fundrule": "none"`). A block whose coinbase pays the fund's legacy script any value
  is refused like any other.
- **Yugen prover pay.** The record run is the last transparent outputs of the coinbase
  (`src/miner.cpp`, `src/yugen/state.cpp` ApplyBlockInner: each must equal a payee script of a
  bundle's payee table and its pay). The scripts are whatever the bundle names; nothing restricted
  them. From step 2 a bundle that pays a script that is not post-quantum has no valid block. Policy
  follows: such a bundle is not accepted to the mempool (`yugen-bundle-payee-not-pq`), no template
  selects it, and `getcoinbasetemplatefor` over one answers `pq-coinbase-record-run-not-pq: ...`.
  Provers and bundlers need post-quantum payout scripts before step 2.
- **The Yellowback price tag** is in the coinbase scriptSig, not in an output, and is not touched. A
  post-quantum `-mineraddress` is the tag's payout default as a P2PKH one is (a v2 tag).
- **Sapling coinbase** ends at step 2.

The transparent value pools (`transparentPools`, `src/valuepools.cpp`) class an output by its
script, coinbase or not, and need no change: a post-quantum coinbase output was already counted as
`transparent_pq`.

A reorg to below either height puts the old rule back: a mempool transaction that needed the step
is removed (`CTxMemPool::removeForReorg`).

**Start-up, on every network** (`src/init.cpp`): step 1 at or above PQREADY's height, and not
without one; step 2 strictly above step 1, and not without one; step 2 not below the end of the
development-fund mandate.

**The wallet.** From step 1 `z_sendmany` from a post-quantum address spends its mature coinbase as
any other coin (transparent recipients, change). The vault RPCs' funding and the "left out" notes
of `sendtoaddress` follow the same per-coin test. From step 2 `sendtoaddress` selects legacy
coinbase where it had to be shielded before. `z_shieldcoinbase` is unchanged. Not done:
`z_sendmany` from a legacy transparent address still leaves that address's coinbase out of a send
with a transparent recipient after step 2.

### The four-part check and the in-tier answer

DigiByte has no equivalent. It has no shielded pool and so no rule that coinbase be shielded; its
only coinbase spend rule is maturity (`src/consensus/tx_verify.cpp`, `COINBASE_MATURITY`), and
DigiDollar adds nothing to it. Nothing is ported. The reference is Zcash's rule as Ycash carries it:
`CheckTxInputs` (`src/main.cpp`) refuses a spend of a coinbase coin that has a transparent output,
using a per-network flag (`fCoinbaseMustBeShielded`) and a test of the spending transaction's
`vout` alone. That mechanism knows nothing of the spent coin's script and has no rule on what a
coinbase may pay. So the adaptation is two additions and no change to the existing test: one more
condition on that refusal (`IsCoinbaseShieldingWaived`), and one check in the coinbase part of
`ContextualCheckTransaction`.

In-tier: a height-gated rule on two existing checks. It matches a script template the upgrade
already defines; it adds no opcode (`OP_CHECKPQSIG` is used as it is), no transaction field and no
state (step 1 reads the spent coin's script, already in the coins view; step 2 reads the coinbase
and the height). An opcode or a field could not express it: the rule is about which outputs a
coinbase may create and which coins a later transaction must shield, and neither is decided inside
a script. Given up for the smaller footprint: one uniform rule from one height, and a general
"eligible coinbase script" mechanism.

## Regtest

    -pqcoinbaseheight=<h>        step 1 (default: PQREADY's height)
    -pqcoinbaseonlyheight=<h>    step 2 (default: never)
    -regtestshieldcoinbase       coinbase must be shielded, as on the public networks

On regtest step 1 is PQREADY's height unless `-pqcoinbaseheight` says otherwise, so a script that
turns the shielding rule on and wants the rule as it was before step 1 sets a height it never
reaches (`wallet_pq_coinbase_spend.py`, `wallet_pq_shieldcoinbase.py`).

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

`getblocktemplate` and `getcoinbasetemplatefor` carry the coinbase rule's state for a pool:

    "pqcoinbase": { "step": 0|1|2, "step1height": n, "step2height": n }

The object is present only on a network that has a step 1 height, so on every other network the
two calls answer exactly as before. `step` is the step in force at the template's height (0: the old rule; 1: a post-quantum payout is
spent without shielding; 2: a coinbase pays post-quantum addresses only). The heights are the
network's, `-1` for one that is not set; `step2height: -1` means step 2 is never enforced. A pool
that pays by `getcoinbasetemplatefor` refuses a miner whose address kind is not `pq` once
`height >= step2height >= 0`, and can warn before. From step 2 `getcoinbasetemplatefor` refuses
`p2pkh`, `p2sh` and `sapling` with `Address type cannot receive a coinbase at height <h>: <kind>
(a coinbase pays post-quantum addresses only from height <h2>)` (the existing error, code -5, with
the reason appended). `rpcversion` is not stepped by this change; whether these additions to two
stock calls are a step is PQ-D16.

## Tests

`qa/rpc-tests/pqready_same_height.py`, `qa/rpc-tests/pqready_then_vault.py` (`--gap=10`, `--gap=1`),
`qa/rpc-tests/vault_pq_reorg.py --pqready-only`, `qa/rpc-tests/pqready_vault_reorg.py` (reorgs across
both boundaries, the vault-shaped and the intent-shaped output, `-reindex`), `qa/rpc-tests/pqready_mixed.py` (one chain
shared with a koganyd; needs `KOGANY_BIN`); Rust `history::tests::pqready_takes_the_v1_arm`; gtest `PQReadyUpgrade.*`; `pq_script_tests`
(`pqready_flags_by_height`, `pq_v5_invalid_from_pqready`, `pq_v5_invalid_from_pqready_nu5_scheduled_arm`), `pq_channel_tests`
(`pq_standardness_from_pqready`), `vault_policy_tests` (`templates_not_standard_at_pqready_only`).

The coinbase rule: `qa/rpc-tests/pqready_coinbase.py` (regtest with `-regtestshieldcoinbase`; start-up
refusals, the default, before step 1, the grace period, step 2, a reorg across each height, `-reindex`,
a node with no step 2 height), and in `pq_script_tests`: `pq_coinbase_script_predicate` (each scheme,
agreement with the registry for OP_1..OP_16, unknown scheme, wrong lengths, every other kind of
script), `pq_coinbase_step_heights`, `pq_coinbase_step2_contextual` (value-carrying and zero-value
outputs, mixed outputs, no step 2 height). Not tested: a Yugen record run under step 2 (the bundle
refusals above), a registered scheme that is not yet active, a third scheme registered in a test
build, a price-tagged coinbase across step 2 (the tag is in the scriptSig).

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
items below, which are left as they are here until then.

Comments on the module's Falcon mirror that the split made inexact. The code is safe (every reader
of the mirror is module policy that acts from Vault, and below Vault the mirror is the later,
stricter height); the files are cross-line shims whose hashes are pinned, so the text moves on both
lines at once:

- `src/yellowback/index.h`, the comment on `PQFalconHeightOf`: says the mirror equals
  `::IsPQFalconActive` "at every h".
- `src/yellowback/index.cpp`, the comment in `PQFalconHeightOf`: says `::IsPQFalconActive` is
  "UPGRADE_VAULT active at h && h >= pqFalconHeight".
- `src/vault/node.cpp`, the audit 04/F-4 comment on the template run ("TemplateRun exists only where
  UPGRADE_VAULT is active"): still true; listed because the PQREADY-only epoch has no such run.

The text to write: equal from the Vault height on; below it the mirror is the later (stricter) one.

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
