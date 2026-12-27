# PQREADY: the upgrade slot before Vault

Status: in development on `upgrade/pqready`. No public network has a PQREADY height of its own; the
branch IDs below are proposed values. The fast testnet (testnet-yb-fast) compiles the coinbase rule's step heights, 527,008 and
535,072, and the Sapling no-deposit height (called withdraw-only up to 6.25.0-beta6) 536,224; no other public network has any of them.
This note covers the slot and the gating split in this node.
The coinbase rule that belongs to PQREADY is "The coinbase rule" below. Sapling's change in Yugen's
scope (no-deposit, at a height of its own) is doc/yugen-node.md, "Sapling no-deposit".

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

## The coinbase rule

Mining rewards move to post-quantum addresses in two steps, each at a height of its own per network
(PQREADY plan PQ-D3..PQ-D6, PQ-D11..PQ-D13, PQ-D22; the decision record
`docs/plans/pqready/decision-coinbase-to-pq-2026-12-12.md`). The heights are consensus parameters,
`nPQCoinbaseHeight` and `nPQCoinbaseOnlyHeight` (`src/consensus/params.h`), not upgrades: no branch
ID, no epoch. **Only the fast testnet has them: step 1 at 527,008, step 2 at 535,072**
(`CTestNetFastParams`, PQ-D29; with the Sapling no-deposit height 536,224, doc/yugen-node.md).
Mainnet, testnet-yb-slow, testnet-legacy and regtest's compiled parameters have neither. A network with no step 2 height never
enforces step 2. The span between the two is the grace period.

**A coinbase-eligible post-quantum script** (`IsPQCoinbaseScript`, `src/main.cpp`) is one of a short
explicit list of shapes. The list has one entry, `TX_PQPKH`: exactly 35 bytes,
`0x20 <keyHash:32> OP_n OP_CHECKPQSIG`, where `n` is a scheme the registry knows
(`pq::IsKnownScheme`, `src/crypto/pq/scheme.h`). The predicate asks the registry, so a scheme
registered later qualifies with no change to the predicate; a new shape is added to the list by the
upgrade that brings it (the scheme byte is `OP_1..OP_16`, so a scheme number above 16 would be a new
shape too). The shape is known in three places: this predicate, `Solver` (`TX_PQPKH`,
`src/script/standard.cpp`) and the value-pool classifier (`src/valuepools.cpp`), the last two with
the literals `OP_1 | OP_2`. They agree today; a third scheme moves all three, and
`pq_coinbase_predicate_agrees_with_solver_and_pools` fails until it does.

**A scheme that is registered and not active.** The predicate does not ask whether the scheme is
active; a rule of its own does (`IsPQCoinbaseSchemeInactive`): scheme 0x01 (SLH-DSA-SHA2-128s) is
active from PQREADY, scheme 0x02 (FN-DSA-512) from `pqFalconHeight`, and a scheme registered later
is inactive until that function names its height. From step 1 a coinbase output that carries value
may not pay a coinbase-eligible script whose scheme is not active at the block's height
(`bad-cb-pq-scheme-inactive`): nothing could spend the coin until the scheme is admitted, and on a
network that never admits it, ever. Before step 1 nothing changes: such an output is valid, as it
has been since PQREADY, and the node's own miner and `getcoinbasetemplatefor` do not make one. The
exemption (the table's last column) is unchanged: it asks the spend's height and the coin's script,
and the script check of the spend asks the scheme, so a coin of an inactive scheme mined before
step 1 is spent only once its scheme is active, and then to any output.

| | Coinbase outputs | Spending a coinbase output where coinbase must be shielded |
|---|---|---|
| before step 1 | as before: any script, Sapling from Heartwood | no transparent output (`bad-txns-coinbase-spend-has-transparent-outputs`), whatever the coin's script |
| from step 1 (the grace period) | legacy, Sapling and post-quantum coinbases are all valid, but no output of value pays a post-quantum script whose scheme is not active at the block's height: `bad-cb-pq-scheme-inactive` | an input that spends a coinbase-eligible post-quantum output is exempt; every other coinbase input keeps the rule, so one legacy and one post-quantum coinbase input with a transparent output is refused |
| from step 2 | no Sapling (or Orchard) output: `bad-cb-pq-only-shielded-output`; the scheme rule of step 1: `bad-cb-pq-scheme-inactive`; every output with a value other than zero pays a coinbase-eligible post-quantum script: `bad-cb-pq-only-output-not-pq`. An output of value zero (a data output) is not examined | no coinbase coin is under the rule, whenever it was mined |

Maturity (100 blocks, `bad-txns-premature-spend-of-coinbase`) is unchanged throughout. The
exemption is decided by the height of the spend and the script of the coin, never by the coin's
height: a post-quantum coinbase mined before step 1 is free from step 1. This is decided (PQ-D18,
the lead architect, 2026-12-12): the exemption is keyed on the spend's height, so every post-quantum
coinbase coin is exempt from step 1, the ones a pool was paid before it (on the testnets, since
PQREADY) included, and no coin's rule depends on which side of a height it was mined. Shielding a
coinbase stays valid at every height.

### Cross-line contract

The consensus rule as every node line implements it (both ycashd lines and koganyd), word for word.
`A` is the step 1 height, `B` the step 2 height, `h` the height of the block; a height that is not
set is never reached.

**Definitions.**

- *PQ key-hash script*: a script of exactly 35 bytes, `0x20 <32 bytes> OP_n 0xc2`, where `OP_n` is
  one of `OP_1..OP_16` (`0x51..0x60`) and `n` is a scheme of the registry (today 1 and 2).
- *Scheme `n` is active at `h`*: `n = 1` (SLH-DSA-SHA2-128s): PQREADY is active at `h`. `n = 2`
  (FN-DSA-512): PQREADY is active at `h` and the network has a Falcon height `F` with `h >= F`. Any
  other registered scheme: not active.
- *Step 1 is active at `h`*: PQREADY is active at `h`, `A` is set and `h >= A`. *Step 2 is active
  at `h`*: `B` is set and `h >= B`.
- *An output carries value*: its value is not zero.

**The coinbase of a block at height `h`** (a contextual transaction check; it is not repeated when
the block connects, and like every such check it is skipped below the last checkpoint during
initial download), in this order, the first failure giving the reason:

1. Step 2 active, and the coinbase has a Sapling output or an Orchard bundle:
   `bad-cb-pq-only-shielded-output`.
2. Step 1 active, and some output, taken in order, carries value and pays a PQ key-hash script
   whose scheme is not active at `h`: `bad-cb-pq-scheme-inactive`.
3. Step 2 active, and some output, taken in order, carries value and does not pay a PQ key-hash
   script: `bad-cb-pq-only-output-not-pq`.

Check 2 runs over every output before check 3 runs over any, so a coinbase with a P2PKH output and
an inactive-scheme output, in either order, is refused with `bad-cb-pq-scheme-inactive`. Every
failure is a consensus failure of the block (DoS 100). Before step 1 none of the three applies: a
coinbase may pay a PQ key-hash script of an inactive scheme, as it could since PQREADY.

**Known differences in reject reason (both nodes refuse the block).** The order above holds among
the three checks. Against the block's other rules, ycashd and koganyd can name different reasons:

- A block whose coinbase breaks this rule and that also breaks a rule ycashd checks earlier: a
  `CheckBlock` / `CheckTransaction` rule for any of its transactions (`bad-txns-inputs-duplicate`,
  `bad-cb-length`, `bad-blk-sigops`, `bad-blk-length`, ...) or the coinbase's version and expiry
  tests. ycashd names the earlier rule; koganyd names this one.
- A coinbase with a wrong height in its scriptSig that also breaks this rule: koganyd names the
  height rule (it needs the height to choose this rule); ycashd checks the height afterwards and
  names this rule.
- A coinbase with an Orchard bundle at step 2: ycashd names `bad-cb-pq-only-shielded-output`,
  koganyd its Orchard decryption rule. Not reachable while no Ycash network activates NU5 (a v5
  coinbase is refused earlier on both).

From step 1, a coinbase with a Sapling output that does not decrypt and a breach of this rule gives
`bad-cb-output-desc-invalid-ct` on both.

**A transaction in a block at height `h` that spends a coinbase output** (on a network where
coinbase must be shielded) and has a transparent output is refused with
`bad-txns-coinbase-spend-has-transparent-outputs` unless, for every coinbase output it spends:
step 2 is active at `h`, or step 1 is active at `h` and the spent output's script is a PQ key-hash
script. The scheme's activity is not part of this test (the script check of the spend refuses an
inactive scheme: `OP_CHECKPQSIG scheme unknown or not active`), nor is the height the coin was
mined at. Maturity is tested first and is unchanged. The mempool applies the same test at the next
block's height, and after a reorg removes, with their descendants, the transactions that no longer
pass it.

**Schedules a node refuses to start with:** `A` set without PQREADY, or below it; `B` set without
`A`, or `B <= A`; `B` below the end of the development-fund mandate; `B` at a height where the
Ycash upgrade is not active and the founders' reward is still required. No rule ties `A` or `B` to
a scheme's height: scheme 1 is active wherever step 1 is, so a valid coinbase always exists.

**Policy that follows the rule** (not consensus; each line words its own messages): the node's own
coinbase never pays a PQ key-hash script of a scheme that is not active at its height (the miner
address, `getcoinbasetemplatefor`; before step 1 too); from step 1 a Yugen bundle with such a payee script is not accepted to the mempool nor selected for a template, and from step 2 the same for a
payee script that is not a PQ key-hash script. **After every tip change** (a block connected, or
disconnected in a reorg) the mempool removes, with its descendants, every Yugen bundle that this test
refuses at the new next height, so that its nullifiers are free for a corrected bundle over the same
transfers: a bundle accepted below step 2 with a payee that is not a PQ key-hash script is removed
when the tip reaches `B - 1` (the next block is `B`), and one with a payee of scheme `n` is removed
when a reorg leaves `n` inactive at the next height. A reorg that takes the next height below `B`
removes nothing for this test (it refuses less there), and nothing removed is kept aside: the bundle
is accepted again when it is sent again. The test reads each script of the bundle's payee table,
paid or not; for a payee table that does not decode in full each line may judge what it could read
(ycashd applies the test to the scripts it can read and refuses a truncated last one), and either way
consensus refuses such a bundle later. kogany applies the same removal on its mempool's tip-change
path.

**Known difference in policy (mempool only).** Where the Falcon height is above step 1 (`F > A`; on
no network today, where `F` is 0), a reorg across the Falcon height can make ycashd remove a bundle
with an FN-DSA-512 payee that the final chain could still carry: ycashd applies the test after each
disconnected block, at that step's next height, while koganyd checks its mempool once at the final
tip and keeps the bundle. The two mempools differ until the bundle is sent again; no block is
affected.

### What step 2 binds

Step 2 has no exception (PQ-D11, PQ-D12). What it binds, and what this node does about each:

- **The miner's payout.** `-mineraddress` takes a post-quantum address on a network with a PQREADY
  height, and a template pays it from PQREADY's height only: below it every template is refused by
  name (`pq-coinbase-miner-address: the post-quantum -mineraddress is paid from height <h0> ...`), so
  a node or pool that set one earlier builds no block until PQREADY, and the node logs a start-up
  warning naming the height. An operator sets it at or after PQREADY's height and before step 2, in
  practice during the grace period, with no window to hit (start-up allows `B = A + 1`). Before step 1 its reward must be shielded like
  any coinbase, and the wallet does that: `z_shieldcoinbase <the address> <a Sapling address>`
  (`wallet_pq_shieldcoinbase.py`, `pqready_mining_live.py`); from step 1 it is spent with
  `z_sendmany` to any recipient. Only an address of an active scheme is paid: an FN-DSA-512
  `-mineraddress` is refused at start-up on a network with no Falcon height, and by the template
  below that height (the node starts with a warning that names the height). From step 2 a template is built only for a post-quantum address. Otherwise
  `getblocktemplate`, `generate` and the built-in miner answer `pq-coinbase-miner-address: ...` with
  the height, and a node whose next block is under step 2 refuses to start with a `-mineraddress`
  that is not post-quantum; the template refusal says what to set (`getnewaddress pq`,
  `mineraddress=<that address>`, `minetolocalwallet=0` for another wallet's address, restart). A
  node started below step 2 with such a `-mineraddress` starts, and logs one warning line that names
  the height. A node with a wallet and no `-mineraddress` needs nothing set and no restart: below
  step 2 it mines to the wallet's P2PKH address as before (through the whole grace period), and
  where the next block is under step 2 the wallet mines to a post-quantum address of its own
  (`CWallet::GetAddressForMining`): FN-DSA-512 where Falcon is active at that height, else
  SLH-DSA-SHA2-128s; made once, kept in the address book under the purpose `mining`, the same after a
  restart, and named in one log line when it is made (`Mining: ... this wallet now mines to its new
  post-quantum address <a>`). Where Falcon becomes active above step 2 the wallet makes its FN-DSA-512
  key at that height: a second mining address, with its own log line. The address in hand is resolved
  again per template where the next block cannot pay it (`RefreshMinerAddress`, `src/miner.cpp`): by
  the built-in miner's loop, by each block of `generate <n>`, and by a `getblocktemplate` long poll
  when it wakes, so a miner that was running below the height keeps running above it. Where a
  template is refused (the wallet locked at step 2, a post-quantum `-mineraddress` below its height)
  the built-in miner (`-gen`) does not stop: it logs the refusal once (`ZcashMiner: waiting:
  pq-coinbase-miner-address: ...`), tries again every second, and mines on once the wallet is
  unlocked or the height is reached (`ZcashMiner: the mining address is accepted again`). Its reward is spent with `z_sendmany` from
  that address. The tag's payout default follows `-mineraddress` only, so a pool that quotes sets
  one. A wallet that cannot make the key is refused by name: an encrypted wallet that is locked when
  the first block under step 2 is built (the key cannot be made before that block is next; unlock
  the wallet once then, with `walletpassphrase`, and it may be locked again: the address is kept; the
  refusal names this first), or one with no seed. A
  locked wallet whose key pool is empty answers `Keypool ran out` first, as it always did. A node
  with no wallet and no `-mineraddress` answers `No miner address available (mining requires a
  wallet or -mineraddress)` as before; with `-disablewallet` a `-mineraddress` also needs
  `-minetolocalwallet=0` (stock).
- **The development fund.** The mandate's output pays a P2SH script, so start-up refuses a step 2
  height below the end of the mandate (`GetYdfMandateEndHeight`). After the mandate nothing in
  consensus reads the fund output; the node's own coinbase adds it only under `-ydf=<n>`, and from
  step 2 leaves it out, with a log line where the block at that height is built (the fund has no post-quantum address; `getcoinbasetemplatefor` then says
  `"fund": 0`, `"fundrule": "none"`). A block whose coinbase pays the fund's legacy script any value
  is refused like any other.
- **Yugen prover pay.** The record run is the last transparent outputs of the coinbase
  (`src/miner.cpp`, `src/yugen/state.cpp` ApplyBlockInner: each must equal a payee script of a
  bundle's payee table and its pay). The scripts are whatever the bundle names; nothing restricted
  them. From step 2 a bundle that pays a script that is not post-quantum has no valid block. Policy
  follows: such a bundle is not accepted to the mempool (`yugen-bundle-payee-not-pq`), no template
  selects it, and `getcoinbasetemplatefor` over one answers `pq-coinbase-record-run-not-pq: ...`.
  Provers and bundlers need post-quantum payout scripts before step 2. From step 1 the same policy
  holds for a payee script of a scheme that is not active (`yugen-bundle-payee-scheme-inactive`,
  `pq-coinbase-record-run-scheme-inactive: ...`). The policy is stricter than consensus in one
  case: the run skips a payee that is paid nothing and consensus does not examine an output of
  value zero, but the mempool and the template refuse the bundle for any such entry of its payee
  table, paid or not. The template's test reads the payee table (`yugen::TxRunScriptsAll`), on the
  footing that the record run pays table entries only, as the size reserve already assumes; were
  that ever false, the block fails the template's own validity test and is built again without
  the bundle (`src/miner.cpp`).
- **The Yellowback price tag** is in the coinbase scriptSig, not in an output, and is not touched. A
  post-quantum `-mineraddress` is the tag's payout default as a P2PKH one is (a v2 tag).
- **Sapling coinbase** ends at step 2.

The transparent value pools (`transparentPools`, `src/valuepools.cpp`) class an output by its
script, coinbase or not, and need no change: a post-quantum coinbase output was already counted as
`transparent_pq`.

A reorg to below either height puts the old rule back, and the mempool follows
(`CTxMemPool::removeForReorg`, run with the new tip's next height after every disconnect:
`ActivateBestChainStep` and `InvalidateBlock` in `src/main.cpp`). A transaction that spends a
coinbase coin to a transparent output and is no longer waived at that height is removed with its
descendants: a spend of a post-quantum coinbase below step 1, a spend of any coinbase below step 2.
That holds for a transaction that was only in the mempool and for one from a disconnected block
(`DisconnectTip` offers those to the mempool again first). Nothing is kept
aside: when the chain passes the height again a removed transaction is not in the mempool until it
is sent again, and it is accepted then. Going up, a Yugen bundle with a payee that is not
post-quantum, accepted below step 2, is removed with its descendants when the next block is under
step 2, which frees its nullifiers (`yugen::StaleInPool`, run after every connect and disconnect;
"Cross-line contract", the policy paragraph); nothing else is evicted at either height.

**Start-up, on every network** (`src/init.cpp`): step 1 at or above PQREADY's height, and not
without one; step 2 strictly above step 1, and not without one; step 2 not below the end of the
development-fund mandate; step 2 not at a height where the Ycash upgrade is not active and the
founders' reward is still required (`The post-quantum-only coinbase height (step 2) must not be at
a height that still requires the founders' reward (before the Ycash upgrade)`; regtest without the
Ycash upgrade is the one place it can happen). In each of the last two cases no coinbase could meet
both rules.

**Changed heights.** The two heights are no upgrades, so a node gets none of what an upgrade's
height gets: no branch ID in the block index, and no rewind at start-up when the height moves. The
step 2 check runs when a block is accepted and is not repeated when it connects, so a node
restarted with other heights would keep, without a word, blocks that the new heights refuse (or
refuse to build on blocks the old ones accepted). A guard closes that; it is not a consensus rule.
The block tree records the two heights the chain was validated under (`CBlockTreeDB`, the flag
`pqcoinbaseheights`; no record reads as "neither height"). At start-up, where a height differs
from the record and the node holds a block at or above the smaller of the old and the new value of
that height (its tip, or a block it has accepted beyond or beside it), the node refuses to start:

    The heights of the post-quantum coinbase rule have changed (step 1: <h>, was <h>; step 2: <h>,
    was <h>) and this node's chain (height <n>) has blocks validated under the old ones. You need to
    rebuild the database using -reindex

With `-reindex` every block is validated again under the new heights, which are then recorded; the
chain may end below where it was. A change that touches no block the node holds is accepted and
recorded. `-reindex-chainstate` is not enough (it does not repeat the acceptance checks) and is
refused the same way. **For a release: both heights are set above the tip of every deployed node**,
as an upgrade's height is; a node that is past a new height when it first runs the release stops
with the message above.

The guard counts the tip and the blocks the node holds data for, not blocks it refused. A block
refused under the old step 2 height is marked failed in the block index and not stored, so moving
step 2 above it passes the guard (where the tip is below both heights) and the block stays marked
failed: the node does not follow that chain, now valid, until `reconsiderblock <hash>` or
`-reindex`. Likewise a datadir whose record is the older two-height form (written only by earlier
builds of this branch, regtest and development) has no Falcon height to compare, so a Falcon height
changed at that restart is not detected and is recorded as is.

The record also holds the height from which Falcon (scheme 2) is active, `max(F, PQREADY)`, which
check 2 reads: a change of it is refused the same way where the node holds a block at or above both
the smaller of its old and new value and step 1 (the message names `Falcon: <h>, was <h>`). A record
written by an earlier build of this rule, with the two step heights only, is read with Falcon "not
recorded" (no comparison) and completed at that start.

A datadir from a release without the guard has no record. On a network with neither step height
(every public network but the fast testnet) it starts as before and nothing is written. Where a step height is set
and the node holds a block at or above it, it refuses to start: `This node's block database has no
record of the heights of the post-quantum coinbase rule (it was written by a release without the
rule), and its chain (height <n>) reaches them (step 1: <h>; step 2: <h>), so its blocks there were
not validated under the rule. You need to rebuild the database using -reindex`. On regtest step 1
defaults to PQREADY's height, so a developer datadir made before the guard with its chain above
PQREADY is refused this way.

**What the guard does not see: a downgrade.** A release without the rule ignores the record. A node
run with such a release past a step height, and started again with this one, finds the record
unchanged and keeps, with no message, the blocks the older release accepted without the rule. After
running a release without the rule past step 1 (or past a changed height), start this one with
`-reindex`. Only the fast testnet has step heights (527,008 and 535,072), set in a release ahead
of both, so a fast-testnet node that runs an older release past step 1 is in that state and needs
`-reindex`. No other public network has a step height.

**A constraint on closing Sapling to deposits.** Until step 2 a legacy coinbase coin can only move
into a shielded pool, and Yugen refuses coinbase coins as deposit inputs (`src/yugen/state.cpp`),
so that pool is Sapling. If Sapling stopped taking deposits before step 2, or on a network with no
step 2 height, legacy transparent coinbase would have no valid spend until step 2. The schedule
rule for that work, already the decided order: **Sapling's no-deposit height is not below the
step 2 height, and requires one.** The node refuses to start otherwise (doc/yugen-node.md, "Sapling
no-deposit", rule 5).

**The wallet.** Before step 1 a post-quantum address's mature coinbase is shielded with
`z_shieldcoinbase` from that address (or `z_sendmany` to shielded recipients with no change). From
step 1 `z_sendmany` from a post-quantum address spends its mature coinbase as
any other coin (transparent recipients, change). The vault RPCs' funding and the "left out" notes
of `sendtoaddress` follow the same per-coin test. From step 2 `sendtoaddress` selects legacy
coinbase where it had to be shielded before, and `z_sendmany` from a legacy transparent address
selects that address's mature coinbase for a send with a transparent recipient and makes change
(before step 2 it leaves the coinbase out of such a send and a coinbase send makes no change, on
every network, as before). `z_sendmany` from `ANY_TADDR` never selects coinbase, as before.
`z_shieldcoinbase` is unchanged. The wallet's own post-quantum mining address from step 2 is under
"The miner's payout" above.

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

The scheme rule (`bad-cb-pq-scheme-inactive`) is a second addition to that coinbase check, with its
own four-part check: DigiByte has no coinbase output rule and no signature scheme with an
activation height of its own inside a script template (its Schnorr/Taproot paths activate as one
BIP9 deployment, `src/versionbits.cpp`); nothing is ported. The Ycash equivalent is `OP_CHECKPQSIG`
with a per-scheme script flag set by height (`GetVaultScriptFlags`), which refuses a spend of an
inactive scheme and has nothing to say about creating such an output. So the adaptation is a test
on coinbase outputs, from step 1, with the predicate the flags already use. In-tier: the same
rung as the rule it extends (a height-gated check on a script template; no opcode, no field, no
state); nothing cheaper exists, since a start-up rule tying the heights would not bind a miner on
a network where the scheme's height is later or absent. Given up: before step 1 such a coinbase
stays valid (the rule is not made retroactive to PQREADY), and the exemption does not ask the
scheme (the script check does).

In-tier: a height-gated rule on two existing checks. It matches a script template the upgrade
already defines; it adds no opcode (`OP_CHECKPQSIG` is used as it is), no transaction field and no
state (step 1 reads the spent coin's script, already in the coins view; step 2 reads the coinbase
and the height). An opcode or a field could not express it: the rule is about which outputs a
coinbase may create and which coins a later transaction must shield, and neither is decided inside
a script. Given up for the smaller footprint: one uniform rule from one height, and a general
"eligible coinbase script" mechanism.

## The post-quantum features of 6.25.0-beta7

Three features on top of `OP_CHECKPQSIG`, none with an upgrade or a branch ID of its own: shared signatures, Falcon multisig and
Bonsai. This section holds what they have in common; each has its own part below.

**Two heights each, for two questions.**

| | Consensus height | First-use height |
|---|---|---|
| Question | May a block hold it? | Does this node relay it, put it in a template, or let its wallet make it? |
| Asked by | `IsPQFeatureActive`, `IsPQBonsaiActive`, the script flags | `IsPQFeatureUsable`, and the peer minimum |
| Shared signatures | PQREADY's | `nPQFeaturesUseHeight` for all three, never below the consensus height |
| Falcon multisig | the later of PQREADY's and `pqFalconHeight` | the same |
| Bonsai | the later of PQREADY's and `pqBonsaiHeight` | the same |

The first-use height (`H_U`, `nPQFeaturesUseHeight`) is policy and never part of a block's verdict: every node of a network can be
updated before the first such transaction is made. 0 means none: each feature is used from its consensus height, and there is no peer
minimum.

**The peer minimum.** `nPQFeaturesProtocolVersion` (270400 on the fast testnet, 0 elsewhere) is advertised at once and asked of peers
from tip `H_U - 1` (`MinPeerProtoVersionAt`), the tip at which the mempool first takes a new form: a connected peer below it is
disconnected at its next message, a new connection is refused as obsolete. (270300 is asked from tip step 1.) Serialization stays at
270200.

**After a reorganisation to a tip below `H_U - 1`** older peers can connect again. A mempool may still hold new-form transactions.
They must then be neither mined nor announced: older peers refuse them and may score this node. This build has no such transaction and
no such rule: the rule comes with the relay hooks, before any feature is built.

**The fast testnet's first-use height is 543,210**, set at the 6.25.0-beta7 cut (`src/chainparams.cpp`): its peer minimum
270400 starts at tip 543,209. `qa/yellowback-release-heights.sh` refuses a release without it (rule R12, doc/yellowback-release.md).
Mainnet, testnet-yb-slow and testnet-legacy have no PQREADY height, so they have none of the features.

    -pqbonsaiheight=<h>              Bonsai's consensus height (default: never)
    -pqfeaturesuseheight=<h>         the first-use height (default: 0)
    -pqfeaturesprotocolversion=<v>   the version to advertise, and to ask of peers from the tip below the first-use height (default: 0)

The three options are for regtest; another network refuses to start with one. Refused on every network: `The Bonsai height requires
PQREADY active at or below it`, `The first-use height of the post-quantum features requires PQREADY active at or below it`, and a
schedule whose peer minimum is above the version the node itself advertises. None of these heights is recorded in the block database.

What a client reads is `getblockchaininfo.pqfeatures` (doc/yellowback-rpc.md). Test: `qa/rpc-tests/pq_features_peer_minimum.py` and
`src/test/pq_features_tests.cpp`. Not tested: anything that needs a built feature.

### Shared signatures

One signature for all coins of one address in a transaction: the first input of the group (the leader) carries it, the others (the
members) have an empty scriptSig. The consensus rule is in `src/script/pqshared.cpp` and is in this build (`PQSharedBuilt()` is true).

**Several groups in one transaction.** A group is the coins of one address, so a transaction that spends two or more
addresses' coins has a group per address (`SignPQSharedGroups`, `src/script/pqsharedsign.cpp`). Each group is signed once: a
Bonsai key uses one signature of its count per group, however many coins the group holds, and an address with one coin in the
transaction is signed alone, also one. Two groups of two Bonsai keys use one each; the counts are per key. Groups are signed in
address order and every count is stored before its signature exists: if a later key is at its limit the call fails with
`pqbonsai-signature-limit` and leaves the transaction unsigned, and a count already used by an earlier group is not given back.
Policy signature operations count the same way, 20 for each group's leader.

#### Shared signatures: relay policy

`src/policy/pqsharedpolicy.cpp`. Policy only: none of it is part of a block's verdict.

| Rule | Where | Answer |
|---|---|---|
| A transaction with a group is not usable for the next block (`IsPQFeatureUsable`) | `AcceptToMemoryPool`, before the standardness tests and also where they are off | `pq-shared-signature-not-yet`, code 64, score 0 |
| The same, for a transaction the mempool already holds | the block template (`TestForBlock`), at the template's height | left out, kept in the mempool |
| A member | `AreInputsStandard` | standard |
| A leader | `AreInputsStandard` | the exact push count of every post-quantum spend, else `bad-txns-nonstandard-inputs` |
| An empty scriptSig on a post-quantum coin, no group | `AreInputsStandard` | `bad-txns-nonstandard-inputs` |
| Policy signature operations | `GetPQSigOpCount(tx, view)` | 20 for the leader, 0 for a member: 100 coins of one address count 20 |

- The roles are `ComputePQShared`'s, the consensus function, for the coins in the view the caller reads next
  (`PQSharedPolicyRoles`). They are computed at each call and never kept: both callers skip a member before they read its coin, so a
  role from other coins would leave an input unchecked. A transaction without an empty scriptSig costs no coin lookup.
- One exception to the rows "A leader" and "An empty scriptSig": a P2SH input whose redeem script is no known type ends
  `AreInputsStandard` for all inputs after it. That is older than shared signatures and the same for every kind of input. Behind such
  an input the script check refuses instead, code 64 for a leader with an extra push and code 16 for a malformed group. The roles and the
  signature operations do not change.
- No limit changed: `MAX_STANDARD_PQ_SCRIPTSIG` 9,000, `MAX_STANDARD_TX_SIGOPS` 4,000. No fee rule: the fee reads real bytes.
- After a reorganisation to below `H_U` the mempool keeps its shared spends and announces none; each template asks again.
  A shared spend of a block that is disconnected to a tip below `H_U - 1` does not return to the mempool: it is refused as a new one is.
  It is accepted when it is sent again from tip `H_U - 1` on.
- `getblockchaininfo.pqfeatures.sharedsignatures` is `{height, useheight, nextblock}`; a client shares only if `nextblock` is true.
- A node without standardness checks (regtest's default) gives a malformed group its script error,
  `mandatory-script-verify-flag-failed (OP_CHECKPQSIG shared signature group not valid)`, code 16.

Tests: `src/test/pq_shared_policy_tests.cpp` (the `standardInputs` and `pqSigOps` of every vector of
`src/test/data/pq_shared_vectors.json`, the source of the roles, the lookups, the exception above, the first-use refusal) and
`qa/rpc-tests/pq_shared_relay.py` (two nodes, one with `-acceptnonstdtxn=0`: below and at `H_U`, by RPC and from a peer, a block
below `H_U` and its disconnection, the exception above, the templates after a reorganisation).

#### Shared signatures, measured

SS-12, `qa/rpc-tests/pq_shared_cross_line.py --table=<file>`, one run, 2026-12-26: Apple M5, macOS 26.0, Apple clang 17.0.0,
`-O3 -fwrapv -fno-strict-aliasing`, `./configure --disable-bench --enable-online-rust`, on a shared machine. A
`z_mergetoaddress` of the coins of one address to one post-quantum output. Signing is the operation's `execution_secs`;
connect is `submitblock` of the block that holds it at the node that did not make it.

| Scheme | Coins | `-pqsharesigs` | Bytes | Fee (zat) | Signing (ms) | Connect (ms) |
|---|---:|---:|---:|---:|---:|---:|
| Falcon | 1 | 1 | 1,693 | 5,500 | 20.3 | 2.3 |
| Falcon | 1 | 0 | 1,693 | 5,500 | 17.0 | 0.6 |
| Falcon | 10 | 1 | 2,062 | 7,000 | 18.8 | 0.9 |
| Falcon | 10 | 0 | 16,273 | 54,000 | 58.9 | 3.0 |
| Falcon | 50 | 1 | 3,702 | 12,500 | 20.3 | 1.7 |
| Falcon | 50 | 0 | 81,073 | 270,000 | 140.1 | 7.2 |
| SLH-DSA | 1 | 1 | 8,054 | 27,000 | 278.1 | 2.0 |
| SLH-DSA | 1 | 0 | 8,054 | 27,000 | 285.2 | 2.0 |
| SLH-DSA | 10 | 1 | 8,423 | 28,000 | 258.2 | 2.7 |
| SLH-DSA | 10 | 0 | 79,883 | 266,500 | 2,353.8 | 10.3 |
| SLH-DSA | 50 | 1 | 10,063 | 33,500 | 267.9 | 2.7 |
| SLH-DSA | 50 | 0 | 399,123 | 1,330,500 | 11,569.8 | 26.6 |

The sizes and fees with sharing equal the table of shared-signatures.md §1.

A block of one transaction with 45,000 member inputs (1,846,930 bytes) against one with 45,000 P2SH `OP_TRUE` inputs
(43 bytes each, 1,935,351 bytes), `ConnectBlock` alone (`-debug=bench` "Connect total"), the median of five connects:
447.1 ms against 653.2 ms. The bound is at most 10 % slower. On the same machine under other load the medians of earlier
runs were 464.6 against 423.2 ms (9.8 % slower) and 736.9 against 414.6 ms: the load of the machine moves the result
more than the bound, so the bound is to be read on an idle machine.

`src/bench/pq_shared.cpp` (`bench_bitcoin`, `./configure --enable-bench --enable-online-rust`, same machine, under load:
the minimum of the run): the checks a block makes for one transaction, the precomputed data and every input's script.
One coin is never a group, so its row is the ordinary spend.

| Scheme | Coins | Signed | Check, min (µs) |
|---|---:|---|---:|
| Falcon | 1 | one by one | 25.8 |
| Falcon | 10 | one by one | 289.7 |
| Falcon | 10 | shared | 27.8 |
| Falcon | 50 | one by one | 1,576.4 |
| Falcon | 50 | shared | 44.1 |
| SLH-DSA | 1 | one by one | 327.9 |
| SLH-DSA | 10 | one by one | 4,596.2 |
| SLH-DSA | 10 | shared | 392.6 |
| SLH-DSA | 50 | one by one | 16,261.3 |
| SLH-DSA | 50 | shared | 435.9 |

`PQSharedLargeSpentScripts`: the precomputed data of a group of two coins beside 98 coins of 10,000-byte scripts
(`hashSpentCoins` reads every byte, about 1 MB): 1,111 µs, linear in the bytes the node has just loaded.

A 6.25.0-beta6 node refuses the first block with a shared spend
(`mandatory-script-verify-flag-failed (Script evaluated without error but finished with a false/empty top stack element)`),
stays at its parent and gives its peer a score of 0.

### Falcon multisig

The rule of `OP_CHECKPQMULTISIG` is in this build. What is not consensus is built and **not switched on**
(`PQMultisigFormsBuilt()`, `src/script/pqmultisig.h`): the script type `pqmultisig`, the `sqk…`/`tqk…`/`rqk…` address, the
address index type, the value pool `pq_multisig` and the relay rules below. Until the switch is set the output is an unknown
script everywhere outside the interpreter, as in 6.25.0-beta6.

Relay (`src/policy/pqmultisigpolicy.h`; specification 3.6), from the first-use height:

| | Rule | Refusal |
|---|---|---|
| Output | standard where multisig is usable at the next block | `scriptpubkey` |
| Dust | priced as the largest standard spend, 5-of-16: 2,541 zatoshi at 100 zatoshi per 1,000 bytes | `dust` |
| Input | the scriptSig is at most 9,000 bytes, has exactly `4k + 1` pushes and ends with a well-formed policy. So `k` is at most 5. The number of pushes and the policy are not tested for an input after a P2SH input whose redeem script is of an unknown type (`AreInputsStandard` stops there); its sigops are counted | `scriptsig-size`, `bad-txns-nonstandard-inputs` |
| Sigops | `20k` for an input whose scriptSig has only pushes and ends with a well-formed policy, else 320; 320 for the opcode in any other script. At most 4,000 in a transaction | `bad-txns-too-many-sigops` |
| P2SH wrapper | not standard | `bad-txns-nonstandard-inputs` |

A multisig address receives no coinbase: `-mineraddress` and `getcoinbasetemplatefor` refuse it with "a multisig address
cannot receive a coinbase". It holds no YED and funds no Yugen bundle deposit.

    -pqmultisigforms    test only, regtest only: sets the switch, whatever the build has; -pqmultisigforms=0 clears it.
                        Not in -help, so that the help of this build stays as before

Tests: `src/test/pq_multisig_policy_tests.cpp`, `qa/rpc-tests/pq_multisig_policy.py`.

### Bonsai

Scheme 3 is valid in a block from `-pqbonsaiheight` (the script flag `SCRIPT_VERIFY_PQ_BONSAI`), relayed and mined from the
first-use height. Below it, and in a build without it, a scheme-3 check is `SCRIPT_ERR_PQ_SCHEME`.

Measured (BZ-6, `qa/rpc-tests/pq_bonsai_cross_line.py`, one run, 2026-12-26): Apple M5, macOS 26.0, Apple clang 17.0.0,
`-O3 -fwrapv -fno-strict-aliasing`, `./configure --disable-bench --enable-online-rust`. The connect time is `submitblock`
at a second node that has not seen the transactions.

| Block | Bytes | Connect (ms) |
|---|---:|---:|
| 240 Bonsai spends, one input each | 1,922,206 | 61.3 |
| 240 SLH-DSA spends, one input each | 1,930,846 | 78.7 |

The worst Bonsai block is not slower than the worst SLH-DSA block of the same run.

`src/bench/pq_bonsai.cpp` (`bench_bitcoin`, same build and machine, the minimum of the run): one signature check
(`pq::Verify`), one `OP_CHECKPQSIG` input through `VerifyScript` with the PQREADY flags, and one Bonsai signing.

| Scheme | Verify, min (µs) | Input, min (µs) |
|---|---:|---:|
| SLH-DSA (1) | 245.7 | 278.1 |
| Falcon (2) | 19.6 | 24.9 |
| Bonsai (3) | 54.5 | 65.6 |

A Bonsai signing (`pq::BonsaiSign`, which signs twice and compares): 61.6 ms.

Tests: `qa/rpc-tests/pq_bonsai_rule.py`, `pq_bonsai_cross_line.py` (two nodes and the other lines across the height, a soak
of the three schemes), `pq_bonsai_uses.py` (coinbase payout and its spend under the shielding rule, a shared group of ten,
change), `pq_bonsai_update.py` (a beta6 node updated in place across a Bonsai output).

Bonsai coins and Yugen (BZ-6 steps 3 and 3b, `qa/rpc-tests/pq_bonsai_yugen.py`, as run on this build):

| Use | Result |
|---|---|
| Deposit by a Yugen leaf (`z_sendmany` from a `pqbonsai` address to a Yugen address) | accepted and mined: the `OP_3` coin is an ordinary input of the transfer |
| Deposit inside a Yugen bundle, `OP_3` coin | refused, `bad-yugen-bundle-deposit-coin` (`DepositScriptOk`, `src/primitives/yugen.h`) |
| Prover payout of a Yugen bundle to an `rqb…` script | **refused**, `bad-yugen-bundle-proof`: the bundle rule's payee table takes P2SH, P2PKH and schemes 1 and 2 only (the helper answers "bundle HostScript"). An SLH-DSA payee in the same bundle is paid |
| Leaf deposit of a matured coinbase coin of scheme 1 or 2 from the wallet | refused by the wallet, "Insufficient funds: have 0.00": its Yugen deposit counts no coinbase coin; the coin stays unspent |


### Measurements of the beta7 forms

One machine, 2026-12-26: Apple M5 (10 cores), macOS 26.0, Apple clang 17.0.0 (clang-1700.6.4.2), Rust 1.96.0. Both
ycash6 builds are `./configure --enable-online-rust` with the depends of this tree (`-O3 -fwrapv -fno-strict-aliasing`,
the release build's flags): 6.25.0-beta6 (`v6.25.0-beta6`, 0378051b2) and this branch. kogany is `b7/switch-on`
(2263f62cb), `cargo bench` (the release profile). One thread, the minimum of each benchmark, in one sequence:
beta6, kogany, beta7, with load average 3 to 5 from other jobs. `contrib/devtools/pq-bench-compare.sh` repeats the
beta6 and beta7 runs.

Sizes and fees are asserted by `PQFormSizes` and `PQCmpSize`: shared-signatures.md §1 (10 SLH-DSA coins 79,883 bytes,
8,423 shared), falcon-multisig.md §3.4, and Bonsai (a leader input 7,945 bytes, a member 41, ten coins 8,314 bytes of
inputs).

beta6 against beta7, the same benchmark (`src/bench/pq_compare.cpp`, built into both):

| Benchmark | beta6 | beta7 |
|---|---:|---:|
| Falcon, 1 / 10 / 50 coins, each signed | 20.8 µs / 200 µs / 1.01 ms | 20.8 µs / 201 µs / 1.01 ms |
| SLH-DSA, 1 / 10 / 50 coins, each signed | 226 µs / 2.31 ms / 11.64 ms | 231 µs / 2.37 ms / 11.62 ms |
| Sign: Falcon / SLH-DSA | 1.94 ms / 231 ms | 1.95 ms / 233 ms |
| Block: 48,755 bare Falcon inputs | 1.02 s | 1.02 s |
| Block: 48,755 bare SLH-DSA inputs | 11.73 s | 11.69 s |

The new forms, beta7 (`src/bench/pq_forms.cpp`, `pq_shared.cpp`, `pq_bonsai.cpp`):

| Operation | Time |
|---|---:|
| Sign: Bonsai | 40.4 ms |
| Bonsai, 1 / 10 / 50 coins, each signed | 51.6 µs / 507 µs / 2.53 ms |
| Bonsai, 10 / 50 coins, shared | 53.3 µs / 59.5 µs |
| Falcon, 10 / 50 coins, shared | 22.5 µs / 28.6 µs |
| SLH-DSA, 10 / 50 coins, shared | 239 µs / 239 µs |
| Falcon multisig 2-of-3 / 3-of-5 / 5-of-16, one input | 40.4 µs / 59.8 µs / 98.5 µs |

Blocks of about 2 MB (`PQBlock*`), every input checked on one thread:

| Block | Transactions | Bytes | Inputs | Verifications | Time |
|---|---:|---:|---:|---:|---:|
| beta6 SLH-DSA, bare inputs | 1 | 1,998,996 | 48,755 | 48,755 | 11.74 s |
| beta6 Falcon, bare inputs | 1 | 1,998,996 | 48,755 | 48,755 | 1.49 s (see below) |
| Bonsai, bare inputs | 1 | 1,998,996 | 48,755 | 48,755 | 1.14 s |
| Falcon multisig 6-of-6 | 205 | 1,994,240 | 205 | 1,230 | 27.3 ms |
| Falcon shared, groups of 2 | 1,163 | 1,977,100 | 2,326 | 1,163 | 27.4 ms |

A bare input is 41 bytes with an empty scriptSig; the spent output holds the key and a signature over another message,
`OP_CHECKPQSIG` returns false and `OP_DROP OP_1` makes the input valid, so each input costs one full verification.
That is the most verifications a block of the scheme can hold. The beta6 Falcon block measured 1.49 s here and 1.02 s as `PQCmpBlockFalcon` in the table above: the same
workload with another key, in the same run, two iterations each; the spread is load, not code. The multisig and shared blocks are valid spends. The
worst block of a new form (Bonsai, 1.14 s) is checked faster than the worst block beta6 already accepts (SLH-DSA,
11.74 s).

One input, ycash6 against kogany, the same run (kogany `crates/zakura-script/benches/pq_forms.rs`, on the spends
`PQ_BENCH_EXPORT` writes; ycash6 `PQOrdinary*1` and `PQMultisig2of3`). Both build the precomputed data and check the
input:

| Input | ycash6 | kogany | kogany / ycash6 |
|---|---:|---:|---:|
| SLH-DSA | 235.3 µs | 229.8 µs | 0.98 |
| Falcon | 20.7 µs | 21.1 µs | 1.02 |
| Bonsai | 51.6 µs | 53.6 µs | 1.04 |
| Falcon multisig 2-of-3 | 40.4 µs | 40.5 µs | 1.00 |

Mempool admission of the largest standard transactions (`qa/rpc-tests/pq_mempool_admit.py --samples=5`): the most inputs
below 100,000 bytes and within 4,000 sigops, sent by `sendrawtransaction` to a node with `-acceptnonstdtxn=0`, timed
around the call, the median of five:

| Transaction | Inputs | Bytes | Admission |
|---|---:|---:|---:|
| P2PKH, one input (the call itself) | 1 | 210 | 0.2 ms |
| SLH-DSA | 12 | 95,845 | 5.2 ms |
| Falcon | 61 | 98,893 | 3.7 ms |
| Bonsai | 12 | 95,413 | 2.9 ms |
| Falcon, one shared group | 2,300 | 95,954 | 4.1 ms |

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
the reason appended).

`rpcversion` is **15** (15 is the features of 6.25.0-beta7, above; the coinbase rule took 14, 13 before; `YELLOWBACK_RPC_VERSION` in `src/rpc/yellowback.cpp`,
`yed_getinfo.rpcversion` and `yugen_getinfo.rpcversion`): the `pqcoinbase` object, the `PQReady`
upgrades entry and the changed messages above. No `yed_*`, `vault_*`, `set_*` or `yugen_*` result
changes shape. The wire format stays that of protocol version 270200.

### What a pool needs

Two public guides restate this for their readers: [Mining pools and post-quantum
payouts](pool-operators-pq-payouts.md) and [Post-quantum payout addresses: a guide for mining software
developers](mining-software-pq-addresses.md).

| | |
|---|---|
| The field | `getblocktemplate.pqcoinbase` and `getcoinbasetemplatefor.pqcoinbase`: `{"step": 0\|1\|2, "step1height": n, "step2height": n}`, integers, `-1` for a height the network does not have. Absent on a network with no step 1 height (every public network but the fast testnet) |
| Step 0 (`height < step1height`) | A coinbase may pay any script. A post-quantum payout, by `getcoinbasetemplatefor` or the node's own miner (`-mineraddress`), is valid from PQREADY, and its coin must be shielded like any coinbase (`z_shieldcoinbase`, or `z_sendmany` to shielded recipients with no change). Below PQREADY: `pq-coinbase-miner-address: the post-quantum -mineraddress is paid from height <h0> (the PQREADY upgrade); the next block is <h>`, so a post-quantum `-mineraddress` is set at or after PQREADY's height (in practice in the grace period); a node started with one below it logs a warning naming the height. Consensus takes a coinbase that pays a scheme that is not active yet; this node's RPCs do not build one (the next row) |
| A scheme that is not active (FN-DSA-512 below the Falcon height), at any step | `getcoinbasetemplatefor`: code -5, `Address type cannot receive a coinbase at height <h>: pq (the address's signature scheme is not active at that height)`. The node's own miner: `` pq-coinbase-miner-address: the signature scheme of the post-quantum -mineraddress is not active at height <h>, so its reward could not be spent; use an address of an active scheme (`getnewaddress pqslh` makes an SLH-DSA-SHA2-128s one) ``. From step 1 a block that pays one is refused: `bad-cb-pq-scheme-inactive` |
| Step 1 (the grace period) | Nothing a pool must change, unless it pays a scheme that is not active (the row above). A post-quantum payout is spent to any output once mature, whenever it was mined (the test is the spend's height). Other payouts keep the shielding rule |
| Step 2 (`height >= step2height >= 0`) | Every coinbase output with a value pays a post-quantum address (`0x20 <keyHash:32> OP_1\|OP_2 OP_CHECKPQSIG`, 35 bytes); no Sapling output. A zero-value data output is allowed |
| `submitblock` reject reasons | From step 2: `bad-cb-pq-only-shielded-output` (a Sapling output); `bad-cb-pq-only-output-not-pq` (an output of value at any other script: P2PKH, P2SH, P2PK, an unknown scheme byte, a key hash that is not 32 bytes, the fund's script, a record-run output). From step 1: `bad-cb-pq-scheme-inactive` (an output of value at a post-quantum script whose scheme is not active at the block's height). Where more than one applies the order is shielded, scheme, output ("Cross-line contract") |
| `getcoinbasetemplatefor` from step 2 | kind `pq` only; otherwise code -5, `Address type cannot receive a coinbase at height <h>: <kind> (a coinbase pays post-quantum addresses only from height <step2height>)`. `"fund": 0`, `"fundrule": "none"` whatever `-ydf` says: the fund output is left out, the miner is paid `subsidy + fees - yugenrun - yugenwithheld` |
| `getblocktemplate`, `generate`, the built-in miner from step 2 | with no `-mineraddress` the wallet's own post-quantum mining address is paid, with no restart (a `generate <n>` across the height and a long poll that wakes on the last block below it included). With a `-mineraddress` that is not post-quantum, or a wallet that cannot make the key: `` pq-coinbase-miner-address: from height <step2height> a coinbase pays post-quantum addresses only (the post-quantum-only coinbase height, step 2), and <-mineraddress is not a post-quantum address \| this node has no -mineraddress and its wallet could not make a post-quantum mining address (it is locked or has no seed)>. <the wallet case only: If the wallet is locked, unlock it (`walletpassphrase`): mining resumes with no restart, and the address is kept when it is locked again. If it has no seed: >Make a post-quantum address with `getnewaddress pq` (or take one of another wallet), put mineraddress=<that address> in the configuration file (and minetolocalwallet=0 if the address is not this wallet's) and restart the node ``. The built-in miner logs the refusal once and waits; it mines on when the refusal ends. `getblocksubsidy.founders` is 0 |
| Yugen prover pay | The record run is coinbase outputs. Policy from step 2: the mempool refuses a bundle with a payee script that is not post-quantum, `yugen-bundle-payee-not-pq` (`submitbundle` and relay); a template leaves out one accepted earlier; `getcoinbasetemplatefor` over one answers code -1, `pq-coinbase-record-run-not-pq: a named Yugen bundle pays a prover at a script that is not post-quantum`. A block that pays such a payee is refused with `bad-cb-pq-only-output-not-pq`. From step 1, the same for a payee of a scheme that is not active: `yugen-bundle-payee-scheme-inactive`, `pq-coinbase-record-run-scheme-inactive: a named Yugen bundle pays a prover at a post-quantum script whose scheme is not active`, `bad-cb-pq-scheme-inactive` |
| The Yellowback price tag | Unchanged on both sides of the height (it is in the scriptSig). A v1 tag (a P2PKH payout address) stays valid in a coinbase that pays post-quantum addresses; the fee payee it names is paid by mints, not by a coinbase |
| Start-up refusals | A post-quantum `-mineraddress` on a network with no PQREADY height: `Invalid address for -mineraddress=<addr>: '<a>' (a post-quantum address is paid from the PQREADY upgrade, which this network does not have; a transparent address must be P2PKH; P2SH is not supported)`. An FN-DSA-512 one on a network with no Falcon height: `Invalid address for -mineraddress=<addr>: '<a>' (an FN-DSA-512 address: this network has no height for that signature scheme, so the reward could never be spent; use an SLH-DSA-SHA2-128s address)`. A `-mineraddress` that is not post-quantum where the next block is under step 2: `Invalid address for -mineraddress=<addr>: '<a>' (from height <step2height> a coinbase pays post-quantum addresses only; set a post-quantum address)`. The heights (compiled on a public network, flags on regtest): `The post-quantum coinbase height (step 1) requires PQREADY active at or below it`; `The post-quantum-only coinbase height (step 2) requires a post-quantum coinbase height (step 1)`; `The post-quantum-only coinbase height (step 2) must be above the post-quantum coinbase height (step 1)`; `The post-quantum-only coinbase height (step 2) must not be below the end of the development-fund mandate`; `The post-quantum-only coinbase height (step 2) must not be at a height that still requires the founders' reward (before the Ycash upgrade)`; a height changed at or below a block the node holds: `The heights of the post-quantum coinbase rule have changed (...) You need to rebuild the database using -reindex` ("Changed heights"); off regtest, `-pqcoinbaseheight and -pqcoinbaseonlyheight may only be used on regtest.` |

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
outputs, mixed outputs, no step 2 height). `pqready_coinbase.py` also covers, at block level, the
post-quantum shape with a scheme byte that is not a registered scheme's `OP_n` and with a key hash
of 20, 31 or 33 bytes (valid coinbase outputs until step 2, refused from it), `z_sendmany` from a
legacy address on both sides of step 2, and the mempool after a reorg to below each height.
`qa/rpc-tests/yugen_pq_coinbase.py`: the record run under step 2, on the stub-proof harness of
`yugen_bundle.py` (`-yugenteststubproofs`; no proof is made or verified): a bundle with a
post-quantum payee mined, one with a P2PKH payee refused by the mempool from step 2, one with a
P2PKH payee accepted at tip `B - 2` and removed when block `B - 1` connects (the next block is `B`),
then the corrected bundle over the same transfers with a post-quantum payee accepted (its nullifiers
freed) and mined in block `B`, and a block built by hand that pays the P2PKH payee refused
with `bad-cb-pq-only-output-not-pq` (the same assembly connects below step 2).
`qa/rpc-tests/pqready_coinbase_tag.py`: v1 and v2 price tags in the blocks around step 2, a v1 tag in
a post-quantum coinbase above it, a v2-tagged coinbase that pays a P2PKH script refused.
`qa/rpc-tests/pqready_mining_key.py`: no `-mineraddress`, mining through step 1 (P2PKH) and step 2
(the wallet's own address, each scheme), the same address after a restart, the reward spent to a
transparent address after maturity, and the refusal for a P2PKH `-mineraddress`.
`pqready_coinbase.py` also holds the boundary in blocks built by hand (a legacy and a P2SH coinbase
spent to a transparent output: refused in block B-1, held by block B; taken by the mempool at tip
B-1 and not at B-2), a P2SH coinbase in the grace period (not exempt), a coinbase with a negative
Sapling value balance (not a transaction the node decodes) or a JoinSplit (`bad-cb-has-joinsplits`)
at step 2, a post-quantum `-mineraddress` mining before step 1, and runs with `-checkmempool=1`
stated (regtest's default), so `CTxMemPool::check` passes after each of the two reorgs.

`qa/rpc-tests/pqready_coinbase_scheme.py`: a registered scheme that is not active. A Falcon coinbase
before step 1 (valid, not built by the node's RPCs), from step 1 (`bad-cb-pq-scheme-inactive`, alone
or beside valid outputs; value zero not examined), the coin mined before step 1 refused by the
script check until Falcon's height and spent to a transparent output at it, Falcon coinbases from
that height through step 2, and a network with no Falcon height (the order of the reasons at step
2, the wallet's SLH-DSA mining address, the start-up refusal of an FN-DSA-512 `-mineraddress`).
`qa/rpc-tests/pqready_mining_live.py`: a running miner across step 2: one `generate` call from
height 0 to past it; a `getblocktemplate` long poll, seen waiting by the node before the last block
below it arrives; the built-in miner (`-gen=1`) started once per block on each side (on regtest it
stops after each block it finds); the built-in miner started with the wallet locked at step 2,
waiting (one log line) and mining once the wallet is unlocked, and with a post-quantum
`-mineraddress` below PQREADY, waiting until a peer's blocks reach PQREADY and then mining; two
`getblocktemplate` calls at once at the last block below step 2 (one mining key, one log line); a P2PKH and a Sapling `-mineraddress` refused by
`getblocktemplate` and `generate` at the height, with the start-up warning below it; an encrypted
wallet locked at the height, unlocked once, locked again; a post-quantum `-mineraddress` set before
step 1 with a grace period of one block (paid from PQREADY, shielded with `z_shieldcoinbase`
before step 1, spent to a transparent address from it, no restart).
`qa/rpc-tests/pqready_coinbase_heights.py`: the changed-height guard (each change at or below the
tip refused, `-reindex` and `-reindex-chainstate`, a `-reindex` that ends below the old tip, changes
above the tip), the Falcon height in the record (moved above the tip accepted, below it refused),
the founders' reward schedule refusal, and, with `PREV_YCASHD=<the previous release's ycashd>` set
(run by hand, not in CI: CI has no previous binary), a datadir of the previous release (no record)
refused with the no-record message and started with `-reindex`, and one with no step height started
as before. `yugen_pq_coinbase.py` also refuses a
bundle with an FN-DSA-512 payee where Falcon is not active. In `pq_script_tests`:
`pq_coinbase_scheme_inactive` (the predicate, the rule at every boundary with Falcon never active
and active from a height between the steps, the order against the step 2 reason),
`pq_coinbase_predicate_agrees_with_solver_and_pools`, `pq_coinbase_run_scripts_all` (the payee-table
walk: mixed and empty tables, truncated tables, a count or a length byte past the end).

Not tested, and why: the built-in miner's loop running through step 2 without a pause (on regtest
the miner stops after each block it finds, stock behaviour; its wait on a refusal and its resumption
are tested, and the address is resolved by the same function as `generate`'s, which is tested);
the Orchard arm of `bad-cb-pq-only-shielded-output` (an Orchard bundle needs a v5 transaction, and
v5 is refused from PQREADY in every schedule a node accepts, so the arm cannot be reached); the
order of `bad-cb-pq-only-shielded-output` before `bad-cb-pq-scheme-inactive` in one coinbase (it
needs a hand-built Sapling coinbase; the order is the order of the code); a coinbase that is a
Yugen transaction at step 2 (`bad-yugen-coinbase`, an earlier rule; `yugen_*` tests hold it below
step 2); the template filter and `getcoinbasetemplatefor` over a bundle whose payee scheme is not
active (the mempool refuses such a bundle from step 1, which precedes Yugen, so none can be in a
mempool); the template filter and `getcoinbasetemplatefor` over a bundle with a payee that is not
post-quantum at step 2 (the sweep removes such a bundle when the next block reaches step 2, under
`cs_main`, where every template is built, so none is in the mempool there; both stay as a second
line); a third scheme registered in a test build; the record run under step 2 with real proofs.
From the review of the miner and wallet changes: a wallet with no mnemonic seed at step 2 (the harness has no such wallet; `GetNewPQKey` fails as for a locked wallet and the refusal is the same, which is tested); a crash after the
mining key is made and before the first block, and a restore from the mnemonic that finds the
coinbase at that key (the key is derived from the seed and written before it is used, as every
post-quantum key the wallet makes); a downgrade and re-upgrade (documented under "Changed heights");
a read-only `blocks/index` that makes the write fail, and a record that cannot be read.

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
five are registered in `qa/pull-tester/rpc-tests.py`. `pqready_coinbase`, `pqready_coinbase_tag`, `pqready_mining_key`,
`pqready_coinbase_scheme`, `pqready_coinbase_heights` and `pqready_mining_live` are
in `YELLOWBACK_SCRIPTS` too (and `excluded` in the mixed-line manifest, as the three below), and
`yugen_pq_coinbase` is in the Yugen job's list and `NIGHTLY_SCRIPTS`. In the mixed-line manifest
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
