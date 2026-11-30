ycashd v6.23.0-beta5 — Yugen, beta 5
====================================

This is a **beta** for testing, not for production. It is the second release of the **Yugen line**
(6.23.x). **Yugen activates on the fast testnet (testnet-yb-fast) at height 513,488** (the fastnet
tip at the cut, 513,080, plus 400, rounded up to a multiple of 16). **Mainnet and the normal testnet
have no Yugen height**; there this build follows the rules of the 6.22 line. Regtest and devnets
activate Yugen with `-nuparams=59474e30:<h>`.

Yugen, the vault upgrade and Yellowback are proposed, not adopted by the Ycash Foundation, and not
audited.

What you must do when upgrading
-------------------------------

1. **Nothing, on mainnet and the normal testnet.** Yugen is inactive there.
2. **Every fast-testnet node must upgrade before height 513,488**: ycashd 6.23.0-beta5 and koganyd
   beta5 both carry the height. A node without it leaves the fast testnet at the first Yugen block.
   A fastnet ycashd needs System B's verifier (`-yugenb2verify`, `-yugenbplan`) to check bundle
   proofs.
3. **Restart every Yugen regtest, devnet and fast-testnet chain from a new chain.** Yugen's
   consensus rules changed since 6.23.0-beta4 (below); a beta4 node and a beta5 node do not agree
   on a chain with Yugen transactions, and a beta4 chain may hold blocks beta5 refuses. Wipe the
   data directories of such networks. A node that finds a Yugen state file written by beta4
   (`yugen/state.dat` of another format) **refuses to start**; `-reindex` validates the blocks
   again under the beta5 rules instead.
4. **Pools:** the coinbase value past Yugen's activation is `subsidy + fees - yugenwithheld`
   (`getcoinbasetemplatefor`; `doc/yellowback-mining.md`, "Templates with Yugen transactions").

Fixed since 6.23.0-beta4
------------------------

- **Chain split against koganyd at Yugen activation + 1.** ycashd and koganyd computed different
  chain history tree commitments from the block after Yugen's activation (Yugen's history tree is
  V1); the two now agree.
- **ZIP-209 supply check abort at the first Yugen value move.** The chain supply check did not count
  the Yugen pool and stopped the node at the first block that moved value into Yugen; it now counts
  the pool (the supply identity, below).

Because of these and the consensus changes below, **every Yugen test chain restarts** (regtest,
devnets and the beta4 fast-testnet Yugen chains).

Consensus changes since 6.23.0-beta4 (Yugen only; branch ID `0x59474e30` unchanged)
----------------------------------------------------------------------------------

- **Free movement out of the pool.** The per-withdrawal maximum (`K`, one eighth of the cap) is
  removed: `bad-yugen-withdrawal-above-k` and `bad-yugen-bundle-withdrawal-above-k` no longer exist.
  A withdrawal of any amount up to the pool balance is valid, with no limit, no wait beyond the
  16-block anchor grid, and no lock. Users move value out of Yugen as freely as out of Sapling.
- **A flat pool cap, in a schedule.** The value-cap ratchet (21,000 YEC, doubling) is replaced by a
  height-keyed cap schedule in each network's consensus parameters: 1,000,000 YEC from activation
  on every network. A leaf deposit that would take the pool balance above the cap is invalid
  (`bad-yugen-value-cap`); a bundled one is skipped. The cap never refuses a withdrawal.
  `yugen_getinfo` reports `pool_cap_zat`.
- **The block's running debit stays in the money range** (`bad-yugen-turnstile`), checked where the
  sum is formed, so that every sum is sound at a cap of 21,000,000 YEC.
- **Leaf rules.** A leaf withdrawal has no transparent input and its outputs sum to exactly its
  value balance (`bad-yugen-leaf-withdrawal-inputs`, `bad-yugen-leaf-withdrawal-outputs`). A leaf
  deposit's inputs equal its outputs plus the deposit (`bad-yugen-leaf-deposit-balance`). A coinbase
  is never a Yugen transaction (`bad-yugen-coinbase`). A Yugen transaction's fee is exactly its
  transfer's declared fee.
- **The supply identity.** The chain supply check (ZIP 209) counts the Yugen pool: total supply =
  transparent + Sprout + Sapling + Orchard + the Yugen pool balance; the fees of skipped bundled
  transfers stay in the pool.
- **A bundle transaction is mined at most once** (yugen-spec 0.6.0 rule B1b). A block is invalid
  (`bad-yugen-bundle-duplicate`) if a bundle in it has the txid of an earlier transaction of the
  same block, or of a transaction in one of the 95 blocks before it. Before, a bundle that a block
  had applied in part could be mined again, applying a deposit the first block skipped, and whether
  that was valid depended on which outputs had been spent since.
- **The chain history tree fix** (Yugen's history tree is V1), already on the public line after
  beta4.

Not part of this line: withdrawal classification, maturity, queues, output locks, fee budgets, a
fee reserve, canary claims and bounties, a miner-signalled pause, frozen mode, settlement, and
hash-only exits (yugen-spec 0.6.0 withdraws or defers them). Canary flags stay refused.

Raising the cap later
---------------------

A later release raises the cap by adding one entry (raise height, new cap, at most 21,000,000 YEC)
to the schedule, with no new branch ID. **Every node must run that release before the raise
height.** A node without the entry is not halted: it rejects the first block in which the pool
balance passes the old cap and leaves the chain there. The release that raises the cap will state
the height.

What Yugen's rules guarantee, and what they do not
--------------------------------------------------

1. The pool cannot pay out more than was paid in: its balance never goes below zero (turnstile).
2. The rest of the supply is safe whatever happens inside the pool (the supply identity). A break
   of Yugen's proofs cannot create YEC outside the pool or take YEC from another pool.
3. The exposure is bounded: the pool balance is at most the cap in force, and never more than what
   users chose to deposit.

They do **not** guarantee:

4. If the proof systems or the binding hashes are broken, a forger can withdraw value that belongs
   to honest holders, up to the whole pool balance, **at once**: in one block, with no delay, no
   alarm and no way to recall it. No rule detects the forger.
5. There is no pause, no freeze and no settlement. The only response to a break is a new release.

A holder's funds in Yugen are at risk up to their full amount if the cryptography fails. The cap
limits the total at risk; it does not protect any one holder.

Node and RPC changes
--------------------

- `yugen_getinfo`: `pool_cap_zat` (the cap at the tip) and `pool_cap_next_zat` (the cap for the
  next block).
- `getcoinbasetemplatefor`: `yugenrun`, `yugenwithheld`; `fund` no longer includes the record run;
  the errors `yugen-template-trial-failed: <reason>` and `coinbase-amount-negative: ...`.
- `getblocktemplate` never claims the fees of skipped bundled transfers, reports a bundle's fee and
  `coinbasetxn.fee` without them, leaves out Yugen transactions whose trial as one block fails,
  reserves room and signature operations for the coinbase's record run, and when a finished template
  fails its validity test builds it again without the likely cause (the bundle selected last, then
  half of the remaining Yugen transactions), not without every Yugen transaction. `getblock`'s `blockfee` leaves out skipped transfers' fees.
- The mempool drops a bundle with a deposit the pool cap would skip at the tip, and templates never
  select one.
- A pool state that cannot be read while a block connects is a retriable node fault, never a
  verdict on the block and never a skipped supply check; all node faults take one path
  (`yugen-verifier-failed`). Faults are counted per block body (the proofs lie outside the block
  hash): one body failing five times pauses requests for the block for ten minutes, shown in the
  node's warnings (`getinfo` `errors`, `getnetworkinfo` `warnings`); a state fault scores no peer.
- A block refused after its Yugen transfers were applied (for example `bad-cb-amount`) leaves the
  pool state at its parent at once.
- `rpcversion` is **13** (12 in beta4): `getcoinbasetemplatefor.fund` excludes the record run; new
  fields `yugenrun`, `yugenwithheld` (`getcoinbasetemplatefor`), `pool_cap_zat` and
  `pool_cap_next_zat` (`yugen_getinfo`).
- Regtest: `-yugentestvaluecap=<zat>[,<height>:<zat>...]` (test only) replaces the cap schedule.

Known limits
------------

1. **The cap can be held full at no cost.** The cap is flat. Whoever holds `cap − B` in YEC can
   deposit it, keep the pool at the cap and so keep every other deposit out (a leaf deposit is
   invalid, a bundled one skipped) for as long as they leave it there. They pay two transfer fees
   and lose nothing: the value stays theirs and leaves freely. This is inherent to a flat cap
   without a deposit queue or a charge on pool balance; withdrawals are never affected.
2. **A cap raise is a hard fork, and nothing signals it today.** The schedule entry has no branch
   ID and no protocol version of its own. A node without the entry marks the first block with a
   deposit above the old cap invalid (or, for a bundled deposit, computes another skip mask and so
   another pool state), stays on its own chain and keeps serving it. The mechanism of a raise is
   not designed in this release. Every raise MUST ship with an enforced upgrade: a raised minimum
   peer protocol version together with a stop height for older nodes, or a network upgrade with
   its own branch ID. Recovery for a node that missed it: stop, install the release that has the
   entry, run `reconsiderblock` on the block it marked invalid (or `-reindex`), and check
   `yugen_getinfo.pool_cap_zat` against the release's stated cap.
3. **A deleted state file is not detected.** The node refuses to start on a Yugen state file of
   another format (above), but a beta4 data directory whose `yugen/state.dat` was removed is
   replayed from its blocks without re-validation. Start Yugen test chains anew for beta5.
4. **Any bundler can break the wallet's two-transaction hop to Sapling.** Moving value from Yugen
   to Sapling is a leaf withdrawal to a fresh transparent address followed by a Sapling transaction
   that spends its output; both can wait in the mempool together. A bundle supersedes a pooled
   leaf transfer it carries, and anyone can bundle a pooled leaf. The withdrawal is then mined
   inside the bundle, its output is created at the bundle's txid, not the leaf's, and the waiting
   Sapling leg spends an output that will never exist. No funds are at risk (the value is at the
   same transparent address); the wallet must build the Sapling leg again from the new output.
5. **A skipped bundled deposit stays pending.** A bundled deposit that was skipped stays pending
   until its expiry height or until one of its input coins is spent; wallets must not retry with
   other coins before then. Rule B1b keeps the bundle that carried it from being mined again, but
   the same signed deposit record can be placed in another bundle, by the host or by anyone who
   holds the record, and applied until its expiry (its anchor height + 96).
6. **No mainnet or normal-testnet Yugen height.** Only the fast testnet activates Yugen in this
   release.
7. **The spec pin.** The helper sources and CI's vector files are pinned at yugen-spec 0.6.0
   (`4166114c6131`).

