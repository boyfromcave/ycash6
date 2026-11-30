ycashd v6.23.0-beta5 — Yugen, beta 5 (DRAFT)
============================================

This is a **beta** for testing on regtest and private devnets, not for production. It is the
second release of the **Yugen line** (6.23.x). **Yugen has no activation height on any public
network**; on mainnet and the public testnets this build follows the rules of the 6.22 line.

Yugen, the vault upgrade and Yellowback are proposed, not adopted by the Ycash Foundation, and not
audited.

What you must do when upgrading
-------------------------------

1. **Nothing, on mainnet and the public testnets.** Yugen is inactive there.
2. **Restart every Yugen regtest, devnet and fast-testnet chain from a new chain.** Yugen's
   consensus rules changed since 6.23.0-beta4 (below); a beta4 node and a beta5 node do not agree
   on a chain with Yugen transactions, and a beta4 chain may hold blocks beta5 refuses. Wipe the
   data directories of such networks. (A Yugen state file written by beta4 is not read; the pool
   state is replayed from blocks.)
3. **Pools:** the coinbase value past Yugen's activation is `subsidy + fees - yugenwithheld`
   (`getcoinbasetemplatefor`; `doc/yellowback-mining.md`, "Templates with Yugen transactions").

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

- `yugen_getinfo`: `pool_cap_zat`.
- `getcoinbasetemplatefor`: `yugenrun`, `yugenwithheld`; `fund` no longer includes the record run;
  the error `yugen-template-trial-failed: <reason>`.
- `getblocktemplate` never claims the fees of skipped bundled transfers and leaves out Yugen
  transactions whose trial as one block fails.
- A pool state that cannot be read while a block connects is a retriable node fault
  (`yugen-state-unavailable`), never a verdict on the block.
- Regtest: `-yugentestvaluecap=<zat>[,<height>:<zat>...]` (test only) replaces the cap schedule.
