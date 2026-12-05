ycashd v6.24.0-beta6 — Yugen, beta 6
====================================

This is a **beta** for testing, not for production. It is the third release of the **Yugen line**,
which moves to **6.24.x** with this release (6.23.x until beta5). Its theme is **Yugen bundling**:
wallets hand every Yugen send (deposits, transfers and withdrawals) to a bundler first, bundles
travel between nodes with their proofs, miners choose a bundle over its single leaves, and the
provers who prove a bundle are paid on chain.

Yugen activates on the fast testnet (testnet-yb-fast) at height 513,488, as in 6.23.0-beta5.
**Mainnet and the normal testnet have no Yugen height**; there this build follows the rules of the
6.22 line. Regtest and devnets activate Yugen with `-nuparams=59474e30:<h>`.

Yugen, the vault upgrade and Yellowback are proposed, not adopted by the Ycash Foundation, and not
audited.

What you must do when upgrading
-------------------------------

1. **Nothing, on mainnet and the normal testnet.** Yugen is inactive there.
2. **No chain restart.** Beta6 changes no consensus rule: a 6.23.0-beta5 node and a beta6 node
   agree on every block, and the fast testnet keeps its chain and its Yugen height.
3. **Upgrade fast-testnet nodes that mine or serve wallets.** A beta5 node does not accept a
   bundle relayed by a peer (it has no proofs for it, `bad-yugen-bundle-proofs-missing`), so a
   miner on beta5 mines only the bundles submitted to its own node.
4. **Wallets: set a bundler.** `-yugenbundler=<url>[,<url>...]` turns on bundler-first sends
   (below). The fast testnet's public bundler is `https://fastnet-bundler.ycash.team/wallet`.
5. **Older nodes and the new options.** A 6.23.0-beta5 node started with `-yugenleafwait`,
   `-yugenbundler`, `-yugenbundlerwait` or `-yugenleafpoolbytes` starts normally and ignores them;
   it then sends Yugen transfers as leaves, as before. Do not rely on these options until the node
   reports 6.24.0-beta6.

Wallet: bundler first
---------------------

- **Every Yugen send goes to a bundler first** when `-yugenbundler` is set: deposits (Sapling or
  transparent to Yugen), transfers (Yugen to Yugen) and withdrawals (Yugen to Sapling or
  transparent). The wallet then follows the send until its nullifier is on chain, asking the
  bundler every 5 seconds. The operation result says `"route": "bundle"`.
- **The leaf is a stated fallback, not the route.** Only when no bundler can be reached (or every
  one answers `busy`), when the bundler drops the send, or when it is not mined within
  `-yugenbundlerwait=<blocks>` (default 8) while the anchor window still allows, does the wallet
  broadcast the leaf itself, once, and log it. A bundler's verdict (a refused send) ends the send
  with no leaf; the notes stay spendable.
- **Notes are freed after a failed send.** A send that ends `failed` (never taken, or past its
  expiry plus 10 blocks and not on chain) releases its notes for the next send.
- **Yugen to Sapling** waits for the withdrawal's bundle (or the fallback leaf) to reach the
  wallet's transparent hop, at most `-yugenbundlerwait` + 2 blocks, then makes the Sapling send;
  past that it fails and names the hop address the coins will reach.
- **Send status.** `yugen_depositstatus ( "nf1" )` reports each send followed through a bundler
  (`kind` `deposit` or `transfer`, `state`, `route`, `txid`, `bundler`, `fallback_reason`, ...). A
  submission that may be held by a bundler (accepted, or no answer) is marked `may_be_held`; a later
  timeout or verdict then leaves it `unsent`, not `failed`, and its coins stay locked until its
  nullifier is mined or the tip is past its expiry height plus 10 blocks
  (`doc/yugen-bundler-first.md`).
- Bundler URLs are `https://`, or `http://` to loopback only. YecWallet reaches the bundler through
  its bundled ycashd: set `yugenbundler=` in `ycash.conf`.

Node
----

- **Yugen leaf mempool cap: `-yugenleafpoolbytes=<n>`** (mempool policy, default 16,000,000 bytes,
  about 11 leaves; `0` turns it off). A leaf is about 1.41 MB, so a few dozen leaves would crowd
  every pool on the network. Bundles are never counted and never refused by the cap. A leaf over it
  is refused `yugen-leaf-pool-full` as capacity, not as invalid (no ban score), and is taken when it
  arrives again once there is room.
- **`yugen_checktransfer {"tx":hex,"route":"leaf"|"deposit"}`** (read-only): checks a Yugen
  transfer as the mempool would and answers `{"ok":true,"nf1":hex}`; a refusal is error -26 with
  the reject reason, -27 `txn-already-in-mempool`, -25 `busy`. A bundler calls it before it admits a
  wallet's send. **`-yugencheckrate=<n>`** (default 60 a minute) is its own budget, so a bundler
  cannot starve the node.
- **Bundles relay with their proofs.** A bundle's `tx` message carries its two root proofs after
  the transaction, as a block carries its proof sidecar; peers verify and pool it as if it had been
  submitted to them, so a pool mines bundles from its usual node. Old nodes ignore the trailing
  bytes.
- **One template budget.** `submitbundle` and the block template apply the same limit (transaction,
  proofs, the coinbase's record run and the 50,000-byte coinbase reserve); a bundle over it is
  refused at submission with `yugen-bundle-over-template-budget` instead of being pooled and never
  mined.
- **Prover pay on chain.** A bundle's provers are paid from a pot of at most 60% of the bundle's
  applied fees (`floor(600 * fees / 1000)`), each at its own payout script in the coinbase's record
  run (one output per distinct script, first-paid order); the including miner keeps the rest. Every
  node checks the run; beta6 adds the tests for it.
- **`-yugenleafwait=<seconds>`** (mining policy, default 0: off) leaves a Yugen leaf transfer out of
  this miner's templates for its first seconds in the mempool, giving its bundle time to arrive. A
  leaf deposit never waits, and no template ever waits for a bundler.
- `rpcversion` stays **13**: `yugen_checktransfer` is a new call; no existing result changes shape.

Tested on the fast testnet
--------------------------

Beta6 ran on testnet-yb-fast before the cut (seed node, bundler, mailbox hosts and a rented prover
fleet on the release candidate, the wallet sending through the public bundler):

- **Block 513,864: one bundle, no leaf.** Three Yugen transfers and three deposits from the wallet
  were carried in a single bundle (6 records, fees 1,533,600 zat); no leaf reached the mempool.
- **Provers paid on chain.** Two fleet provers were paid at their own payout scripts in that
  block's coinbase, 920,152 zat of the 920,160 zat pot (`floor(600 * 1,533,600 / 1000)`); the
  recomputed record run equals the coinbase's.
- **Block 513,881: a lone transfer.** On a quiet network a single transfer was still carried as a
  bundle of one (fees 255,600 zat, its prover paid 153,359 of a 153,360 zat pot), not as a leaf.
- **Both node lines agree.** koganyd v1.8.0-ycash.beta6 followed the same chain and reported the
  same block hashes at both heights.

Release package
---------------

- Every package holds `b2verify`, System B's root verifier, for `-yugenb2verify`. Its verifying plan
  (`-yugenbplan`, about 6.9 GB) is a separate download. A fast-testnet node that verifies Yugen
  blocks needs both.
- Packages: linux_x86_64, linux_aarch64, macos_aarch64, macos_x86_64 (unsigned by Apple: on first
  run, open each binary once from Finder with Control-click, Open, or clear the quarantine
  attribute with `xattr -d com.apple.quarantine <file>`; the release's own signatures are the
  trust anchor).

Reviews
-------

Every change in this release was reviewed before merge. Two independent reviews performed.

Known limits
------------

1. **A deposit mined inside a bundle is not shown in the wallet's balance.** The coins stay
   locked, but the balance does not show the spend or the change.
2. **The `z_sendmany` reply for a Yugen to Yugen send may show the old route** (`"static"`) and a
   transaction id the node does not hold, although the send went to the bundler; follow it with
   `yugen_depositstatus`.
3. **The packaged wallet engine reaches the Yugen mailbox hosts over HTTP only** (the engine is
   built from yew `ab5007fa`, before yew's HTTPS client). The fast testnet's mailbox hosts serve
   HTTPS, so a wallet needs a local HTTPS forwarder to receive Yugen transfers.
4. **No end-to-end bundler test in the push tier.** Real leaves need both wallet proofs (6-20 GB
   of proving); the bundler-first and fallback paths are tested in the proving tier and on the fast
   testnet (above).
5. The known limits of 6.23.0-beta5 about the pool cap, cap raises, a deleted state file and skipped
   bundled deposits still apply.
6. **No mainnet or normal-testnet Yugen height.**
7. **A bundle needs two or more provers.** Each bundle is proved by a pair of tasks, one per proof
   system; the bundler gives the two halves to different provers, so a bundler with a single prover
   never finishes a bundle and wallets fall back to a mempool leaf after `-yugenbundlerwait`
   blocks. Run two or more provers (the fast testnet does).
8. **Prover pay is paid in the coinbase, so it follows the coinbase rules.** The record-run
   outputs that pay provers are coinbase outputs: they mature after 100 blocks and, like every
   coinbase output, must be shielded before they can be spent (send them to a Sapling address;
   `z_shieldcoinbase` sweeps many small outputs in one transaction).
