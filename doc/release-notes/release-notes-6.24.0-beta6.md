ycashd v6.24.0-beta6 — Yugen, beta 6
====================================

This is a **beta** for testing, not for production. It is the third release of the **Yugen line**,
which moves to **6.24.x** with this release (6.23.x until beta5). Its theme is **Yugen bundling**:
wallets hand Yugen transfers and deposits to a bundler first, bundles travel between nodes with
their proofs, and miners choose a bundle over its single leaves.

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
   (below). The fast testnet's public bundler endpoint is given in the testnet notes.
5. **Older nodes and the new options.** A 6.23.0-beta5 node started with `-yugenleafwait`,
   `-yugenbundler` or `-yugenbundlerwait` (on the command line or in `ycash.conf`) starts normally
   and ignores them (checked on regtest); it then sends Yugen transfers as leaves, as before. Do
   not rely on these options until the node reports 6.24.0-beta6.

Wallet: bundler first
---------------------

- **`z_sendmany` to a Yugen address sends to a bundler first** when `-yugenbundler` is set. A
  transfer goes to the first bundler that takes it (route `leaf`); a deposit's inputs are signed
  over the deposit sighash (`dep_sighash`, spec §15.5), so that a bundle can carry it (route
  `deposit`). The wallet then waits for the transfer's nullifier on chain, asking the bundler every
  5 seconds. The operation result says `"route": "bundle"`.
- **The leaf is a stated fallback.** Only when no bundler can be reached (or every one answers
  `busy`), when the bundler drops the transfer, or when it is not mined within
  `-yugenbundlerwait=<blocks>` (default 8) while the anchor window still allows, does the wallet
  broadcast the leaf itself, once. A bundler's verdict (a refused transfer) ends the send with no
  leaf.
- Bundler URLs are `https://`, or `http://` to loopback only. `yugen-sendbuild` gains `submit` and
  `status` (JSON-RPC 2.0 to the bundler, rustls with compiled-in web roots).
- YecWallet reaches the bundler through its bundled ycashd: set `yugenbundler=` in `ycash.conf`.
- **Deposit status.** `yugen_depositstatus ( "nf1" )` reports each bundled deposit (`state`, `route`,
  `txid`, `bundler`, `fallback_reason`, ...). A submission that went out and may be held by a bundler
  (accepted, or no answer) is marked `may_be_held`; a later capacity timeout or verdict then leaves the
  deposit `unsent`, not `failed`, and its coins stay locked until its nullifier is mined or the tip is
  past its expiry height plus 10 blocks (`doc/yugen-bundler-first.md`).

Node
----

- **`yugen_checktransfer {"tx":hex,"route":"leaf"|"deposit"}`** (read-only): checks a Yugen
  transfer as the mempool would and answers `{"ok":true,"nf1":hex}`; a refusal is error -26 with
  the reject reason, -27 `txn-already-in-mempool`, -25 `busy` (one check at a time). A bundler calls
  it before it admits a wallet's transfer.
- **Bundles relay with their proofs** (decision N-D19). A bundle's `tx` message carries its two
  root proofs after the transaction, as a block carries its proof sidecar. Peers verify and pool it
  as if it had been submitted to them, so a pool mines bundles from its usual node. Old nodes
  ignore the trailing bytes; malformed trailing bytes are ignored and the bundle is then refused as
  proof-less (no new ban path).
- **One template budget** (decision N-D20). `submitbundle` and the template now apply the same
  limit (transaction, proofs, the coinbase's record run and the 50,000-byte coinbase reserve);
  a bundle over it is refused at submission with `yugen-bundle-over-template-budget` instead of
  being pooled and never mined.
- **`-yugencheckrate=<n>`** (default 60): `yugen_checktransfer` calls served per minute, a token
  bucket of its own; an empty bucket answers `busy` (-25), so a bundler cannot starve the node.
- **Prover pay is consensus.** A bundle's provers are paid from a pot of at most 60% of the bundle's
  applied fees (`POT_b = floor(600 * F_b / 1000)`); each prover is paid at its own payout script in
  the coinbase's record run (one output per distinct script, first-paid order, its pays summed), and
  the including miner keeps the rest. The run is checked by every node; beta6 adds the tests for it.
- **`-yugenleafwait=<seconds>`** (mining policy, default 0: off). A miner that sets it leaves a Yugen
  leaf transfer out of its block templates for its first seconds in the mempool, giving the
  transfer's bundle time to arrive; after that the leaf is taken as before. A leaf deposit never
  waits. No template ever waits for a bundler.
- `rpcversion` stays **13**: `yugen_checktransfer` is a new call; no existing result changes shape.

Release package
---------------

- Every package now also holds **`b2verify`**, System B's root verifier (yugen-proof-b2 at the
  commit in `contrib/yugen-leafverify/PINS`, built with `cat1t,blake3`), for `-yugenb2verify`. Its
  verifying plan (`-yugenbplan`, about 6.9 GB) is still a separate download. A fast-testnet node
  needs both.
- Packages: linux_x86_64, linux_aarch64, macos_aarch64, macos_x86_64 (unsigned by Apple: on first
  run, open each binary once from Finder with Control-click, Open, or clear the quarantine
  attribute with `xattr -d com.apple.quarantine <file>`; the release's own signatures are the
  trust anchor).

CI
--

- A docs-only pull request skips the build and test tiers; every other change, consensus code
  included, runs the full push tier once (superseded pull-request runs are cancelled, integration
  pushes are not).
- The nightly tier runs on `upgrade/yugen`; `upgrade/vault` runs weekly.

Known limits
------------

1. **A deposit mined inside a bundle is not shown in the wallet's balance.** The bundle's records
   spend the deposit's coins and create its change, which the wallet does not read yet: the coins
   stay locked, but the balance does not show the spend or the change.
2. **No end-to-end bundler test in the push tier.** Real leaves need both wallet proofs (6-20 GB of
   proving); the bundler-first and fallback paths are tested in the proving tier and on the fast
   testnet.
3. The known limits of 6.23.0-beta5 that concern the pool cap, cap raises, a deleted state file,
   the two-transaction hop to Sapling and skipped bundled deposits still apply.
4. **No mainnet or normal-testnet Yugen height.**
