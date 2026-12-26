ycashd v6.25.0-beta7 — PQREADY, beta 7
======================================

This is a **beta** for testing, not for production, on the PQREADY line (6.25.x, `upgrade/pqready`).
It makes post-quantum payments smaller and adds post-quantum multisig. All new rules belong to
PQREADY: no new network upgrade, no new branch ID. Each rule only allows what was invalid before,
so no old block changes.
<!-- TODO-MERGE ycash6#270: release version 6.25.0-beta7 in configure.ac -->

`rpcversion` is **15** (14 before): `getblockchaininfo` gains a `pqfeatures` object, and
`saplingNoDeposit` replaces `saplingWithdrawOnly`. No `yed_*`, `vault_*`, `set_*` or `yugen_*` reply
changes shape. Clients decide from `pqfeatures.<feature>.nextblock` only.

**Mainnet and the normal testnet have no PQREADY, Vault, Yugen or Bonsai height.** Sapling is safe
to use today and nothing in this release changes that on mainnet.

PQREADY, the vault upgrade, Yugen and Yellowback are proposed, not adopted by the Ycash Foundation,
and not audited.

What beta7 carries
------------------

- **Shared post-quantum signatures** (ycash6 #258 consensus, #265 relay): one post-quantum signature
  covers all coins of one address in a transaction. Ten SLH-DSA coins take about 8.4 KB in place of
  about 79.9 KB (computed). `signrawtransaction` takes the signing hash type `"ALL|PQSHARED"`.
  The rule accepts a group of any post-quantum scheme, Bonsai included. <!-- TODO-MERGE ycash6 Bonsai grouping PR (b7/bonsai-shared-wallet): the wallet groups Bonsai coins like the other schemes -->
- **Falcon multisig** (ycash6 #259 `OP_CHECKPQMULTISIG`, #266 relay): k-of-n Falcon addresses for
  ordinary coins, up to 16 keys, relayed up to 5 signers. Counted as post-quantum everywhere (value
  pool `pq_multisig`). `validateaddress` reports `pqmultisig {policyhash, k, n}`; address type
  `pqmultisig`. <!-- TODO-MERGE ycash6#270 -->
- **Bonsai** (scheme `0x03`, ycash6 #257, #267): the third post-quantum address type, on the fast
  testnet only, from height 510,400 (`getnewaddress "pqbonsai"`). Mainnet and the normal testnet set
  no Bonsai height. <!-- TODO-MERGE ycash6#270 -->
- **Sapling no-deposit** (ycash6 #251): the new name of the rule called Sapling withdraw-only up to
  6.25.0-beta6, in RPC fields, options and consensus names. The rule itself is unchanged.
- **Wallet**: a send right after a block, and while the wallet locks (ycash6 #261); the Yugen
  account is made and scanned without a call, and an unfinished scan is reported (#268).
- **Insight index**: refuses indexes that lack blocks (#262); the address unspent index keeps coins
  created and spent in one block (#260). A node updated in place from an older release walks its
  coin set once at the first start, to index and count coins of the new forms (#271).
- `getinfo`/`getnetworkinfo` and refusal message fixes (#249).

Fast testnet (testnet-yb-fast)
------------------------------

| Rule | Height |
|---|---|
| Shared signatures, Falcon multisig, Bonsai (consensus) | 510,400 |
| First use by relay and wallets (`H_U`) | set at the release cut <!-- TODO-MERGE ycash6#270: H_U value --> |

Below `H_U` the node accepts the new forms in blocks but refuses them in its mempool
(`pq-shared-signature-not-yet`, `pq-multisig-not-yet`, `pq-bonsai-not-yet`). From `H_U` the fast
testnet requires peers at protocol version **270400**; nodes older than beta7 are disconnected
there. Mainnet, the normal testnet and regtest keep their protocol version. Regtest sets the heights
with `-pqfeaturesuseheight=<h>` and `-pqbonsaiheight=<h>`.

Who must upgrade
----------------

- **Every fast-testnet node, miner and pool**, before `H_U`.
- **Light-wallet servers and wallets**: the lightwalletd, YecWallet and YEW that accept `rpcversion`
  15 run before or with this node. <!-- TODO-MERGE yecwallet-dd#44 -->
- **Mainnet and the normal testnet: optional.**

koganyd v1.9.0-ycash.beta7, released beside this one, carries the same rules.
<!-- TODO-MERGE kogany#111 -->

Release package
---------------

As 6.25.0-beta6: packages for linux_x86_64, linux_aarch64, macos_aarch64 and macos_x86_64, each with
`ycashd`, `ycash-cli`, `ycash-tx`, `ycashd-wallet-tool`, `yugen-leafverify`, `yugen-sendbuild`,
`yewd-yugen`, `b2verify` and `COPYING`. The verifying plan (`-yugenbplan`) is a separate download.
The macOS binaries are unsigned by Apple: on first run, open each binary once from Finder with
Control-click, Open, or run `xattr -d com.apple.quarantine <file>`; the release's own signatures are
the trust anchor.

Reviews
-------

Every change in this release was reviewed before merge. Two independent reviews performed.

Known limits
------------

1. **The known limits of 6.25.0-beta6 still apply**, except its known issue (a Sapling send right
   after a block), fixed by #261.
2. **No mainnet or normal-testnet PQREADY, Vault, Yugen or Bonsai height.**
3. **No multisig for YED, vault owners or coinbase payouts.**
4. **A Yugen bundle cannot pay its prover at a Bonsai address** (refused, `bad-yugen-bundle-proof`);
   planned for a later release. <!-- TODO-MERGE ycash6#274 -->
