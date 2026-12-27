ycashd v6.25.0-beta7 — PQREADY, beta 7
======================================

This is a **beta** for testing, not for production, on the PQREADY line (6.25.x, `upgrade/pqready`).
It makes post-quantum payments smaller and adds post-quantum multisig. All new rules belong to
PQREADY: no new network upgrade, no new branch ID. Each rule only allows what was invalid before,
so no old block changes.

`rpcversion` is **15** (14 before): `getblockchaininfo` gains a `pqfeatures` object, and
`saplingNoDeposit` replaces `saplingWithdrawOnly`. No `yed_*`, `vault_*`, `set_*` or `yugen_*` reply
changes shape. Clients decide from `pqfeatures.<feature>.nextblock` only.

**Mainnet and the normal testnet have no PQREADY, Vault, Yugen or Bonsai height.** Sapling is safe
to use today and nothing in this release changes that on mainnet.

PQREADY, the vault upgrade, Yugen and Yellowback are proposed, not adopted by the Ycash Foundation,
and not audited.

What beta7 carries
------------------

- **Shared post-quantum signatures** (ycash6 #258 consensus, #265 relay, #270 wallet): one
  post-quantum signature covers all coins of one address in a transaction. Ten SLH-DSA coins take
  about 8.4 KB in place of about 79.9 KB (computed). `signrawtransaction` takes the signing hash type
  `"ALL|PQSHARED"`. The wallet groups coins of all three schemes, Bonsai included (#280).
- **Falcon multisig** (ycash6 #259 `OP_CHECKPQMULTISIG`, #266 relay, #270 wallet): k-of-n Falcon
  addresses for ordinary coins, up to 16 keys, relayed up to 5 signers. Falcon keys only. Counted as
  post-quantum everywhere (value pool `pq_multisig`). `validateaddress` reports
  `pqmultisig {policyhash, k, n}`; address type `pqmultisig`.
- **Bonsai** (scheme `0x03`, ycash6 #257, #267, switched on by #270): the third post-quantum address
  type, on the fast testnet only, from height 510,400 (`getnewaddress "pqbonsai"`). Mainnet and the
  normal testnet set no Bonsai height. A Bonsai key makes a limited number of signatures (2,097,152 in the default mode;
  the wallet counts them on disk), so keep one seed in one wallet; after a restore the count starts at
  the chain's signatures plus 1,024 (#289). Details: `doc/pq-bonsai.md`.
- **Sapling no-deposit** (ycash6 #251): the new name of the rule called Sapling withdraw-only up to
  6.25.0-beta6, in RPC fields, options and reject reasons. The rule itself is unchanged.
- **Upgrading from ycashd 4.5.0** (#283, #290): this release opens a 4.5.0 data directory only with
  `-reindex`, once; `wallet.dat` keeps its keys, transactions and balances. The step is one-way: back
  up `wallet.dat` first. Steps in `doc/release-notes.md`.
- **Wallet**: a send right after a block, and while the wallet locks (ycash6 #261); the Yugen
  account is made and scanned without a call, and an unfinished scan is reported (#268); a send
  reports the key's own signing error, such as `pqbonsai-signature-limit` (#286).
- **Insight index**: refuses indexes that lack blocks (#262); `getaddressutxos` no longer lists coins
  created and spent in one block (#260). A node updated in place from an older release walks its
  coin set once at the first start, to index and count coins of the new forms (#271).
- `getinfo`/`getnetworkinfo` and refusal message fixes (#249).

Fast testnet (testnet-yb-fast)
------------------------------

| Rule | Height |
|---|---|
| Shared signatures, Falcon multisig, Bonsai (consensus) | 510,400 |
| First use by relay and wallets (`H_U`) | set by the release commit |

Below `H_U` the node accepts the new forms in blocks but refuses them in its mempool
(`pq-shared-signature-not-yet`, `pq-multisig-not-yet`, `pq-bonsai-not-yet`). The fast testnet's
peer protocol version is **270400**, advertised at once; from the block before `H_U` nodes there
disconnect peers below it, so nodes older than beta7 drop off. Mainnet, the normal testnet and
regtest keep their protocol version. Regtest sets the heights with `-pqfeaturesuseheight=<h>` and
`-pqbonsaiheight=<h>`.

Who must upgrade
----------------

- **Every fast-testnet node, miner and pool**, before `H_U`.
- **Light-wallet servers and wallets**: lightwalletd, YecWallet and YEW of this release, which accept
  `rpcversion` 15. Those of 6.25.0-beta6 accept at most 14 and refuse this node's Yellowback.
- **Mainnet and the normal testnet: optional.**

koganyd v1.9.0-ycash.beta7, released beside this one, carries the same rules.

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
4. **Bonsai and Yugen bundles**: a bundle cannot pay its prover at a Bonsai address
   (`bad-yugen-bundle-proof`), and a bundled deposit cannot spend a Bonsai coin
   (`bad-yugen-bundle-deposit-coin`). A Bonsai coin enters Yugen by a leaf deposit (`z_sendmany` to
   the Yugen address). Bundle support is planned for a later release.
5. **Two copies of one Bonsai seed count separately** and together may pass the signature limit.
