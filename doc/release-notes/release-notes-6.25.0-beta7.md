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
  8,423 bytes (measured, below) in place of about 79.9 KB with one signature each (computed). `signrawtransaction` takes the signing hash type
  `"ALL|PQSHARED"`. The wallet groups coins of all three schemes, Bonsai included (#280).
- **Falcon multisig** (ycash6 #259 `OP_CHECKPQMULTISIG`, #266 relay, #270 wallet): k-of-n Falcon
  addresses for ordinary coins, up to 16 keys, relayed up to 5 signers. Falcon keys only. Counted as
  post-quantum everywhere (value pool `pq_multisig`). `validateaddress` reports
  `pqmultisig {policyhash, k, n}`; address type `pqmultisig`.
- **Bonsai** (scheme `0x03`, ycash6 #257, #267, switched on by #270): the third post-quantum address
  type, on the fast testnet only: valid in blocks from height 510,400, made by wallets from `H_U`
  (`getnewaddress "pqbonsai"`). Mainnet and the
  normal testnet set no Bonsai height. A Bonsai key makes a limited number of signatures (2,097,152 in the default mode;
  the wallet counts them on disk), so keep one seed in one wallet; after a restore the count starts at
  the chain's signatures plus 1,024 (#289). Details: `doc/pq-bonsai.md`.
- **Sapling no-deposit** (ycash6 #251): the new name of the rule called Sapling withdraw-only up to
  6.25.0-beta6, in RPC fields, options and reject reasons. The wallet's refusal texts begin "Sapling
  no longer accepts new funds:"; a send's refusal also gives the amount in YEC (#300). The rule itself is unchanged.
- **Upgrading from ycashd 4.5.0** (#283, #290): this release opens a 4.5.0 data directory only with
  `-reindex`, once; `wallet.dat` keeps its keys, transactions and balances. The step is one-way: back
  up `wallet.dat` first. Steps in `doc/release-notes.md`.
- **Back to 6.25.0-beta6 and forward again** (#273): a data directory that 6.25.0-beta6 made opens in
  this release without `-reindex`, and 6.25.0-beta6 opens it again afterwards, also when it holds
  Bonsai or multisig outputs (6.25.0-beta6 does not index them; this release adds them to the address
  index when it starts again). The one case 6.25.0-beta6 refuses is in
  `doc/release-notes.md` (Sapling no-deposit).
- **Wallet**: a send right after a block, and while the wallet locks (ycash6 #261); the Yugen
  account is made and scanned without a call, and an unfinished scan is reported (#268); a send
  reports the key's own signing error, such as `pqbonsai-signature-limit` (#286). Keys, viewing keys,
  seeds, scripts, addresses and counters are written to `wallet.dat` before the wallet uses them; a
  write that does not succeed is an error to the caller and leaves the wallet as it was, so the call
  can be repeated (#308). `z_importivk` refuses an address that is not of the given key (#308). The
  wallet's note witnesses follow the active chain and are repaired by a scan from the right block
  when they differ (#308).
- **Yugen payments** (#305, yew #119): a queued payment is sent once. The engine records the payment
  with its transfer before it hands it over, and after a restart sends the same transfer again; a
  transfer submitted again is no new payment. A payment counts as sent once the engine reports its
  transfer `submitted` or `mined`, and as not paid (`unmined`) only after the transfer's expiry
  height and 100 more blocks are scanned. One engine run at a time per directory.
- **Insight index**: refuses indexes that lack blocks (#262); `getaddressutxos` no longer lists coins
  created and spent in one block (#260). A node updated in place from an older release walks its
  coin set once at the first start, to index and count coins of the new forms (#271). A block's
  address, unspent and spent rows are written together, and at start they are brought in line with
  the loaded chain before any block connects (#308). `getblockhashes` with `noOrphans` lists only
  blocks of the active chain (#308). A data directory built with `-insightexplorer` or
  `-lightwalletd` and started without the option and with `-reindex-chainstate` is refused with
  "You need to rebuild the database using -reindex" (#308).
- **Mailbox host** (`yugen-hostd`, lightwalletd #38): it handles request parameters more robustly;
  valid answers are the same bytes as before.
- `getinfo`/`getnetworkinfo` and refusal message fixes (#249).

Fast testnet (testnet-yb-fast)
------------------------------

| Rule | Height |
|---|---|
| Shared signatures, Falcon multisig, Bonsai (consensus) | 510,400 |
| First use by relay and wallets (`H_U`) | 543,210 |

Below `H_U` the node accepts the new forms in blocks but refuses them in its mempool
(`pq-shared-signature-not-yet`, `pq-multisig-not-yet`, `pq-bonsai-not-yet`). The fast testnet's
peer protocol version is **270400**, advertised at once; from tip 543,209, the block before `H_U`, nodes there
disconnect peers below it, so nodes older than beta7 drop off. Mainnet, the normal testnet and
regtest keep their protocol version. Regtest sets the heights with `-pqfeaturesuseheight=<h>` and
`-pqbonsaiheight=<h>`.

Measured sizes
--------------

Merges of coins to one address on regtest, as ycashd builds them (one shared signature; ZIP-317
conventional fee). Recorded in the joining run on real nodes (yew `scripts/real-run/beta7/EVIDENCE.md`).

| Scheme | Coins | Bytes | Fee (zat) |
|---|---:|---:|---:|
| FN-DSA-512 (Falcon) | 1 | 1,693 | 5,500 |
| FN-DSA-512 (Falcon) | 10 | 2,062 | 7,000 |
| FN-DSA-512 (Falcon) | 50 | 3,702 | 12,500 |
| SLH-DSA-SHA2-128s | 1 | 8,054 | 27,000 |
| SLH-DSA-SHA2-128s | 10 | 8,423 | 28,000 |
| SLH-DSA-SHA2-128s | 50 | 10,063 | 33,500 |
| Bonsai | 3 | 8,090 | 27,000 |

Who must upgrade
----------------

- **Every fast-testnet node, miner and pool**, before block 543,209 (the block before `H_U`): from that tip nodes disconnect older peers.
- **Light-wallet servers and wallets, before the node**: lightwalletd, YecWallet and YEW of this
  release accept `rpcversion` 15. Those of 6.25.0-beta6 accept at most 14 and refuse this node's
  Yellowback by name, so update them first. YecWallet is a desktop download: install its new release
  before you update the node it runs.
- **Mainnet and the normal testnet: optional.**
- **Nodes that set `-yugenhosts`** (#305, the Yugen wallet engine at yew `43b8245b`): plain HTTP
  (`http://host[:port]` or `host:port`) is accepted only to a loopback host (`localhost`, 127.0.0.0/8,
  `::1`); every other host needs `https://`. A 6.25.0-beta6 setting that names a remote host as
  `http://<host>` or as a bare `<host>:port` (6.25.0-beta6 took that form for any host) is
  refused after the update: ycashd starts, but each Yugen account call fails until the setting is
  changed. A bare entry gives `-yugenhosts: <host>:<port>: plain HTTP only to a loopback address
  (127.0.0.0/8, ::1, localhost); use https://<host>`, with the entry as typed; an `http://` entry gives
  `-yugenhosts: http://<host>: http:// only to a loopback address (127.0.0.0/8, ::1, localhost); use https://`.
  A remote host needs a certificate from a public CA (the Mozilla root store). Any change to the
  `-yugenhosts` value makes the account read the hosts again from the start; a change of a host's scheme,
  name or port also changes the account's short address (letter case and a written-out default port do not).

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

Every change in this release was reviewed before merge by at least one independent reviewer;
consensus, script, key, signing and fund-moving changes by two.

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
