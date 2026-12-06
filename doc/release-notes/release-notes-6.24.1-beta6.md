ycashd v6.24.1-beta6 — Yugen, beta 6, point release 1
=====================================================

This is a **beta** for testing, not for production: a point release of 6.24.0-beta6 on the
**Yugen line** (6.24.x). It fixes how a node keeps the proofs of Yugen bundles across a restart, a
reindex and an offline restore. Nothing else changes: **no consensus rule, no database format, no
RPC shape** (`rpcversion` stays 13).

Yugen activates on the fast testnet (testnet-yb-fast) at height 513,488, as in 6.24.0-beta6.
**Mainnet and the normal testnet have no Yugen height**; there this build follows the rules of the
6.22 line. Regtest and devnets activate Yugen with `-nuparams=59474e30:<h>`.

Yugen, the vault upgrade and Yellowback are proposed, not adopted by the Ycash Foundation, and not
audited.

Who must upgrade
----------------

- **Every fast-testnet node that may restart, reindex or be restored offline** (a seed, a miner, a
  bundler's or a wallet's node). A 6.24.0-beta6 node that reindexes can lose the only stored copy of
  a bundle's proofs, and then cannot re-connect that block from its own disk (below).
- **Anyone restoring a fast-testnet snapshot.** State bundles of format `ycash-state/4` carry the
  Yugen proof store; only the `ycash-bootstrap` of this release reads them. An older
  `ycash-bootstrap` refuses a v4 bundle (unknown format) and changes nothing.
- **Mainnet and the normal testnet: optional.** Yugen is inactive there, so a node holds no Yugen
  proofs; the new `ycash-bootstrap` still reads the v1-v3 bundles as before.

What you must do when upgrading
-------------------------------

1. **No chain restart.** A 6.24.0-beta6 node and a 6.24.1-beta6 node agree on every block; replace
   the binaries and start the node on its existing datadir.
2. **A node that already reindexed on 6.24.0-beta6** and now stops at a Yugen block with a
   verifier failure (a missing bundle proof, never a verdict on the block) has lost those proofs on
   disk: restore it from a `ycash-state/4` bundle with this release's `ycash-bootstrap`, or sync it
   again from peers into an empty datadir (a block a peer serves carries its proof sidecar).

What was fixed
--------------

- **`-reindex` keeps a block's stored proof sidecar** (ycash6 #209). A Yugen bundle's proofs are
  stored beside the block files, not in them. On `-reindex` the node read each block back from its
  block files, which hold the committed bytes only, and stored that copy's (empty) sidecar over the
  one on disk; once the proof store had pruned the bundle's proofs, that was the last copy, and the
  block could no longer be connected from the node's own disk. A copy read back from the block files
  now leaves the stored sidecar as it is, and connecting a block falls back to that sidecar when
  neither the block nor the proof store holds a bundle's proofs. New test
  `qa/rpc-tests/yugen_proof_store_reindex.py`.
- **`ycash-bootstrap` restores state bundle v4 with the Yugen proof store** (ycash6 #210, ycash-infra
  #91 for the format and the snapshotter). `ycash-state/4` is v3 plus `<network>/yugen/proofs/`; the
  restore extracts only the proof store's files there (`<hash>.bin`, `blk-<hash>.bin`), never
  `yugen/state.dat`, which the node rebuilds from the blocks. A v3 bundle with anything under
  `yugen/`, or a v4 bundle with anything under `yugen/` other than the proof store, is refused. New
  test `qa/rpc-tests/yugen_state_bundle.py`: a real regtest datadir above Yugen activation, whose
  bundle proofs are held only by stored sidecars, packed as v4, restored, re-connected offline with
  `-reindex`, and serving the bundle block with its proofs to a fresh peer.
- **The 6.22 line reads v4 too.** The `ycash-bootstrap` of ycash6 `upgrade/vault` and ycash-dd share
  the v4 reader (ycash6 #211, ycash-dd #233); those lines release no binary in this train.
- **Test fixes** (ycash6 #208, tests only): the gtest modifier scope, the restart in `bundle_once`,
  and the bundler lookup in the transfer test.

koganyd v1.8.0-ycash.beta6.1, released beside this one, carries the same fix for its own storage
(kogany #70: a backup restore and a finalized-state read keep the proof sidecar).

Release package
---------------

As 6.24.0-beta6: packages for linux_x86_64, linux_aarch64, macos_aarch64 and macos_x86_64, each with
`ycashd`, `ycash-cli`, `ycash-tx`, `ycashd-wallet-tool`, `yugen-leafverify`, `yugen-sendbuild`,
`yewd-yugen`, `b2verify` and `COPYING`. The verifying plan (`-yugenbplan`, about 6.9 GB) is a
separate download. The macOS binaries are unsigned by Apple: on first run, open each binary once
from Finder with Control-click, Open, or clear the quarantine attribute with
`xattr -d com.apple.quarantine <file>`; the release's own signatures are the trust anchor.

Reviews
-------

Every change in this release was reviewed before merge. Two independent reviews performed.

Known limits
------------

The known limits of 6.24.0-beta6 still apply:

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
   testnet.
5. The known limits of 6.23.0-beta5 about the pool cap, cap raises, a deleted state file and skipped
   bundled deposits still apply.
6. **No mainnet or normal-testnet Yugen height.**
7. **Prover pay is paid in the coinbase, so it follows the coinbase rules**: the outputs mature
   after 100 blocks and must be shielded before they can be spent.
