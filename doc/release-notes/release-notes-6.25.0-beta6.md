ycashd v6.25.0-beta6 — PQREADY, beta 6
======================================

This is a **beta** for testing, not for production: the first release of the **PQREADY line**
(6.25.x, `upgrade/pqready`). Network upgrades are now split into three slots, activated in this
order: **PQREADY**, then **Vault**, then **Yugen**. PQREADY carries the post-quantum signature
schemes and addresses, which Vault and Yugen build on, so they can activate first.

`rpcversion` is **14** (13 before): `getblocktemplate` and `getcoinbasetemplatefor` carry a
`pqcoinbase` object, `getblockchaininfo` lists the `PQReady` upgrade, and some refusal messages
changed. No `yed_*`, `vault_*`, `set_*` or `yugen_*` reply changes shape.

**Mainnet and the normal testnet have no PQREADY, Vault or Yugen height.** Sapling is safe to use
today and nothing in this release changes that on mainnet. Regtest and devnets activate PQREADY with
`-nuparams=50515231:<h>`; a regtest Vault height alone implies PQREADY at the same height.

PQREADY, the vault upgrade, Yugen and Yellowback are proposed, not adopted by the Ycash Foundation,
and not audited.

What PQREADY carries
--------------------

- **The PQREADY slot** (branch ID `0x50515231`; testnet-yb-slow `0xca64035f`), directly before Vault
  (ycash6 #225): `OP_CHECKPQSIG` with SLH-DSA and FN-DSA, the post-quantum address types, and the
  v4-only rule. `doc/pqready.md` has the details.
- **Coinbase to post-quantum addresses, in two steps** (ycash6 #226). Step 1: a coinbase may pay a
  post-quantum address, and such an output is exempt from forced shielding. Step 2: every value
  output of a coinbase must pay a post-quantum address. From step 2 the wallet makes its own
  post-quantum mining key; `-mineraddress` must then be a post-quantum address.
- **Sapling withdraw-only on the fast testnet**, at its own height after step 2 (ycash6 #227, merge
  commit `fcf9fea1f`; the fast-testnet height in ycash6 #231, `469c0f1dc`): from that height Sapling funds can still be withdrawn, but no new value enters the
  Sapling pool there. Mainnet has no withdraw-only height; Sapling on mainnet is unchanged.
- **Fast-testnet heights and peer protocol version** (ycash6 #230, merge commit `0517468916`;
  re-cut for the 2026-12-15 deployment in ycash6 #235, `9339eeed5`).
- **Test fixes from the full tier** (no change to the node's behaviour): ycash6 #236 (`0dbe45f03`),
  #238 (`48a8698bd`) and #239 (`71695e3bd`).

Fast testnet (testnet-yb-fast)
------------------------------

PQREADY shares Vault's height, 510,400. The staged heights compiled into this build:

| Rule | Height |
|---|---|
| Coinbase step 1 | 527,008 |
| Coinbase step 2 | 535,072 |
| Sapling withdraw-only | 536,224 |

Peer protocol version: from step 1 (527,008) the fast testnet requires peers at protocol version
**270300**, and this release advertises 270300 on the fast testnet only. A node older than 6.25 is
disconnected from the fast testnet at step 1, so every fast-testnet node needs this release before
then. Mainnet, the normal testnet and regtest keep their protocol version and minimum unchanged.

Sapling at withdraw-only (536,224): Sapling funds stay safe and spendable, and Sapling-to-Sapling
payments keep working. What the node refuses there is a transaction that moves new value *into*
Sapling, and it names the rule in its refusal. YecWallet's and YEW's "shield into Sapling" actions
build exactly that transaction, so from this height the node refuses them with that named message
until those wallets are updated; yewd already refuses the action by name itself (yew #81).

The v4.5.0 node line (ycash-dd #243, merge commit `fd5b78135`, re-cut in
ycash-dd #247, `120f61b2c`) carries the same fast-testnet step heights, without
Sapling withdraw-only.

Who must upgrade
----------------

- **Every fast-testnet node**, before the chain reaches step 1 (527,008): from step 1 the fast
  testnet only talks to peers at protocol version 270300. A node that ran an older release past
  step 1 rebuilds its chain state once with `-reindex` after upgrading.
- **Every fast-testnet miner and pool** before step 2 (535,072): a node started with a P2PKH, P2SH or Sapling
  `-mineraddress` refuses to start once the next block is at step 2. See
  `doc/mining-software-pq-addresses.md` and `doc/pool-operators-pq-payouts.md`.
- **Light-wallet servers**: the lightwalletd that accepts `rpcversion` 14 (lightwalletd-dd #31,
  `562c5bfc8`) must run before or with this node.
- **Mainnet and the normal testnet: optional.**

koganyd v1.9.0-ycash.beta6, released beside this one, carries the same rules.

Release package
---------------

As 6.24.1-beta6: packages for linux_x86_64, linux_aarch64, macos_aarch64 and macos_x86_64, each with
`ycashd`, `ycash-cli`, `ycash-tx`, `ycashd-wallet-tool`, `yugen-leafverify`, `yugen-sendbuild`,
`yewd-yugen`, `b2verify` and `COPYING`. The verifying plan (`-yugenbplan`, about 6.9 GB) is a
separate download. The macOS binaries are unsigned by Apple: on first run, open each binary once
from Finder with Control-click, Open, or clear the quarantine attribute with
`xattr -d com.apple.quarantine <file>`; the release's own signatures are the trust anchor.

Reviews
-------

Every change in this release was reviewed before merge. Two independent reviews performed.

Known issue
-----------

- **A Sapling send right after a block can be refused** with
  `bad-txns-sapling-duplicate-nullifier`. For a second or two after a block connects, the
  wallet has not yet seen that block and can offer a note it just spent. The node refuses the
  transaction, so nothing is lost and nothing reaches the network; the same send retried a second
  or two later succeeds. The behaviour is inherited from upstream zcashd and is present in earlier
  releases; a fix is planned for a later release.

Known limits
------------

1. **The known limits of 6.24.1-beta6 still apply** (its release notes, items 1 to 7), checked against
   every change since: no change in this release fixes them. Item 7 narrows on the fast testnet from
   step 1 (527,008): prover pay paid to a post-quantum address is exempt from forced shielding there,
   though it still matures after 100 blocks.
2. **No mainnet or normal-testnet PQREADY, Vault or Yugen height.**
3. **Fast testnet, from 536,224: YecWallet's and YEW's "shield into Sapling" actions are refused** by
   the node with a named message until those wallets are updated. Sapling funds stay safe and
   spendable, and Sapling-to-Sapling payments work.
4. **The fast-testnet faucet's change for withdraw-only** (ycash-infra #101) is pending.
