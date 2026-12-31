Ycash 6.25 (ycashd): post-quantum ready
<img align="right" width="100" height="100" src="doc/imgs/logo.png">
===========

`ycashd` is the Ycash full node, on the Zcash 6.20.0 code base. The 6.25.x releases add a set of
proposed network upgrades that prepare Ycash for quantum computers:

| Upgrade or rule | What it adds |
|---|---|
| **PQREADY** | Post-quantum signatures and addresses for plain YEC, shared signatures, Falcon multisig, and the move of mining rewards to post-quantum addresses |
| **Bonsai** | A third post-quantum signature scheme (fast testnet only) |
| **Vault** | A lock/unlock primitive checked by every node, with Ycash Yellowback (YED) as its first application |
| **Yugen** | A new private pool |
| **Sapling no-deposit** | Value may leave the Sapling pool but not enter it |

They activate in this order: PQREADY, then Vault, then Yugen.

> **Status: beta.** These upgrades are proposed, not adopted by the Ycash Foundation. **Mainnet has
> no height for any of them**, so a mainnet node follows today's Ycash rules, and Sapling works as
> before. They run on regtest and on the public fast test network.

koganyd, the Ycash node in Rust ([boyfromcave/kogany](https://github.com/boyfromcave/kogany)), carries the
same rules. The plans and specifications are in the project workspace,
[boyfromcave/yellowback](https://github.com/boyfromcave/yellowback).

## PQREADY: post-quantum signatures

PQREADY is a network upgrade (branch ID `0x50515231`). It adds the opcode `OP_CHECKPQSIG` (`0xc2`),
which checks a post-quantum signature against a key hash in the output.

| Scheme | Byte | Mainnet address | Testnet | Regtest |
|---|---|---|---|---|
| Falcon-512 (FN-DSA-512) | `0x02` | `sqf…` | `tqf…` | `rqf…` |
| SLH-DSA-SHA2-128s | `0x01` | `sqs…` | `tqs…` | `rqs…` |
| Bonsai (ZPQ-B2SB-160) | `0x03` | `sqb…` | `tqb…` | `rqb…` |
| Falcon multisig (Falcon-512 keys) | — | `sqk…` | `tqk…` | `rqk…` |

SLH-DSA is the FIPS 205 standard. The third letter of the address names the scheme. A post-quantum address holds plain YEC.
`getnewaddress "pq"` makes a Falcon address (SLH-DSA before Falcon is active), `"pqslh"` an
SLH-DSA address and `"pqbonsai"` a Bonsai address. Keys come from the wallet's seed.

**Shared signatures.** One post-quantum signature covers all coins of one address in a
transaction. Ten SLH-DSA coins take 8,423 bytes instead of about 79.9 KB. The wallet does this by
itself; `signrawtransaction` takes the hash type `"ALL|PQSHARED"`.

**Falcon multisig.** A `k`-of-`n` address for plain YEC (`OP_CHECKPQMULTISIG`): from 2 to 16
Falcon keys, and a spend relayed with up to 5 signers. Each person makes a key in their own wallet;
only public keys and signatures are shared. The `pqmultisig_*` calls are described in
[doc/pq-multisig.md](doc/pq-multisig.md).

**Mining rewards move to post-quantum addresses, in two steps.** Each step is a height of its own
on each network, not an upgrade:

| From | Rule |
|---|---|
| Step 1 | A post-quantum coinbase coin may be spent to any output once mature, without shielding. Other coinbase coins keep the shielding rule |
| Step 2 | Every coinbase output of value pays a post-quantum address. No Sapling output in a coinbase |

`getblocktemplate` and `getcoinbasetemplatefor` report the step to pools (`pqcoinbase`). Guides:
[doc/pool-operators-pq-payouts.md](doc/pool-operators-pq-payouts.md) and
[doc/mining-software-pq-addresses.md](doc/mining-software-pq-addresses.md).

The full rules: [doc/pqready.md](doc/pqready.md).

## Bonsai

Bonsai (spec name ZPQ-B2SB-160) is a hash-based post-quantum signature, scheme `0x03` of
`OP_CHECKPQSIG`, for plain YEC. Its public key is 40 bytes and a signature 7,812 bytes; signing is
deterministic.

- **Test networks only.** The fast testnet allows it from height 510,400. Mainnet and the slow
  testnet set no Bonsai height. Regtest sets one with `-pqbonsaiheight=<h>`.
- **Signature budget.** A Bonsai key makes a limited number of signatures: 2,097,152 (2^21) in the
  default mode, 268,435,456 (2^28) in custody mode, for pools. The wallet writes the count to disk
  before each signature and refuses to sign at the limit (`pqbonsai-signature-limit`).
  `validateaddress` shows the count.
- **Keep one seed in one wallet.** Two copies of one seed count separately. After a restore the
  count starts at the signatures found on the chain plus 1,024.

Details: [doc/pq-bonsai.md](doc/pq-bonsai.md).

## Yugen and Sapling no-deposit

**Yugen** is a new private pool (branch ID `0x59474e30`), built to keep payments private against
future quantum computers. A wallet hands a payment to a bundler; provers make proofs for the whole
bundle; a miner puts the bundle in a block. `z_sendmany` pays a Yugen address, and the wallet's
Yugen account is made and scanned on its own. The node's Yugen rules and its `yugen_*` calls are in
[doc/yugen-node.md](doc/yugen-node.md); paying a Yugen address is in
[doc/yugen-sendmany.md](doc/yugen-sendmany.md).

**Sapling no-deposit** is a rule at a height of its own, never below step 2: from it, value may leave
the Sapling pool but may not enter it. A send from Sapling keeps its Sapling change, and
Sapling-to-Sapling payments continue. Up to 6.25.0-beta6 the rule was called Sapling withdraw-only.

## Vaults and Ycash Yellowback (YED)

The **Vault** upgrade (branch ID `0x6d5b7a31`) adds a general lock/unlock primitive: a **vault**
locks YEC under rules every node checks. A **signer set** of bonded members approves a release,
which waits for a fixed delay and can be cancelled during it. A vault's owner, who signs with
SLH-DSA, can always reclaim the YEC if its signer set goes silent.

Two applications use it:

- **Ycash Yellowback (YED)**, a dollar backed by YEC locked in vaults (`1 YED = $1`). YED addresses
  start with `ybf…` / `ybs…` on mainnet.
- **wYEC**, wrapped YEC on Ethereum; Ycash never reads Ethereum.

Calls: `vault_*` and `set_*` ([doc/vault-rpc.md](doc/vault-rpc.md)), `yed_*`
([doc/yellowback-rpc.md](doc/yellowback-rpc.md)). Using YED: [doc/yellowback.md](doc/yellowback.md).

## Build and test

```bash
./zcutil/build.sh -j8                                       # cold build; depends builds clang and Rust
make -C src -j8 ycashd ycash-cli test/test_bitcoin          # incremental

src/test/test_bitcoin --run_test='pq_*,vault_*,yellowback_*'
qa/pull-tester/rpc-tests.py -j4 --nozmq pqready_coinbase pq_shared_relay pq_multisig_wallet pq_bonsai_rule
```

The build produces `src/ycashd` and `src/ycash-cli`. The prerequisites are those of `zcashd`; see
the [zcashd install instructions](https://zcash.readthedocs.io/en/latest/rtd_pages/zcashd.html#install).
The full recipe, including macOS, is in [doc/yellowback.md](doc/yellowback.md). Functional tests
read the node binary from `ZCASHD`.

## Run

| Network | Start with | Upgrade heights |
|---|---|---|
| Mainnet | `ycashd` | none set yet |
| Fast testnet | `ycashd -testnet -testnetprofile=fast` | below |
| Regtest | `ycashd -regtest` | set by flags: `-nuparams=50515231:<h>` (PQREADY), `-nuparams=6d5b7a31:<h>` (Vault), `-nuparams=59474e30:<h>` (Yugen) |

`-testnet` needs a profile: `fast`, `slow` or `legacy`. The fast testnet runs every upgrade:

| Fast testnet | Height |
|---|---:|
| PQREADY and Vault | 510,400 |
| Bonsai, shared signatures, Falcon multisig (in blocks) | 510,400 |
| Yugen | 513,488 |
| Coinbase step 1 | 527,008 |
| Coinbase step 2 | 535,072 |
| Sapling no-deposit | 536,224 |
| First use of the beta7 features by relay and wallets | 543,210 |

A client reads what the next block allows from `getblockchaininfo.pqfeatures`.

**Upgrading from ycashd 4.5.0:** back up `wallet.dat`, then start this release once with
`-reindex`. The wallet keeps its keys, transactions and balances. The step is one-way; see
[doc/release-notes.md](doc/release-notes.md).

## Releases

Releases are tagged on this repository: [releases](https://github.com/boyfromcave/ycash6/releases).
The 6.25.x line is the PQREADY line; the latest is 6.25.0-beta7, `rpcversion` 15. Packages are built
for Linux (x86_64, aarch64) and macOS (aarch64, x86_64). The macOS binaries are not signed by Apple.

Every package and `SHA256SUMS` carry GitHub build provenance and a Sigstore signature.
`SHA256SUMS` is also signed with minisign (key `02C923A6C593AF18`):

```bash
sha256sum -c --ignore-missing SHA256SUMS
minisign -Vm SHA256SUMS -P RWQYr5PFpiPJAigk86vf89bPYrJCXj5tskgRAPRYFsEXyciZo8dveOGQ
```

How releases are built and checked: [doc/yellowback-release.md](doc/yellowback-release.md).

## Documentation

| Document | What it covers |
|---|---|
| [doc/pqready.md](doc/pqready.md) | PQREADY, the coinbase rule, the beta7 features |
| [doc/pq-bonsai.md](doc/pq-bonsai.md) | Bonsai keys and the signature count |
| [doc/pq-multisig.md](doc/pq-multisig.md) | Falcon multisig, step by step |
| [doc/pool-operators-pq-payouts.md](doc/pool-operators-pq-payouts.md), [doc/mining-software-pq-addresses.md](doc/mining-software-pq-addresses.md) | Post-quantum payouts for pools and mining software |
| [doc/yugen-node.md](doc/yugen-node.md), [doc/yugen-sendmany.md](doc/yugen-sendmany.md) | Yugen in the node; paying a Yugen address |
| [doc/yellowback-rpc.md](doc/yellowback-rpc.md) | `yed_*` and the post-quantum fields of stock calls (`pqfeatures`, `pqcoinbase`) |
| [doc/vault-rpc.md](doc/vault-rpc.md) | The vault and signer-set calls |
| [doc/yellowback.md](doc/yellowback.md) | Using YED, configuration, the full build |
| [doc/yellowback-release.md](doc/yellowback-release.md) | Release builds, versions and signatures |
| [contrib/yellowback/devnet/README.md](contrib/yellowback/devnet/README.md) | A local test network on one machine |

What is Ycash?
--------------

Ycash is a digital currency. For more information, see [y.cash](https://y.cash).

For a comparison of Ycash to Bitcoin, see the [Ycash fact sheet](https://y.cash/fact-sheet).

Ycash is a chain fork of Zcash: it shares Zcash's history up to the fork and
its privacy technology (shielded Sapling transactions built on zero-knowledge
proofs), and has followed its own chain since.

## The `ycashd` Full Node

This repository hosts `ycashd`, the Ycash consensus node, together with
`ycash-cli` (its RPC client) and `ycash-gtest` (its unit tests). It downloads
and stores the entire history of Ycash transactions; depending on the speed of
your computer and network connection, the synchronization process could take
a day or more. The node reads its settings from `ycash.conf` in its data
directory (`~/.ycash` on Linux, `~/Library/Application Support/Ycash` on macOS,
`%APPDATA%\Ycash` on Windows). If you are upgrading from Ycash 4.4.4 or 4.5.0,
the binaries (`ycashd`, `ycash-cli`), `ycash.conf` and the data directory
locations are unchanged.

<p align="center">
  <img src="doc/imgs/ycashd_screen.gif" height="500" alt="ycashd startup screen">
  <br>
  <em>The startup screen, captured from <code>ycashd</code> v6.20.0 on a fresh, unconnected mainnet data directory.</em>
</p>

This is the Ycash node rebased by the Ycash developers onto the Zcash 6.20.0
code base. The Zcash code is in turn derived from a source fork of
[Bitcoin Core](https://github.com/bitcoin/bitcoin), initially from Bitcoin Core
v0.11.2; the codebases have since diverged substantially.

**Ycash is experimental and a work in progress.** Use it at your own risk.

## Getting Started

Ycash is a chain fork of Zcash, so for most topics, including `zcashd`
internals, the Zcash documentation applies: see the
[zcashd user guide](https://zcash.readthedocs.io/en/latest/rtd_pages/zcashd.html).
Read `zcashd` as `ycashd`, `zcash-cli` as `ycash-cli` and `zcash.conf` as
`ycash.conf`.

### Need Help?

* Visit [y.cash](https://y.cash).
* Ask for help in one of the [Ycash forums](https://y.cash/forums).

Participation in the Ycash project is subject to a
[Code of Conduct](code_of_conduct.md).

### Building

Build Ycash along with most dependencies from source by running the following command:

```
./zcutil/build.sh -j$(nproc)
```

This produces `src/ycashd` and `src/ycash-cli`; `make check` also builds and
runs `src/ycash-gtest`. The build prerequisites are those of `zcashd`; see the
[zcashd install instructions](https://zcash.readthedocs.io/en/latest/rtd_pages/zcashd.html#install).

### Deprecation Policy

Unlike upstream Zcash, Ycash does not shut a node down at a deprecation
height: the automatic deprecation shutdown is disabled (see
[src/deprecation.h](src/deprecation.h)), and the RPC features upstream
deprecates stay enabled by default (`-allowdeprecated`).

License
-------

For license information see the file [COPYING](COPYING).
