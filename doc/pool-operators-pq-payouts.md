# Mining pools and post-quantum payouts

**Status:** Pre-release. Applies to the PQREADY upgrade in ycashd 6.25.0 (beta). PQREADY has no height on mainnet,
and step 1 and step 2 have no height on any public network; details may change before they are announced.

This guide is for operators of Ycash mining pools.

## Summary

The PQREADY upgrade adds post-quantum (PQ) addresses to Ycash. A PQ address is a transparent address whose coins are
spent with a post-quantum signature. Existing addresses are safe today. This change prepares mining rewards for the
long term.

The coinbase is the first transaction of a block, the one that pays the block reward. Coinbase rewards move to PQ
addresses in two steps:

- **Step 1** starts the **grace period**. From step 1, a coinbase output paid to a PQ address can be spent to any
  address once it is **mature** (100 blocks after it was mined), without being shielded first. Legacy coinbases stay
  valid.
- **Step 2** is a later height. From step 2, every coinbase output that carries value must pay a PQ address. Coinbase
  payouts to legacy transparent addresses and to Sapling addresses end.

A third height, the **Sapling no-deposit height** (`W`, never below step 2; called withdraw-only up to 6.25.0-beta6), ends deposits into Sapling: from `W`
no transaction may add value to the Sapling pool (`bad-txns-sapling-no-deposit`). For a pool this means miner
payouts from the pool wallet go to transparent, post-quantum or Yugen addresses from `W`, not to Sapling (`ys1…`)
addresses; the wallet refuses a payout to a Sapling address by name. Sapling notes the pool already holds can still be
spent. `W` has no branch ID: it ships in a mandatory release well before the height, so upgrade before it (a node
upgraded after its chain passed `W` asks for `-reindex`). `W` is 536,224 on the fast testnet; no other public network has it (doc/yugen-node.md,
"Sapling no-deposit").

PQREADY has no height on mainnet. Step 1 and step 2 have no height on any public network. (The public fast testnet
has PQREADY at height 510,400; see "Testing".)

## Checklist

1. **When PQREADY is active:** upgrade the node, create the pool's PQ address with `getnewaddress pq` (refused before
   PQREADY), and add PQ address validation to stratum login and payout settings. Test on regtest ("Testing").
2. **During the grace period:** pay the coinbase to the pool's PQ address and pay miners from it with `z_sendmany`.
   Accept both address kinds, warn miners who use a legacy address, and announce your cut-off date.
3. **Before step 2:** make sure every coinbase you submit pays only PQ outputs, with no P2PKH, P2PK, P2SH, Sapling or
   development-fund output. From your cut-off date, require PQ payout addresses. Set a PQ `-mineraddress` in time:
   once the next block is at step 2, a node whose `-mineraddress` is not PQ refuses to start.
4. **After step 2:** watch `submitblock` results.

## Block production

### Refusals

The node refuses a block for these reasons, checked in this order:

1. `bad-cb-pq-only-shielded-output` (from step 2): the coinbase has a Sapling output.
2. `bad-cb-pq-scheme-inactive` (from step 1): an output with value pays a PQ script whose signature scheme is not active
   at that height.
3. `bad-cb-pq-only-output-not-pq` (from step 2): an output with value pays any other script, such as P2PKH, P2PK, P2SH
   or the development fund's script.

A zero-value data output is not checked.

### Reading the rule from the node

On a network with a step 1 height, `getblocktemplate` and `getcoinbasetemplatefor` both return:

```text
"pqcoinbase": { "step": 0|1|2, "step1height": n, "step2height": n }
```

`step` is the step in force at the template's height. A height that is not set reads `-1`, so `step2height: -1`
means step 2 never applies. The object is absent on a network with no step 1 height, which today is every public
network. Treat `height >= step2height >= 0` as "PQ only".

### Pools that use the node's coinbase

Set `mineraddress=<PQ address>` in the configuration file and restart. Add `minetolocalwallet=0` if the address
belongs to another wallet. Do this once PQREADY is active, best at step 1: below PQREADY the node builds no template
for a PQ address (it starts, logs a warning that names the PQREADY height, and refuses `getblocktemplate` until
then), and a PQ coinbase spent before step 1 must be shielded first. The same holds for an FN-DSA-512
address below the height from which FN-DSA-512 is active; an SLH-DSA-SHA2-128s address (`getnewaddress pqslh`) is
paid from PQREADY.

From step 2 the node builds no template for a `-mineraddress` that is not PQ, and its error message names the fix. If
the next block is already at or above step 2 when the node starts, such a node refuses to start. A node with a wallet and no `-mineraddress` creates its own PQ mining address at step 2; pools should still set one.
If that wallet is encrypted and locked when the block at step 2 is built, the node refuses the template and names
the fix: unlock the wallet once (`walletpassphrase`); it may be locked again afterwards. The node's built-in miner
(`gen=1`) waits while a template is refused and resumes on its own once the wallet is unlocked or the height is
reached.

koganyd operators set `miner_address` in the `[mining]` section of the configuration file instead of `mineraddress=`;
its messages name `mining.miner_address` (see `docs/kogany.md` in the kogany repository).

### Pools that build their own coinbase

Write each output script as the 35-byte PQ script ("Address formats" below). `validateaddress` returns the exact bytes
as `scriptPubKey`.

`getcoinbasetemplatefor "<address>" {"previousblockhash": "<hex>", "txids": ["<hex>", ...]}` builds a complete
coinbase for one address. From step 2 it accepts PQ addresses only.

### Development fund and Yugen bundles

The optional development-fund output (`-ydf`) pays a script that is not PQ. The node's own coinbase leaves it out from
step 2, and `getcoinbasetemplatefor` then reports `"fund": 0`. A self-built coinbase must leave it out too.

A Yugen bundle is one transaction that carries many shielded Yugen payments with a single combined proof; the miners
who computed that proof (its provers) are paid in outputs of the block's coinbase, listed in the bundle as its payees.
So those payees must be PQ from step 2. From step 2 the node's
mempool refuses a bundle with a payee that is not PQ, and when the chain reaches step 2 it removes the ones it
accepted before, so its templates never include one and a corrected bundle can take their place.

## Miner payout addresses

### Validating by RPC

`validateaddress <addr>` returns, for a PQ address on a node built with wallet support (also when it runs with
`-disablewallet`):

| Field | Value |
|---|---|
| `isvalid` | `true` |
| `address` | the address |
| `scriptPubKey` | the 35-byte output script, in hex |
| `isscript` | `false` |
| `pqscheme` | `1` or `2` |
| `pqschemename` | `SLH-DSA-SHA2-128s` or `FN-DSA-512` |
| `pqkeyhash` | the 32-byte key hash, in hex |

`z_validateaddress <addr>` returns the same scheme fields with `address_type: "pq"`, on a node built with wallet
support.

### Address formats

A PQ address is Base58Check of 35 bytes: a 3-byte version and a 32-byte key hash, 53 characters in all. The key hash is
SHA-256 of the scheme number (one byte) followed by the public key.

| Network | FN-DSA-512 (scheme 2) | SLH-DSA-SHA2-128s (scheme 1) |
|---|---|---|
| Mainnet | `sqf…`, version `4d dd 04` | `sqs…`, version `4d de 6a` |
| Testnet | `tqf…`, version `4f 65 19` | `tqs…`, version `4f 66 7f` |
| Regtest | `rqf…`, version `4c 54 ef` | `rqs…`, version `4c 56 55` |

The output script is `0x20 <key hash: 32 bytes> <OP_1 | OP_2> 0xc2`, 35 bytes. `OP_1` (`0x51`) is scheme 1 and `OP_2`
(`0x52`) is scheme 2. `0xc2` is `OP_CHECKPQSIG`. The node's decoding RPCs, such as `decoderawtransaction`, show
the script type `pqpubkeyhash`.

Example, a mainnet SLH-DSA-SHA2-128s address from the node's test vectors:

```text
address   sqs2P8rNuNEFmknw4pjAvESK43xu98ugkHSg2fsVziEHPtvnuUCai
payload   4dde6a 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
script    20 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f 51 c2
```

Do not accept as payout addresses an older PQ form with no scheme letter (the node refuses it) or a Yellowback address
(`yb…`).

### Migration policy

Accept both address kinds during the grace period, warn miners who still use a legacy address, and require PQ
addresses from a date you choose, well before step 2.

The step 2 rule binds coinbase outputs only. A pool that pays miners in the coinbase needs PQ miner addresses by
consensus. A pool that pays later from its wallet may pay any address, so requiring PQ addresses is pool policy. The
Ycash developers ask pools to adopt it.

## Paying out from the pool wallet

### Spending a PQ coinbase

- Before step 1, shield it like any other coinbase, with `z_shieldcoinbase`.
- From step 1, a mature PQ coinbase can be sent to any address. Maturity stays at 100 blocks.
- From step 2, every mature coinbase can be sent to any address, whatever its script.

### Which RPCs to use

- Pay miners with `z_sendmany "<pool PQ address>" [{"address": "...", "amount": ...}, ...]`. It spends that address's
  coins, largest first, and returns the change to the same address.
- `sendtoaddress` and `sendmany` can pay a PQ address, but they never spend PQ coins. Neither does `z_sendmany` with
  `ANY_TADDR` as the source (the form that spends from any of the wallet's legacy transparent addresses).
- `z_gettotalbalance` reports `transparent_ecc`, `transparent_pq` and `pq_by_scheme`.

### Size and fees

Each PQ input carries a full signature and public key:

| Scheme | Signature | Public key | Address made by |
|---|---|---|---|
| FN-DSA-512 | 666 bytes | 897 bytes | `getnewaddress pq` (where FN-DSA-512 is active) |
| SLH-DSA-SHA2-128s | 7,856 bytes | 32 bytes | `getnewaddress pqslh` (larger spends) |

- The wallet prices these sends by size. It raises a default fee to that amount and refuses an explicit fee below it.
  `-pqfeeusdperkb` sets the rate in dollars per kB at the attested YEC price (default 0.02); `-pqfeerate` sets the
  rate per kB used while no attested price exists.
- The wallet puts at most 100 PQ inputs in one transaction. `z_mergetoaddress` does not take coinbase outputs, so pay
  out often enough that one payout needs no more than 100 coinbase coins.
- Relay policy sets a dust threshold for a payment to a PQ address that allows for the large input that will spend it.
  Keep the minimum payout above it.

### Backup

PQ keys come from the wallet's seed, so the existing seed backup covers them. A wallet restored from its seed finds them
when it rescans, up to a gap of 20 unused keys per scheme. Keys imported with `z_importpqkey` need their own backup.

## Testing

Run a regtest node of the pre-release with:

```sh
ycashd -regtest \
  -nuparams=5ba81b19:1 -nuparams=76b809bb:1 \
  -nuparams=374d694f:1 -nuparams=8e471bd6:1 -nuparams=66314da3:1 -nuparams=19bd2d2f:1 \
  -nuparams=50515231:<h> -pqfalcon=1 -regtestshieldcoinbase \
  -pqcoinbaseheight=<h1> -pqcoinbaseonlyheight=<h2>
```

- The first six `-nuparams` activate the earlier upgrades (Overwinter, Sapling, Ycash, Blossom, Heartwood, Canopy).
  PQREADY needs Sapling, and step 2 needs the Ycash upgrade.
- `50515231` is PQREADY. Use `<h>` ≤ `<h1>` < `<h2>`, with `<h2>` at least 5.
- `-pqfalcon=1` activates FN-DSA-512 with PQREADY. Without it, use SLH-DSA (`getnewaddress pqslh`).
- `-regtestshieldcoinbase` applies the public networks' rule that a coinbase must be shielded before it is spent.
- `-pqcoinbaseheight` and `-pqcoinbaseonlyheight` set step 1 and step 2. They work on regtest only.

Verify that `pqcoinbase` follows the heights, that your coinbase is accepted on both sides of step 2 and a legacy
output is refused from it, that `z_sendmany` pays miners from a PQ coinbase from step 1, and that stratum accepts PQ
addresses and refuses malformed ones.

The public fast testnet (explorer `fastnet-explorer.ycash.team`) supports PQ addresses and payments: PQREADY is active
there from height 510,400. Join it with:

```sh
ycashd -testnet -testnetprofile=fast -addnode=fastnet-seed.ycash.team
```

It has no step heights; a testnet schedule for the steps has not been decided. Until it has a step 1 height, a PQ
coinbase mined there must still be shielded before it is spent, like any other coinbase.

## Compatibility

| Item | Change needed? |
|---|---|
| Node | Yes: the release that carries PQREADY |
| `rpcversion` (`yed_getinfo`) | 14: adds `pqcoinbase` |
| Stratum protocol | No |
| Mining software | No, except clients that validate the login address locally |
| Pool coinbase builder | Yes: PQ outputs only from step 2 |
| Pool wallet and payout code | Yes: `z_sendmany` from the PQ address |
| Address validation | Yes: the new prefixes |
| Block explorer | Display only: PQ outputs decode as `pqpubkeyhash` |

## Questions

Ask on the issue tracker of the Ycash node repository.
