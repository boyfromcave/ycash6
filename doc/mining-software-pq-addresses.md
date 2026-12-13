# Post-quantum payout addresses: a guide for mining software developers

**Status:** Pre-release. Applies to the PQREADY upgrade in ycashd 6.25.0 (beta). PQREADY has no height on mainnet,
and step 1 and step 2 have no height on any public network; details may change before they are announced.

This guide is for developers of stratum miners and of any software that builds a Ycash coinbase transaction.

## What is changing

The PQREADY upgrade adds post-quantum (PQ) addresses to Ycash. A PQ address is a transparent address whose coins are
spent with a post-quantum signature. Existing addresses are safe today. This change prepares mining rewards for the
long term.

Mining rewards move to PQ addresses in two steps. The coinbase is the first transaction of a block, the one that pays
the block reward.

- **Step 1** starts the **grace period**. From step 1, a coinbase output paid to a PQ address can be spent to any
  address once it is mature, without being shielded first. A coinbase output is **mature** 100 blocks after it was
  mined. Coinbases that pay legacy addresses stay valid.
- **Step 2** is a later height. From step 2, every coinbase output that carries value must pay a PQ address. Coinbase
  outputs that pay legacy transparent addresses (`s1…` and `s3…`), Sapling addresses or the optional development fund
  are refused.

PQREADY has no height on mainnet. Step 1 and step 2 have no height on any public network.

## What your software must do

1. **Accept PQ addresses wherever a user enters a payout address** (for example the stratum username,
   `<address>.<worker>`). A PQ address has 53 characters and starts with one of the prefixes in the table below.
2. **If you validate addresses locally, decode them properly.** Do not check for an `s1` prefix or a fixed length of
   35 characters. Decode Base58Check, verify the checksum, match the 3-byte version against the table, and require
   exactly 32 bytes after it (35 bytes of payload in all).
3. **Show the pool's error message** when a pool refuses a username. From step 2 a pool may refuse a legacy address at
   login. Do not retry in a loop.
4. **If you build the coinbase yourself,** pay each PQ address with the 35-byte script below, and from step 2 pay
   nothing else that carries value.

Nothing else changes. Mining needs no signature from these keys. The Equihash parameters (192,7), the stratum protocol
and coinbase maturity (100 blocks) stay the same.

## Address formats

| Signature scheme | Scheme number | Script byte | Mainnet | Testnet | Regtest |
|---|---|---|---|---|---|
| FN-DSA-512 (Falcon) | 2 | `OP_2` (`0x52`) | `sqf…`, version `4d dd 04` | `tqf…`, `4f 65 19` | `rqf…`, `4c 54 ef` |
| SLH-DSA-SHA2-128s | 1 | `OP_1` (`0x51`) | `sqs…`, version `4d de 6a` | `tqs…`, `4f 66 7f` | `rqs…`, `4c 56 55` |

The payload is the 3-byte version followed by a 32-byte key hash. The key hash is SHA-256 of the scheme number (one
byte) followed by the public key. The coinbase output script is 35 bytes:

```text
0x20 <key hash: 32 bytes> <OP_1 | OP_2> 0xc2
```

`0xc2` is `OP_CHECKPQSIG`. A node's `validateaddress` call returns this script as `scriptPubKey`.

## Worked example

A mainnet FN-DSA-512 address from the node's address test vectors:

```text
address   sqf2UdhNDw9wegXF2LBeiWyWQp84g4Bb4ojrg8XsjnMh14GF5jz8t
payload   4ddd04 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
script    20 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f 52 c2
```

As a stratum username with a worker name: `sqf2UdhNDw9wegXF2LBeiWyWQp84g4Bb4ojrg8XsjnMh14GF5jz8t.rig1`.

## If your software creates addresses for users

A pool that pays miners in the coinbase cannot pay a legacy address from step 2; a pool that pays from its own wallet
may still pay one. So a built-in wallet that creates a legacy transparent key today should create a PQ key before
step 2 if its users mine at pools that pay in the coinbase. Users must be able to restore that key in a Ycash wallet.
Ask the Ycash developers before you build this. Until then, ask users to paste an
address made by a Ycash full-node wallet with `getnewaddress pq`. That call works once PQREADY is active.

## If your software mines a developer fee

If your software sends part of its hashrate to a payout address of your own, make that a PQ address before step 2
wherever the fee is mined at a pool that pays in the coinbase: from step 2 such a pool cannot pay a legacy address. A
pool that pays from its own wallet may still pay one.

## Testing

A regtest node of the pre-release can run both steps. The options are listed under "Testing" in
[Mining pools and post-quantum payouts](pool-operators-pq-payouts.md#testing).

## Questions

Ask on the issue tracker of the Ycash node repository.
