# Falcon multisig

A Falcon multisig address (`sqk…` on mainnet, `tqk…` on the testnets, `rqk…` on regtest) holds plain YEC that moves only
when `k` of `n` people sign. Every key is a Falcon (FN-DSA-512) key. From 2 to 16 people can share an address, and a spend
needs from 1 to 5 of them. The rules are in `docs/plans/yellowback-pq-multisig-spec.md` in the workspace repository; this
page says how to use the node's `pqmultisig_*` calls.

A node offers multisig only where `getblockchaininfo` shows `"pqfeatures": {"multisig": {"nextblock": true, …}}`. Before
then every `pqmultisig_*` call that sends or signs answers `pqmultisig-not-active`, and a node built without the multisig
forms answers it for every call.

What multisig cannot hold in this release: YED, a vault owner, a coinbase payout, a Yugen bundle deposit.

## The calls

| Call | Wallet | What it does |
|---|---|---|
| `pqmultisig_newkey` | yes | Makes a new co-signer key and shows its `sqf…` address |
| `pqmultisig_getkey "sqf…"` | yes | Shows a public key this wallet holds |
| `pqmultisig_create k ["sqf…", …]` | no | The address of a policy. Saves nothing |
| `pqmultisig_import record` | yes | Saves a policy and watches its address |
| `pqmultisig_list` | yes | The policies of this wallet, with their balances |
| `pqmultisig_newtx "sqk…" [{"address", "amount"}]` | yes | Makes a container: the transaction, unsigned |
| `pqmultisig_decode container` | no | Shows what a container holds |
| `pqmultisig_sign container` | yes | Adds this wallet's signatures |
| `pqmultisig_combine [container, …]` | no | Joins the signatures of several containers |
| `pqmultisig_finalize container ( send )` | no | The signed transaction, and sends it if asked |

`pqmultisig_create`, `_decode`, `_combine` and `_finalize` need no wallet. The calls that need one come with the wallet
part of this release.

A container is a file in base64. One with many inputs can be large (up to 2 MiB), and a system may limit the length of one
command-line argument. Pass a large container on standard input:

```
ycash-cli -stdin pqmultisig_decode < payment.ypmt
```

(`-stdin` reads one argument per line.)

## A 2-of-3, step by step

Alice, Bob and Carol share an address. Any two of them can spend from it.

### 1. Each person makes a key

```
alice$ ycash-cli pqmultisig_newkey
{ "address": "rqf2tVDcDiCv1rkjYDuyxrQmKPpe6jAdAHaKRaBFJqsdwojAnGHL4", "scheme": 2, "pubkey": "09…", "keyhash": "…", "index": 0 }
```

Bob and Carol do the same. Each sends their `rqf…` address to the others over a channel they trust. Use a fresh key for each
policy: reuse is safe for the signatures, but it links the coins in public.

### 2. Everyone makes the same address

```
$ ycash-cli pqmultisig_create 2 '["rqf2tVDcDiCv1rkjYDuyxrQmKPpe6jAdAHaKRaBFJqsdwojAnGHL4",
                                  "rqf3GFAQX1DyGJMZA2ppMoCpriZ2XiEJ9gd6D2u1qBn7o8eP1HJhx",
                                  "rqf4B9nKyV57BMRgimpMQe5CqRmZYddnWx4SHb1uXxi5VsDqrWYYU"]'
{
  "address": "rqk3hu6h6ZYezJauVy2Qg9GE218oU3hnt7RCjaU8G4toYWbis8r8A",
  "policyhash": "d123af0380a8583003619588ebfcfb19201a8ad2b611df3bfaae29ccb8e7ecaa",
  "scriptPubKey": "20d123af0380a8583003619588ebfcfb19201a8ad2b611df3bfaae29ccb8e7ecaa52c3",
  "scheme": 2, "k": 2, "n": 3,
  "keys": [ "rqf2tVDc…", "rqf3GFAQ…", "rqf4B9nK…" ],
  "record": { "type": "ycash-pqmultisig", "version": 1, "network": "regtest", "scheme": 2, "k": 2, "n": 3,
              "keys": [ "rqf2tVDc…", "rqf3GFAQ…", "rqf4B9nK…" ],
              "address": "rqk3hu6h6ZYezJauVy2Qg9GE218oU3hnt7RCjaU8G4toYWbis8r8A" },
  "spendsize": 3293
}
```

The order of the keys does not matter: the node sorts them. All three must get the same `rqk…` address. **Compare it in a
second way** (read it aloud on a call, say). Someone who swapped an address on its way would hold a seat. Nobody can see
that one person entered two keys: decide together who the three are.

`spendsize` is the size in bytes of one input that spends a coin of this address; the fee follows from it.

### 3. Everyone saves the record, before the address is used

The `record` is what a wallet needs to spend. **Without it the coins cannot be spent, even with all three seeds**: the
address is a hash, and a seed restores only its own key, not the others'. A backup is the seed (or the wallet file) **and**
the record. The record is not secret, but it shows who can sign together.

**Losing more than `n - k` keys is final.** In a 2-of-3, one lost key is safe and two are not: nobody can ever move the coins
again. Replace a lost key at once, while two keys are left: make a new policy and move the coins to it.

```
alice$ ycash-cli pqmultisig_import '{"type":"ycash-pqmultisig", …}'
```

### 4. Pay to the address

`rqk…` is an ordinary address for `sendtoaddress`, `sendmany`, `z_sendmany`, `z_mergetoaddress` and
`createrawtransaction`. The wallet counts the coins as watched, never as its spendable balance.

If someone pays the `rqf…` address of a co-signer key instead, the coins are safe: the wallet holds that key, and shows
and spends them as a plain post-quantum balance. Use the `rqk…` address for payments.

### 5. One person makes the payment

```
alice$ ycash-cli pqmultisig_newtx "rqk3hu6h…" '[{"address": "rqf2tVDc…", "amount": 0.3}]'
{ "container": "WVBNVAEC…", "fee": 0.0005, "inputs": 1, "change": 0.6995, "expiryheight": 1253, "need": 2, "have": 0 }
```

Change always goes back to the same `rqk…` address, as the last output. The transaction expires after 1,152 blocks (a day)
unless `expirydelta` says otherwise; if a person never signs, the coins are free again then.

### 6. Each signer reads it, then signs

```
bob$ ycash-cli pqmultisig_decode "WVBNVAEC…"
{
  "version": 1, "network": "regtest", "branchid": "50515231",
  "address": "rqk3hu6h6ZYezJauVy2Qg9GE218oU3hnt7RCjaU8G4toYWbis8r8A", "k": 2, "n": 3,
  "inputs":  [ { "txid": "257df4b3…", "vout": 0, "amount": 1.00000000 } ],
  "outputs": [ { "address": "rqf2tVDc…", "scriptPubKey": "20359e…52c2", "amount": 0.30000000, "ismultisigchange": false },
               { "address": "rqk3hu6h…", "scriptPubKey": "20d123…52c3", "amount": 0.69950000, "ismultisigchange": true } ],
  "fee": 0.00050000, "expiryheight": 500,
  "signers": [], "have": 0, "need": 2, "complete": false,
  "amounts": "checked"
}
```

Read every output, the fee and the expiry before you sign. `expiryheight` 0 means the transaction never expires.
`amounts` is `"checked"` when your node found every coin with the amount the container says. A wallet never signs a
container whose amounts it could not check: a signature commits to the amount of its own input only, so false amounts shown
in two sessions could hide a large fee.

```
bob$   ycash-cli pqmultisig_sign "WVBNVAEC…"      → a container with Bob's signature
carol$ ycash-cli pqmultisig_sign "WVBNVAEC…"      → a container with Carol's signature
```

More than `k` people may sign. A signer can also sign the container that another signer passed on.

### 7. Join the signatures, then send

```
$ ycash-cli pqmultisig_combine '["<Bob'"'"'s container>", "<Carol'"'"'s container>"]'
{ "container": "WVBNVAEC…", "have": 2, "need": 2, "complete": true }

$ ycash-cli pqmultisig_finalize "WVBNVAEC…" true
{ "hex": "0400008085202f89…", "txid": "…", "size": 3410, "complete": true, "sent": true }
```

The order of the containers in `combine` does not matter. `finalize` uses the valid signatures of the lowest key positions,
ignores invalid ones, and checks the scripts before it answers; without `true` it only shows the transaction.

**Do not build on an unconfirmed multisig spend.** Any signer can sign again, and every new signature gives the
transaction another txid until it is in a block.

## Errors

The error texts start with `pqmultisig-`; programs compare the part before `: `. The full list and the order in which each
call checks them are in section 4.3 of the specification. The ones a person meets most:

| Error | Meaning |
|---|---|
| `pqmultisig-k-not-relayable` | `k` above 5: no node would relay the spend |
| `pqmultisig-key-scheme` | an `sqs…` (SLH-DSA) or `sqb…` (Bonsai) address: multisig takes Falcon keys only |
| `pqmultisig-key-invalid` | not an `sqf…` address of this network or a Falcon public key |
| `pqmultisig-container-network` | a container of another network |
| `pqmultisig-container-shape` | a transaction that a container cannot hold (a lock time, a sequence, a shielded part, …) |
| `pqmultisig-amount-mismatch` | the node holds the coin with another amount: do not sign |
| `pqmultisig-branch-changed` | a network upgrade came in between: make the payment again |
| `pqmultisig-expired` | the transaction has expired: make the payment again |
| `pqmultisig-incomplete` | fewer than `k` valid signatures |
| `pqmultisig-signature-invalid` | a container holds a signature that does not verify; the text names its key |
