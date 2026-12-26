# Bonsai keys in the wallet

Bonsai (ZPQ-B2SB-160) is post-quantum scheme `0x03` of `OP_CHECKPQSIG`, for plain YEC only. This page is about the
keys: how the wallet makes, keeps, counts, exports and restores them. The rule (when a block may hold a Bonsai spend) is
in [`pqready.md`](pqready.md); the plan is the workspace's `docs/plans/beta7/sections/bonsai.md`, §4.3 and §4.4
(package BZ-4).

**State in this tree.** Bonsai is not switched on (`pq::BonsaiBuilt()` is false), and the wallet hooks that read and
write the new records and dispatch `getnewaddress "pqbonsai"` (00-integration.md IN-8) are not merged. So no RPC makes
or imports a Bonsai key yet: `getnewaddress "pqbonsai"` and `z_importpqkey 3:…` are refused at every height. What
exists is the key itself (`src/pqkey.*`), and the wallet's counter, limits, restore count and gating
(`src/wallet/pqbonsai.*`), which those hooks call. There is no mainnet Bonsai height.

## The key

| Item | Value |
|---|---|
| Seed | 60 bytes: `HKDF-SHA256(wallet seed, salt "", info = "Ycash PQ key" ‖ 0x03 ‖ index:4 big-endian, L = 60)` (`DerivePQSeed`). Bytes 0 to 39 are the secret, 40 to 59 the public seed. The seed is the secret: there is no separate secret key |
| Mode | `0` regular, at most 2^21 = 2,097,152 signatures; `1` custody, at most 2^28 = 268,435,456. **The mode is part of the key**: one seed gives another public key, key hash and address in each mode |
| Default | regular. A new key is in custody mode only under `-pqbonsaicustody` (for pools). Otherwise a custody key comes in only by import |
| Public key, signature | 40 bytes, 7,812 bytes; signing is deterministic |
| Address | `sqb…` (main), `tqb…` (test), `rqb…` (regtest): `keyHash = SHA256(0x03 ‖ pk)` |
| Text form | `3:<mode>:<index>:<120 hex>`, for wallet exports and `z_importpqkey`. The index is `-1` for a key not derived from this wallet's seed |

`pq::IsKnownScheme` stays `{1, 2}`: a Bonsai key never owns a vault, holds YED or pays a price tag. `CPQKey::Set`
refuses scheme 3, so no code that stores keys of schemes 1 and 2 (the `pqkey` record, which 6.25.0-beta6 reads, and
which it calls corrupt if it finds scheme 3 there) can get one by mistake; Bonsai keys are made with
`CPQKey::SetBonsai` and kept in the new record types `pqkey2` / `cpqkey2`. A node without Bonsai (ycash-dd, where
`pq::BonsaiKeyGen` answers false) cannot make or import a Bonsai key: `DecodePQBonsaiKeyText` says "this node cannot
make Bonsai keys".

## The signature counter

A Bonsai key can make only a limited number of signatures. Past the limit, or with a counter that was set back, one
more signature brings a forgery within reach. So:

1. **Count first.** `CPQKey::Sign` asks the process's counter (`SetPQSignatureCounter`, the wallet's
   `CPQBonsaiCounters`) to count the signature. The counter writes the new count, the `pqsigcount` record of the key,
   and the writer flushes it to disk before it returns. Only then is the count kept in memory.
2. **Then sign twice and compare, then check that the signature is canonical, then release it** (`pq::BonsaiSign`).
   A mismatch is `pqbonsai-signer-fault`, and nothing is released.
3. A count once written is never given back, also when signing fails after it. So a kill between the write and the
   send loses one signature of the budget, never more.

| Situation | Result |
|---|---|
| no counter in the process, or the key has no `pqsigcount` record | `pqbonsai-signer-fault`, nothing signed |
| the write of the new count fails | `pqbonsai-signer-fault`, nothing signed, count unchanged |
| the count has reached the limit | `pqbonsai-signature-limit`, nothing signed |
| half the limit reached | a warning in the log: move the coins to a new key |

The `pqsigcount` record (`CPQSigCountRecord`): version (4 bytes, 1), `used` (8 bytes), `exact` (1 byte), keyed by the
key's `CPQKeyID`. Two records of one key keep the larger count, and are exact only if both are.

**Two copies of one seed count separately.** A seed that is in two wallets (a backup that is used, a second device)
has two counters, and each knows only its own signatures. Together they may pass the limit. Use one seed in one place;
the fast testnet is where this is learned, not mainnet.

## Restore and import

A key that is restored from the wallet seed (derived with the look-ahead) or imported has no exact count. Its count
is the signatures found on the chain, plus 1,024, marked `exact: false`. A signature on the chain is an input whose
scriptSig ends in the push of the key and `OP_1` (`CountPQBonsaiSignatures`; a member of a shared group has an empty
scriptSig and made no signature of its own). A restore never lowers a count the wallet already has.

## RPC

| Call | Bonsai |
|---|---|
| `getnewaddress "pqbonsai"` | a new Bonsai address. Refused, `pqbonsai-not-active`, while `getblockchaininfo` `pqfeatures.bonsai.nextblock` is false: on a network without a Bonsai height (mainnet), below the first-use height `H_U`, and in a build without Bonsai (`PQBonsaiNewKeyRefusal`). `"pq"` never means Bonsai |
| `validateaddress`, `z_validateaddress`, `listaddresses`, `listunspent` | `pqscheme` 3, `pqschemename` `"Bonsai"` |
| `validateaddress` of an own key | `"pqsignatures": {"used": n, "limit": 2097152, "mode": "regular", "exact": bool}` (`PQBonsaiSignaturesJSON`); `exact` is false after a restore |
| value pools | `transparent_pq` includes Bonsai; `pq_by_scheme` has a row for scheme 3 where the network has a Bonsai height. No pool id `pq_bonsai` |
| errors | `pqbonsai-not-active`, `pqbonsai-signature-limit`, `pqbonsai-signer-fault` |

## Tests

- `src/test/pq_bonsai_wallet_tests.cpp`: seed to key, key hash, script, address bytes and text form against
  `pq_bonsai_vectors.json` in both modes; schemes 1 and 2 unchanged; text form round trip and its refusals; the
  wallet key reproduces the vectors' signature bytes; count before signature, a failed write, a kill between write and
  send, a test limit of 3 that refuses the 4th signature, an injected signer fault, restore, the record format, when a
  new address may be made, and the custody option.
- `qa/rpc-tests/wallet_pq_bonsai.py`: the refusals at the RPC, below and above `H_U` and on a node without a Bonsai
  height; `"pq"` is never Bonsai.

## Not verified

- The record handling in the wallet file (`pqkey2`, `cpqkey2`, `pqsigcount`: load, write and flush, encryption,
  salvage), the `getnewaddress "pqbonsai"` dispatch, `validateaddress`'s `pqsignatures`, and export and import through
  `z_exportwallet` / `z_importwallet` / `z_importpqkey`: they are IN-8's hooks, not in this tree. So: dump and import
  through the RPC, a counter that survives a real kill of `ycashd`, and a 6.25.0-beta6 node that opens such a wallet,
  are untested.
- Key setup in custody mode takes much longer than in regular mode (the key's top tree has 65,536 one-time keys
  instead of 512). Whether the wallet should hold set-up keys in memory is open (bonsai.md BZ-2).
