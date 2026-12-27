# Bonsai keys in the wallet

Bonsai (ZPQ-B2SB-160) is post-quantum scheme `0x03` of `OP_CHECKPQSIG`, for plain YEC only. This page is about the
keys: how the wallet makes, keeps, counts, exports and restores them. The rule (when a block may hold a Bonsai spend) is
in [`pqready.md`](pqready.md); the plan is the workspace's `docs/plans/beta7/sections/bonsai.md`, §4.3 and §4.4
(package BZ-4).

**State in this tree.** Bonsai is not switched on (`pq::BonsaiBuilt()` is false), and there is no mainnet Bonsai
height. The wallet hooks (00-integration.md IN-8) are merged and call into `src/wallet/pqbonsai.cpp`, but every
Bonsai path there is gated on `PQBonsaiWalletBuilt()`, which is `pq::BonsaiBuilt()`: so `getnewaddress "pqbonsai"`
is refused with `pqbonsai-not-active`, `z_importpqkey 3:…` is refused as an unknown scheme, `z_exportwallet` writes
a warning for Bonsai keys it holds and cannot export, and `z_importwallet` skips `pqbonsai=` lines, as an older node
does. The unit tests reach the wallet paths with a test-only override (`SetPQBonsaiWalletBuiltForTests`).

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
   `CPQWalletBonsaiCounter`) to count the signature. The counter writes the new count, the `pqsigcount` record of the key,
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

## Where the wallet keeps them

| Record | Holds |
|---|---|
| `pqkey2` / `cpqkey2` | the key: role 0 (own), its mode, its index (`-1` for an imported key), public key, seed (plain, or encrypted with the wallet) |
| `pqsigcount` | the counter of a key **in use**: version 1, `used`, `exact` |

6.25.0-beta6 skips both record types: it opens the wallet, does not see the Bonsai coins and keeps the records.

**Keys in use and the look-ahead.** A key is in use once it has a counter: when `getnewaddress "pqbonsai"` hands it
out (count 0, exact), when it is imported, or when the chain pays or spends it. The wallet also holds five keys of
its seed beyond the highest in use (`PQ_BONSAI_LOOKAHEAD`), without a counter, so that a wallet restored from its
seed sees their coins. Both modes share one index chain: an index in use in one mode is never handed out in the
other. The look-ahead is derived in the mode of new keys (custody only under `-pqbonsaicustody`), so a pool restores
with that option set.

**The process's counter.** `CPQKey::Sign` asks the counter set with `SetPQSignatureCounter`. The wallet's is
`CPQWalletBonsaiCounter`: it reads and writes the wallet's `pqsigcount` records (`CWallet::SetPQSigCount` writes and
flushes before it returns) under `cs_wallet`, and signs only for an own Bonsai key of the wallet that has a counter.
The hooks install the node wallet's counter when the first Bonsai key is made, loaded, imported or topped up
(`EnsurePQBonsaiCounter`), so the node needs no call site of its own.

## Restore and import

A key that is restored from the wallet seed (found by the look-ahead) or imported has no exact count. Its count is
the larger of what it had, what the dump line says and the signatures found on the chain, plus 1,024, marked
`exact: false`. A signature on the chain is an input whose scriptSig ends in the push of the key and `OP_1`
(`CountPQBonsaiSignatures`, over the wallet's transactions). A restore never lowers a count the wallet already has.

Before each signature the wallet's counter compares its count with the signatures of the key in the wallet's
transactions. More there than counted means another copy of the seed signed: the count becomes those signatures plus
1,024, not exact, and only then is the new signature counted.

**Dump line** (`z_exportwallet`, one per key in use, and per imported key):

    pqbonsai=3:<mode>:<index>:<120 hex> <time> pqsigcount=<used>:<exact 0|1> # owner=03<key hash> addr=<sqb…>

`z_importwallet` reads it back; `z_importpqkey` takes the text form `3:<mode>:<index>:<120 hex>` alone or the whole
line. A comment's `owner=` and `addr=` must name the key of the line. The index is kept only where the importing
wallet's own seed makes the key at it; otherwise the key is stored as imported (`-1`). The same key read back into
the wallet that holds it keeps its count when that count already covers the line and the chain.

## Shared signature

A Bonsai key takes part in a shared signature as Falcon and SLH-DSA keys do (a group of inputs of one address signed
once, `"ALL|PQSHARED"`; shared-signatures.md §2). `PQKeyMaySignShared(3)` is true. The wallet's sends
(`z_sendmany`, `z_mergetoaddress`, `sendtoaddress` and the other `CreateTransaction` callers) and `signrawtransaction`
with `"ALL|PQSHARED"` sign the coins of one Bonsai address with one signature: the first input carries it (7,945
bytes), each further input is empty (41 bytes). The group's signature is one count of the key's counter, stored before
the signature is made, as for a single signature; a key at its limit signs no group (`pqbonsai-signature-limit`).
`SignPQSharedGroups` forms a Bonsai group only where the signing flags carry the Bonsai rule
(`SCRIPT_VERIFY_PQ_BONSAI`); on a network without Bonsai nothing changes.

## RPC

| Call | Bonsai |
|---|---|
| `getnewaddress "pqbonsai"` | a new Bonsai address. Refused, `pqbonsai-not-active`, while `getblockchaininfo` `pqfeatures.bonsai.nextblock` is false: on a network without a Bonsai height (mainnet), below the first-use height `H_U`, and in a build without Bonsai (`PQBonsaiNewKeyRefusal`). `"pq"` never means Bonsai |
| `validateaddress`, `z_validateaddress`, `listaddresses`, `listunspent` | `pqscheme` 3, `pqschemename` `"Bonsai"` |
| `validateaddress` of an own key | `"pqsignatures": {"used": n, "limit": 2097152, "mode": "regular", "exact": bool}` (`PQBonsaiSignaturesJSON`); `exact` is false after a restore |
| value pools | `transparent_pq` includes Bonsai; `pq_by_scheme` has a row for scheme 3 where the network has a Bonsai height. No pool id `pq_bonsai` |
| errors | `pqbonsai-not-active`, `pqbonsai-signature-limit`, `pqbonsai-signer-fault` |

## Tests

- `src/test/pq_bonsai_wallet_tests.cpp`, suite `pq_bonsai_wallet_tests`: seed to key, key hash, script, address bytes
  and text form against `pq_bonsai_vectors.json` in both modes; schemes 1 and 2 unchanged; text form round trip and its
  refusals; the key reproduces the vectors' signature bytes; count before signature, a failed write, a kill between
  write and send, a test limit of 3, an injected signer fault, restore, the record format, when a new address may be
  made, and the custody option.
- the same file, suite `pq_bonsai_wallet_db_tests`, through a wallet and its file: new keys and the look-ahead, one
  index chain for both modes, dump and import (same keys, index kept only for the own seed, counts with the margin,
  refused lines), the count in the file before the signature exists and after a reload, the limit and a signer fault
  with the wallet's counter, another copy's signatures on the chain, restore from the seed, an encrypted wallet,
  `validateaddress`'s object, one count per shared signature (a group of three coins, the limit), and that nothing
  happens without Bonsai.
- `qa/rpc-tests/wallet_pq_bonsai.py`: the refusals at the RPC, below and above `H_U` and on a node without a Bonsai
  height; `"pq"` is never Bonsai; a wallet with a hand-made Bonsai key and counter loads with the same balances and
  next receive address, keeps the records and warns in its dump, also in 6.25.0-beta6 (`YCASHD_BETA6`).
  Where Bonsai is usable, `z_mergetoaddress` of three coins of one Bonsai address and `signrawtransaction`
  `"ALL|PQSHARED"` of two each make one group, are mined, and move the count by 1.

## Not verified

- Every RPC path that makes, imports, exports or signs with a Bonsai key in a running node: they need Bonsai switched
  on (`pq::BonsaiBuilt()`), which this tree does not do. They are tested at the unit level only.
- A real kill of `ycashd` between the write of a count and the send (the unit test reads the file while the wallet
  holds it).
- Key setup in custody mode takes much longer than in regular mode (the key's top tree has 65,536 one-time keys
  instead of 512), and the wallet sets a key up again at each signature and at load. Whether to hold set-up keys in
  memory is open (bonsai.md BZ-2).
