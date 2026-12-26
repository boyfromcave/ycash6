# Report: BZ-4, ycash6 wallet and RPC for Bonsai keys

Branch `b7/bz-wallet` (2 commits on `upgrade/pqready` at `e25b4502d`): `7f4beda75` (code and unit tests),
`e69abce18` (functional test, `doc/pq-bonsai.md`). Plan: workspace `docs/plans/beta7/sections/bonsai.md`, BZ-4,
§4.3 and §4.4; contract `00-integration.md`.

## Blocker found first

**IN-8 (ycash6 wallet hooks) is not merged, and no `b7/in-wallet` branch exists.** BZ-4 depends on it: IN-8 owns
`wallet.cpp`, `rpcwallet.cpp`, `walletdb.cpp`, `rpcdump.cpp`, `crypter.cpp` and `pqrecipient.*`, and it is the package
that loads and writes `pqkey2` / `cpqkey2` / `pqsigcount`, dispatches `getnewaddress "pqbonsai"` and has
`z_exportwallet` / `z_importwallet` call into `pqbonsai.cpp`. BZ-4 may change only its own files. So this run built
everything that fits in BZ-4's files, as the functions those hooks will call, and tested it at the unit level. The
RPC-level acceptance criteria that need the hooks are **not met** (list below).

## What was done

Files changed, all owned by BZ-4: `src/pqkey.{h,cpp}`, `src/wallet/pqbonsai.{h,cpp}`,
`src/test/pq_bonsai_wallet_tests.cpp`, `qa/rpc-tests/wallet_pq_bonsai.py`, `doc/pq-bonsai.md` (new).
`src/crypto/pq/sign.{h,cpp}` are not changed (see deviations).

- `DerivePQSeed` gives 60 bytes for scheme 3 (HKDF info `"Ycash PQ key" ‖ 0x03 ‖ index_be32`), 48 for schemes 1, 2.
- `CPQKey` has a mode (`pq::BonsaiMode`, part of the key and of `operator==`). `SetBonsai(seed60, index, mode)` makes a
  Bonsai key (seed is the secret, `SecretKey()` empty). `Set` still refuses scheme 3.
- `CPQKey::Sign` for Bonsai: first the process's `CPQSignatureCounter::Reserve` (writes and flushes the new count),
  then `pq::BonsaiSign` (two runs, compare, `is_canonical`), else nothing released. Errors `pqbonsai-signer-fault`
  (no counter, no record, failed write, signer fault) and `pqbonsai-signature-limit`. A count is never given back.
  A new `Sign(hash, sig, error)` overload; the old two-argument form calls it. A test-only stand-in signer
  (`SetPQBonsaiSignerForTests`) for the fault test.
- Text form `3:<mode>:<index>:<120 hex>` (`-1` for an imported key): `EncodePQBonsaiKeyText`, `DecodePQBonsaiKeyText`
  (strict: one form, no leading zeros, index ≤ 4294967294; on a node without Bonsai: "this node cannot make Bonsai keys").
- `wallet/pqbonsai.*`: `CPQSigCountRecord` (the `pqsigcount` value: version 1, used u64, exact bool);
  `CPQBonsaiCounters` (limits 2^21 / 2^28, a test limit, log warning at half, `AddNewKey`, `Restore` = chain
  signatures + 1,024 not exact and never lowering, `Load` merges to the larger count); `PQBonsaiNewKeyRefusal`
  (`pqbonsai-not-active` unless `IsPQFeatureUsable(BONSAI, next)`); `PQBonsaiNewKeyMode` (custody only under
  `-pqbonsaicustody`); `DerivePQBonsaiKey`; `CountPQBonsaiSignatures` (inputs whose scriptSig ends in `0x28 <pk> OP_1`);
  `PQBonsaiSignaturesJSON` (`{used, limit, mode, exact}`).
- Nothing switched on: `pq::BonsaiBuilt()` stays false; no height set anywhere.

## Tests run and results

Built on this box with the recipe of the task (see deviations for the two build fixes).

| Test | Result |
|---|---|
| `test_bitcoin --run_test=pq_bonsai_wallet_tests` (11 cases, new) | pass |
| `test_bitcoin` whole suite (1192 cases) | pass, "No errors detected" |
| `ycash-gtest --gtest_filter='*SaplingNoDeposit*:*PQ*:*Pq*'` (14) | pass |
| `qa/rpc-tests/wallet_pq_bonsai.py` (new) | pass |
| `qa/rpc-tests/wallet_pq_address.py` (existing, schemes 1 and 2 keys and import) | pass |

The 11 cases: seed → 60-byte seed → key → key hash → script → the three address encodings → text form equal
`pq_bonsai_vectors.json` for all six key rows, both modes; schemes 1 and 2 unchanged (48-byte seeds, `Set` refuses
scheme 3, `SetBonsai` refuses wrong lengths and modes); text round trip and 23 malformed texts REJECTED with the
key untouched; the wallet key reproduces the signature bytes of honest vector spends and they verify; count before
signature (no counter → refused, no record → refused, failed write → refused with count unchanged, "kill between
write and send" = signature discarded and a reloaded counter has the count, schemes 1/2 never ask the counter);
test limit 3 refuses the 4th signature, also after reload, and a loaded record at 2^21 refuses; injected signer fault
→ `pqbonsai-signer-fault`, no signature, count used; restore (chain count from a vector transaction, + 1,024, not
exact, never lowered, merge); record bytes; `pqbonsai-not-active` on mainnet params, without a height, below the
Bonsai height, below `H_U`, and in this build at every height (allowed from `H_U` only with `built` forced true);
`-pqbonsaicustody`.

The functional test checks refusals only: `getnewaddress "pqbonsai"` (both forms), `z_importpqkey` of a Bonsai text
and sends to `rqb…` are refused below `H_B`, below `H_U`, on a node without a Bonsai height and from `H_U` in this
build; `"pq"` / `"pqslh"` give `rqf…` / `rqs…`. The refusal **texts** are today's (unknown type, wrong `pqseed` form,
invalid address), not `pqbonsai-not-active`, because the dispatch is IN-8's.

## Deviations from the plan

1. **IN-8 missing** (above). Steps 2 (record hooks), 4 (the restore scan over the wallet and the look-ahead) and the
   RPC parts of 3 and 5 exist only as functions in `pqbonsai.*`, not wired.
2. `CPQKey::Set` keeps refusing scheme 3 and a new `SetBonsai` makes Bonsai keys. A plain extension of `Set` would
   have let today's `importwallet` `pqseed=3:<index>:<120 hex>` path and the `pqkey` loader accept scheme 3, and
   write a `pqkey` record that 6.25.0-beta6 calls corrupt (bonsai.md B3).
3. `src/crypto/pq/sign.{h,cpp}` not changed: `pq_crypto_tests` asserts `SeedSize(3) == 0`, and Bonsai goes through
   `crypto/pq/bonsai.h` with its mode. BZ-7 copies `sign.*` unchanged.
4. The counter is a process-wide hook (`SetPQSignatureCounter`), not a member of the key, because the keystore copies
   and rebuilds keys (`crypter.cpp` `DecryptPQKey`); IN-8 must set it at wallet load. The test writer is in memory
   with real serialization, not the wallet database.
5. Build: the second `./zcutil/build.sh -j4` re-entered depends with its default package list and failed on
   `download.z.cash` (403 at the proxy); it was rerun with the same depends options as the first step. `hexdump`
   was missing (`apt-get update && apt-get install -y bsdextrautils`).

## Not verified

- Every acceptance item that needs IN-8: dump and import through `z_exportwallet` / `z_importwallet` /
  `z_importpqkey`; a counter that survives a real kill of `ycashd`; `getnewaddress "pqbonsai"` giving `rqb…` and
  `validateaddress` `pqsignatures`; a 6.25.0-beta6 node opening such a wallet with the same balance; "the balances
  still add up". The positive branch of `wallet_pq_bonsai.py` is written but not reached.
- The twin: `qa/yellowback-cross-line.py` against ycash-dd. `src/pqkey.*` changed, so the cross-line identity check
  is red until BZ-7 copies them to ycash-dd's `b7/bz-wallet`. ycash-dd is outside this session's repositories, so
  that `pqkey.cpp` compiles there was not checked; it uses only headers it already used plus `crypto/pq/bonsai.h`
  (IN-4a's, identical on both lines) and standard headers.
- Restore counting over the chain (only the per-transaction function is tested); custody-mode signing in the wallet
  path (only key setup in custody mode is exercised: it is slow).
- No timing was measured in this package.
