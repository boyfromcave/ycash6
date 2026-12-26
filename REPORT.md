# Report: bz-lane, ycash6, BZ-4 finished on the IN-8 wallet hooks

Branch `b7/bz-lane` (ycash6), cut from `b7/bz-wallet` (`e69abce18`) with `b7/in-wallet` (`a38804d`) merged into it
(merge `2e18f7e`; neither branch rewritten). Last work commit `3739707`; this report is one commit on top of it, on
`b7r/bz-lane-report`. Plan: workspace `docs/plans/beta7/sections/bonsai.md` BZ-4 (§4.3, §4.4), contract
`00-integration.md` §2.6 and IN-8. **Not BLOCKED.** No switch flipped (`pq::BonsaiBuilt()` stays false), no height set.

## Done

**Merge.** The only conflict was `src/wallet/pqbonsai.{h,cpp}` (IN-8's hook declarations with "not built" bodies
vs BZ-4's counters). Both kept: the hooks now have their Bonsai bodies, and BZ-4 uses IN-8's `CPQSigCountRecord`
(`wallet/walletdb.h`, fields `nUsed` / `fExact`) instead of its own second definition (it would not have compiled).

**Step 2 (IN-8 hooks filled, `src/wallet/pqbonsai.cpp`).** Every hook is gated on `PQBonsaiWalletBuilt()` =
`pq::BonsaiBuilt()` (plus a test-only override, `SetPQBonsaiWalletBuiltForTests`), so the node behaves as IN-8's stubs.
- `SetPQBonsaiKey`: `CPQKey::SetBonsai` in the record's mode; installs the process counter if none is set.
- `GetNewPQBonsaiKey`: next index = one past the highest own Bonsai key **in use** (= has a `pqsigcount` record), one
  index chain for both modes; takes the look-ahead key at that index if held, else derives and `CWallet::AddPQKey2`;
  writes the counter (0, exact); tops up. Refuses locked wallet, no seed, unknown mode.
- `TopUpPQBonsaiKeys`: `PQ_BONSAI_LOOKAHEAD` = 5 keys beyond the highest in use, in the mode of new keys
  (`-pqbonsaicustody`), held without a counter (`nKeyLookaheadGrowth` bumped as for schemes 1/2); then a pass over the
  wallet's transactions that gives a restore count to any own key whose chain signatures exceed its counter.
- `NotePQBonsaiKeyUsed`: a paid look-ahead key becomes a key in use with a restore count; look-ahead moves.
- `ExportPQBonsai` / `ImportPQBonsai`: dump line
  `pqbonsai=3:<mode>:<index>:<120 hex> <time> pqsigcount=<used>:<0|1> # owner=03<hash> [addr=…]`. Import takes that
  line or the bare text form (z_importpqkey), checks `owner=`/`addr=`, keeps the index only where the wallet's own seed
  makes the key (quantum review F-1), else `-1` and `SetHasExternalImports`; count = max(have, line, chain) + 1,024,
  not exact; a key read back that the wallet already counts at or above the line and the chain keeps its count.
- Counter: `CPQWalletBonsaiCounter` reads/writes `CWallet::mapPQSigCount` through `CWallet::SetPQSigCount` (written
  and flushed before return) under `cs_wallet` (no second lock, so no lock-order inversion with wallet callers); signs
  only for an own Bonsai key of the wallet with a record. `EnsurePQBonsaiCounter` installs the node wallet's one
  (resolves `pwalletMain` per call), so no call site in closed files was needed.
- `validateaddress` `pqsignatures` (§4.4): `PQBonsaiSignaturesOf`, called from the `CPQKeyID` visitor in
  `src/rpc/misc.cpp` (see deviations).

**Step 3 (count first):** unchanged from `b7/bz-wallet`, now also with the wallet's records. **Step 4 (restore):**
look-ahead + chain count + 1,024 not exact, through `TopUpPQBonsaiKeys`, `NotePQBonsaiKeyUsed`, `RestorePQBonsaiCount`,
and, before every signature, a comparison of the counter with the key's signatures in the wallet's transactions (more
there = another copy signed: count raised to chain + 1,024, not exact, then this signature counted).

**No shared signature (the run's rule).** `PQKeyMaySignShared(scheme)` (`src/pqkey.h`) is true for schemes 1 and 2
only; `CPQKey::SignShared` refuses a Bonsai key with `pqbonsai-no-shared-signature` before the counter is asked.

Files changed by this run: `src/wallet/pqbonsai.{h,cpp}`, `src/pqkey.{h,cpp}`, `src/rpc/misc.cpp`,
`src/test/pq_bonsai_wallet_tests.cpp`, `qa/rpc-tests/wallet_pq_bonsai.py`, `doc/pq-bonsai.md`.

## Tests run (this box, the task's build recipe) and results

| Test | Result |
|---|---|
| `test_bitcoin --run_test=pq_bonsai_wallet_tests,pq_bonsai_wallet_db_tests` (11 + 7 cases) | pass |
| `test_bitcoin` full suite (1,332 cases listed) | pass, "No errors detected" |
| `test/test_pq_hooks` | pass |
| `ycash-gtest --gtest_filter='*SaplingNoDeposit*:*PQ*:*Pq*'` (14) | pass |
| `qa/rpc-tests/wallet_pq_bonsai.py` with `YCASHD_BETA6` = released 6.25.0-beta6 linux x86_64 (tarball SHA-256 checked against the release's `SHA256SUMS`) | pass |
| `qa/rpc-tests/wallet_pq_records.py` (IN-8's) with `YCASHD_BETA6` | pass |
| `qa/rpc-tests/wallet_pq_address.py` | pass |

New suite `pq_bonsai_wallet_db_tests` (a real `CWallet` on the mock BDB, Bonsai paths forced on by the test override):
new key = index 0 of the wallet's seed, `pqkey2` and never `pqkey`, count 0 exact, look-ahead 1–5 held without counter,
next address takes look-ahead index 1, custody takes index 2 of the same chain; dump has one line per key in use;
import into another-seed wallet gives the same key ids (same addresses), index -1, counts + 1,024 not exact, re-import
keeps counts; import into the same-seed wallet keeps indexes and the next address is index 3; 10 malformed lines
REJECTED with nothing stored, non-Bonsai lines ignored, bare text form accepted, a time-0 dump line round-trips. Count
in the wallet file (read through a second DB handle) right after the signature exists = "kill between write and send",
and after reopening the wallet the count goes on; a key the wallet does not hold signs nothing. Test limit 3 refuses
the 4th (`pqbonsai-signature-limit`, nothing signed, count stays 3); injected signer fault → `pqbonsai-signer-fault`,
no signature, count used; 6 chain signatures vs 4 counted → 6 + 1,024 + 1, not exact; `pqsignatures` JSON. Restore
from seed: look-ahead 0–4, a paid key with 3 spends → 1,027 not exact, look-ahead to 7; a spent-only key counted by the
top-up pass; never lower; next address past every key in use. Encrypted wallet: `cpqkey2` only, locked → no new key,
no import, no signing key; unlocked → new key encrypted, counter written; reopened and unlocked → keys rebuild. No
shared signature: `SignShared` of a Bonsai key refused, count and disk unchanged; schemes 1/2 sign shared and verify;
`SignPQSharedGroups` over two coins of one Bonsai address marks none done and leaves the count. Without the override
every path does nothing and no counter is installed.

Functional: `getnewaddress "pqbonsai"` (both forms) now REFUSED with `pqbonsai-not-active` (IN-8 dispatch) below
`H_B`, below `H_U`, from `H_U` in this build, and on a node without a Bonsai height; a wallet with a hand-made Bonsai
`pqkey2` (role 0, vector key hd-0) and `pqsigcount` record loads in beta7 **and in 6.25.0-beta6** with the same
balances and next receive address as without them, both records kept; `z_exportwallet` writes the IN-8 warning and
not the seed.

## Deviations

1. **Shared signatures.** The run's instruction ("a Bonsai key never takes part in a shared signature") contradicts
   bonsai.md §4.6 ("Shared signature for several coins: yes") and 00-integration.md X-1. Implemented as a wallet rule
   only (consensus unchanged: a valid Bonsai group still verifies) and documented in `doc/pq-bonsai.md`. It binds
   SS-3 (`SignPQSharedGroups`, today a stub) and SS-4 (wallet sends), which must call `PQKeyMaySignShared` /
   `SignShared`; the test here will fail if SS-3 groups Bonsai inputs. Needs the lead architect's ruling and a plan
   edit. New error text `pqbonsai-no-shared-signature` is not in §4.4's list.
2. **`src/rpc/misc.cpp`** (not a BZ-4 file, no owner listed for it in §6): five lines in `validateaddress`'s
   `CPQKeyID` visitor for §4.4's `pqsignatures`, plus an include. Inert while Bonsai is not built.
3. **Counter installation** without a call site: `EnsurePQBonsaiCounter` from the hooks (key made, loaded through
   `MakePQKey2`, imported, topped up) instead of a call at wallet load in `wallet.cpp` / `init.cpp` (closed / SS-4's).
   The process counter is bound to `pwalletMain`; one wallet per process, as today.
4. **Look-ahead 5, not 20**, and in one mode only (the mode of new keys): Bonsai key setup is costly, custody much more,
   and the wallet sets a key up again at each `GetPQKey` and at load. A pool must restore with `-pqbonsaicustody` set.
5. **"In use" = has a `pqsigcount` record**: there is no Bonsai "issued" record in §2.6, so the counter record is the
   marker. One index chain for both modes (no seed is ever used in two modes).
6. The positive RPC path is still not reachable: `TopUpPQKeys`, `MarkPQKeyUsed` and `z_importpqkey` call the hooks only
   where `pq::BonsaiBuilt()` (IN-8), and the switch stays off as instructed. The wallet paths are therefore tested at
   unit level with `SetPQBonsaiWalletBuiltForTests`; `KeyIO` encodes no `rqb…` there, so the dump's `addr=` field is
   absent in those tests.

## Not verified

- Any running node making, importing, exporting or signing with a Bonsai key over RPC (needs `BonsaiBuilt()`), so also
  `validateaddress`'s `pqsignatures` at the RPC, spending Bonsai coins, and "the balances still add up" with Bonsai
  coins present (only: balances unchanged by the records, beta7 and beta6).
- A real kill of `ycashd` (the unit test reads the file through a second handle while the wallet is open).
- BZ-7 twin: `src/pqkey.{h,cpp}` changed again (`PQKeyMaySignShared`, `SignShared`), so ycash-dd's copy must follow
  or `qa/yellowback-cross-line.py` is red. ycash-dd is outside this session; the additions use no new include.
- Timing of key setup and signing per mode (BZ-2's measurement); the unit suite's custody import took ~18 s in total.
- `-salvagewallet` with Bonsai records; YecWallet UI.
