# Run report: ms-wallet (beta7 MS-5, then MS-6a), ycash6

Base `upgrade/pqready` at `e25b4502d`. Work branch `b7/ms-wallet`: `56921db35` (MS-5), `1bae2ede6` (its fuzz corpus).
No switch was flipped and no activation height was set: `PQMultisigFormsBuilt()` stays false by default.

## MS-5: container and stateless RPCs (done)

- `src/pqmultisig_tx.{h,cpp}`: the container of spec 4.4 (reader, encoder, union, finalize), the record of 4.2
  (`MakeRecord`, `ReadRecord`) and the policy of `pqmultisig_create` (`CreatePolicy`), with the errors in the spec's order.
  Size checks come before allocation: the text bound before decoding, then the decoded bound; the number of signer records
  (at most 16, exact byte count) before any key is hashed.
- `src/rpc/pqmultisig.cpp`: `pqmultisig_create`, `_decode`, `_combine`, `_finalize`. decode and finalize check each input
  against the coin set and the mempool (`checked` / `unknown` / `pqmultisig-amount-mismatch`); finalize checks the branch ID
  and expiry against the next block, uses the k valid records of the lowest key index and runs `VerifyScript` with
  `STANDARD_SCRIPT_VERIFY_FLAGS | GetVaultScriptFlags(tip + 1)` before it answers; `send` goes through `AcceptToMemoryPool`.
- `src/test/pq_multisig_container_tests.cpp`: every `containers`, `large_containers`, `combines` (in every order of the
  inputs), `creates`, `records` and `policies` row of `pq_multisig_static.json`; own tests for the text and size bounds,
  17 records, sums that wrap 64 bits, each `-shape` refusal MS-5 names (nLockTime, sequence, duplicate outpoint, no outputs,
  expiry 500,000,000), another transaction / branch ID / tampered amount / tampered signature / trailing bytes,
  "k valid records with the lowest index, invalid ones ignored", and policy sigops 20k of every finalized spend.
  Suite `pq_multisig_container_rpc_tests` (TestChain100Setup) runs the four RPCs on a chain: amounts checked, unknown and
  mismatched, expired, branch changed, `send` below and at the first-use height (the spend reaches the mempool),
  `pqmultisig-not-active` with the forms off.
- `src/fuzzing/PQMultisigContainer/` (new target, harness, 103-file corpus written from the static file and replayed by the test).
- `doc/pq-multisig.md`: user document with a full 2-of-3 example, the `-stdin` note, backup and malleability warnings.

## MS-6a: wallet policies and keys (not done: blocked)

MS-6a depends on IN-8 (falcon-multisig.md §8, 00-integration.md §7), which has not been started on ycash6: no branch, no
pull request, and none of its hooks exist at `e25b4502d` (no `pqkey2` / `cpqkey2` / `pqmultisig` record types in
`walletdb.cpp`, no role-1 key storage, no `PQRecipientRefusal`, no `ExportPQMultisig` / `ImportPQMultisig` call sites, and
`RegisterPQMultisigWalletRPCCommands` is still "not called yet"). Every one of MS-6a's steps needs one of these, and the
files they live in are IN-8's (closed after it). Doing MS-6a now would mean doing IN-8 inside it, against the plan's
ownership rules, so nothing of MS-6a was written. `src/wallet/pqmultisig.*`, `src/wallet/rpcpqmultisig.cpp` and
`qa/rpc-tests/pq_multisig_wallet.py` are unchanged stubs. **Needed first: IN-8 on ycash6.**

## Tests run (this box, ycash6 built with the given recipe)

| Test | Result |
|---|---|
| `test_bitcoin --run_test=pq_multisig_container_tests,pq_multisig_container_rpc_tests` (13 cases) | pass |
| `test_bitcoin --run_test=pq_multisig_tests,pq_multisig_policy_tests,pq_forms_tests,rpc_tests` | pass |
| `test_bitcoin --run_test=rpc_table_tests` | pass (after taking the four registered names off its list) |
| `test/test_pq_hooks` (whole binary) | pass |
| `qa/yellowback-fuzz-budget.sh --check` | pass: 12 targets x 1200 s + 90 min = 330 of 330 min |
| Live regtest node (`-pqmultisigforms -pqfalcon`): `pqmultisig_decode` and `_finalize` of a vector container through `ycash-cli -stdin`, `_create`, `help` | pass; the finalized txid equals the vector's and the size is 3,410 bytes (spec 3.4) |

## Deviations from the plan

1. Every `pqmultisig_*` RPC refuses with `pqmultisig-not-active` while `PQMultisigFormsBuilt()` is false (the default here),
   before the spec's error order applies. The spec has no row for a node built without the forms.
2. `pqmultisig_decode` outputs carry `scriptPubKey` (hex) beside `address`, so an output the node cannot name (a Bonsai
   output without Bonsai) is still shown.
3. If finalize's own `VerifyScript` fails (for example Falcon not active at the next block, without `send`), the answer is
   `RPC_VERIFY_ERROR` `pqmultisig-signature-invalid: input i fails the script check: <script error>`; the spec names no code.
4. Two files outside MS-5's list were edited, each as its own text asks: `src/test/pq_hooks_forced.cpp` gains copies of
   `ParsePQMultisigPolicy`, `PQMultisigPolicyHash` and `PQMultisigSpendInputSize` (the container code calls them, and
   `test_pq_hooks` otherwise links the feature's object files and fails with duplicate symbols); `src/wallet/test/rpc_table_tests.cpp`
   takes `pqmultisig_create`, `_decode`, `_combine`, `_finalize` off `ROWS_NOT_REGISTERED_IN_THIS_BUILD`.
5. The corpus is added with `git add -f` past `.gitignore`'s `src/fuzzing/*/input`, as the other targets' corpora are.
6. Build: the second `./zcutil/build.sh` re-runs depends, so it needs the same `native_packages` / download overrides as the
   depends stage (otherwise it fetches `libtinfo5` from a blocked host); configure needs `hexdump` (`bsdextrautils`).

## Not verified

- The libFuzzer build of the new target (`zcutil/libfuzzer/libfuzzer-build.sh PQMultisigContainer`): only the corpus replay
  and 400 random mutations through the same harness in `test_bitcoin`.
- That the text bound comes before decoding and the 16-record limit before any key hash is tested by the errors and by
  reading the code, not by counting work.
- The full `test_bitcoin` run, the functional suites and the CI tiers. No functional script is MS-5's; the four RPCs are
  exercised on a chain in the unit suite and on a live node by hand.
- ycash-dd's twin (MS-8a) and the cross-line parity check (MS-8c); the YecWallet / YEW readers of the container.
- The fuzz budget is now exactly at the weekly job's limit: one more target needs the job split into a matrix.
