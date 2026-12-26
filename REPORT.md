CHANGES NEEDED

# Review ms-container-R: MS-5 (Falcon multisig container and stateless RPCs)

- Branch reviewed: ycash6 `b7/ms-wallet` at `1bae2ede6cec60b5ac3ca3d9e5acf210db516791`, base `upgrade/pqready` `e25b4502d`.
  The two MS-5 commits are `56921db` (codec, RPCs, tests, doc) and `1bae2ed` (fuzz corpus). MS-6a is out of scope.
- Plan: workspace `upgrade/pqready` `94ec53f`, `docs/plans/beta7/sections/falcon-multisig.md` MS-5, sections 4.3 and 4.4;
  the reference model `scripts/pq_multisig.py` and its vectors `scripts/data/pq_multisig_static.json`.
- Verdict in short: the codec and the four RPCs are correct, and I found no defect in them. One security step of MS-5
  (step 4: `finalize` runs `VerifyScript` before it answers) is in the code but no test covers it. Planted fault 5
  shows this. I ask for one test, and I recommend changing one error text. Both changes are small.

## Build and tests

- Built with the brief's depends and build commands (`DEPENDS_OK`, then `BUILD_OK`). Toolchain: clang 22.1.7, boost 1.91.0, libsodium 1.0.20.
- `test_bitcoin --run_test=pq_multisig_container_tests,pq_multisig_container_rpc_tests`: all 13 cases pass
  (container_vectors, large_container_vectors, combine_vectors, create_vectors, record_vectors, text_and_size_bounds,
  records_and_sums, shape_refusals, tampered_containers_and_finalize, fuzz_seeds, fuzz_corpus_files,
  fuzz_random_changes, stateless_rpcs).
- `rpc_table_tests` (5 cases) pass. The four MS-5 names are off `ROWS_NOT_REGISTERED_IN_THIS_BUILD`, and the six wallet
  names are still on it.
- Related suites pass: `rpc_tests`, `rpc_wallet_tests`, `pq_multisig_tests`, `pq_multisig_policy_tests`, and the whole
  `test_pq_hooks` binary (which links the new `pq_hooks_forced.cpp` hooks).
- The vector file in ycash6 (`src/test/data/pq_multisig_static.json`) has the same bytes as the workspace copy
  (SHA-256 `d027bf3c…11d7`). `python3 scripts/pq_multisig.py check --ycash6 <tree>` regenerates it from the
  reference model: "548 checks pass".

## Byte-for-byte equality with the reference

- `container_vectors` decodes all 103 `containers` rows and checks each error code against the file. That covers the
  two-fault rows, which fix the order of the checks. For every row that reads, the test re-encodes it and compares the
  text with the file's (`c.Encode() == text`). It also compares the decode fields, the validity of each signer, and for
  rows that finalize, the finalized hex and txid with the reference's `hex` and `txid`.
- `large_container_vectors` checks the size and SHA-256 of each recipe against the reference. That includes both
  sides of the 2 MiB bound and the 64-bit wrap sums.
- `combine_vectors` checks every permutation of every `combines` row against the reference's result bytes.
- I read `DecodeContainer` side by side with `Container.decode` in the reference. The row order is the same: text
  bound, base64, decoded bound, canonical base64 and magic, version, minimum size and checksum, network, branch ID,
  tx length, shape, then policy, amounts and signers. `ReadTx` also re-serializes the transaction and compares it with
  the input, so a tx accepted as input is written back as the same bytes.
- The C++ `Combine` keeps the smallest record for each key, as the reference does. Spec 4.4 says "the first is kept",
  but that conflicts with the acceptance criterion that every order gives the same bytes. The code follows the
  reference, which is right. The spec sentence should be corrected (workspace doc, not this branch).

## Acceptance criteria and rejected cases

- Every `containers` row decodes or fails with the named error, in the spec's order: met (above).
- Text bound 2,796,204 characters and 2 MiB decoded: met (`text_and_size_bounds`). The text length is checked before
  base64 is decoded. The binary length is checked before anything else is parsed. The tx and policy lengths are checked
  against what is left before they are copied (`Reader::Var`). The amount count and signer count are bounded before the
  loops (`nIn > Left()/8`, and `m` against `Left()/recordSize`).
- 16 records at most: met (17 made-up records give `malformed`). Sums that would overflow 64 bits: met.
  `MoneyAdd` checks each value and each partial sum. Tested on amounts (INT64_MAX + 2, MAX_MONEY + MAX_MONEY) and on
  outputs.
- `finalize` uses the k valid records with the lowest key index and ignores invalid ones: met
  (`tampered_containers_and_finalize`, the three-signer case with key 0 invalid). Policy sigops of a spend = 20k:
  checked for every row that finalizes.
- Refused as `-shape`: nLockTime other than 0 (1, and a date), sequence 0 and 0xfffffffe, a duplicate outpoint, no
  outputs, expiry 500,000,000 or more: all met (`shape_refusals`, plus the static rows).
- Combine gives the same bytes in every order: met.
- Each rejected case is covered:
  - another transaction, another branch ID, a tampered amount: `container-mismatch`;
  - a tampered signature: `signature-invalid`, naming the key;
  - a Sapling output, spend or value balance: `shape` (static rows);
  - trailing bytes: `malformed`;
  - an expired transaction: `finalize` gives `expired`, while `decode` and `combine` still read it.
- The fuzz target runs clean on its starting corpus: met. `fuzz_corpus_files` runs every file in `input/` and
  `crashes/`, and checks that the corpus matches the static file exactly.
- `finalize` never signs. The file has no keystore or wallet access and no `pq::Sign` call. The only signing in the
  diff is in the tests. It checks the branch ID against the next block, then expiry (the boundary is
  `expiry < next`, which matches `IsExpiredTx`), then amounts against the coin set and mempool. After that it calls
  `Finalize` and runs `VerifyScript` with `STANDARD_SCRIPT_VERIFY_FLAGS | GetVaultScriptFlags(next)` on every input.
  Only then does it call `AcceptToMemoryPool`, and only when `send` is true. `send` defaults to false.
- No stubs or placeholders: none of the four IN-2a stubs is left, and there are no TODO, FIXME or placeholder strings
  in the owned files. The four RPCs are registered in category `pqmultisig`, with full help text.
- The user document has a full 2-of-3 example and the `ycash-cli -stdin` advice, as step 5 asks.

## Planted faults (one at a time; tree restored after each)

| # | Where | Fault | Result |
|---|---|---|---|
| 1 | codec, `Reader::CompactSize` | non-minimal compactSize accepted | **caught**: 4 failures (the "transaction length not minimal" row, a two-fault row, fuzz_seeds, fuzz_corpus_files) |
| 2 | codec, `DecodeContainer` | trailing bytes after the signers accepted (`!=` → `<`) | **caught**: 4 failures ("a byte after the signers" row, the tampered test, both fuzz corpus tests) |
| 3 | codec, `Combine` | keeps the first record for a key instead of the smallest | **caught**: combine_vectors, in every row with two valid records for one key |
| 4 | finalize, `Finalize` | uses the first k records without skipping invalid ones | **caught**: container_vectors finalize rows, the tampered test's script check and scriptSig check |
| 5 | finalize RPC, `pqmultisig_finalize` | `VerifyScript` loop disabled (`if (false && !VerifyScript(...))`) | **survived**: all 13 cases pass |

## Findings

1. **[Required] Fault 5 survives: no test covers finalize's script check.** MS-5 step 4 and the brief both name this
   check. It is not just a backstop behind `Validity()`: it can be reached on its own. I added a temporary probe to
   `stateless_rpcs` that sets `-pqfalconheight=500` while PQREADY stays active at 101, then calls
   `pqmultisig_finalize full`. The unmodified code refuses with `pqmultisig-signature-invalid`, the script check
   failing with the scheme error. With fault 5 planted, the RPC returns `complete: true` and a transaction that no
   block accepts. The probe was not committed. Please add that case, or another case that only `VerifyScript` refuses,
   to `pq_multisig_container_rpc_tests`.
2. **[Recommended] The wrong error for "Falcon not active at the next block" without `send`.** In the case above,
   `finalize` answers `pqmultisig-signature-invalid` (`RPC_VERIFY_ERROR`), which tells the user a signature is bad.
   Spec 4.3 has `pqmultisig-not-active` for this. Checking `IsPQFeatureUsable(MULTISIG, next)` only matters when
   `send` is true. Without `send`, the clearer answer is `not-active` before the script check, or a check that maps
   the script check's scheme error to it.
3. **[Recommended] `finalize` does not report its amount check.** It calls `CheckAmounts(c)` and throws on a
   mismatch, but when the coins are not found it discards the "unknown" result silently. The `VerifyScript` it then
   runs uses the container's own amounts. A `complete: true` answer can therefore carry a transaction that only fails
   on chain. MS-5's risk line says "never trust an amount from a container without saying so in the result". Spec
   4.3's result for `finalize` has no field for this, so adding `amounts` to the result needs a spec change (and an
   RPC contract row) first. Please raise it with the spec owner. It does not block MS-5 alone.
4. **[Nit, doc]** In `doc/pq-multisig.md`, step 5 shows `newtx` returning `expiryheight` 1253, but the `decode` of
   the same container in step 6 shows 500 (the static vector). Please make the example consistent.
5. **[Nit, tests]** The `Forms off(false)` block checks `not-active` for `decode` and `finalize` only. `create` and
   `combine` take the same `RequireForms()` path, but no test covers them.
6. **[Note, spec]** Spec 4.4's sentence "If two inputs give different valid records for one key, the first is kept"
   should say "the smallest is kept", as the reference and the code do.
7. **[Note]** `decode` outputs carry an extra `scriptPubKey` field beyond spec 4.3's `{address, amount,
   ismultisigchange}`, and `ismultisigchange` marks any output that pays the policy script, not only the last one.
   Both are harmless additions, but clients reading the contract should know about them.
8. **[Note, security]** The parser holds up for a file from another person. A forged length never makes it allocate
   more than the 2 MiB already decoded. Every exception from tx parsing (C++ or the Rust Sapling bundle) becomes
   `-shape`. Validity costs at most about 3,000 Falcon verifications per 2 MiB container. No parse leaves partial
   state behind.

Fault results, the probe outputs and the build log were checked in the session that produced this report. No source
file is changed on this branch: this commit adds only REPORT.md.
