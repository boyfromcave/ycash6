CHANGES NEEDED

# Review B of b7/bz-rule at b01ca7be4a78c1571e54279939e9dbf4eb071953

Builds, planted faults, adversarial inputs, fuzzing. Base f325d25803eb8920ee800b1a4a216a492097b6a6. Machine: 4 cores, x86_64 Linux.

One "should" finding holds the approval (finding 1). It is about the history test, not about the rule.
No fault in the Bonsai rule was found. All tests pass. The report's scratch numbers reproduce. Four fuzz runs of ten minutes found no crash.

## Findings

1. **should** - `qa/rpc-tests/pq_bonsai_history.py:74` (use at `:203-204`, only guard at `:206`): the test never checks that `YCASHD_BETA6` is the released binary.
   - The script does not download anything and holds no SHA-256. It starts whatever file the variable names. The hash check in the report was done by hand.
   - The only guard is `'bonsai' not in ...pqfeatures`. Every build without a Bonsai height passes it, this branch included.
   - The printed version cannot tell them apart either: this branch also reports `/YcashCpp:6.25.0-beta6/`.
   - Concrete input: `YCASHD_BETA6=<this branch's own pushed-state ycashd>`, nodes 1 and 2 with the switch on. Result: `Tests successful`, exit 0, "163 blocks", "20 refused", "11 accepted", the same text as with the real release. Run here.
   - Why it matters: this test is the proof that no block of the old rule becomes invalid. With a wrong file it compares the code with itself and says "the old rule".
   - Fix: hash the file named by `YCASHD_BETA6`, compare with a pinned value, fail on a difference, print the hash. For the x86_64 Linux release the `ycashd` file is
     `99021abedb759c8568c2f4dded6ac92424dfbae2e2a48013fa7a0cff06e7e9ed`; its archive is `9b54f79e932505fefd811dc097c28b5d8be510057bd4f837ceef8c8360378191`.
   - With the right binary the proof holds: I ran it so, in both states (below).

2. **nit** - `qa/kogany-mixed-shards.txt:344-345`: both scripts are still listed as "not-written: an empty script; the package that writes it settles its group". This package writes them. The reason is now false. #258 changed its own row when it wrote `pq_shared_blocks`. The report's "Nothing is needed" list does not name this file.

3. **nit** - `src/test/pq_bonsai_rule_tests.cpp` (no case): the leading zero bit of the one-time digits (fault 41) and the top bit of the key position (fault 34) are not covered by the new suite. The base suite `pq_bonsai_tests/library_known_answers` catches both, so nothing is open. A custody vector with a position at or above 2^31 in `spends` would cover the second one through the script path.

## Terms: the scheme has no index field

The task asks for faults and inputs on an "index". A Bonsai signature carries no index.
- The verifier takes the 32-bit key position from the message digest. Every 32-bit value is a legal position (heights 8 + 8 + 16). There is no limit to be off by one, and no value is out of range.
- The verifier has no state. It cannot see a reused position. The limit of 2^21 or 2^28 signatures is the wallet's, and is not in this diff.
- A tree node cannot be "not checked" alone: the verifier recomputes the root, so skipping a node refuses honest signatures too (fault 38).
So I planted the nearest faults (33 to 36, 38, 39, 31, 32) and put the values 2^20, 2^20 - 1 and 2^32 - 1 where a signature has 4-byte words: the randomizer, which selects the position, and the counter of each layer.

## Planted faults

Scratch state (switch on), never committed. All faults were compiled into one binary, and an environment variable switched on exactly one per run; with none set the binary gives the scratch results.
Faults 31 to 44 are in a scratch copy of the crate `zpq-blake2-160` 0.4.0 (SHA-256 of the archive as in `Cargo.lock`). "rule" is `pq_bonsai_rule_tests`. Counts of my own scratch case are left out.

| No. | File | Fault | Caught by (pq_bonsai_rule_tests unless named) |
|---|---|---|---|
| 1 | interpreter.cpp | flag 14 not required | vectors_through_the_script_path, vectors_under_the_flags_of_a_height, nothing_on_mainnet_parameters, fuzz_seeds, fuzz_random_inputs |
| 2 | interpreter.cpp | scheme byte not checked (unknown byte taken as 3) | vectors_through_the_script_path, vectors_under_the_flags_of_a_height, fuzz_seeds, fuzz_random_inputs |
| 3 | interpreter.cpp | scheme element of more than one byte accepted | fuzz_seeds (scheme_two_bytes), fuzz_random_inputs |
| 4 | interpreter.cpp | signature length not checked | both vectors cases, fuzz_seeds, fuzz_random_inputs |
| 5 | interpreter.cpp | public key length not checked | both vectors cases, fuzz_seeds, fuzz_random_inputs |
| 6 | interpreter.cpp | key hash not compared | both vectors cases |
| 7 | interpreter.cpp | key hash made with scheme byte 1 | both vectors cases, fuzz_seeds, fuzz_random_inputs |
| 11 | interpreter.cpp | chunk count limit one too high | fuzz_seeds (signature_count_17), fuzz_random_inputs |
| 12 | interpreter.cpp | chunk count limit one too low | both vectors cases, fuzz_seeds, fuzz_random_inputs |
| 13 | interpreter.cpp | a second check in one script accepted | both vectors cases (two-checks), fuzz_seeds, fuzz_random_inputs |
| 14 | interpreter.cpp | count element of two bytes accepted | fuzz_random_inputs only |
| 15 | interpreter.cpp | short inner chunk accepted | both vectors cases, fuzz_seeds, fuzz_random_inputs |
| 16 | interpreter.cpp | hash type not checked under STRICTENC | vectors_through_the_script_path, fuzz_seeds, fuzz_random_inputs |
| 17 | interpreter.cpp | key hash length not checked | fuzz_seeds (key_hash_31, key_hash_33), fuzz_random_inputs |
| 10 | main.cpp | height compared with `>` | vectors_under_the_flags_of_a_height, vector_keys_and_addresses, both coinbase cases |
| 20 | main.cpp | height active one block early | vectors_under_the_flags_of_a_height, coinbase_with_the_height_above_step_1 |
| 18 | bonsai.cpp | digest in reverse byte order | both vectors cases, fuzz_seeds, fuzz_random_inputs |
| 19 | bonsai.cpp | last digest byte not bound | both vectors cases, fuzz_seeds, fuzz_random_inputs |
| 8 | bonsai.cpp | public key length not checked | **SURVIVED**, no verdict changes (see below) |
| 9 | bonsai.cpp | signature length not checked | **SURVIVED**, no verdict changes |
| 21 | bonsai.rs | context `ZcashT` | both vectors cases, fuzz_seeds, fuzz_random_inputs |
| 22 | bonsai.rs | empty context | both vectors cases, fuzz_seeds, fuzz_random_inputs |
| 23 | bonsai.rs | `ZcashT` accepted beside `YcashT` | both vectors cases (context-zcash) |
| 24 | bonsai.rs | only the smallest counter accepted | both vectors cases (the three second-counter rows) |
| 25 | bonsai.rs | longer signature cut to 7,812 bytes and accepted | **SURVIVED**, no verdict changes |
| 26 | bonsai.rs | longer key cut to 40 bytes and accepted | **SURVIVED**, no verdict changes |
| 27 | all layers | both lengths unchecked in interpreter, scheme.cpp, bonsai.cpp and bonsai.rs together | both vectors cases, fuzz_seeds, fuzz_random_inputs |
| 31 | crate | last byte of the root not compared | both vectors cases (root-last-byte) |
| 32 | crate | first byte of the root not compared | both vectors cases (root-first-byte) |
| 33 | crate | position 2^32 - 1 refused (limit off by one) | **SURVIVED** |
| 34 | crate | top bit of the position dropped | not by the rule suite; `pq_bonsai_tests/library_known_answers` (custody-high-position) |
| 35 | crate | position cut to 25 bits | both vectors cases (all-custody) |
| 36 | crate | position at or above 2^20 refused | both vectors cases, fuzz_seeds, fuzz_random_inputs |
| 38 | crate | last path node of the top tree skipped | both vectors cases, fuzz_seeds, fuzz_random_inputs |
| 39 | crate | position off by one | both vectors cases, fuzz_seeds, fuzz_random_inputs |
| 41 | crate | leading zero bit of the digits not checked | not by the rule suite; `pq_bonsai_tests/library_known_answers` (high-bit-bottom, -middle, -top) |
| 42 | crate | digit sum not checked | both vectors cases (digit-sum-233-layer-2) |
| 43 | crate | digit sum `>= 232` | both vectors cases (digit-sum-233-layer-2) |
| 44 | crate | wrong hash domain in the message digest | both vectors cases |

39 faults: 34 caught, 5 survived the rule suite and the base suite `pq_bonsai_tests`.
- 8, 9, 25, 26: each length is checked in four places (interpreter, `scheme.cpp`, `bonsai.cpp`, crate). One check alone can go and every verdict stays. Fault 27 removes them together and is caught. Not a gap.
- 33: one position in 2^32. To hit it a test needs about 2^32 signatures. Not practical. The verifier has no such limit in its code.

## Adversarial inputs

A scratch unit case, not committed: 23,701 inputs built from the row `all-regular` and the other accepted rows, each through `VerifyScript` with the checker of blocks, switch on. No input was accepted that should be refused. No crash.

- Signature of every length from 0 to 8,900 bytes, chunked canonically: all but 7,813 refused, size error, or chunk error for 0 and above 8,320. Also cut or padded before the hash type: refused.
- Key of every length from 0 to 1,100 bytes, the output committed to those bytes: all but 40 refused. A push of 521 bytes: refused.
- One changed bit in each of the 7,812 signature bytes: all refused. Each of the 40 key bytes, with the output committed to the old and to the changed key: all refused.
- 0, 1, 2^20 - 1, 2^20, 2^21 - 1, 2^21, 2^28, 2^31 - 1, 2^31 and 2^32 - 1, both byte orders, in two words of the randomizer and in the counter of each layer: all refused. 4,096 random randomizers: all refused.
- All bytes 0x00, 0xff, 0x01 or 0x80 as signature, as key, and as both: all refused.
- A valid signature under another key and for another message: 208 ordered pairs of accepted rows. 156 are pairs of different spends: refused, but for one direction, which is right. The signature of `hash-type-none` is also valid in `hash-type-single-no-output`: same inputs, other outputs, and SIGHASH_NONE does not sign the outputs. The other 52 pairs are signatures of one same spend.
- Extra stack items: at the bottom accepted, as for schemes 1 and 2 (no clean-stack rule in blocks); at every other place refused. 900 extra items at the bottom: accepted; 980: stack size error. Each item left out and each pair of neighbours swapped: refused. Every other value of the two count bytes: refused.
- Every scheme byte from 0 to 255, with the key hash made for that byte and for 3: only 3 accepted.
- Empty scriptSig: refused, with the shared-signature error, not the stack error. My own expectation was wrong there; the refusal is right.

## What ran

Pushed state, head b01ca7be4:

| Suite | Result |
|---|---|
| `src/test/test_bitcoin` (whole) | 1158 of 1158 cases, 56,360,673 assertions, no errors |
| `pq_bonsai_rule_tests` | 14 of 14 |
| `src/test/test_pq_hooks` | 30 of 30 |
| `pq_bonsai_rule.py` | passed, 410 s |
| `pq_bonsai_history.py`, released beta6 | passed, 56 s: 163 blocks, 20 refused by beta6, 0 accepted by this build |
| `pq_bonsai_history.py`, no `YCASHD_BETA6` | passed, 66 s, same counts |
| `qa/yellowback-audit.sh --report-only` | exit 0; cross-line leg not checked (no ycash-dd here) |

The beta6 archive came from the GitHub release `v6.25.0-beta6`. Its SHA-256 equals the row in the release's `SHA256SUMS`. The signatures of `SHA256SUMS` were not checked.

Scratch, `BonsaiBuilt()` true:

| Suite | Result | Report |
|---|---|---|
| `pq_bonsai_rule_tests` | 14 of 14; the case asserts 16 rows accepted, 30 refused, 46 in all | reproduces |
| `test_pq_hooks` | 30 of 30 | reproduces |
| `test_bitcoin` (whole) | 29 failed checks in 7 base cases, the ones the report names | reproduces |
| `pq_bonsai_rule.py` | passed, 418 s | reproduces |
| `pq_bonsai_history.py`, released beta6 | passed, 66 s: 163 blocks, 20 refused by beta6, 11 accepted here (9 spends of scheme 3, 2 coinbases of R2a) | reproduces, the same 11 blocks |

Scratch, both switch lines: `test_bitcoin` (whole) has 30 failed checks in 8 base cases, the report's list. The rule suite is clean.

The diff holds no switch line and touches only the files the report names. The 48 seed files equal the table in the test source.

## Fuzzing

Built as the `weekly-fuzz` job of `.github/workflows/yellowback-tests.yml` builds every target: libFuzzer with AddressSanitizer, `--enable-fuzz-main`. The build works for `PQBonsai` with no change to the tree.
Each run started from the 48 committed seeds, `-max_len=4096 -max_total_time=600`.

| State | Seed | Inputs run | Time | Crashes |
|---|---|---|---|---|
| switch on | 1 | 2,012,897 | 601 s | 0 |
| switch on | 2 | 2,081,331 | 601 s | 0 |
| switch on | 3 | 2,042,248 | 601 s | 0 |
| pushed (switch off) | 4 | 2,716,432 | 601 s | 0 |

No crash, no property violated, no timeout. So there is no input to give in hex. Peak memory 468 MB.

## Not verified

- The build was stopped after `ycashd`, `ycash-cli`, `test_bitcoin`, `test_pq_hooks`, `ycash-gtest` and `bench_bitcoin` were made. The Yugen helper crates that follow were not finished. No tracked file changed.
- `ycash-gtest` was not run. The other functional tests were not run, in either state.
- `test_pq_hooks` and the functional tests were not run with both switch lines.
- Faults were judged by the unit suites only, not by the functional tests.
- No AFL build. No fast-testnet data. No comparison with ycash-dd or kogany.
