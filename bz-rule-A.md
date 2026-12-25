CHANGES NEEDED

Reviewer A (correctness: do the tests prove the rule). First review.
Reviewed head `b01ca7be4a78c1571e54279939e9dbf4eb071953`, eight commits on `f325d25803eb8920ee800b1a4a216a492097b6a6`.
Run of 2026-12-25, x86_64 Linux, 4 cores, clang from `depends`, build by `YCASH6-CLOUD-BUILD.md`.

No blocker. Four should findings (1, 2, 4, 5). The tests pass in both states, and every number of the report that was run again came out the same.
The verdict is CHANGES NEEDED because of findings 1, 2, 4 and 5, not because a test failed.

## Findings

1. **should** `qa/rpc-tests/pq_bonsai_history.py:74, 203` (and `.github/workflows/yellowback-tests.yml:193`).
   The released binary is neither fetched nor checked. The test takes a path from `YCASHD_BETA6` and trusts it.
   Input: run the script without the variable. Result here: exit 0, `Tests successful`, `163 blocks given to all three, 20 of them refused`.
   Node 0 is then this build. Its second line prints `/YcashCpp:6.25.0-beta6/`, the same text the real beta6 prints, because this branch
   still carries that version. Only the first line tells the two runs apart.
   CI lists `pq_bonsai_history` in `YELLOWBACK_SCRIPTS` and sets no `YCASHD_BETA6`. So CI today compares this build with itself.
   In the pushed state that is one program judging its own blocks. After the switch the new code is the witness for the old rule.
   Needed in this package: without the variable the script prints a line starting with `SKIP` (the runner's `--fail-on-skip` then fails it),
   or fails. With it, the script checks what it was given: `ycashd --version` is `v6.25.0-beta6-0378051b2`, or the SHA-256 of the file.
   Needed in CI (outside the owned files, same pattern as `PREV_YCASHD_TAG`, `yellowback-tests.yml:200-203, 677-684`):
   tag `v6.25.0-beta6`, package `ycashd_v6.25.0-beta6_linux_x86_64.tar.gz`,
   SHA-256 `9b54f79e932505fefd811dc097c28b5d8be510057bd4f837ceef8c8360378191`, exported as `YCASHD_BETA6`.
   I fetched that asset and `SHA256SUMS` from the release. The hash matches. The report prints only its first and last four bytes.

2. **should** `qa/rpc-tests/pq_bonsai_history.py:315-321`. The recorded chain is in no commit.
   `PQ_BONSAI_HISTORY_RECORD` writes the 163 blocks with beta6's verdicts. The report made the file in scratch and left it out.
   A replay of that file (blocks in, verdicts compared) needs no binary and no network. It is the only form of this proof CI can repeat
   on every push. Until it exists, the history claim rests on a run that only a machine holding the binary can make.
   Needed: the file as test data with its hash row, and a mode of the script (or a small second script) that replays it against nodes 1 and 2.

3. **nit** `src/test/pq_bonsai_rule_tests.cpp:287`. No case of this suite puts the Bonsai height below PQREADY.
   The loop is `{10, 16, NEVER}` with PQREADY at 10. The expected value on line 291 already holds `h >= 10`, but no input needs it.
   Planted fault C (table): the PQREADY line removed from `IsPQBonsaiActive`. This suite stays green, 14 of 14.
   The base suite catches it with one check: `pq_features_tests/pq_features_bonsai_flag`, `!IsPQBonsaiActive(early, 3199999)`.
   So the rule is defended, by one line outside this package. One more value in the loop (8) would defend it here, with the coinbase list.

4. **should** `.github/workflows/yellowback-tests.yml:2667, 2709, 2724` (outside the owned files; caused by this package).
   The weekly job fuzzes every `Yellowback*`, `Vault*` and `PQ*` target for 1,800 s in one job with `timeout-minutes: 330`.
   With `PQBonsai` there are 11 targets: 11 x 30 min = 330 min, before depends, configure, 11 links and 11 merges.
   The job is cancelled before the step that commits the corpus, for every target. The comment on line 2663 still counts six targets.
   Not run here. No weekly run is among the last 100 dispatches, so I have no measured duration.
   Needed with this package: a lower `-max_total_time`, or a matrix. The report says "picked up by name" and does not count.

5. **should** `src/fuzzing/PQBonsai/harness.h:256-258, 166` and `fuzz.cpp:8`. What the harness cannot see, and what is not replayed.
   a. The harness signs only when the output commits to the fixed key (`keyHash == Sha(keyPre)`). With another key hash the signature is filler.
      Planted fault E: the key-hash comparison skipped for scheme 3. `fuzz_seeds` and `fuzz_random_inputs` stay green; only three vector rows fail.
      Input that would show it: op 5 with `b % 4 == 2` (one bit of the key hash) and a signature made for that script.
   b. The second writing says a signature is valid exactly when it is the signer's own. Consensus accepts more: the rows `second-counter`,
      `second-counter-layer-1`, `-layer-2` are valid and the signer never makes them. The fuzzer cannot build one (32 bit flips at most),
      so no false alarm is to be expected. The comment on line 28 should say that the model is narrower than the rule.
   c. A file the weekly run adds to `input/` or `crashes/` is run by no unit test: `Seeds()` is a table in the test file, kept by hand.
      No CI step compares `input/` with `Seeds()` (the other targets have `gen_*_corpus.py --check`, `yellowback-tests.yml:1899-1902`).
      I compared them by script: 48 files, 48 rows, equal. Needed: a case that runs every file of both directories through `Run`, or a check.
   d. In the pushed state no input reaches the verifier: the interpreter stops at the build switch. The 30 weekly minutes begin to count
      at the switch commit.

6. **nit** all three test files. After the switch nothing in them says that the scheme must be on.
   Every expectation is `built ? Bonsai : beta6`. A later change that turns `pq::BonsaiBuilt()` off again, or a CI build without it,
   leaves `pq_bonsai_rule_tests`, `pq_bonsai_rule.py` and `pq_bonsai_history.py` green.
   That is right for this package. It is a duty of the switch commit (section 2, step 5), and the report's list of what that commit
   must change leaves it out.

7. **nit** `bz-rule-report.md`, "Limits". The mempool reason below the height is proven only in the pushed state; the report says so.
   It follows that in the built state the script reason of a refused block below the height is proven by no functional test
   (`submitblock` says `rejected`, the mempool says `pq-bonsai-not-yet`). The unit case `vectors_under_the_flags_of_a_height` has it.

8. **nit** `qa/rpc-tests/pq_bonsai_history.py:71`. Node 2 has its Bonsai height between step 1 and step 2 only.
   Step 2 below the Bonsai height is judged without beta6 (`late_node` of `pq_bonsai_rule.py`, and the unit case `late`).
   The chain holds no Falcon coin, no shared signature, no multisig and no live YED state.

## 1. Does each test fail when its rule is broken; rules without a test

Pushed state: the scheme is off, so the suite proves one thing, that nothing of scheme 3 is valid, with beta6's errors.
Two faults planted there are caught (P1, P2). A fault in the verifier itself cannot show in this package's tests while the switch is off;
the base suite `pq_bonsai_tests` calls the verifier directly (not reviewed here, 1158 of 1158 passed).
Scratch state: eight faults of mine. Seven are caught by this package's tests. One (C) is caught only by a base suite (finding 3).

| Rule | Defended by | Seen failing here |
|---|---|---|
| key size 40 | rows `scheme-1-key`, `chunk-key-split`; seeds `key_short`, `key_long` | not planted |
| signature size 7,812 | rows `signature-short`, `signature-long`; seeds `chunk_15_*`, `signature_count_15` | not planted |
| index range | none through the script. The index is not a field: it is read from the message digest. Base: library rows `high-bit-*`, `custody-high-position` | - |
| the 2^20 (regular key 2^21) limit | not a verifier rule. The signer's caller counts (`bonsai.h:36`). Wallet tests of the base, not in this diff, not reviewed | - |
| a reused index | not a verifier rule: the scheme is stateless, the verifier keeps nothing. No test can exist at this layer | - |
| a wrong tree path | rows `signature-bit-last`, `root-first-byte`, `root-last-byte`, `digit-sum-233-layer-2`. No row changes a middle-layer path through the script | fault D |
| hash domain, personalisation | rows `context-empty`, `context-zcash`; key hash: `key-hash-of-scheme-2` | author's `ZcashT` fault, not repeated |
| malformed encodings | rows `chunk-*`, `count-not-minimal*`, `scheme-not-minimal*`; 14 seeds | not planted |
| the scheme byte | rows `scheme-4`, `scheme-1-output`, `scheme-2-output`; seeds `scheme_0/1/2/4/empty/two_bytes` | not planted |
| the key hash is compared | rows `another-key`, `custody-key-for-regular`, `key-bit` | fault E (the fuzz harness is blind to it, finding 5a) |
| hash type under STRICTENC | row `hash-type-undefined-strictenc`, two seeds | fault I |
| flag 14 needed | all rows without the flag | fault A |
| active exactly at the height | unit loop `h` 8 to 18; blocks at `H_B - 1` and `H_B`; history 119 and 120 | faults B and X |
| never before PQREADY | row `pqready-flag-off`, `h < 10` in the loop; a height below PQREADY: base `pq_features_tests` only | fault C: not caught by this suite, caught by the base |
| no height, no scheme (mainnet) | `nothing_on_mainnet_parameters` | fault G |
| the build switch (pushed) | every row | faults P1, P2 |

## 2. The scratch claims, and the switch commit

Reproduced from the report alone: yes. One line (`BonsaiBuilt()` true), rebuild of `ycashd`, `test/test_bitcoin`, `test/test_pq_hooks`.
Results equal the report's: suite 14 of 14; `test_bitcoin` 29 failed checks in the 7 base cases it lists; `test_pq_hooks` 30 of 30;
both scripts pass with beta6; the history test accepts the same 11 blocks (107 x 3, 119 x 2, 120 x 2, 130 x 2, 131, 141).
With both lines (`consensus.pqBonsaiHeight = 510400;` after `chainparams.cpp:686`): 30 failed checks in the 8 base cases it lists, none in this package's suite.
SHA-256 of `bonsai.cpp` with the one line changed: `fe871352b7bf699fff90efdeb0877a9a541cfa70c7e78661136e48443841b97c`, as the report says.

Proven only in scratch, and not caught by the pushed tests once the switch lands:
- every verdict against the released node, unless CI gets the binary (finding 1) or the recording (finding 2);
- that the scheme is on at all (finding 6);
- for the fuzz target: nothing was run as a fuzzer in either state (finding 5d, section 4);
- nothing else: the scratch assertions are the same code and run in CI as soon as `BonsaiBuilt()` is true.

The switch commit a later package must make:

1. `src/crypto/pq/bonsai.cpp:18`: `bool BonsaiBuilt() { return true; }`. Line 6, the "Not switched on" comment, rewritten in the same commit.
2. `src/chainparams.cpp`, in `CTestNetFastParams::CTestNetFastParams()`, after the Vault height (line 686):
   `consensus.pqBonsaiHeight = 510400;` with a comment that it is PQREADY's height there. No other network.
   The same constructor leaves `nPQFeaturesUseHeight` at 0 "until the release cut" (line 707). With 0 an upgraded node relays and mines
   scheme-3 spends at once, and a beta6 node refuses those blocks. The commit must say which of the two it means: set the first-use
   height in the same commit, or name the release guard (`qa/yellowback-release-heights.sh`) as what holds the tree back.
3. `qa/yellowback-cross-line.manifest:99`, second value, to the SHA-256 of the final `bonsai.cpp` (it is `fe871352...` only if the comment
   is left alone), and `qa/yellowback-cross-line-allow.txt`; the pin twin on ycash-dd.
4. The eight base cases that assert the off state (report, "Switch commit"): rewritten to assert the on state, not deleted.
   `pq_bonsai_tests/not_switched_on` becomes the one case that requires `pq::BonsaiBuilt()`.
5. In this package's files: `BOOST_REQUIRE(pq::BonsaiBuilt())` at the head of the suite and the `built ? :` branches removed;
   in both scripts `assert has_bonsai(node)` and the `if not built` halves removed.
   The beta6 verdicts then live in the recording of finding 2, not in dead branches.
6. CI: `YCASHD_BETA6` as in finding 1, the fuzz budget of finding 4.
7. Runs before merge: all of `test_bitcoin` and `test_pq_hooks`; both scripts with beta6; the whole functional list (the report did not
   run it with the switch on, nor did I); the two parameter-tool tests; the cross-line audit; one real libFuzzer build of `PQBonsai`.

## 3. The history test

- Fetched and checked by hash in a way CI can repeat: **no** (findings 1, 2). By hand it can be repeated: I did, hash above.
- No block beta6 accepts is refused by this build: shown for the 143 blocks of this chain, on both heights, with equal tips,
  equal `vault_getinfo.statehash` after each block and equal `gettxoutsetinfo` at the end. A sample, not a proof over all blocks.
- The reverse below the Bonsai height: shown. Pushed state: all 20 refused blocks, same answer. Scratch: node 2 (height 120) refuses the
  five of block 107 and the two of block 119 with beta6's answer; node 1 has no block below its height that carries the scheme.
  Fault X (active one block early) fails it: `block 119 (a spend of an OP_3 output at 119): node 2 accepts a block the old rule refuses`.
- Gaps: finding 8.

## 4. The fuzz harness

- Reaches the verifier with structured inputs: yes in scratch. 4 header bytes and up to 32 changes of 3 bytes stand for a 7,900-byte
  spend that verifies; faults A, D and I fail `fuzz_seeds` and `fuzz_random_inputs`. In the pushed state: no (finding 5d).
- The 48 seeds: ten are valid spends; the others each take one exit of the rule (flags and opcode, the scheme element, the hash type,
  chunks and counts, the key hash, key and signature bits, two checks, a branch not taken, the Vault branch ID). The files equal the table (checked by script).
  Blind spots: finding 5a, 5b.
- Speed: the whole suite, 48 seeds and 1,500 random inputs included, takes 6 s in scratch (1.3 s pushed), without sanitizers.
- The weekly tier: picked up by the `PQ*` glob. The job then no longer fits its limit (finding 4). New corpus files are not replayed (5c).
- A libFuzzer or AFL build was not made, by the author or by me.

## 5. Scope

`git diff --stat f325d2580..b01ca7be4`: 54 files. Three modified (`src/test/pq_bonsai_rule_tests.cpp`, `qa/rpc-tests/pq_bonsai_rule.py`,
`qa/rpc-tests/pq_bonsai_history.py`), 51 added, all under `src/fuzzing/PQBonsai/`. No consensus file, no build file, no CI file.
The three modified files were stubs registered by the base (`Makefile.test.include:131`, `rpc-tests.py:162-163`).

## Planted faults

One at a time, file restored after each. "suite" is `test_bitcoin --run_test=pq_bonsai_rule_tests`.

| | State | Fault | Caught by |
|---|---|---|---|
| A | scratch | `interpreter.cpp:1101`: the flag test removed | suite, 268 checks: `vectors_through_the_script_path` 17, `vectors_under_the_flags_of_a_height` 195, `nothing_on_mainnet_parameters` 52, `fuzz_seeds` 3, `fuzz_random_inputs` 1 |
| B | scratch | `main.cpp:862`: `nHeight > params.pqBonsaiHeight` | suite, 86 checks: first `IsPQBonsaiActive(p, h) == active has failed [false != true]` |
| C | scratch | `main.cpp:860`: the PQREADY condition removed from `IsPQBonsaiActive` | **NOT caught** by the suite (finding 3). Caught by the base: `pq_features_tests/pq_features_bonsai_flag`, 1 check: `!IsPQBonsaiActive(early, 3199999) has failed` |
| D | scratch | `bonsai.cpp:23`: `BonsaiVerify` returns true after the size test | suite, 157 checks: 12 rows, `fuzz_seeds` 12, `fuzz_random_inputs` 1 |
| E | scratch | `interpreter.cpp:1161`: no key-hash comparison for scheme 3 | suite, 39 checks, all in the two vector cases (3 rows). The fuzz cases stay green |
| I | scratch | `interpreter.cpp:1155`: no hash-type test for scheme 3 under STRICTENC | suite, 8 checks: one row, `fuzz_seeds` 6, `fuzz_random_inputs` 1 |
| G | scratch | `main.cpp:908`: the coinbase list without the height | suite, 60 checks: first `!IsPQCoinbaseScript(main, h, bonsai) has failed` (the report's row, same count) |
| X | scratch | `main.cpp:862`: `>= params.pqBonsaiHeight - 1`, in `ycashd` | history with beta6: block 119, node 2 accepts. Rule test, height part: `holding that spend: expected 'rejected', got None` |
| P1 | pushed | `interpreter.cpp:1101`: `\|\| !pq::BonsaiBuilt()` removed | suite, 277 checks (the report's count): first `own == below has failed [ != OP_CHECKPQSIG scheme unknown or not active]`; `fuzz_seeds` 82, `fuzz_random_inputs` 1 |
| P2 | pushed | `main.cpp:888`, `IsPQFeatureActive`: the build test skipped for Bonsai | suite, 61 checks: first `IsPQFeatureActive(p, PQFeature::BONSAI, h) == active && built has failed [true != false]`; both coinbase cases, `vector_keys_and_addresses` 6 |

The author's 23 faults were not repeated, except A (same 268) and G (same 60).

## What ran

| State | Suite | Result |
|---|---|---|
| pushed | `test_bitcoin` (all) | 1158 of 1158 cases, 56,405,769 checks, no error |
| pushed | `pq_bonsai_rule_tests` | 14 of 14 |
| pushed | `test_pq_hooks` | 30 of 30, 1,548 checks |
| pushed | `pq_bonsai_history.py` with beta6 | passed: 163 blocks, 20 refused by beta6, 0 accepted by this build |
| pushed | `pq_bonsai_history.py` without `YCASHD_BETA6` | passed, same counts (finding 1) |
| pushed | `pq_bonsai_rule.py` (both parts) | passed |
| scratch, line 1 | `pq_bonsai_rule_tests` | 14 of 14 |
| scratch, line 1 | `test_bitcoin` (all) | 1151 of 1158 cases; 29 failed checks in the 7 base cases of the report; none in this package's suite |
| scratch, line 1 | `test_pq_hooks` | 30 of 30 |
| scratch, line 1 | `pq_bonsai_history.py` with beta6 | passed: 163 blocks, 20 refused by beta6, 11 accepted by this build, the report's list |
| scratch, line 1 | `pq_bonsai_rule.py` (both parts) | passed |
| scratch, both lines | `test_bitcoin` (all), `test_pq_hooks` | `test_bitcoin`: 1150 of 1158 cases; 30 failed checks in the 8 base cases of the report (the eighth: `pq_script_tests/pqready_flags_by_height`, 1); none in this package's suite. `test_pq_hooks` 30 of 30 |

beta6: `ycashd_v6.25.0-beta6_linux_x86_64.tar.gz` from the GitHub release, SHA-256 equal to its line in `SHA256SUMS`;
`ycashd --version`: `v6.25.0-beta6-0378051b2`. The tree was restored after the scratch runs and after each fault: `git status` clean but for this file.

## Not verified

- The minisign and cosign signatures of `SHA256SUMS`.
- A libFuzzer or AFL build; the weekly job's real duration.
- The functional list other than the two scripts, in either state. `zcash-gtest`. The parameter-tool tests. The cross-line audit.
- The author's faults other than A and G; the `ZcashT` fault in the Rust shim.
- Note (a) and its diff, note (b)'s caller table beyond reading the unit case.
- The base suites that test the verifier and the wallet's signature count (`pq_bonsai_tests`, `pq_bonsai_wallet_tests`, `pq_bonsai_uses.py`): passed where run, not read.
- The library `zpq-blake2-160` 0.4.0 itself: `verify.rs` read once, nothing else.
