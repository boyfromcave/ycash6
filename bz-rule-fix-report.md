d4548df3864b32b639fbd9a9ed73d80780a62d6b

# b7/bz-rule, fix round: report

Run of 2026-12-25. x86_64 Linux, 4 cores, clang from `depends`, build by `YCASH6-CLOUD-BUILD.md`.

- Code branch `b7/bz-rule`. Final head `d4548df3864b32b639fbd9a9ed73d80780a62d6b`.
- Rebase: `git rebase --onto 55f5f42b8 f325d2580`. Old head `86da2732cec88a345d5ce4dddc17ee49b54604af`,
  new head `7481e7f6060537bcee7003cdbf6ee2f6ed05079c`. `git range-diff f325d2580..86da2732c 55f5f42b8..7481e7f60`: 14 commits, all `=`.
  The trees differ in one line of `src/key_io.cpp`, which is the base's. Pushed once with `--force-with-lease`.
  One commit was added after it as a fast-forward (`d4548df38`, the workflow file only).
- The two switch lines are in no commit: `git log 55f5f42b8..d4548df38 -- src/crypto/pq/bonsai.cpp src/chainparams.cpp` is empty.
- "Pushed" below: `pq::BonsaiBuilt()` false, as committed. "Scratch": a copy of the built tree outside git
  (`/home/user/ycash6-scratch`, no `.git`), with the switch line typed in. Nothing was copied back.
- No pull request, no comment. Every commit is by boyfromcave.

## Findings

No blocker in either review. "Should" findings first. Sources: A = the first review file, B = the second.
Every fault was planted alone, seen failing, and taken out. Faults in C++ were compiled into the scratch binaries behind
an environment variable, one switched on per run; the two faults in the crate were two separate builds.

| # | Finding | Fix | Test | Fault caught |
|---|---|---|---|---|
| 1 | A1, B1. `pq_bonsai_history.py` trusts the file in `YCASHD_BETA6`. Without it this build is node 0. CI compares the build with itself. | The script hashes the file and requires SHA-256 `99021abe...e9ed` (the `ycashd` of the release archive `9b54f79e...8191`). This build is never node 0. CI fetches the release package, checks it, exports `YCASHD_BETA6` (`yellowback-tests.yml`). | `pq_bonsai_history.py`, live | `YCASHD_BETA6=<this build's ycashd>`: fails before a node starts, `YCASHD_BETA6 is not the ycashd of the 6.25.0-beta6 release`. |
| 2 | A2. The recorded chain is in no commit. No replay. | `qa/rpc-tests/golden/pq_bonsai_history_beta6.json`: 169 blocks, each with the released binary's verdict, tip and vault state; its UTXO set at the end. SHA-256 pinned in the script. Without `YCASHD_BETA6` the script replays it. No binary, no network. | `pq_bonsai_history.py`, replay | One recorded verdict changed: `the recording is not the one this test pins`. Scratch, active one block early: `block 119 (a spend of an OP_3 output at 119): node 2 accepts a block the old rule refuses`. |
| 3 | A4. Weekly fuzz: 11 targets x 1,800 s = the whole 330 minutes. | `qa/yellowback-fuzz-budget.sh`: (limit - 90 min) / targets, at most 1,800 s. Eleven targets: 1,309 s. The job takes its budget from it. | `qa/yellowback-fuzz-budget.sh --check`, in the checks job | `-max_total_time=1800` put back: `weekly-fuzz has a fixed -max_total_time`. Budget fixed at 1,800 in the script: `11 targets x 1800 s + 90 min do not fit 330 min`. |
| 4 | A5a. The harness signs only for the fixed key hash. A missing key-hash comparison is not seen by the fuzz cases. | The harness signs for the script whenever the scheme element is 3. | `fuzz_seeds`, `fuzz_random_inputs`, `fuzz_corpus_files` | Scratch, no key-hash comparison for scheme 3: 70 checks; `fuzz_seeds` 2, `fuzz_random_inputs` 1, `fuzz_corpus_files` 1 (`input/key_hash_bit.bin: property 2`). Before: the fuzz cases stayed green. |
| 5 | A5c. Files added to `input/` or `crashes/` are run by no test. Nothing compares `input/` with `Seeds()`. | New case `fuzz_corpus_files`: every file of both directories through the harness; `input/` equals `Seeds()` by name and bytes (`fuzz-*.bin` excepted). | `pq_bonsai_rule_tests/fuzz_corpus_files` | A byte changed in `input/key_bit.bin`: `is not the row of Seeds()`. A seed file removed: 2 checks. A stray file: `is no row of Seeds()`. With the fault of row 4, a file in `crashes/` and a `fuzz-*.bin` in `input/`: both named, `property 2`. |
| 6 | A5b. The second writing is narrower than the rule. | Comment in `harness.h`. | none (text) | - |
| 7 | A5d. In the pushed state no input reaches the verifier. | None possible without the switch. Stated here and in the pull request text. | - | - |
| 8 | A3. No case puts the Bonsai height below PQREADY. | `vectors_under_the_flags_of_a_height` loops over 8, 10, 16, none. | that case | Scratch, the PQREADY condition removed from `IsPQBonsaiActive`: 4 checks, `IsPQBonsaiActive(p, h) == active has failed [true != false]`. Before: not caught by this suite. |
| 9 | A6. After the switch nothing says the scheme must be on. | Unit: `a_height_in_the_parameters_needs_the_scheme`. Scripts: `PQ_BONSAI_EXPECT=on|off`; CI sets `off` now, the switch commit sets `on`. | the unit case; both scripts | Scratch, the height line without the build line: `test (fast) has a Bonsai height and this build has no scheme 3`. `PQ_BONSAI_EXPECT=on` on the pushed build and `off` on the scratch build: both fail. |
| 10 | A7. In a build with the scheme, the script reason of a block refused below the height is proven by no functional test. | The history nodes run `-par=1`: `submitblock` then answers with the script's error. It is compared with the released binary's answer. | `pq_bonsai_history.py` | Scratch, the interpreter answers the size error instead of the scheme error: `block 107 (a spend of an OP_3 output): node 2 gives another answer`. |
| 11 | A8. No node has its Bonsai height above step 2. | Node 3, Bonsai height 136. Blocks at 135 and 136: an `OP_3` coinbase, a spend, a damaged spend. The chain has 169 blocks, 26 refused by the old rule. | `pq_bonsai_history.py` | Scratch, an `OP_3` coinbase allowed from step 2 without the Bonsai height: `block 130 (a coinbase paying OP_3 at step 2): node 3 accepts a block the old rule refuses`. |
| 12 | B2. `qa/kogany-mixed-shards.txt` calls both scripts empty. | Both rows give the real reason. | `qa/kogany_mixed_shards.py check`: ok | - (text) |
| 13 | B3. The top bit of the key position and the leading zero bit of the digits are not in the suite. | Position: `custody_positions_through_the_script_path` (two spends with bit 31 set, two without; a regular key keeps the pruned bits zero). Leading bit: `pq_bonsai_rule.py` puts a spend into a block at the Bonsai height whose bottom, middle or top layer signs a hash with the bit set. | the unit case; `pq_bonsai_rule.py` | Crate, top bit of the position dropped: the new case fails, 1 of 17 (`pqbonsai-signer-fault`, see Deviations 6). Crate, leading bit not checked: `a spend whose bottom layer signs a hash with the leading bit set: expected 'rejected', got None`. |

13 findings. 11 closed with a fix. 1 is text only with nothing to plant (6). 1 cannot be closed without the switch (7).
17 faults planted, 17 caught.

## Results

Pushed state. Unit runs at `7481e7f60`; `d4548df38` adds one commit that changes the workflow file only.

| Suite | Result |
|---|---|
| `src/test/test_bitcoin` (all) | 1161 of 1161 cases, 56,362,383 assertions, no error |
| of which `pq_bonsai_rule_tests` | 17 of 17 (14 before, 3 new cases) |
| `src/test/test_pq_hooks` | 30 of 30, 1,548 assertions |
| `qa/pull-tester/rpc-tests.py --fail-on-skip pq_bonsai_rule pq_bonsai_history`, no `YCASHD_BETA6` | 2 of 2 passed, 0 skipped (368 s and 44 s) |
| `pq_bonsai_history.py`, replay | 169 blocks, 26 refused by the old rule, 0 of them accepted by this build |
| the same runner, `pq_bonsai_history`, `YCASHD_BETA6` = the released binary | passed, 0 skipped (47 s); same counts |
| `pq_bonsai_history.py`, replay, `PQ_BONSAI_EXPECT=off` | passed |
| `qa/yellowback-fuzz-budget.sh --check` | `11 targets x 1309 s + 90 min reserve = 330 of 330 min` |
| `qa/kogany_mixed_shards.py check` | ok |
| `qa/yellowback-audit.sh --report-only` | exit 0; the cross-line leg NOT CHECKED (no ycash-dd here) |

Scratch, `BonsaiBuilt()` true (regtest heights by `-pqbonsaiheight`):

| Suite | Result |
|---|---|
| `pq_bonsai_rule_tests` | 17 of 17 |
| `test_bitcoin` (all) | 1154 of 1161 cases; 29 failed checks in the 7 base cases that assert the off state; none in this package's suite |
| `test_pq_hooks` | 30 of 30 |
| `pq_bonsai_rule.py`, `PQ_BONSAI_EXPECT=on` | passed; the three leading-bit blocks refused at 112 |
| `pq_bonsai_history.py`, replay, `PQ_BONSAI_EXPECT=on` | passed: 169 blocks, 26 refused by the old rule, 15 of them accepted by a node whose height is reached (11 spends of scheme 3, 4 coinbases of R2a) |
| `pq_bonsai_history.py`, live with the released binary | passed, same counts |

Scratch, both lines (`consensus.pqBonsaiHeight = 510400;` in `CTestNetFastParams`):

| Suite | Result |
|---|---|
| `pq_bonsai_rule_tests` | 17 of 17 |
| `test_bitcoin` (all) | 1153 of 1161 cases; 30 failed checks in the 8 base cases that assert the off state; none in this package's suite |
| `test_pq_hooks` | 30 of 30 |

The 8 base cases: `pq_bonsai_tests/not_switched_on` (3), `pq_bonsai_tests/refused_with_and_without_the_flag` (4),
`pq_forms_tests/not_switched_on` (14), `pq_standard_tests/pqpkh_solver_failure` (4),
`pq_script_tests/pq_coinbase_predicate_agrees_with_solver_and_pools` (2), `pq_channel_tests/pqchannel_cross_implementation_vectors` (1),
`vault_policy_tests/pqpkh_dust_uses_the_real_spend_size` (1), `pq_script_tests/pqready_flags_by_height` (1).

The scratch functional runs were made before the rebase, on the same test files. The scratch unit runs were made after it.
The released binary: `ycashd_v6.25.0-beta6_linux_x86_64.tar.gz` from the GitHub release, SHA-256 `9b54f79e932505fefd811dc097c28b5d8be510057bd4f837ceef8c8360378191`;
its `ycashd`: `99021abedb759c8568c2f4dded6ac92424dfbae2e2a48013fa7a0cff06e7e9ed`, `v6.25.0-beta6-0378051b2`.
The recording: SHA-256 `a01cbbd00e91372309d3903cc0a6e185e9777ff43a62c5011f3677ac00e76888`, 787,442 bytes.

## Pull request text

**Title:** Bonsai (scheme 3): the rule proven, the switch not set (BZ-3)

### Summary

Tests and a fuzz target for scheme `0x03` of `OP_CHECKPQSIG`. No consensus file changes. `pq::BonsaiBuilt()` stays false and
no network gets a Bonsai height here. Every test holds in both states of the switch.

### What changed

- `src/test/pq_bonsai_rule_tests.cpp`, 17 cases: the vectors through `VerifyScript` (own flags, without flag 14, without
  PQREADY, under the flags of a height, the Bonsai height below, at and above PQREADY); mainnet parameters; the coinbase list
  and the shielding waiver; the places that keep schemes 1 and 2; custody key positions with and without bit 31; a height in
  the parameters requires the scheme; the fuzz seeds, every corpus file, random inputs.
- `qa/rpc-tests/pq_bonsai_rule.py`: the height boundary in blocks, mempool, templates and across two reorganisations; `OP_3`
  coinbases; a spend whose one-time hash has the leading bit set, in each layer; the template shapes at Vault; a mint owner, a
  token holder and a price tag of scheme 3 on a YED chain.
- `qa/rpc-tests/pq_bonsai_history.py`: 169 blocks built and judged by the released 6.25.0-beta6, validated by this build
  with the Bonsai height at PQREADY's, between the coinbase steps, and above step 2. The old node is the released binary
  (`YCASHD_BETA6`, checked by SHA-256) or its recording (`golden/pq_bonsai_history_beta6.json`, checked by SHA-256). With
  the switch on this build accepts 15 of the 26 blocks the release refused: 11 hold a spend of scheme 3, 4 pay an `OP_3`
  coinbase from step 2. It refuses none the release accepted. Tip and `vault_getinfo.statehash` are equal after each block.
- `src/fuzzing/PQBonsai/`: the interpreter and the real verifier against a second writing of the rule, 48 seeds.
- CI (`yellowback-tests.yml`): the release package for `pq_bonsai_history`; `PQ_BONSAI_EXPECT: 'off'`; the weekly fuzz
  budget from `qa/yellowback-fuzz-budget.sh`, with its `--check`.
- `qa/kogany-mixed-shards.txt`: the two rows say why they are excluded.

### Tests

As committed: `test_bitcoin` 1161 of 1161 cases, `test_pq_hooks` 30 of 30, both scripts passed (history as replay and live).
With `BonsaiBuilt()` set to true by hand: the suite 17 of 17 and both scripts pass; the base cases that assert the off
state fail and are the switch commit's to change (7 with the build line, 8 with the height line too).

### Faults

17 faults planted in this round, one at a time, 17 caught: a wrong file as the old binary; a changed recording; the scheme
active one block early; the weekly budget, twice; the key-hash comparison; four on the corpus files; the PQREADY condition;
a height without the scheme; `PQ_BONSAI_EXPECT` both ways (one row); the script error below the height; an `OP_3` coinbase
from step 2 without the Bonsai height; the top bit of the key position; the leading bit of the one-time digits.

### Deviations

1. Without `YCASHD_BETA6` the history test replays the recording. It does not print `SKIP`. The replay is a proof against
   the released binary's verdicts, and it is what a push can repeat.
2. The recording's hash is pinned in the script, not in `qa/yellowback-cross-line.manifest`: an `identical` row needs the
   file on the other node line.
3. `pq_bonsai_history.py` changed its verdict form: with `-par=1` a refused script answers
   `mandatory-script-verify-flag-failed (...)`, not `rejected`. The mode "this build as node 0" is removed. Record format 2.
4. The `built ? :` branches stay in the tests. They are needed while the switch is off. The switch commit removes them.
5. The history chain still holds no Falcon coin, no shared signature, no multisig and no live YED state.
6. The fault "top bit of the position dropped" is caught inside the new case by the signer, which checks its own signature
   with the same verifier, before the script verdict is asked. No signature at such a position is stored in the tree.
7. In the pushed state the fuzz target reaches the build switch and not the verifier. Its weekly minutes count from the switch commit.
8. The workflow file is changed. Its jobs were not run here.

### Follow-ups

- The switch commit: the two lines; `PQ_BONSAI_EXPECT: 'on'` in the workflow; the 8 base cases rewritten to the on state;
  the `built ? :` branches removed; the shim hash row; the first-use height on the fast testnet decided in the same commit.
- A spend row at a custody position with bit 31 set, and one with the leading bit set, in `pq_bonsai_vectors.json`
  (made by `contrib/bonsai-vectors`, shared with the other node line).
- An `identical` manifest row for the recording when the other node line replays it (BZ-5).
- Falcon, shared-signature, multisig and YED blocks in the history chain.
- A matrix for the weekly fuzz job when a target's share falls under five minutes (the script then fails).

### Not verified

See the last section of the report.

## Limits

- The replay proves this build against 169 recorded blocks. It is a sample, not all blocks.
- The binary hash is pinned for x86_64 Linux only. On another platform the live mode fails; the replay runs.
- `-par=1` in the history test: script checks run without the check queue there. `pq_bonsai_rule.py` keeps the default.
- The build was stopped after `ycashd`, `ycash-cli`, `test_bitcoin`, `test_pq_hooks`, `ycash-gtest` and `bench_bitcoin`.
  The Yugen helper crates were not built. No tracked file changed for the build.

## Not verified

- The workflow changes in a real run: the fetch of the release package in the shard, the weekly job's duration, the checks job.
- That koganyd has no scheme 3 (the reason given in `qa/kogany-mixed-shards.txt`).
- The minisign and cosign signatures of the release's `SHA256SUMS`. The archive hash is the one both reviews give.
- A libFuzzer or AFL build of `PQBonsai` after the harness change. The harness ran through the unit cases only.
- The functional list other than the two scripts, in either state. `ycash-gtest`. The parameter-tool tests.
- The cross-line audit leg. A comparison with ycash-dd or kogany.
- The scratch functional tests with both lines, and after the rebase.
- The 23 faults of the first report and the reviewers' faults, except those named in the table.
