APPROVE 29891564b22d1723078c7ae977b998dfafe66b1d

Reviewer A (correctness). Reviewed: `git diff f325d2580..29891564b`, six commits, ten files. First read, no earlier findings.
No blocker. No should finding. Four nits. Tests pass.

## Findings

1. **nit** — `doc/pqready.md:513` (the "Input" row) and `src/policy/pqmultisigpolicy.h:37-38`.
   The row says a multisig input is refused unless it has exactly `4k + 1` pushes. This holds only for an input that `AreInputsStandard` reaches.
   `src/policy/policy.cpp:389` (base code, not in this diff) returns true for the whole transaction at a P2SH input whose redeem script Solver does not know.
   Input: `vin[0]` spends `P2SH(OP_NOP OP_TRUE)`, `vin[1]` spends a 2-of-3 coin with one extra leading push and valid signatures. Relay takes it; consensus takes it.
   The package's own test asserts this: `pq_multisig_policy_tests.cpp:300` (`after.Standard()` is true). The sigops of such an input are still counted (`PQMultisigInputSigOps` reads the scriptSig itself), so the cost rule is not weakened.
   The same holds for a `TX_PQPKH` input in the base. The report names the early return. The document does not. Say it in the row, or close the early return in a package that owns `policy.cpp`.

2. **nit** — `src/policy/pqmultisigpolicy.cpp:36`. `(ss > 252 ? 3 : 1)`: the `1` cannot be reached. The smallest scriptSig that passes the guard is 1-of-1, 1,610 bytes.
   Planted fault P9 (always 3) passes every test. Not a rule, so not a should. It copies `PQSpendInputSize`.

3. **nit** — `src/script/pqmultisig.cpp:20`. `fPQMultisigForms` is a plain `static bool`, written by `AppInit2` (`src/init.cpp:1817`) and read later on other threads (relay, RPC, the index).
   It is written once, before any reader runs, so no wrong answer follows. `std::atomic<bool>` would make that a property of the type in a file on the consensus path list.

4. **nit** — `src/init.cpp:592`. `-pqmultisigforms` has no help line; its three neighbours in the same list have one (`-pqbonsaiheight` and the two `-pqfeatures…`).
   `doc/pqready.md:520` names it. Keeping `-help` equal to the base is a fair reason; then say so in the commit.

## 1. Specification and the consensus rule

The consensus rule: `src/script/pqmultisig.cpp` `EvalPQMultisig`, called from `src/script/interpreter.cpp:1171-1180`, merged as `8014ce7` (#259).
The workspace specification (`docs/plans/yellowback-pq-multisig-spec.md`) is not in this repository. Section 3.6 was read as the report, `doc/pqready.md` and `src/test/data/pq_multisig_static.json` give it. That file is the base's (`8014ce7`), not this package's.

| Call | Against consensus | Verdict |
|---|---|---|
| `IsStandardPQMultisigInput` | Output script `20 <hash> OP_2 0xc3` pushes 2 items. The opcode reads the policy at `stack[size-3]`, so it is the scriptSig's last push. It needs `4k` chunks below it (step 7). A minimal valid spend is `4k + 1` pushes. Consensus allows more below (no clean stack); policy refuses them. Chunk sizes are consensus (step 8), so `k = 6` is 9,450 bytes or more: above 9,000 for every `n`. `k <= 5` is at most 8,392. | agrees: every minimal spend with `k <= 5` is standard, nothing else of this type is |
| `PQMultisigDustInputSize` | 5-of-16 is the largest spend relay takes. The output shows only a hash, so every output is priced with it. | agrees |
| `PQMultisigOpcodeSigOps` | The interpreter runs at most one `0xc2`/`0xc3` per script (`nPQSigCount`, `interpreter.cpp:1175`). One run verifies at most `k <= n <= 16` signatures. 320 is the upper bound. | agrees, never cheap |
| `PQMultisigInputSigOps` | With a push-only scriptSig nothing runs in it, and the coin's one opcode reads the last push as the policy and verifies at most its `k`. If that push is not a well-formed policy the spend fails at step 5 and is counted 320. If the scriptSig is not push-only: 320 plus the scriptSig's own count. An `OP_n` as last push leaves `last` empty: 320. A cut push: `GetOp` fails: 320. | agrees: no accepted spend is counted below `20 x` its verifications |

No consensus verdict reads the switch. The interpreter asks `PQMultisigBuilt()` only. `IsPQCoinbaseScript` (`src/main.cpp:902`), `yellowback::HolderKey` (`src/yellowback/script.cpp:117`) and `yugen::DepositScriptOk` (`src/primitives/yugen.h:224`) compare bytes.
`GetPQSigOpCount` has no caller in block validation: `AcceptToMemoryPool` (`src/main.cpp:2324`), wallet and RPC estimates, and `RecheckPQScripts` (`src/vault/node.cpp:188`).

## 2. The numbers, re-derived

- Falcon signature 666 + 1 hash type = 667 = 520 + 147. Key 897 = 520 + 377 (`CHUNK_SIZES`, `pqmultisig.cpp:17`).
- Push of 520: 3 + 520 = 523 (PUSHDATA2). Push of 147: 2 + 147 = 149 (PUSHDATA1). Push of 377: 3 + 377 = 380.
- One signer: 523 + 149 + 523 + 380 = **1,575**.
- Policy: 2 + 32n bytes. Its push: 1 byte of length up to 75 (n <= 2), 2 up to 255 (n <= 7), else 3.
- scriptSig(k, n) = 1,575k + 2 + 32n + {1, 2, 3}.
- Input = 36 (outpoint) + 4 (sequence) + 3 (compact size, above 252) + scriptSig = scriptSig + 43.
- (5, 16): 5 x 1,575 = 7,875. Policy 2 + 512 = 514, push 517. scriptSig 8,392. Input 8,392 + 43 = **8,435**.
- (2, 3): 3,150 + 98 + 2 = 3,250; input 3,293. (6, 16): 9,450 + 517 = 9,967 > 9,000.
- Output: 8 (value) + 1 (length) + 35 (script) = 44. Dust size 44 + 8,435 = 8,479.
- Dust: `3 x floor(100 x 8,479 / 1,000)` = 3 x 847 = **2,541**. The test is `nValue < threshold`: 2,540 is dust, 2,541 is not.
- At 1,000: 3 x 8,479 = 25,437. At 5,000: 3 x 42,395 = 127,185. Both equal the reference file.
- Sigops: `SIGOP_COST` 20 x `MAX_PQ_MULTISIG_KEYS` 16 = **320**. An input: **20k**. 40 inputs of 5-of-16 = 4,000 = `MAX_STANDARD_TX_SIGOPS` (20,000 / 5); 41 = 4,100.

All equal the code, the unit tests and `pq_multisig_static.json`.

## 3. `-pqmultisigforms` outside regtest

- The only writer of the switch outside tests is `src/init.cpp:1817`. It is in the `else` of `if (!fRegtest)` (`init.cpp:1795`). `fRegtest` is `NetworkIDString() == "regtest"`; the ids are `main`, `test` (both testnet tables) and `regtest` (`chainparams.cpp:93, 421, 742, 873`).
- In the other branch `mapArgs.count("-pqmultisigforms")` ends the start with `InitError("-pqmultisigforms may only be used on regtest.")` (`init.cpp:1796-1797`).
- `mapArgs` holds the command line and `ycash.conf` (`util/system.cpp:142, 429`). `-nopqmultisigforms` is stored under the same key (`InterpretNegativeSetting`, `system.cpp:102`). So every spelling and every value is refused.
- No RPC and no other option calls `SetPQMultisigFormsBuiltForTest` (grep: `init.cpp`, the two test files, `pq_hooks_forced.cpp`).
- Run by hand on the head binary: mainnet with `-pqmultisigforms`, `=0`, `=` (empty), `-nopqmultisigforms`, `pqmultisigforms=1` and `=0` in `ycash.conf`; testnet `fast` with `-nopqmultisigforms`. Seven starts, seven times `Error: -pqmultisigforms may only be used on regtest.`, the node does not start.

## 4. With the switch off, against f325d2580

| Site | Off |
|---|---|
| `IsStandardPQMultisigInput` | `!PQMultisigFormsBuilt()` first: false, as the stub |
| `PQMultisigDustInputSize`, `PQMultisigOpcodeSigOps` | 0, as the stub |
| `PQMultisigInputSigOps` | `pushOnly` starts false, no parse, returns `PQMultisigOpcodeSigOps()` = 0, as the stub |
| `PQMultisigSpendInputSize` | new, does not read the switch; its one caller in the node does |
| `validateaddress`, `z_validateaddress` help | the new lines are inside `!PQMultisigFormsBuilt() ? ""`; text equal. No field code changed |
| `-mineraddress` | the new branch needs `CPQMultisigID` from `DecodeDestination`; `key_io.cpp:73, 86` give none while off. The old "Unable to parse" text follows |
| `-help` | no new line |

One difference, intended: a mainnet or testnet node given `-pqmultisigforms` (any value, option or `ycash.conf`) no longer starts. The base ignores the unknown option.
On regtest the option is new; without it nothing differs.
Run: the regtest test with `PQ_MULTISIG_BASE_YCASHD` set to a `ycashd` I built from `f325d2580` passes (363 s).

## 5. Consensus path files

`src/consensus`, `src/primitives`, `src/main.cpp`: no line. `src/script`: two files.

| Line | Judgement |
|---|---|
| `src/script/pqmultisig.cpp:20-22` (+3, -1): the static, the getter reads it, the setter | needed: the option and the unit tests have no other way to set the switch. `EvalPQMultisig` and the interpreter do not read it. Starts false in all six commits (checked per commit). See nit 3 |
| `src/script/pqmultisig.h:32-33` (+2): the setter's declaration and comment | needed |

`MatchPQMultisig` (`standard.cpp:367`) and `IsPQMultisigForIndex` (`script.cpp:285`) now read a value that regtest can set. They did read the same function before. No surrounding line was tidied in any file.

## 6. Rule and test

| Rule | Test |
|---|---|
| Input: `4k + 1` pushes, last a well-formed policy | `standard_input_shape`, `standard_inputs`; regtest "relay refuses, a block accepts" |
| `k <= 5` by size alone | `spend_input_size` (all 136 pairs, `ss <= 9000 == k <= 5`); regtest 6-of-16 `scriptsig-size` |
| Size formula, 8,435 | `spend_input_size`, `dust` |
| Dust 2,541, 2,540 refused | `dust`; regtest "from first use" |
| Opcode 320 | `sigops`, `sigops_after_p2sh_input` |
| Input `20k`, else 320; push-only | `sigops`, `sigops_after_p2sh_input`; regtest template sigops, 41 inputs |
| Off: the four calls as the stub | `off_the_four_calls`, `off_relay_answers`, `pq_forms_tests/not_switched_on` |
| Help lines only with the forms | `help_names_the_fields` |
| `-mineraddress` text, on and off | regtest "start options" |
| Option refused off regtest | regtest "start options": mainnet and three testnet profiles |
| The switch is false | `pq_forms_tests/not_switched_on` |
| P2SH wrapper not standard | `standard_inputs`, `off_relay_answers`; regtest |

Every rule has a test.

## Planted faults

One at a time, reverted with `git checkout`, tree clean before each. Unit: `test_bitcoin --run_test=pq_multisig_policy_tests,pq_forms_tests`. Regtest: `pq_multisig_policy.py`.

| # | Fault | Caught | First failing check |
|---|---|---|---|
| P1 | `IsStandardPQMultisigInput`: no push count | yes | `standard_input_shape` :199 |
| P2 | the same call: switch test removed | yes | `off_the_four_calls` :450 |
| P3 | dust: 5-of-15 | yes | `dust` :345 [8403 != 8435] |
| P4 | opcode sigops: 20 x 5 | yes | `sigops_after_p2sh_input` :301 [100 != 320] |
| P5 | input sigops without a policy: 20 | yes | `pq_forms_tests/not_switched_on` :189; on: `sigops_after_p2sh_input` :301 |
| P6 | input sigops: `pushOnly` starts true | yes | `off_the_four_calls` :451 [20 != 0] |
| P7 | size: signature without its hash type | yes | `spend_input_size` :173 [1652 != 1653] |
| P8 | size: no `n <= 16` guard | yes | `spend_input_size` :184 [2167 != 0] |
| P9 | size: compact size always 3 | **no** | dead branch, nit 2 |
| P10 | `validateaddress` help: condition inverted | yes | `help_names_the_fields` :437 |
| P12 | dust size not gated by the switch | yes | `pq_forms_tests` :190, `off_the_four_calls` :447 |
| P13 | opcode sigops not gated by the switch | yes | `pq_forms_tests` :185 [360 != 40] |
| P14 | input sigops: `opcode <= OP_NOP` | yes | `sigops_after_p2sh_input` :301 [40 != 320] |
| P15 | `PushSize`: never 3 bytes | yes | `spend_input_size` :173 [1650 != 1653] |
| Q1 | `init.cpp`: the option refused on `main` only | yes | regtest "start options": testnet `fast` gives no refusal text |
| Q2 | `init.cpp`: the multisig `-mineraddress` branch off | yes | regtest "start options": got "Unable to parse" |
| Q3 | dust: 5-of-15, on regtest | yes | regtest "from first use": "an output of 2,540 zatoshi: relayed" |

17 planted, 16 caught, 1 not (unreachable code).

## What ran

Built as `YCASH6-CLOUD-BUILD.md` says, 4 cores, at the reviewed head.

| Run | Result |
|---|---|
| `src/test/test_bitcoin` | 1,156 cases, no errors (run twice: first build, and after the last fault was reverted and rebuilt) |
| `src/test/test_bitcoin --run_test=pq_multisig_policy_tests,pq_forms_tests` | 16 cases, no errors |
| `src/test/test_pq_hooks` | 30 cases, no errors |
| `rpc-tests.py --fail-on-skip pq_multisig_policy.py` | pass, 380 s |
| the same with `PQ_MULTISIG_BASE_YCASHD` = a build of `f325d2580` | pass, 363 s |
| seven starts on mainnet and testnet with the option | all refused (section 3) |

The report's totals for these runs match mine.

## Not verified

- The specification text, section 3.6: not in this repository. Checked through the reference data file and the documents in the tree.
- The runner prints nothing on a pass, so the side-by-side run is known to have used the base binary only from the environment variable and the test's code (`pq_multisig_policy.py:128`).
- `-pqmultisigforms=0` "clears" the switch: with the switch false in the build a node cannot tell it from doing nothing. It matters only after the switch commit.
- The other seven functional tests of the report, the gtests, the fuzz targets, the audit script: not run.
- The switch commit's effect (the report's last section): not built.
- The trial merge with the moved base (`src/key_io.cpp`, one line): not looked at, as told.
- The Yugen bundle deposit in a mined bundle and a beta6 store: as the report says, not tested there, not tested here.
