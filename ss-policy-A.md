APPROVE 5e72d088e2509cfdee5fb9d91abb4c73caa88173

Reviewer A: correctness against the consensus rule and the plan. Branch `b7/ss-policy`, three commits on `f325d2580`.
Reviewed: `git diff f325d2580..5e72d088e` (5 files) and the call sites of the base.
No blocker. No "should" finding. Four nits. All tests pass. 17 faults planted: 16 caught, 1 is a dead line (nit 1).

## Findings

1. **nit** `src/policy/pqsharedpolicy.cpp:15`. `if (!PQSharedBuilt()) return {};` cannot be reached.
   `PQSharedBuilt()` is the constant `true` (`src/script/pqshared.cpp:23`). No test target compiles this line with `false`:
   `test_pq_hooks` links its own `PQSharedPolicyRoles` (`src/test/pq_hooks_forced.cpp:61`).
   Input: none exists. Fault P18 (line removed) changes no test result.
   Not a "should": no behaviour depends on the line. The report's sentence "PQSharedBuilt() false makes both functions answer no group" is untested and stays so.
2. **nit** `src/test/pq_shared_policy_tests.cpp:243`. `p.roles[0]` is read without a size check.
   Input: fault P12 (`PQSharedPolicyRoles` answers nothing above 64 inputs). The case `hundred_coins` then dies with
   "memory access violation at address 0x0". The fault is caught, but as a crash, and the later cases of the suite do not run.
   A `BOOST_REQUIRE_EQUAL(p.roles.size(), 100U)` before it gives a failed check.
3. **nit** `doc/pqready.md:510-511`. The rows "A leader" and "An empty scriptSig on a post-quantum coin, no group" have an exception that is not written down.
   Input: input 0 spends a P2SH coin with the redeem script `OP_1 OP_DROP OP_1` (no known type, 0 sigops); input 1 is a leader with one extra push;
   input 2 is its member. `AreInputsStandard` answers true: the early return of the base (`src/policy/policy.cpp:389`) ends the loop at input 0.
   Same answer with a malformed group behind that input (signature on the second coin). My scratch unit case shows both.
   The plan says to leave the early return (SS-2, risks). The hole is the base's and is the same for every input type. The policy sigop count is not affected (20 and 40 in the two cases).
   The node's answer for this input was not run (see "Not verified"). One sentence in the document is enough.
4. **nit** `src/test/pq_combined_tests.cpp` (not in the diff). No C++ test reads `pq_combined_vectors.json` at this head: the suite is an empty stub.
   The task names the file, so I ran it by hand (below). Its `standardInputs` and `pqSigOps` cannot all match before multisig is built. Not a defect of this package.

## Proved or refuted

| Claim | Verdict | Evidence |
|---|---|---|
| Policy roles equal consensus roles, `pq_shared_vectors.json` | proved | 207 of 207: `PQSharedPolicyRoles` = file = `TransactionSignatureChecker::PQShare()` of `PrecomputedTransactionData(tx, spent)`. `standardInputs` 207 of 207. `pqSigOps` 207 of 207. |
| The same, `pq_combined_vectors.json` | proved for the roles | 123 of 124 cases: roles equal file and interpreter. 1 skipped ("one coin as leader and as member": two inputs with one outpoint cannot be put in a coins view; `CheckTransaction` refuses it before policy). `standardInputs` 77 same, 46 differ; `pqSigOps` 43 same, 80 differ. Every differing case holds a multisig input (feature `MULTISIG`, not built at this head: counted 0, not standard). All 43 cases without multisig match in both fields, with the file's `noBonsai` values. |
| The same, invented cases | proved | 60,000 random transactions (1 to 6 inputs; coins: Falcon, SLH-DSA, `OP_3`, `OP_4`, same key hash under the other scheme, three P2SH kinds, P2PKH, `OP_TRUE`; nine scriptSig shapes; v4 Sapling, v4 Yugen, v3, v2). 4,277 with a group, 4,876 members. For each: policy roles = `ComputePQShared` = interpreter roles; an input is skipped by policy exactly where `PQSharedPrecheck` answers ACCEPT; an empty scriptSig on a PQ coin without a role is REFUSE with `SCRIPT_ERR_PQ_SHARED`. No difference. |
| Policy is never looser in a way that feeds a miner an invalid template | proved by argument and one run | No policy answer decides a block: `AreInputsStandard` and `GetPQSigOpCount(tx, view)` have two callers (`main.cpp:2305`, `:2324`) and `vault/node.cpp:188`, which only asks "is it 0". A leader is never skipped, so a group counts at least 20 and `RecheckPQScripts` still runs. Mempool acceptance runs every input script after the policy tests (`main.cpp:2426`). `H_U` never decides validity; PQREADY does, and it has its own branch ID. Run: first-use height 0, shared spend accepted for block PQ, reorganisation to tip PQ - 2: both mempools empty, template empty, block PQ - 1 mined without it, the spend accepted again at tip PQ - 1. |
| Policy is never stricter in a way that strands a valid transaction for ever | proved | A valid group has leader and members of one `TX_PQPKH` script; the leader passes the push count test that every PQ spend has; a member is skipped. After a reorganisation below `H_U` the mempool keeps the spend and the template of `H_U` holds it again (`pq_shared_relay.py`, passes). A shared spend of unconfirmed coins is accepted and is in the template (my run, sigops 21). |
| A member cannot game the sigop or size accounting | proved | A MEMBER has an empty scriptSig and a 35-byte PQ coin by construction (`ComputePQShared`): checked on every member of the random run (coin counts 20, not P2SH, leader at a lower index with the same script and a non-empty scriptSig). `GetPQSigOpCount(tx)` + 20 x members = the sum of the one-input counts, and = the count of the transaction without its members, in all 60,330 transactions. Named cases: a "member" with a scriptSig (no role, 60); signature not on the lowest index (no role, 60); a member that carries `OP_2 OP_CHECKPQSIG` in its scriptSig (no role, 60, not standard); `OP_3` coins while Bonsai is not built (roles LEADER, MEMBER as consensus; not standard because `Solver` refuses the leader's coin; 20); an empty scriptSig on the group's script in P2SH (NONE, not standard). Multisig coins: `MatchPQMultisig` is not built; in the combined vectors a multisig input is never a member (roles 123 of 123). |
| With the switch off the behaviour is the base's | proved | Two binaries, same depends tree: head, and head with `src/policy/pqsharedpolicy.cpp` of `f325d2580` (the only code difference; the head binary rebuilt later is byte-identical to the first one). Four nodes, not connected, blocks by `submitblock`: head and base with `-acceptnonstdtxn=0`, head and base without. `H_U` = 100000. 32 submissions at four tips (PQ - 2, PQ, PQ + 1, PQ + 5): shared Falcon, shared SLH-DSA, leader with an extra push, signature on the second input, both empty, member with a scriptSig, two groups, group beside one-by-one, 100 coins, one-by-one. Every answer (code and text) equal. `getrawmempool true` without `time`, the template (`hash`, `sigops`, `fee`, `data`), `pqfeatures` and the mempool size equal as JSON text after each round. A block with a shared spend below `H_U` is accepted by all four. |
| Four-part check for lines under `src/script` or `src/main.cpp` | not applicable | `git diff --stat f325d2580..5e72d088e`: `doc/pqready.md`, `qa/rpc-tests/pq_shared_relay.py`, `src/policy/pqsharedpolicy.{h,cpp}`, `src/test/pq_shared_policy_tests.cpp`. No line under `src/script`, none in `src/main.cpp`. |
| The relay rule is the one planned for kogany | same by the plan; code not compared | Plan SS-11 asks for "the same text and code as on ycash6". ycash6 has: `pq-shared-signature-not-yet`, code 64, score 0; a member standard; a leader with the exact push count; 20 and 0; the template refuses at its own height; `nextblock`. Names: `AreInputsStandard` / `are_inputs_standard`; `GetPQSigOpCount(tx, view)` / `pq_sig_op_count`; `PQSharedPolicyRoles` over `ComputePQShared` / `pq_share_roles(tx, spent)`; `nPQFeaturesUseHeight` / `pq_features_use_height`; `PQShareRole` / `PqShareRole`. Two points for SS-11: (a) ycash6 counts once (mempool entry, read by the miner), kogany twice (`ycash_standard.rs:233`, `get_block_template/ycash.rs:646`); (b) the template `sigops` of a shared spend with one P2PKH output is 21 on ycash6 (20 + 1 legacy), so "equals ycashd's" must compare 21, not 20. |

## The author's report, claims checked

| Claim | Result |
|---|---|
| The diff touches five files; `policy.h`, `policy.cpp`, `main.cpp`, `main.h`, `miner.cpp` unchanged | true |
| `PQSharedBuilt()` already true at the base | true (`src/script/pqshared.cpp:23`, not in the diff) |
| 1151 unit cases, 9 in `pq_shared_policy_tests`, 30 in `test_pq_hooks`, no errors | true here (1154 with my 3 scratch cases) |
| `pq_shared_relay.py` passes | true, 49 s |
| "Below `H_U` every answer is the base's" rests on fault F15 only | now also shown with a base binary (row above) |
| Template `sigops` 21 for a shared spend | true (also in my run with unconfirmed coins) |
| The announcement rule is the base's and has its own test | true: `pq_forms_tests/held_back_transaction_is_not_announced` fails under P16; `pq_shared_relay.py` does not see P16 |
| `mempool_tx_expiry` fails for a reason outside this change | not checked |

## Planted faults

One at a time on the built tree at the head; each reverted; the head binaries rebuilt at the end are byte-identical to the first build.
Unit = `test_bitcoin --run_test=pq_shared_policy_tests`, lines of `src/test/pq_shared_policy_tests.cpp`. Functional = `qa/rpc-tests/pq_shared_relay.py`, its lines.

| # | File | Fault | Caught by (first failure) |
|---|---|---|---|
| P1 | `policy/pqsharedpolicy.cpp` | the "any empty scriptSig" test reads the last input only | unit `vectors` :219 roles (12 errors) |
| P2 | `policy/pqsharedpolicy.cpp` | an input of the first input's transaction gets the first input's coin | unit `hundred_coins` :262 (83 errors) |
| P3 | `policy/policy.cpp` | `AreInputsStandard` skips every empty scriptSig | unit `vectors` :220 `[true != false]` (101 errors) |
| P4 | `policy/policy.cpp` | `GetPQSigOpCount` skips every empty scriptSig | unit `vectors` :221 `[20 != 40]` (76 errors) |
| P5 | `policy/policy.cpp` | where a group exists, `AreInputsStandard` skips every empty scriptSig | unit `vectors` :220 (53 errors) |
| P6 | `main.cpp` | `IsPQFeatureUsable`: `>` in place of `>=` | unit `first_use` :465 |
| P7 | `main.cpp` | the mempool refusal asks `nextBlockHeight + 1` | functional :260, tip H - 2 "still refused" |
| P8 | `miner.cpp` | `TestForBlock` asks `nHeight + 1` | functional :309, template of H - 1 after the reorganisation |
| P9 | `main.cpp` | the refusal has `REJECT_INVALID` | functional :227 |
| P10 | `policy/pqfeatures.cpp` | the text is `pq-shared-not-yet` | unit `first_use` :488; functional :227 |
| P11 | `rpc/blockchain.cpp` | `useheight` is the consensus height | functional :209 |
| P12 | `policy/pqsharedpolicy.cpp` | no roles above 64 inputs | unit `hundred_coins`, memory access violation (nit 2) |
| P13 | `policy/pqsharedpolicy.cpp` | no roles if any input has role NONE | unit `vectors` :219 (162 errors) |
| P14 | `policy/pqsharedpolicy.cpp` | the answer lacks the last input | unit `vectors` :219 (474 errors) |
| P15 | `policy/pqsharedpolicy.cpp` | `HasPQSharedGroup` answers false | unit `vectors` :222; functional :227 |
| P16 | `main.cpp` | `IsPQFormHeldBack` answers false | not by `pq_shared_relay.py`, `pq_shared_blocks.py`, `pq_features_peer_minimum.py`, `mempool_reorg.py`; caught by the base's unit `pq_forms_tests` :288 |
| P17 | `main.cpp` | the mempool adds 20 for each empty scriptSig | functional :288, sigops of the template |
| P18 | `policy/pqsharedpolicy.cpp:15` | the `PQSharedBuilt()` line removed | nothing can catch it: dead line (nit 1); reasoned, not rebuilt |

My scratch suite also fails under P1 to P5 and P13 to P15 (P3 only in its vector part). It does not see P12: it has no transaction above 64 inputs.

## What ran

- Build: the recipe of `YCASH6-CLOUD-BUILD.md`; depends stage, then the main build. One base `ycashd` (the policy file of `f325d2580`).
- `src/test/test_bitcoin`, all: 1154 cases, no errors (1151 of the tree and 3 of mine).
- `src/test/test_pq_hooks`: 30 cases, no errors.
- `qa/rpc-tests/pq_shared_relay.py`: passed. `pq_shared_blocks.py`: passed. `pq_shared_cross_line.py`: passes as an empty stub ("not written yet").
- Scratch unit suite (not committed): both vector files, 60,000 random transactions, 10 named cases. No errors.
- Scratch functional scripts (not committed): base against head, 4 nodes, 32 submissions, all equal; reorganisation across PQREADY with first-use height 0 and a shared spend of unconfirmed coins, all checks passed up to the last print (my script could not parse the "missing inputs" answer for the child after its parent was evicted; no check of the node failed).
- 17 faults built and run, 1 reasoned (table).

## Not verified

- The node's answer for nit 3 (a leader with an extra push behind an odd P2SH input): unit level only.
- kogany and ycash-dd code: not read. The comparison is with the plan text only.
- `pq_combined_vectors.json`: the 80 cases with a multisig input cannot match before MS-3; the case with one outpoint twice was skipped.
- Reject messages from a peer on the base binary: the comparison used RPC only (same `AcceptToMemoryPool`).
- Ban score of a malformed group from a peer on a node without standardness checks (the report's own limit).
- Cost of computing the roles twice per acceptance: not measured.
- gtest binary, the rest of the functional suite, `mempool_tx_expiry`, fuzz targets, CI: not run.
- Python 3.11 venv; the full `rpc-tests.py` runner was not used (scripts run one by one).
