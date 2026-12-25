APPROVE 5e72d088e2509cfdee5fb9d91abb4c73caa88173

Reviewer B (adversarial inputs, planted faults). Base f325d25803eb8920ee800b1a4a216a492097b6a6.
No blocker, no should. Four nits. One scope note on the fast testnet: read it before a merge.

## Findings

1. **nit**, `src/policy/pqsharedpolicy.cpp:15`. `if (!PQSharedBuilt()) return {};` is defended by no test. Fault m05 removes it and SURVIVES.
   Why only a nit: `PQSharedBuilt()` is the constant `true`, so the line changes no answer in this tree. `test_pq_hooks` can set the
   switch to false but links its own copy of `PQSharedPolicyRoles`, so it cannot reach this line.
2. **nit**, `src/policy/pqsharedpolicy.cpp:29`. `ComputePQShared` also hashes every spent coin (`hashSpentCoins`). Policy throws that hash away.
   Input: a 98,442-byte transaction with a group and 2,398 coins whose scripts are 10 KB each. `AreInputsStandard` takes 52 ms, then
   refuses it, score 0. The hash is made before the first coin is judged. The sender needs about 24 MB of such coins on the chain, and the
   base already does the same work once in the first-use refusal while a feature waits. A roles-only function would avoid it.
3. **nit**, `doc/pqready.md`, relay table, row "A leader". It says a wrong push count is `bad-txns-nonstandard-inputs`. One exception: behind a
   P2SH input with an unknown redeem script, `AreInputsStandard` returns early (`src/policy/policy.cpp:389`, base code, not in this diff).
   Input: `[P2SH(OP_1 OP_DROP OP_1), leader with an extra OP_0, member]`. Answer on a node with standardness: code 64,
   `non-mandatory-script-verify-flag (unknown error)`. It is still refused. A malformed group behind the same input gets code 16.
4. **nit**, `qa/rpc-tests/pq_shared_relay.py`. A block disconnected below `H_U` is not covered. Observed: a shared spend mined in block 116
   (`H_U` = 124) does not return to the mempool when 116 is disconnected (`DisconnectTip` asks `AcceptToMemoryPool`, which refuses it).
   It is accepted when it is sent again at tip `H_U - 1`. This is the base's rule. The doc says only "the mempool keeps its shared spends".

**Scope note, not a finding: "no answer differs from the base" is true only where the feature is not usable.** `PQSharedBuilt()` is already true
at the base, and the fast testnet has PQREADY at 510,400 with `nPQFeaturesUseHeight` 0. So on that network shared spends are usable
from block 510,400 with the heights as committed. There this branch accepts what the base refuses (`bad-txns-nonstandard-inputs`).
That is the purpose of the package, the author's report says it, and release guard R12 refuses a release without the height. The guard does not
stop a node built from the branch. Set the first-use height before such a node runs on the fast testnet.

## Adversarial inputs

Scratch unit tests (not committed), linked with the objects of this build. "Consensus" is `VerifyScript` of every input with real signatures.
`L` leader, `M` member, `N` none.

| Input | Roles | Standard | PQ sigops | Consensus |
|---|---|---|---|---|
| Group of 3 | LMM | yes | 20 | valid |
| Signature at the highest index | none | no | 60 | refused |
| Member with `OP_0` | none | no | 60 | refused |
| Member with a valid signature of its own | none | no | 60 | refused |
| Two groups, interleaved | LLMM | yes | 40 | valid |
| One group and one all-empty address | LNMN | no | 60 | refused |
| One coin, marker 0x11 over an ordinary digest | none | yes | 20 | valid; refused by policy flags (hash type). Base behaviour |
| Group + ECDSA 2-of-2 + P2SH + P2PKH | LMNNN | yes | 20 | valid |
| The same, any one of the other three empty | LMNNN | no | 20 | refused |
| Group + a coin with `OP_CHECKPQMULTISIG`, empty scriptSig | NLM | no | 20 | refused |
| Two `P2SH(pq)` coins, the second empty | none | no | 20 | refused |
| Leader with one push more | LM | no | 20 | **valid** (the block is accepted) |
| Leader with too few pushes | LM | no | 20 | refused |
| Leader with SIGHASH_ALL; output changed; member's amount changed | LM | **yes** | 20 | refused |
| Scheme 3 (not built) / scheme 4 | LM / none | no | 20 / 40 | refused |

**Differential, policy roles against consensus roles.** 300,000 random transactions (v1, v3, v4, Yugen group ID, coinbase; 1 to 40 inputs;
15 or more coin shapes): 104,938 with a group, 35,723 with two or more. Compared: `PQSharedPolicyRoles`, `ComputePQShared`, both
`PrecomputedTransactionData` constructors, `HasPQSharedGroup`, and a quadratic reference written from the rule. **0 differences**, so no hex.
All 278,381 members are exactly the inputs `PQSharedPrecheck` accepts. No input it refuses was standard, except behind the P2SH return of finding 3.
The sigop count was recomputed for each one. A group always counts 20 or more, so `RecheckPQScripts` (`src/vault/node.cpp:188`, which skips at 0) skips none.

**Signed.** 700 random transactions with real Falcon signatures: 320 standard and valid, 108 valid only, 83 standard only, 189 neither.
No case was standard and valid but refused by the policy flags, and none was valid under the policy flags but non-standard.

**Cost.** Linear. One group:

| Inputs | Bytes | `AreInputsStandard` | `GetPQSigOpCount` | Sigops |
|---|---|---|---|---|
| 1,000 | 42,620 | 0.32 ms | 0.35 ms | 20 |
| 8,000 | 329,620 | 2.7 ms | 2.6 ms | 20 |
| 48,000 | 1,969,620 | 16.2 ms | 16.2 ms | 20 |

16,000 inputs in 8,000 groups: 8.8 ms and 160,000 sigops. No undercount against the block limit: the consensus count (legacy + P2SH) does not
see `OP_CHECKPQSIG`, and a member has an empty scriptSig and a non-P2SH coin, so its consensus count is 0. The mempool still adds the full
legacy and P2SH count.

**Scratch regtest script** (2 nodes, `-acceptnonstdtxn` 0 and 1, `-checkmempool=1`, PQREADY 116, first use 124): passed.

- Tips 114, 115 and 122: a group, a group behind P2SH, one with an extra push and one of 1,000 coins all get `pq-shared-signature-not-yet`, code 64, on both nodes.
- Tip 123: 1,000 coins (42,644 bytes) accepted in 7 ms, template `sigops` 21 (20 + 1 for the P2PKH output). An ordinary child of a shared spend is accepted.
- Reorganisation to tips 122, 116 and 115: the pool keeps all 4, the templates are empty (the child too), a new shared spend is refused.
  Back at 123 the template has them again.
- A block with the extra-push leader is valid. Blocks with a wrong signature or a malformed group are rejected.
- A post-quantum coinbase coin leads a group: accepted and mined. `verifychain` is true on both nodes.
- After `invalidateblock` to 115 the two nodes did not sync a new block by themselves. A control run without any transaction does the same, so
  it is not from this branch. The script hands the blocks over by `submitblock`.

## Planted faults

One at a time, out of tree: only the touched object was compiled, then linked in front of the libraries. Unit = `pq_shared_policy_tests` and
`pq_features_tests`; hooks = `test_pq_hooks`; relay = `pq_shared_relay.py` with the faulty `ycashd` (line of the failure in `run_test`).

| # | Fault | Unit | Hooks | Relay |
|---|---|---|---|---|
| m01 | Roles always empty | `vectors`, `hundred_coins` | own copy | :269 |
| m02 | Role by the scriptSig's shape alone | 5 cases | own copy | :241 |
| m03 | Reads output 0 of each parent | 5 cases | own copy | caught (acceptance of the shared spends) |
| m04 | Early return looks at the last input only | `vectors` | own copy | passes |
| m05 | `PQSharedBuilt()` test removed | **SURVIVED** | own copy | **SURVIVED** (finding 1; no answer changes in this tree) |
| m06 | Member counted (`GetPQSigOpCount`) | 5 cases | `standard_inputs_and_sigops` | :288 |
| m07 | Leader not counted | 5 cases | `standard_inputs_and_sigops` | :288 |
| m08 | Leader not checked (`AreInputsStandard`) | 3 cases | `standard_inputs_and_sigops` | :293 |
| m09 | Member not skipped (`AreInputsStandard`) | 6 cases | `standard_inputs_and_sigops` | :269 |
| m10 | Refusal only where standardness is required | passes | 2 cases | :227 |
| m11 | Refusal removed | passes | 2 cases | :227 |
| m12 | Mempool asks one height too low | passes | 2 cases | :269 |
| m13 | Mempool asks one height too high | passes | 2 cases | :260 |
| m14 | Template does not skip | passes | 2 cases | :309 |
| m15 | Template asks one height too high | passes | 2 cases | :309 |
| m16 | Template asks one height too low | passes | 2 cases | :288 |
| m17 | `nextblock` one block late | 2 cases of `pq_features_tests` | passes | :267 |
| m18 | `useheight` gives the consensus height | 2 cases of `pq_features_tests` | passes | :209 |

17 of 18 caught. "2 cases" of the hooks: `mempool_and_template_ask_for_first_use`, `first_use_through_the_mempool_and_a_template`.

## Same as the base while the feature is not usable

- The only code that differs is `src/policy/pqsharedpolicy.cpp`. The header differs in comment lines only. The switch, the heights and the call sites have no diff.
- By reading: roles are not empty only if `ComputePQShared` finds a group. `HasPQSharedGroup` is the same test, so the mempool has already refused the
  transaction before `AreInputsStandard` and `GetPQSigOpCount`. The third caller, `RecheckPQScripts`, asks only whether the count is 0.
- By test: the base's file was compiled and linked into the same tests. The answer (refusal, else standard and sigops, and the count-is-0 test) was hashed over
  330,000 transactions, 148,591 with a group, on mainnet, the three testnets and regtest at heights where the feature is not usable: **the hashes are equal**.
  At 510,400 on the fast testnet (usable) they differ, and only for transactions with a group.
- The scratch regtest script on the base's `ycashd`: every answer at tips 114, 115 and 122 is the same on both nodes. The first difference is at tip 123.
- `test_bitcoin` whole with the base's file: only `vectors` and `hundred_coins` of the new suite fail. No other suite sees the change.
- First usable height as committed: mainnet none, slow and legacy testnet none, regtest none by default, fast testnet 510,400.

## What ran

| Run | Result |
|---|---|
| Build by the recipe (depends, then the node) | BUILD_OK, no tracked file changed |
| `src/test/test_bitcoin`, whole | 1151 cases, no errors |
| `--run_test=pq_shared_policy_tests` | 9 cases, no errors |
| `src/test/test_pq_hooks` | 30 cases, no errors |
| `pq_shared_relay.py` | passed |
| `pq_shared_blocks`, `pq_features_peer_minimum`, `vault_pq_relay`, `vault_pq_reorg`, `mempool_reorg`, `pqready_coinbase` | 6 passed |

The author's counts (1151, 9, 30) are confirmed.

## Not verified

- `zcash-gtest`, the rest of the functional suite, the fuzz targets, CI, the ycash-dd and kogany lines.
- The ban score of a malformed group sent by a peer to a node without standardness checks.
- The base binary is this tree with the base's `pqsharedpolicy.cpp`, not a separate build of f325d2580 (the other changed files are tests and a document).
- A valid spend of a Falcon multisig coin beside a group: its policy is not filled at this head (`IsStandardPQMultisigInput` is false), so only the refusal was tested.
- The 24 MB coin set of finding 2 was measured in a unit test, not on a chain.
