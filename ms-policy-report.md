# MS-3 (ycash6): Falcon multisig standardness, address and display — report

- Code branch `b7/ms-policy`, head `29891564b22d1723078c7ae977b998dfafe66b1d`, six commits on `b7/in-hooks-policy` at `f325d2580` (pull request 263, unchanged).
- The base branch moved while this was written: `b7/in-hooks-policy` is now `d9c31d7` (one commit, one line in `src/key_io.cpp`).
  This branch was left on `f325d2580`, as told. A trial merge of the two has no conflict; nothing was run on the merged tree.
- `PQMultisigFormsBuilt()` is **false** in every commit. No pull request is open. `b7/ms-policy` was never force-pushed.
- Machine: the 4-core cloud container, build as prescribed (`zcutil/build.sh` with the make variables, on both stages).

## What is done

| Commit | What |
|---|---|
| `636406d` | `-pqmultisigforms`, a regtest test option that sets the switch; `SetPQMultisigFormsBuiltForTest` for unit tests |
| `7c100d0` | `-mineraddress` names the refusal of a multisig address; the help of `validateaddress` and `z_validateaddress` names the fields |
| `aca682c` | The four calls of `src/policy/pqmultisigpolicy.cpp`, in one commit, with the unit tests, the regtest test and `doc/pqready.md` |
| `9c7fc0f` | The YED holder rule in the regtest test |
| `b0e8fda` | `-pqmultisigforms=0` clears the switch; the tests name the state they test |
| `2989156` | The regtest test's second part runs on the ports of the first |

The four calls (specification 3.6). Each answers 0 or false while the switch is off, as the stub did.

| Call | Answer with the switch set |
|---|---|
| `IsStandardPQMultisigInput(stack)` | the last push is a well-formed policy and there are exactly `4k + 1` pushes |
| `PQMultisigDustInputSize()` | `PQMultisigSpendInputSize(5, 16)` = 8,435, so the dust limit is 2,541 zatoshi at 100 zatoshi per 1,000 bytes |
| `PQMultisigOpcodeSigOps()` | 320 |
| `PQMultisigInputSigOps(scriptSig)` | `20k` if the scriptSig has only pushes and its last push is a well-formed policy, else 320. It reads the scriptSig itself and does not rely on `AreInputsStandard` having tested the input. The early return of `policy.cpp` for a P2SH input was left alone |

Also provided: `PQMultisigSpendInputSize(k, n)` and `MAX_STANDARD_PQ_MULTISIG_K = 5` in `src/policy/pqmultisigpolicy.h`.

Acceptance criteria, all with the switch set by the test option (`qa/rpc-tests/pq_multisig_policy.py`, nodes 0 and 1):

| Criterion | Result |
|---|---|
| Mines, relays and spends 2-of-3 and 5-of-16; both found by `getaddressutxos` | passes; also `getaddressbalance`, `getspentinfo`, and the address and value of the input in `getrawtransaction` |
| Relay refuses, a block accepts: 6-of-16 | `scriptsig-size` (9,967 bytes); the block is accepted |
| Relay refuses, a block accepts: 2-of-3 with one extra push | `bad-txns-nonstandard-inputs`; the block is accepted |
| Relay refuses: an output of 2,540 zatoshi | `dust`; 2,541 is relayed |
| Relay refuses: an output before Falcon is active | `scriptpubkey` at next block 105 and 109; also from Falcon to `H_U - 1` |
| Relay refuses: a P2SH wrapper | `bad-txns-nonstandard-inputs`; a block accepts the spend |
| Relay refuses: 41 inputs of 5-of-16 | `bad-txns-too-many-sigops`; 40 inputs are relayed and mined |
| Consensus refuses: a coinbase output to the script | `bad-cb-pq-only-output-not-pq` at step 2, alone, before and after a post-quantum output. Before step 2 such a block is valid |
| Consensus refuses: a YED transfer to the script after the Falcon height | `bad-yed-holder` in the mempool, `bad-yellowback-bad-yed-holder` in a block; the same for a MINT; the same TRANSFER to a Falcon key is mined |
| Consensus refuses: a Yugen bundle deposit from it | **only at the rule function**, `yugen::DepositScriptOk` (see Limits) |
| `getblocktemplate` reports `20k` | 40 for 2-of-3, 100 for 5-of-16, 4,000 for 40 inputs |
| After a reorganisation the template at `H_U - 1` holds no multisig spend | passes: the pool keeps the spend, the template and the block mined from it leave it out, the template for `H_U` has it again |
| The pool totals add up | at every height the pools sum to `transparent`; `pq_multisig` equals the test's own sum; a node without the forms has the same coins in `transparent_ecc` |
| A wallet or index made by 6.25.0-beta6 opens without a reindex | not tested here: it belongs to the store and index packages (see Missing) |

The traps named in the task:

| Site | Test that a multisig address or script reaches it |
|---|---|
| `init.cpp` `-mineraddress` (`std::get<CPQKeyID>`) | regtest test, "start options": the node stops with the named text |
| `policy.cpp` `GetPQDustThreshold`, `PQScriptScheme` | unit case `not_a_key_destination` |
| `wallet.cpp` `PQSelectableValue` | regtest test: a send above the balance with multisig coins on the chain. No multisig coin can reach the line: the wallet never counts one as its own (`ismine.cpp`, tested by the base) |
| `rpcwallet.cpp` `z_mergetoaddress` (two lines) | regtest test: the address as source ("Unknown address format") and as destination ("unknown address format"). No multisig coin can reach the two lines, for the same reason |
| `test_pq_hooks` with its forced copies | builds and passes, 30 cases; one line added to `pq_hooks_forced.cpp` (Deviations) |

**With the switch off nothing differs from the base.** Proved three ways:
1. Unit: `off_the_four_calls` and `off_relay_answers` (my file), and the base's `pq_forms_tests`, which passes unchanged.
2. Regtest, side by side: node 2 runs a `ycashd` built from `f325d2580`, node 3 this build without the forms. Compared and equal:
   the verdict and text of all 18 transactions the test sends, 171 blocks with their pools in both verbosities, `gettxoutsetinfo`,
   the address index calls, `decodescript`, `validateaddress`, `z_validateaddress`, nine transactions, and the help of all 192 calls.
3. The start options: without `-pqmultisigforms` a multisig `-mineraddress` gives the old text.

## What is missing

- **The switch.** Postponed by the lead. See "Switch commit".
- **A Yugen bundle deposit in a mined bundle.** Only the rule function is tested.
- **A store or index made by 6.25.0-beta6.** Not tested. No beta6 binary was built here, and the rule is IN-12's.
- **The twin on ycash-dd (MS-7b) and kogany.** Not in this package. Nothing here was compared with another line.
- **`getblockchaininfo.pqfeatures.multisig.maxk`** is still the literal 5 in `src/rpc/blockchain.cpp` (a closed file). It equals
  `MAX_STANDARD_PQ_MULTISIG_K`; the regtest test checks the value, nothing ties the two in code.

## Deviations

1. **The switch is not set**, although the plan says MS-3 switches the feature on. Instruction of the lead.
2. `src/init.cpp`, outside the owned list, as the task asked: the text of a multisig `-mineraddress`.
3. `src/rpc/misc.cpp`, outside the owned list, as the task asked: the two help texts. The new lines are shown only where the
   forms are switched on, so the help of this build is unchanged.
4. **A regtest test option was added**, because functional tests had no way to set the switch: `-pqmultisigforms` (`=0` clears
   it). It is refused on every other network, in the list of `-pqbonsaiheight` and its neighbours in `src/init.cpp`.
5. `src/script/pqmultisig.{h,cpp}` (MS-2's files, on the consensus path list): `PQMultisigFormsBuilt()` now returns a static
   that starts false, and `SetPQMultisigFormsBuiltForTest` sets it. The interpreter does not read it: consensus asks
   `PQMultisigBuilt()` only. Three lines.
6. `src/test/pq_hooks_forced.cpp` (the base's file): one line, the same setter for the forced target, or it does not link.
7. `doc/pqready.md`: the text under the heading "Falcon multisig" (00-integration.md §6.2 gives each feature its heading; the
   file is not in the task's owned list).
8. **No test of `k <= 5` in the input rule.** The specification and the reference model have none: a spend with `k = 6` is
   above 9,000 bytes for every `n`, and every `k` up to 5 is below it: a unit case tests each pair. A scriptSig of `4k + 1` pushes of wrong sizes
   passes the form test and fails the script check, as for a single-key coin.
9. The regtest test has a **second part that it runs as a child process** (the YED network), because the package owns one
   registered test file. The first network is stopped before it, and it takes the same ports.

## Limits

- **Yugen.** `bad-yugen-bundle-deposit-coin` is proved only by `yugen::DepositScriptOk` on the script (unit). The state code
  that gives the verdict was not run with such a coin. A bundle needs the Yugen helpers, and the gtest file that builds
  bundles is not mine.
- **The comparison with the base** reads answers, not files. No LevelDB file was compared byte for byte. The base binary was
  built in this tree from `f325d2580`.
- **Planted faults** were made in the working tree, one at a time, and removed with `git checkout`; the runner refuses to start
  on a tree that is not clean. They were not made in a second copy of the tree: a copy of a configured build tree keeps
  absolute paths. The unit faults ran on `aca682c`, six regtest faults on `9c7fc0f`, and the two of the option's line (F18, F18b) on the head.
- **The help rule** has four combinations (two calls, shown and hidden). The test checks all four; a fault was planted for two.
- **Forty inputs.** 40 inputs of 5-of-16 are 4,000 policy sigops only if the outputs have none. With one P2PKH output the
  transaction has 4,001 and is refused. The plan's table says 40 with post-quantum outputs; the test shows both.
- **A node without the forms and the P2SH wrapper.** Such a node refuses the wrapper's spend with
  `bad-txns-nonstandard-inputs`, as the base binary does.
- The four-part check below takes the reference's side from the specification's text. `ref/digibyte` is not in this container.
- The regtest test takes about 400 seconds on this machine, about 300 of them the YED part.
- Only the tests listed below were run.

## Switch commit

The later commit changes one line, `src/script/pqmultisig.cpp:20`:

```
-static bool fPQMultisigForms = false;   // the switch
+static bool fPQMultisigForms = true;    // the switch
```

I built this line (not committed) and ran the tests below. What it turns red, and must change in the same commit:

| Test | Why | Owner |
|---|---|---|
| `src/test/pq_forms_tests.cpp`, case `not_switched_on`: 20 checks at lines 125, 133-138, 140, 158 and 162 (twice each), 172, 173, 185-190 | they assert that the node is built without the forms | IN-2b |
| `qa/rpc-tests/value_pools_by_type.py:159` | its list of pool ids has no `pq_multisig`. The file says it is byte-identical on ycash-dd, so the change has a twin | value pools |

Passed with that line: `test_bitcoin` 1,155 of 1,156 cases (the one above), `test_pq_hooks` 30 of 30, `pq_multisig_policy.py`
(with and without the base binary), `getcoinbasetemplatefor.py`, `getrawtransaction_insight_pq.py`, `wallet_pq_address.py`,
`yellowback_stockparity.py`, `yugen_bundle_pools.py`. Not run with it: the rest of the functional suite and the gtests.

Also for that commit:
- `doc/pqready.md`, "Falcon multisig": the sentence "built and **not switched on**" and the line of the option.
- `pq_multisig_policy.py` needs no change: its two plain nodes start with `-pqmultisigforms=0`. After the switch they stand for
  a node that does not know the forms, which the tests of IN-11, IN-12 and IN-13 can use the same way (start with `=0`, mine a
  multisig-form output, restart without it).
- Before it: IN-11, IN-12 and IN-13, because the line changes the pool class and the index type of outputs that may be on a chain.
- Then run: `test_bitcoin`, `test_pq_hooks`, `pq_multisig_policy.py`, `value_pools_by_type.py`, the address index tests, the
  full functional tier and the cross-line audit.

## Rule, test, fault

Each fault was planted alone, built and run. The last column is the first failing check.
Unit tests: `test_bitcoin --run_test=pq_multisig_policy_tests,pq_forms_tests` and `test_pq_hooks`. Regtest: `pq_multisig_policy.py`.

| # | Rule | Fault | Caught by | First failing check |
|---|---|---|---|---|
| F1 | Input: exactly `4k + 1` pushes | `==` to `>=` | `standard_input_shape`, `standard_inputs` | `!IsStandardPQMultisigInput(Pushes(k + 1, policy))` |
| F1f | the same, on regtest | the same | regtest, "relay refuses, a block accepts" | extra push: expected `bad-txns-nonstandard-inputs`, got `non-mandatory-script-verify-flag` |
| F2 | Input: the policy is the last push | reads the first push | `standard_input_shape`, `standard_inputs` | `IsStandardPQMultisigInput(Pushes(k, policy))` |
| F2b | Input: the policy is well formed | takes `k` from the first byte without parsing | `standard_input_shape` | `!IsStandardPQMultisigInput(Pushes(bad[0], bad))` |
| F3 | Input: false while the switch is off | test removed | `off_the_four_calls` | `!IsStandardPQMultisigInput(Pushes(k, Policy(k, n)))` |
| F4 | Dust: the input of a 5-of-16 | 5-of-9 | `dust` | `PQMultisigDustInputSize() == 8435U` [8211 != 8435] |
| F4f | the same, on regtest | the same | regtest, "from first use" | "an output of 2,540 zatoshi: relayed" |
| F5 | Dust: 0 while the switch is off | test removed | `pq_forms_tests/not_switched_on`, `off_the_four_calls` | `PQMultisigDustInputSize() == 0U` [8435 != 0] |
| F6 | Size: the length field is 3 bytes | 1 byte | `spend_input_size`, `dust` | `PQMultisigSpendInputSize(k, n) == ss + 43` [1651 != 1653] |
| F7 | Size: items are cut at 520 bytes | cut at 255 | `spend_input_size`, `dust` | the same [998 != 1653] |
| F21 | Size: 0 unless `k <= n` | test removed | `spend_input_size` | `PQMultisigSpendInputSize(2, 1) == 0U` [3228 != 0] |
| F20 | `MAX_STANDARD_PQ_MULTISIG_K` is 5 | 4 | `spend_input_size`, `dust` | `ss <= MAX_STANDARD_PQ_SCRIPTSIG == k <= MAX_STANDARD_PQ_MULTISIG_K` |
| F8 | Sigops: 320 for the opcode | 20 | `sigops`, `sigops_after_p2sh_input`, `off_relay_answers` | `after.SigOps() == c.second` [20 != 320] |
| F9 | Sigops: 0 for the opcode while off | test removed | `pq_forms_tests/not_switched_on`, `off_the_four_calls`, `off_relay_answers` | `GetPQSigOpCount(CTransaction(spend), view) == 40U` [360 != 40] |
| F10 | Sigops: `20k` for a well-formed input | always 320 | `sigops`, `sigops_after_p2sh_input`, `standard_inputs` | `spend.SigOps() == row["sigops"]` [320 != 20] |
| F10f | the same, on regtest | the same | regtest, "in the template with 20k sigops" | the sigops of the three spends in the template are not `(40, 40, 100)` |
| F11 | Sigops: `20k` only if the scriptSig has only pushes | test removed | `sigops`, `sigops_after_p2sh_input` | `after.SigOps() == c.second` [40 != 320] |
| F12 | Sigops of an input: as the opcode's while off | test removed | `off_the_four_calls` | `PQMultisigInputSigOps(...) == 0U` [20 != 0] |
| F13 | Sigops do not ask for the form of a spend | `20k` only with `4k + 1` pushes | `sigops`, `sigops_after_p2sh_input` | `after.SigOps() == c.second` [320 != 40] |
| F14 | Help: the fields are not shown while off | `validateaddress` shows them always | `help_names_the_fields` | `validateaddress "pqmultisig" : {` |
| F15 | Help: the fields are shown with the forms | `z_validateaddress` never shows them | `help_names_the_fields` | `z_validateaddress "pqmultisig" : {` |
| F16 | `-mineraddress` names the refusal | branch removed | regtest, "start options" | expected "(a multisig address cannot receive a coinbase)", got "Unable to parse" |
| F17 | `-pqmultisigforms` is for regtest only | taken off the list | regtest, "start options" | the main-network node starts and is stopped after 60 seconds |
| F18 | `-pqmultisigforms` sets the switch | sets it false, whatever the value | regtest, at the start | `decodescript` gives no address |
| F18b | `-pqmultisigforms=0` clears it | sets it true whatever the value | regtest, at the start | an equality check before the first block: a node started with `=0` must not know the script |
| F19 | The switch is off | `true` | `pq_forms_tests/not_switched_on` | `!PQMultisigFormsBuilt()` |

Not planted: faults in the base's hooks (the output gate, the size bound, the Solver match), which are IN-2b's and have its tests.
The regtest test exercises them: it fails if an output is relayed below `H_U` or a 6-of-16 spend is relayed.

## Test totals

At the head, switch off:

| Run | Result |
|---|---|
| `src/test/test_bitcoin` | 1,156 cases, no errors |
| `src/test/test_bitcoin --run_test=pq_multisig_policy_tests` | 13 cases, no errors (12 new) |
| `src/test/test_pq_hooks` | 30 cases, no errors |
| `rpc-tests.py --fail-on-skip -j3`, eight tests, `PQ_MULTISIG_BASE_YCASHD` set | 8 of 8 pass, none skipped: `pq_multisig_policy.py` (408 s), `value_pools_by_type.py`, `getcoinbasetemplatefor.py`, `getrawtransaction_insight_pq.py`, `wallet_pq_address.py`, `pq_features_peer_minimum.py`, `pqready_coinbase_scheme.py`, `vault_policy.py` |
| `qa/yellowback-audit.sh --report-only --only ci-guards,registration,attribution,rpcversion,rpc-cvt f325d2580` | PASS for each of the five legs |

Earlier runs, for the record: one `503 Service Unavailable` in `getcoinbasetemplatefor.py` under four parallel tests on this
machine; it passed when run again. The first version of the regtest test's second part took the next port seed and collided
with a neighbouring test under `-j4`; fixed in `2989156`.

## What was not run

- The full functional suite: only the tests named above.
- `ycash-gtest` (the four Sprout cases cannot run here; none of the others was run either).
- The fuzz targets, the cross-line audit leg (no ycash-dd here), the kogany mixed runs, the release guards.
- Any run on another machine or in CI.

## Pull request text

**Falcon multisig relay policy: the input's form, the dust size and the sigops (MS-3, not switched on)**

Fills the four calls of `src/policy/pqmultisigpolicy.cpp` that `policy/policy.cpp` makes for a `TX_PQMULTISIG` coin
(workspace `docs/plans/yellowback-pq-multisig-spec.md` 3.6). On `b7/in-hooks-policy` (#263).

`PQMultisigFormsBuilt()` stays false: this build answers as before in every call, relay verdict, RPC field and stored record.
The switch is a later one-line commit, after the store and index packages (IN-11, IN-12, IN-13).

What changes:
- `IsStandardPQMultisigInput`: exactly `4k + 1` pushes, the last a well-formed policy.
- `PQMultisigDustInputSize`: the input of a 5-of-16 spend (`PQMultisigSpendInputSize(5, 16)`, 8,435 bytes), so every multisig
  output has a dust limit of 2,541 zatoshi at 100 zatoshi per 1,000 bytes.
- `PQMultisigOpcodeSigOps`: 320. `PQMultisigInputSigOps`: `20k` if the scriptSig has only pushes and ends with a well-formed
  policy, else 320. It does not rely on `AreInputsStandard`, which stops at some P2SH inputs.
- `-mineraddress`: "a multisig address cannot receive a coinbase". Help of `validateaddress` and `z_validateaddress`: the
  `pqmultisig` fields, shown where the forms are on.
- `-pqmultisigforms[=0|1]`, regtest only, test only: sets the switch for functional tests.

Outside the package's own files: `src/init.cpp`, `src/rpc/misc.cpp`, `src/script/pqmultisig.{h,cpp}` (three lines; the
interpreter does not read them), `src/test/pq_hooks_forced.cpp` (one line), `doc/pqready.md`.

**Four-part check.**
The reference does k-of-n in `ref/digibyte/src/script/interpreter.cpp:1252` with Tapscript's `OP_CHECKSIGADD`, and limits what
relay takes by the witness rules of Tapscript: a signature-check budget that grows with the witness size, and the witness
standardness limits (mechanism: SegWit and BIP 342).
This line has no witness and no Tapscript. It has per-type tests of the scriptSig in `AreInputsStandard`, a policy count of 20
per `OP_CHECKPQSIG` with 4,000 per transaction, and a dust limit priced by the spend's size.
So the adaptation is the same three tests for the new type: the exact number of pushes, `20k` sigops read from the policy the
spender shows, and a dust limit for the largest standard spend, because the output shows only a hash.
Rung: relay policy only. No consensus rule, no opcode, no transaction field and no stored form changes. A smaller change
will not do: without the form test extra pushes are relayed, with a flat 320 only 12 inputs of a 2-of-3 fit a transaction,
and with a smaller dust size a coin can cost more to spend than it holds.

**Tests.** `src/test/pq_multisig_policy_tests.cpp` (13 cases, against the rows of `pq_multisig_static.json`: `policies`,
`invalid_policies`, `sigops`, `dust`) and `qa/rpc-tests/pq_multisig_policy.py` (regtest, with the test option: funding, relay,
the address index, spends, the template, a reorganisation below the first-use height, the pools, the coinbase rule, the YED
holder rule, and two nodes without the forms that answer alike; with `PQ_MULTISIG_BASE_YCASHD` one of them is a binary of the
base commit). 26 planted faults, each caught.

**For the reviewers.**
- No `k <= 5` test of its own: `k = 6` is above the 9,000-byte bound for every `n` (unit case, all pairs).
- 40 inputs of 5-of-16 are exactly 4,000 sigops; a P2PKH output makes it 4,001.
- A Yugen bundle deposit from the script is tested at `yugen::DepositScriptOk` only.
- The switch commit turns `pq_forms_tests/not_switched_on` and `value_pools_by_type.py` red; both change with it.
