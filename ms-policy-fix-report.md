cf706f1d689db93014bbfa4832f035d7e9a253f8

# MS-3 (ycash6) fix round: b7/ms-policy

- One commit for all findings, pushed as a fast-forward: `29891564b` to `03b5c6aab`.
- Then `git rebase --onto 55f5f42b8 f325d2580`, pushed once with `--force-with-lease`.
  Old head `03b5c6aabd770408bda76fc1af56c8b852e2f9a1`, new head `cf706f1d689db93014bbfa4832f035d7e9a253f8`.
- `PQMultisigFormsBuilt()` stays false. No behaviour changed.

`git range-diff f325d2580..03b5c6aab 55f5f42b8..cf706f1d6`: all seven equal. The two total diffs are byte-identical.
Between the old and the new head only the base's line in `src/key_io.cpp` differs.

```
1:  636406dd7 = 1:  5a2a5d273
2:  7c100d061 = 2:  31a767a6d
3:  aca682c9e = 3:  eb4af7c55
4:  9c7fc0fdf = 4:  ffdbd69d7
5:  b0e8fda17 = 5:  40cd5682d
6:  29891564b = 6:  a0f96fd76
7:  03b5c6aab = 7:  cf706f1d6
```

## Findings

| Finding | Fix | Test | Fault caught |
|---|---|---|---|
| B1 should: `OP_1` to `OP_16` are pushes | none needed in the code | `sigops_after_p2sh_input`: rows `OP_1 policy` and `OP_16 policy`, 40 | B8, B8b |
| B1 should: a scriptSig cut in a push after the policy | none needed in the code | the same table: `policy` and one byte `OP_PUSHDATA2`, 320 | B12 |
| B2 nit: the form test takes a spend that consensus refuses | none: no action asked, the model answers the same | - | - |
| B3 nit: the `isscript` line of the `z_validateaddress` help | none needed in the code | `help_names_the_fields`: shown with the forms, absent without | B18 |
| A1 nit: the early return of `AreInputsStandard` is not in the text | `doc/pqready.md` (Input row), comment in `src/policy/pqmultisigpolicy.h` | text only; the behaviour is in `sigops_after_p2sh_input` | - |
| A2 nit: the `1` of `ss > 252 ? 3 : 1` cannot be reached | not done: code, see Follow-ups | - | - |
| A3 nit: `fPQMultisigForms` is a plain `bool` | not done: code on the consensus path list, see Follow-ups | - | - |
| A4 nit: `-pqmultisigforms` has no help line | the reason is in `doc/pqready.md` and the commit message; no help line, it would change `-help` | text only | - |

## Planted faults

One at a time, built, run with `--run_test=pq_multisig_policy_tests,pq_forms_tests`, reverted. Run on the tree of `03b5c6aab`, before the rebase.
Without a fault: 16 cases, no errors.

| # | Fault | Failed checks |
|---|---|---|
| B8 | `opcode <= OP_16` to `<= OP_PUSHDATA4` | 6, `sigops_after_p2sh_input` [320 != 40], rows `OP_1` and `OP_16` |
| B8b | `opcode <= OP_16` to `<= OP_15` | 3, the same case [320 != 40], row `OP_16` |
| B12 | a failed `GetOp` ends the loop and keeps the last push | 3, the same case [40 != 320], the cut row |
| B18 | the `isscript` line removed | 1, `help_names_the_fields` |

Only the new checks failed.

## Results on `cf706f1d6`

Built by the recipe on 4 cores (depends, then the tree); the rebased head as an incremental build.

| Run | Result |
|---|---|
| `test_bitcoin`, three parts by suite, side by side | 300 + 378 + 478 = 1,156 cases, no errors |
| `test_bitcoin`, one whole run | 1,156 cases, no errors |
| `test_pq_hooks` | 30 cases, no errors |
| `rpc-tests.py --fail-on-skip pq_multisig_policy.py` | pass, 462 s (unit tests ran beside it) |

## Pull request text

**Falcon multisig relay policy: the input's form, the dust size and the sigops (not switched on)**

### Summary

Fills the four calls that `policy/policy.cpp` makes for a `TX_PQMULTISIG` coin (specification 3.6). `PQMultisigFormsBuilt()` stays
false, so relay, RPC and stored records answer as before. The switch is a later one-line commit, after the store and index packages.
Relay policy only: no consensus rule, opcode, transaction field or stored form changes.

### What changed

- `IsStandardPQMultisigInput`: exactly `4k + 1` pushes, the last a well-formed policy.
- `PQMultisigDustInputSize`: the input of a 5-of-16 spend, 8,435 bytes. The dust limit is 2,541 zatoshi at 100 zatoshi per 1,000 bytes.
- `PQMultisigOpcodeSigOps`: 320. `PQMultisigInputSigOps`: `20k` if the scriptSig has only pushes and ends with a well-formed policy, else 320.
- `-mineraddress`: "a multisig address cannot receive a coinbase". Help of `validateaddress` and `z_validateaddress`: the
  `pqmultisig` fields. Both only where the forms are on.
- `-pqmultisigforms[=0|1]`: test only, regtest only; sets the switch for functional tests. Other networks refuse to start with it.
- `doc/pqready.md`: the relay rules.

### Tests

- `src/test/pq_multisig_policy_tests.cpp`, 13 cases, against the rows of `pq_multisig_static.json`.
- `qa/rpc-tests/pq_multisig_policy.py`: funding, relay, the address index, spends, the template, a reorganisation, the pools, the
  coinbase rule, the YED holder rule, and two nodes without the forms.
- On this head: `test_bitcoin` 1,156 cases, `test_pq_hooks` 30 cases, `pq_multisig_policy.py`: all pass.

### Faults

26 faults were planted before the last commit and four for it (`OP_1` to `OP_16` as pushes, twice; a cut after the policy; the
`isscript` help line). Each was caught.

### Deviations

- The switch is not set.
- Outside the package's files: `src/init.cpp`, `src/rpc/misc.cpp`, `src/script/pqmultisig.{h,cpp}` (the switch's setter; the interpreter
  does not read it), `src/test/pq_hooks_forced.cpp` (one line), `doc/pqready.md`.
- No `k <= 5` test in the input rule: `k = 6` is above the 9,000-byte bound for every `n` (unit case, all pairs).
- `-pqmultisigforms` has no `-help` line, so that the help stays as before.

### Follow-ups

- The switch commit. It turns `pq_forms_tests/not_switched_on` and `value_pools_by_type.py` red; both change with it.
- `src/policy/policy.cpp`: `AreInputsStandard` returns at a P2SH input whose redeem script is of an unknown type, so the form of later
  inputs is not tested. Older than this change and the same for single-key coins. Closing it changes what relay takes.
- `src/policy/pqmultisigpolicy.cpp:36`: the 1-byte compact size cannot be reached (the smallest scriptSig is 1,610 bytes). A code edit
  with no effect; it copies `PQSpendInputSize`.
- `src/script/pqmultisig.cpp:20`: `std::atomic<bool>` for the switch. Written once at the start, before any reader. A code edit in a
  file on the consensus path list.
- `src/init.cpp`: a `-help` line for `-pqmultisigforms`, if wanted. It changes the output of `-help`.

### Not verified

- A Yugen bundle deposit from the script in a mined bundle: only `yugen::DepositScriptOk` is tested.
- A wallet or index made by 6.25.0-beta6.
- The rest of the functional suite and the gtests on this head.

## Deviations of this round

- One fault more than asked (B8b), for the upper bound `OP_16`.
- The full `make` was stopped at the gtest objects. `ycashd`, `ycash-cli`, `ycash-tx`, `test_bitcoin` and `test_pq_hooks` were then built by name.

## Not verified

- `ycash-gtest`: not built, not run.
- `pq_multisig_policy.py` ran without `PQ_MULTISIG_BASE_YCASHD`: no comparison with a base binary in this round.
- The other functional tests, the fuzz targets, the audit script, CI.
- The four faults were not planted again after the rebase, and not run on regtest.
- The 26 earlier faults are from the package's report. They were not repeated.
- The specification's text: not in this repository.
