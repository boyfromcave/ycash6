CHANGES NEEDED

Reviewer B. Head `29891564b22d1723078c7ae977b998dfafe66b1d`, diff `f325d2580..29891564b` (six commits).

No fault was found in the code. One "should" is open: two parts of the sigops rule have no test. Three rows in one table close it.

## Findings

**1. should. `src/test/pq_multisig_policy_tests.cpp:286` (table of `sigops_after_p2sh_input`): two parts of the rule "only pushes" of `PQMultisigInputSigOps` have no test.**
`src/policy/pqmultisigpolicy.cpp:63-64`. The code is right today. Two faults in these lines pass all 1,156 cases of `test_bitcoin` and the whole of `pq_multisig_policy.py`:

| Part | scriptSig, `P` = the push of `Policy(2, 3)` | Head | Model | With the fault |
|---|---|---|---|---|
| OP_1 to OP_16 are pushes (`opcode <= OP_16`) | `51 P`, `60 P` | 40 | 40 | 320 (B8) |
| A scriptSig cut inside a push after the policy is not "only pushes" | `P 4d` | 320 | 320 | 40 (B12) |

The existing cut case (`cut.pop_back()`) cuts the policy itself. It says 320 also when the return value of `GetOp` is ignored. `policy << OP_1` says 320 both ways.
Effect of the faults: small. Such inputs are refused by relay or by the script. B8 counts too much. B12 counts too little, for a script that cannot run.
It is "should" only by the rule "a rule that no test defends".
Fix: the rows `{CScript() << OP_1 << policy, 40}`, `{CScript() << OP_16 << policy, 40}`, and a check of 320 for `CScript() << policy` with one byte `OP_PUSHDATA2` added.
I ran these three inputs against the head and both faults: they tell them apart as in the table.

**2. nit. `src/policy/pqmultisigpolicy.cpp:39`: a standard verdict for a spend that consensus refuses.**
The input rule asks the number of pushes and the form of the policy. It does not ask the push sizes or the hash of the policy.
- scriptSig `0000000022010101` + 31 bytes `00` (four empty pushes, a 1-of-1), scriptPubKey `20acba25211fe3bc32f301febf3ac782dcc4a8e33fcef68cefaa378c9ce086e2e652c3`: `AreInputsStandard` true, consensus `SCRIPT_ERR_PQ_CHUNK`.
- A good 2-of-3 spend with `k` changed to 1 and one signer left: `AreInputsStandard` true, consensus `SCRIPT_ERR_PQ_MULTISIG_HASH`.

No action asked. The reference model gives the same answer, and the author states it (Deviations, 8). `VerifyScript` with the relay flags refuses both before any signature check, so neither is relayed.

**3. nit. `src/rpc/misc.cpp:348`: the `isscript` line of the `z_validateaddress` help has no test.** Without the line every unit test passes (B18). `help_names_the_fields` reads four other fields.

## Hostile scriptSigs

Scratch unit tests, not committed. The coin is a 2-of-3 with real signatures (`pq_multisig_spends.json`), or a coin whose hash commits to the bad policy.
"Standard" is `IsStandardTx`'s scriptSig tests and `AreInputsStandard` together. "Checks" is the number of Falcon verifications that consensus ran.
The specification is not in this tree. "Model" is `contrib/pq-multisig-model/pq_multisig.py` (`standard_input`, `sigops`), its copy of rule 3.6.

| Input | Standard | Sigops | Checks | Consensus | Equal to the model |
|---|---|---|---|---|---|
| good 2-of-3 / 5-of-16 | yes | 40 / 100 | 2 / 5 | valid | yes |
| OP_NOP before push 0, 4, 8 or last | no (`scriptsig-not-pushonly`) | 320 | 2 | valid | yes |
| OP_1 OP_DROP among the pushes; the policy followed by OP_DUP OP_DROP | no (the same) | 320 | 2 | valid | yes |
| OP_RESERVED before push 0, 4, 8 | no | 40 | 0 | bad opcode | yes |
| OP_RESERVED last | no | 320 | 0 | bad opcode | yes |
| a 521-byte push before push 0, 4, 8 | no | 40 | 0 | push size | yes |
| a policy of 521 bytes | no | 320 | 0 | push size | yes |
| 4k pushes, a signer chunk missing | no | 40 | 0 | stack size | yes |
| 4k pushes, the policy missing | no | 320 | 0 | policy | yes |
| 4k+2 pushes, the extra one first | no | 40 | 2 | valid | yes |
| k = 0; k above n; n = 0; n = 17 or 255 | no | 320 | 0 | policy | yes |
| a valid 6-of-16 (9,967 bytes) | no (size) | 120 | 6 | valid | yes |
| an empty last push | no | 320 | 0 | policy | yes |
| a policy with 1 or 32 trailing bytes | no | 320 | 0 | policy | yes |
| a policy 1 byte short, or cut to 1, 2 or 34 bytes | no | 320 | 0 | policy | yes |
| the scriptSig cut inside the policy push; a push opcode with no data after it | no | 320 | 0 | bad opcode | yes |
| the policy by PUSHDATA4 | yes; the relay flags refuse it (MINIMALDATA) | 40 | 2 | valid | yes |
| 0xc3 in the scriptSig too | no | 640 | 0 | scheme | yes |
| an empty scriptSig | no | 320 | 0 | stack size | yes |
| the policy alone | no | 40 | 0 | stack size | yes |
| a P2SH wrapper of the script | no | 320 | 2 | valid | not compared |

- 55 rows with a multisig coin were given to the model: 0 differences.
- **The early return for a P2SH input** (`policy.cpp`, not changed here). With a P2SH input of an unknown redeem script first, the multisig input after it is not tested for its form: all 80 multisig rows of `pq_multisig_spends.json` pass `AreInputsStandard`, and 53 of them are refused by consensus for their structure. The sigops are still right, because `PQMultisigInputSigOps` reads the scriptSig itself. The script check with the relay flags follows. With the P2SH input second, the answer is the form's for each row.
- **Random:** 60,000 scriptSigs of plausible parts, with a checker that takes every signature, so the cost is the highest. 30,800 valid by consensus, 24,012 standard, 90,744 checks. No sigop count below 20 for each check. No standard input that consensus or the relay flags refuse. No push-only input up to 9,000 bytes that the relay flags take and the form refuses.

## Planted faults

One at a time, from copies outside the tree. B1 to B18: `pq_multisig_policy_tests` and `pq_forms_tests`. N1 to N4: `pq_multisig_policy.py`.

| # | Fault | Caught by |
|---|---|---|
| B1 | input: 4k pushes, not 4k + 1 | `standard_input_shape`, `standard_inputs` |
| B2 | input: 4n + 1 | `standard_input_shape`, `standard_inputs` |
| B3 | sigops 20(k - 1) | `standard_inputs`, `sigops`, `sigops_after_p2sh_input` |
| B4 | switch ignored in the input rule | `off_the_four_calls` |
| B5 | switch ignored in the input sigops | `off_the_four_calls` |
| B6 | dust of a 5-of-15 | `dust` |
| B7 | 20k for a scriptSig with a non-push | `sigops`, `sigops_after_p2sh_input` |
| B8 | OP_1 to OP_16 not taken for pushes | **SURVIVED** (finding 1) |
| B9 | OP_NOP taken for a push | `sigops`, `sigops_after_p2sh_input` |
| B10 | 300 for the opcode, not 320 | `sigops`, `sigops_after_p2sh_input`, `off_relay_answers` |
| B11 | a bad policy counts 20 | `sigops`, `sigops_after_p2sh_input` |
| B12 | the cut of a scriptSig after the policy ignored | **SURVIVED** (finding 1) |
| B13 | sigops 20n | `standard_inputs`, `sigops`, `sigops_after_p2sh_input` |
| B14 | an empty stack is standard | `standard_input_shape`, `standard_inputs` |
| B15 | `policy.cpp` ignores the input rule | `standard_inputs` |
| B16 | `validateaddress` help without `k` | `help_names_the_fields` |
| B17 | `z_validateaddress` help without `policyhash` | `help_names_the_fields` |
| B18 | `z_validateaddress` help without the `isscript` line | **SURVIVED** (finding 3) |
| N1 | `-pqmultisigforms` taken outside regtest | "start options": the main-network node starts, 60-second timeout |
| N2 | `-mineraddress`: the refusal text missing | "start options": the expected text is not found |
| N3 | `-mineraddress`: the refusal branch never taken | "start options": the expected text is not found |
| N4 | `-pqmultisigforms=0` does not clear the switch | the first check of nodes 2 and 3: type `pqmultisig`, not `nonstandard` |

B8, B12 and B18 were also run against the whole of `test_bitcoin`. B8 and B12 together were run through the whole of `pq_multisig_policy.py`: it passes.

## The option on public networks

Scratch datadirs, `-connect=0 -listen=0`. Each start below stops with exit code 1 and `Error: -pqmultisigforms may only be used on regtest.`

- Main network: `-pqmultisigforms`, `=0`, an empty value, `-nopqmultisigforms`, and `pqmultisigforms=1` in `ycash.conf`.
- Test network: `-pqmultisigforms` with `-testnetprofile=fast`, `slow` and `legacy`.

`-testnet` with no profile stops earlier, with the text that asks for a profile. A main-network node without the option starts.

## The switch off

One regtest node of this head, next to a node with the four sources of `f325d2580`. The address is the model's 2-of-3, `rqk3hu6h6ZYezJauVy2Qg9GE218oU3hnt7RCjaU8G4toYWbis8r8A`. Both nodes answer alike:

| Call | Answer | As the report says |
|---|---|---|
| `validateaddress` | `{"isvalid": false}` | yes |
| `z_validateaddress` | `{"isvalid": false}` | yes |
| help of both | no `pqmultisig` | yes |
| `decodescript` of the output | `nonstandard`, no address | yes |
| `-mineraddress` | `Unable to parse '...' as a Ycash address.)` | yes |

With `-pqmultisigforms` the two calls give the fields of the report, and `-mineraddress` gives "a multisig address cannot receive a coinbase".

## What ran

| Run | Result |
|---|---|
| build by the recipe, 4 cores | done, no error |
| `src/test/test_bitcoin` (whole) | 1,156 cases, no errors |
| `--run_test=pq_multisig_policy_tests` | 13 cases, no errors |
| `src/test/test_pq_hooks` | 30 cases, no errors |
| `pq_multisig_policy.py`, `PQ_MULTISIG_BASE_YCASHD` set | passes, with its YED part |
| scratch tests | 3 cases, no errors |

Two whole runs of faulty binaries failed first for a reason of my own. Parallel runs shared a temp directory (B18) and the file `streams_test_tmp` in the working directory (B8, `streams_buffered_file`). Run apart, B18 passes the whole of `test_bitcoin`, and B8 passes `streams_tests`, the only case it failed.

## Not verified

- The specification's own text. It is in the workspace repository. The model's copy was used.
- The base binary is this build with the four changed sources of `f325d2580`, not a full build of that commit.
- The rest of the functional suite, `ycash-gtest`, the fuzz targets, the audit script, the `d9c31d7` merge.
- The tests with the switch line set to `true`.
- A Yugen bundle deposit in a mined bundle, and a store made by 6.25.0-beta6. The report names both as open.
