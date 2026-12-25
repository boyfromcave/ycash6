CHANGES NEEDED

Reviewer B (adversarial inputs, planted faults). Reviewed head 5e72d088e2509cfdee5fb9d91abb4c73caa88173, base f325d25803eb8920ee800b1a4a216a492097b6a6.
The code is right in every case I ran. No blocker. One "should": a bounds check that no test defends. It needs three lines of test and no code change.

## Findings

1. **should** - `src/policy/pqsharedpolicy.cpp:26`, `src/test/pq_shared_policy_tests.cpp:414`. No test defends the check that a coin exists at its index (`IsAvailable`).
   - Input: a transaction with an empty scriptSig and a prevout index past the end of the coin's `vout`.
   - Fault P13 leaves only `if (!coins) return {};`. `coins->vout[in.prevout.n]` is then a read out of bounds. `pq_shared*` and `pq_features*` pass (27 cases).
   - Part 5 of `a_role_is_of_the_coins_the_caller_reads` means to cover it. It spends the last output, `vout` shrinks by one, and the read hits freed but mapped memory. No assertion fails.
   - Not reachable from a peer today: the mempool (`main.cpp`, `HaveInputs`) and `RecheckPQScripts` ask for the coins first. It is "should" by the review rule on undefended rules, and because the failure is a memory error.
   - Fix, before `CCoinsViewCache emptyView`:

         CMutableTransaction far = s.m;
         far.vin[1].prevout.n = 5000000;
         BOOST_CHECK(PQSharedPolicyRoles(CTransaction(far), view).empty());

     Tried: passes at the head, fails with P13 (memory access violation).

2. **nit** - `src/policy/pqsharedpolicy.cpp:15`. `if (!PQSharedBuilt()) return {};` has no test and cannot have one here: `PQSharedBuilt()` is constant true, and `test_pq_hooks` has its own copy of the function. No action needed.

3. **nit** - cost before refusal. On a node with standardness the base refused at the first empty scriptSig (0.02 ms). The head computes the roles first. Worst case measured: 48,000 inputs (2 MB) in 24,000 groups of two, 37 ms, then refused with score 0. The sender must own 48,000 unspent coins. This is small beside reading a 2 MB transaction. No action needed.

4. **nit, older than this change** - `src/policy/policy.cpp`, the P2SH `return (sigops <= MAX_P2SH_SIGOPS)` ends `AreInputsStandard` for all later inputs. After such an input a leader with an extra push passes there. The script check still refuses it (CLEANSTACK, code 64). So no harm for groups.

## What I hunted

| Question | Result |
|---|---|
| Null access, missing or spent coin | None in the code. 29,955 random cases with a spent, cleared or out-of-range coin: no role, no crash |
| Same verdict as the base without a group | Yes. Fuzz: 257,562 transactions, 135,555 with an empty scriptSig: same `AreInputsStandard`, same sigops. Nodes: 290 verdicts, same code and text (below) |
| Roles against my own oracle | 42,438 groups (13,118 standard): equal. Verdict and sigops equal those of the base's code for the same transaction without its members |
| Sigop underflow, block over its limit | No subtraction exists. The consensus count (legacy and P2SH) has no post-quantum part, so the policy count cannot make a block invalid |
| Leader variants, tip `H_U - 1`, node with standardness | OP_RESERVED, extra push, 521-byte push, too few pushes, bad P2PKH beside the group: `bad-txns-nonstandard-inputs`. OP_NOP, truncated push: `scriptsig-not-pushonly`. 9,000 bytes exceeded: `scriptsig-size`. Non-minimal push: refused by the script check, code 64. Bad signature: code 16 |
| Mixes accepted, templated and mined | group + P2PKH; P2SH + group; 400 coins in one group (accepted in 3 ms, 21 sigops in the template) |
| Conflict, spent coin | `txn-mempool-conflict`, `bad-txns-inputs-spent` |
| Usable, not usable, usable again | 3 rounds between tips `H_U - 1` and `H_U - 2`, both nodes: 3 groups and the child of one stay in the mempool, none in the template of `H_U - 1`, all in the one of `H_U`, all mined |
| A mined group disconnected | Tip `H_U - 1`: back in the mempool. Also `H_U - 1` disconnected: held, only ordinary spends in the template |
| Tip below PQREADY | All shared spends leave both mempools, template empty |

The base binary is the head with the base's stub `return {}` in `PQSharedPolicyRoles`. It is the only code that differs.
The 290 verdicts: 19 shapes (empty, junk, OP_RESERVED or OP_NOP member; extra, non-minimal, truncated, oversize pushes; empty scriptSig on P2SH, P2PKH and another key; valid) at tips 114, 115, 116, 122, 123 (PQREADY 116, first use 124), by RPC on both nodes and from a peer on node 0, and the ban scores at each tip.

## Planted faults

36, one at a time, each its own binary. Unit: `pq_shared*,pq_features*` of `test_bitcoin` (cases are in `pq_shared_policy_tests`). Functional: `pq_shared_relay.py`, the line that fails.

| # | Fault | Caught by |
|---|---|---|
| P01 | roles: always `{}` | `vectors` 219-221 |
| P02 | roles: early return without an empty scriptSig removed | `lookups` 443 |
| P03 | roles: early return unless all scriptSigs are empty | `vectors` 219-221 |
| P04 | roles: `IsAvailable` becomes an index check only | not caught, equivalent: a spent output is null, `ComputePQShared` answers nothing |
| P05 | roles: every coin read at the first input's index | `vectors` 219-221 |
| P06 | roles: last role dropped | `vectors` 219-221 |
| P07 | roles: any empty scriptSig beside a group is a MEMBER | `vectors` 219, `a_role_is...` 359 |
| P08 | roles: kept by transaction ID | `a_role_is...` 381-383 |
| P09 | `HasPQSharedGroup` always false | `vectors` 222, `first_use` 488 |
| P10 | `HasPQSharedGroup` true for any empty scriptSig | `vectors` 222, `first_use` 491 |
| P11 | roles: all MEMBER when there is no group | `vectors` 219-221 |
| P12 | roles: missing coin skipped, not refused | not caught, equivalent: `ComputePQShared` checks the number of coins |
| **P13** | roles: only `!coins` checked | **not caught** (finding 1) |
| P14 | roles: `!coins` not checked | `a_role_is...`, null read after 418 |
| Q01 | `AreInputsStandard`: `break` at a member | `vectors` 220, `a_role_is...` 360 |
| Q02 | `AreInputsStandard`: leader skipped too | `leader_and_member_shapes` 280 |
| Q03 | `AreInputsStandard`: no skip | `vectors` 220 |
| Q04 | `AreInputsStandard`: any empty scriptSig skipped | `vectors` 220, `a_role_is...` 360 |
| Q05 | sigops: `break` at a member | `vectors` 221, `a_role_is...` 361 |
| Q06 | sigops: leader skipped too | `vectors` 221 |
| Q07 | sigops: no skip | `vectors` 221 |
| Q08 | sigops: any empty scriptSig skipped | `vectors` 221, `a_role_is...` 361 |
| Q09 | sigops: return at a leader | `vectors` 221 |
| Q10 | push count `<` in place of `!=` | `leader_and_member_shapes` 280 |
| Q11 | `AreInputsStandard`: `return true` at a member | `vectors` 220, `a_role_is...` 360 |
| F01 | refusal asks Active, not Usable | `first_use` 488 |
| F02 | refusal from a view: always nothing | `first_use` 484-489 |
| M01 | mempool refusal removed | functional 227 |
| M02 | mempool refusal at the next height + 1 | functional 260 |
| M03 | mempool refusal scores 10 | functional 237 |
| M04 | mempool refusal only with standardness | functional 227 |
| M05 | post-quantum sigops not added | functional 288 |
| M06 | mempool refusal after `AreInputsStandard` | functional 235 |
| N01 | template test removed | functional 309 |
| N02 | template test at height + 1 | functional 309 |
| N03 | template test at height - 1 | functional 288 |

33 caught, 2 equivalent, 1 not defended.

## What ran

- Build by the recipe, no tracked file changed.
- `test_bitcoin`, all: 1151 cases, no errors. `test_pq_hooks`: 30 cases, no errors.
- Functional, passed: `pq_shared_relay`, `pq_shared_blocks`, `pq_features_peer_minimum`, `vault_pq_relay`, `vault_policy`.
- `signrawtransaction_pq_shared`, `wallet_pq_shared`, `yellowback_pq_shared`, `pq_shared_cross_line` exit 0 but are empty stubs. They test nothing.
- Own fuzz, 300,000 transactions of 1 to 6 inputs: two Falcon keys, SLH-DSA, Bonsai, an unknown scheme, P2SH, P2PKH, bare multisig, a channel-like script, an empty script; v1, v3, v4, v5.
- Own node script, two nodes, against the head and the base. Not in the branch.

## Not verified

- My node script did not finish. All checks in the tables above passed first. Its last step mined again after both nodes had invalidated 11 blocks to below PQREADY, and the two nodes did not sync. I did not find the cause. So "PQREADY undone, then reached again" is not tested with shared spends.
- Groups beside Falcon multisig inputs, vault inputs and shielded parts were not sent to a node. Sapling and Yugen parts are covered only by the author's vectors, Bonsai groups only by the vectors and my fuzz.
- The largest group sent to a node was 400 coins. 48,000 inputs were measured only in the two policy functions.
- No separate build of the base commit; no gtest; no full functional suite; no ycash-dd or kogany.
