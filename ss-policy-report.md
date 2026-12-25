# SS-2 (ycash6): relay policy of shared post-quantum signatures — report

Status: **complete**. Nothing of the package is missing.

- Code branch `b7/ss-policy`, head `5e72d08`, three commits on `b7/in-hooks-policy` at `f325d2580` (pull request 263, not changed):
  `b78e547` policy and unit tests, `42fef01` functional test, `5e72d08` document.
- No pull request was opened. No force-push on `b7/ss-policy`.

## Done

| Step of the plan | State |
|---|---|
| 1. `AreInputsStandard`: roles once, MEMBER continues, LEADER gets the push count check | the call site was placed by the base (`src/policy/policy.cpp:280-286`); this package fills `PQSharedPolicyRoles` |
| 2. `GetPQSigOpCount(tx, view)` skips MEMBERs, the one-script form stays | call site of the base (`policy.cpp:488-492`); filled by the same function |
| 4. Mempool refusal while `IsPQFeatureUsable(SHARED, nextBlockHeight)` is false, also without standardness | call site of the base (`src/main.cpp:2299-2301`); `HasPQSharedGroup` was already filled at the base; tested here |
| 5. The mempool keeps its transactions after a reorganisation, the template skips them | call site of the base (`src/miner.cpp:715-717`); tested here |
| 6. The `getblockchaininfo` entry | `{height, useheight, nextblock}` checked at five tips in `pq_shared_relay.py` |
| `HasPQSharedGroup` and the policy hooks | `HasPQSharedGroup` unchanged (already `PQSharedBuilt() && ComputePQShared`); `PQSharedPolicyRoles` filled |

The whole code change is `src/policy/pqsharedpolicy.cpp` (19 lines) and its header comment. `git diff f325d2580 5e72d08` touches five
files: the two policy files, `src/test/pq_shared_policy_tests.cpp`, `qa/rpc-tests/pq_shared_relay.py`, `doc/pqready.md`.
`policy.h`, `policy.cpp`, `main.cpp`, `main.h` and `miner.cpp` have no diff: no limit constant changed.

**The trap of the base review.** `PQSharedPolicyRoles(tx, mapInputs)` reads each input's coin from `mapInputs` with `AccessCoins`,
hands them to `ComputePQShared` (the consensus function of `src/script/pqshared.cpp`) and returns its roles. The callers then read
the same view with `GetOutputFor`. Nothing is kept between calls. A missing or spent coin gives no role to any input. Test
`a_role_is_of_the_coins_the_caller_reads`: an empty scriptSig beside a real group on seven kinds of other coin, at each of three
positions (must be NONE, non-standard, counted); one view whose coin is replaced between calls; two views with the same outpoints
asked in turn; a view on top of another; a spent and an unknown coin. Two planted faults (roles by shape; roles kept by
transaction ID) fail it (table below). The early return for some P2SH inputs (`policy.cpp:389`) is left as it is.

**Lookups.** A transaction without an empty scriptSig costs no coin lookup in `PQSharedPolicyRoles` (test `lookups`). One with a
group reads each coin from the cache the mempool has already filled. The announcement path (`main.cpp:8556`) is not touched.

## Missing

Nothing of SS-2. Outside it and not done here: the twins SS-7 (ycash-dd) and SS-11 (kogany).

## Deviations

1. **No hunk outside the owned list.** The base had placed every call site, so `policy.cpp`, `main.cpp` and `miner.cpp` are unchanged.
2. **The stub case `not_built` is now `built`**: it asserts `PQSharedBuilt()` (true at this base, see Switch commit). Its old check stays.
3. **`doc/pqready.md`**: the line "Not in this build yet." under "### Shared signatures" is replaced by two sentences on the rule and
   a sub-heading "Shared signatures: relay policy". SS-1 had written nothing under the heading.
4. **Template `sigops` is 21, not 20**, for a shared spend in `pq_shared_relay.py`: 20 policy sigops plus 1 for the `OP_CHECKSIG` of
   its P2PKH output. The exact 20 for 100 coins is the unit test `hundred_coins` (`GetPQSigOpCount` alone, legacy count 0).
5. **Build**: the second `./zcutil/build.sh -j4` runs the depends stage again and tried to fetch `native_libtinfo5` (refused by the
   network policy). It was run with the same four make variables as the first stage. No tracked file changed for the build.
6. `PQSharedPolicyRoles` answers nothing while `PQSharedBuilt()` is false (one line; the forced test target has its own copy).

## Limits

- `AreInputsStandard` and `GetPQSigOpCount` ask no height. Below PQREADY a group is "standard" for them; the mempool never gets
  there, because the first-use refusal comes first (planted fault F14 shows the order matters and is tested).
- On a node without standardness checks a malformed group gets its script error, code 16. Its ban score from a peer is not tested.
- "The mempool announces no shared spend after a reorganisation to below `H_U`" is the base's rule (`main.cpp:8549-8556`, its own
  tests). Here only "kept in the mempool, not in the template" is tested.
- The roles are computed twice per mempool acceptance (standard inputs, sigops), each time over all coins, only for a transaction
  with an empty scriptSig. Not measured.
- SLH-DSA in the functional test: one group of two coins. 100 coins: Falcon in the functional test, both schemes in the unit test.
- ycash6 only. No comparison with ycash-dd or kogany was run.

## Switch commit

`PQSharedBuilt()` is **already true** at the base: the consensus rule (#258) is merged below `f325d2580` and
`src/script/pqshared.cpp:23` returns true. No commit of this branch changes it, and no test override was needed.

What a later commit must change, none of it in this package's files:

- `nPQFeaturesUseHeight` of the fast testnet in `src/chainparams.cpp` (TR-12, one line): until then `H_U` is 0 there, which means
  "from PQREADY", and the release guard refuses the build.
- Nothing in `src/policy/pqsharedpolicy.*`. If a line ever ships without the consensus rule, `PQSharedBuilt()` false makes both
  functions answer "no group".

With the feature not usable no relay answer differs from the base: proof by fault F15, which puts the base's stub back
(`return {}`). `pq_shared_relay.py` then passes every check below `H_U` (both nodes, RPC and peer, malformed group, one-by-one
spend, block) and first fails at line 269, the first acceptance at tip `H_U - 1`.

## Rules, tests, planted faults

Each fault was planted alone in a scratch copy of the built tree, built, and run. Unit = `test_bitcoin
--run_test=pq_shared_policy_tests` (line numbers of `src/test/pq_shared_policy_tests.cpp`); functional = `pq_shared_relay.py`
(line numbers of that file) against the scratch `ycashd`.

| # | Rule | Test | Planted fault | First failing assertion |
|---|---|---|---|---|
| F1 | A member is standard and counts 0 | `vectors`, `hundred_coins` | `PQSharedPolicyRoles` returns `{}` (the base's stub) | `vectors` :219 roles; :220 `AreInputsStandard` `[false != true]`; :221 `[40 != 20]` (420 failures) |
| F2 | The role is consensus's (`ComputePQShared`) | `a_role_is_of_the_coins_the_caller_reads` | every empty scriptSig MEMBER, every other LEADER | :359 `p.roles == want`; also `vectors` :219, `leader_and_member_shapes` :296 (308 failures) |
| F3 | The role is of the coins the caller reads now | the same test, parts 2 to 4 | roles kept in a map by transaction ID | :381 `p.roles.empty()` after the coin was replaced; `vectors` :220 `[true != false]` (43 failures) |
| F4 | No lookup without an empty scriptSig | `lookups` | the early return removed | :443 `base.reads == 0` `[2 != 0]` |
| F5 | A leader has the exact push count | `leader_and_member_shapes`, `vectors` ("leader with an extra push") | `AreInputsStandard` skips a LEADER too | :280 `!Ask(s).standard`; `vectors` :220 `[true != false]` (16 failures) |
| F6 | Sigops: a member counts 0 | `hundred_coins`, `vectors` | the skip in `GetPQSigOpCount` switched off | :245 `[2000 != 20]`; `vectors` :221 `[40 != 20]` |
| F7 | Sigops: the leader counts 20 | the same | `GetPQSigOpCount` skips a LEADER too | :245 `[0 != 20]` |
| F8 | The refusal asks Usable, not Active | `first_use` | `IsPQFeatureActive` in `PQFeatureRelayRefusal` | :488 `[ != pq-shared-signature-not-yet]` |
| F9 | Refused also where standardness is off | functional, node 1 | the refusal only under `RequireStandard()` | :227 got `(16, mandatory-script-verify-flag-failed (Opcode missing or not understood))` |
| F10 | Refused while not usable | functional | the refusal removed | :227 the same answer in place of `(64, pq-shared-signature-not-yet)` |
| F11 | Ban score 0 | functional, `no_score` | `state.DoS(10, …)` | :187 `[0, 0, 20]` in place of `[0, 0, 0]` |
| F12 | The template skips what is not usable at its height | functional, after the reorganisation | the test in `TestForBlock` switched off | :309 the template of `H_U - 1` holds the five shared spends |
| F13 | `getblockchaininfo` `nextblock` | functional | `nTipHeight >= nUseHeight` | :267 `nextblock` false at tip `H_U - 1` |
| F14 | The refusal comes before the standardness test | functional, the leader with an extra push below `H_U` | the refusal moved below `AreInputsStandard` | :235 got `(64, bad-txns-nonstandard-inputs)` |
| F15 | Below `H_U` every answer is the base's; from `H_U` a shared spend is accepted on a node with standardness | functional | the base's stub, in `ycashd` | :269 first acceptance at tip `H_U - 1` refused; everything before passes |
| F16 | Leader with an extra push: `bad-txns-nonstandard-inputs` | functional | as F5, in `ycashd` | :293 got `(64, non-mandatory-script-verify-flag (unknown error))` |
| F17 | Policy sigops in the mempool entry and the template | functional | as F6, in `ycashd` | :288 `2001` for the 100 coins in place of `21` |

"No limit constant changed" has the unit case `limits` and the empty `git diff` on `policy.h`; no fault was planted for it.

## Test totals

At head `5e72d08`, one build (clang of the depends tree, 4 cores):

- `src/test/test_bitcoin`: **1151 test cases, no errors** (full run).
- `src/test/test_bitcoin --run_test=pq_shared_policy_tests`: **9 test cases, no errors**.
- `src/test/test_pq_hooks`: **30 test cases, no errors** (the forced copies still build and pass).
- `qa/pull-tester/rpc-tests.py --fail-on-skip -j4`, 19 scripts: **18 passed, 1 failed, 0 skipped**.
  Passed: `pq_shared_relay` (51 s), `pq_shared_blocks`, `pq_features_peer_minimum`, `vault_policy`, `vault_pq_relay`,
  `vault_pq_reorg`, `wallet_pq_coinbase_spend`, `wallet_pq_shieldcoinbase`, `wallet_pq_sendmany_lock`, `wallet_pq_fee_cap`,
  `pqready_coinbase`, `yellowback_pq_dayone`, `mempool_reorg`, and the empty stubs `pq_index_forms`,
  `signrawtransaction_pq_shared`, `wallet_pq_shared`, `yellowback_pq_shared`, `pq_shared_cross_line`.
  Failed: `mempool_tx_expiry` (`Fee 0.0001 is greater than 4 times the conventional fee`, a `z_sendmany` of the stock test). Not
  from this change: `.github/workflows/yellowback-tests.yml:255` already excludes it for that reason. It was not run on the base here.
- `pq_shared_relay` alone: passed 3 times (45 s to 51 s).

## Not run

- The gtest binary (`zcash-gtest`), the four Sprout gtests included.
- The rest of the functional suite (only the 19 scripts above), the cross-line identity check, `qa/yellowback-audit.sh`, the fuzz targets, CI.
- The base binary: "same as the base" rests on fault F15, not on a second build.

## Pull request text

**Shared signatures: relay policy (SS-2)**

Fills the relay policy of shared post-quantum signatures on ycash6. Base: `b7/in-hooks-policy` (#263).

- `PQSharedPolicyRoles` (`src/policy/pqsharedpolicy.cpp`) answers with `ComputePQShared`, the consensus function, for the coins of
  the view the caller reads next. `AreInputsStandard` then lets a member pass and gives a leader the push count check of every
  post-quantum spend; `GetPQSigOpCount(tx, view)` counts 20 for the leader and 0 for a member. 100 coins of one address: 20.
- The call sites (mempool refusal below the first-use height, the block template, the two policy functions) were placed by #263
  and are unchanged. No limit constant changes. `PQSharedBuilt()` was already true.
- Below `H_U` a shared spend is refused with `pq-shared-signature-not-yet`, code 64, ban score 0, also where standardness is off; a
  block that holds one stays valid; one block later it is accepted and relayed. After a reorganisation to below `H_U` the mempool
  keeps it and the template leaves it out.

Tests: `pq_shared_policy_tests` (the `standardInputs` and `pqSigOps` of all 207 vectors, 100 coins, leader and malformed shapes, a
role that is not of the coins read, lookups, first use) and `qa/rpc-tests/pq_shared_relay.py` (two nodes, one with
`-acceptnonstdtxn=0`). 17 planted faults, each caught.

Four-part check. Zakura counts the signature operations of the first input only (`crates/zakura-script/src/lib.rs`,
`pq_sigop_count`) and accepts the later, empty inputs by a sighash variant field that each input of its v7 format carries.
Ycash's equivalent is a `TX_PQPKH` spend in a v4 transaction, which lacks that field: whether an empty input is a member is known
only from the transaction and all its spent coins. So the adaptation is that policy asks the consensus function for the roles, at
each call, on the coins the caller itself reads. Tier: relay policy only, no consensus line. Nothing smaller works: with no role a
node that enforces standardness refuses every shared spend (`bad-txns-nonstandard-inputs`) and counts 20 for each member, 2,000
of the 4,000 allowed for 100 coins; a role from anything but the consensus function on the same coins lets an input skip its check.

Reviews: two independent.
