# BZ-3 report: ycash6, Bonsai (scheme 3), rule proofs and history

Status: COMPLETE for the scope given, with the limits listed below. Run of 2026-12-25.

- Code branch `b7/bz-rule`, head `b01ca7be4a78c1571e54279939e9dbf4eb071953`, eight commits on `b7/in-hooks-policy` at `f325d2580`
  (pull request 263, not touched). Never force-pushed. No pull request opened.
- **The two switch lines are in no pushed commit.** `git diff f325d2580 b01ca7be4` touches only: `src/test/pq_bonsai_rule_tests.cpp`,
  `qa/rpc-tests/pq_bonsai_rule.py`, `qa/rpc-tests/pq_bonsai_history.py`, `src/fuzzing/PQBonsai/` (wrapper, harness, 48 seeds, `crashes/.gitkeep`).
  No change in `src/vault/template.cpp`, `src/yellowback/tag.cpp`, `src/yellowback/script.cpp`, `src/primitives/yugen.h`,
  `src/crypto/pq/bonsai.cpp`, `src/chainparams.cpp`, nor in the shim hash (the shim did not change).

"Pushed state" below means `pq::BonsaiBuilt()` false, as pushed. "Scratch" means the working tree with the switch line(s) set by hand,
built, run and reverted; never staged.

## Done

1. **Vectors through the rule (step 1).** All 46 `spends` rows of `pq_bonsai_vectors.json` through `VerifyScript` with the checker of blocks:
   with the row's own flags, without flag 14, without PQREADY, and under `GetVaultScriptFlags` at each height around the Bonsai height
   (height at PQREADY, above it, none). The key rows and all 24 `invalid_addresses` rows. Scratch: 16 rows accepted, 30 refused, each with the
   row's error text, through the real verifier. Pushed state: every row that needs the scheme gives `OP_CHECKPQSIG scheme unknown or not active`.
2. **History (step 2).** `pq_bonsai_history.py`: a released **6.25.0-beta6** ycashd (GitHub release asset `ycashd_v6.25.0-beta6_linux_x86_64.tar.gz`,
   SHA-256 `9b54f79e…8191` checked against `SHA256SUMS`) builds and judges 163 blocks on regtest; each is given to this build with the Bonsai
   height at PQREADY's. Every block beta6 accepted is accepted, same tip, same `vault_getinfo.statehash`, and at the end the same
   `gettxoutsetinfo` (height, best block, transactions, outputs, `hash_serialized`, total). Of the 20 blocks beta6 refused, scratch accepts 11
   (below), refuses 9 with beta6's answer. Pushed state: all 20 refused with beta6's answer. Never the reverse.
3. **Bonsai height above step 1 (step 3).** The same blocks to a third node with the height at 120 (step 1 at 8, step 2 at 130): below 120 every
   verdict is beta6's; a transparent spend of an `OP_3` coinbase coin is refused in a block with `bad-txns-coinbase-spend-has-transparent-outputs`
   at 107 and 119 and accepted at 120.
4. **Boundary (step 4).** `pq_bonsai_rule.py`: refused in a block at the height minus 1, valid at the height; relay from the first-use height;
   a reorganisation to below the first-use height keeps the spend in the mempool and the template of `H_U - 1` leaves it out (a block mined there
   has only its coinbase); a reorganisation to below the Bonsai height empties the mempool of it.
5. **Fuzz target (step 5).** `src/fuzzing/PQBonsai`: the interpreter and the real verifier against a second writing of the rule. 48 seeds. The
   harness also runs in `pq_bonsai_rule_tests` (`fuzz_seeds`, and 1,500 random inputs).
6. **Acceptance, rejected:** a block creating a vault or intent shape with an `OP_3` owner from Vault on (`bad-txns-vault-malformed`, unit and both
   functional tests, beta6 included); each rejected vector row; a bundled Yugen deposit from an `OP_3` coin (`bad-yugen-bundle-deposit-coin`,
   unit, through `yugen::CheckDepositInputs`); a mint with an `OP_3` owner (`bad-mint-owner-key`, functional, six-node YED chain); a YED output at an
   `OP_3` script from the Falcon height (`bad-yed-holder`, functional); a price tag naming scheme 3 (valid block, `yed_gettag` finds no tag; a
   control tag naming scheme 1 is found); everything on mainnet parameters (unit: no height gives flag 14, every row refused, no address, no coinbase).

### The 11 blocks scratch accepts and beta6 refuses

| Block | What | Why allowed |
|---|---|---|
| 107 | a spend of an `OP_3` output | spend of scheme 3 (R1) |
| 107 | a transparent spend of the `OP_3` coinbase coin of block 6 | spend of scheme 3, shielding waived (R2c) |
| 107 | a spend of a vault-**shaped** coin by its `OP_3` owner branch (the coin was made below Vault and is an ordinary coin) | spend of scheme 3 |
| 119, 120 | a spend of an `OP_3` output (two blocks) | spend of scheme 3 |
| 119, 120 | a transparent spend of the `OP_3` coinbase coin of block 8 (two blocks) | spend of scheme 3 (R2c) |
| 130 | a coinbase paying `OP_3` at step 2 | **R2a** |
| 130 | a coinbase paying `OP_3` and SLH-DSA at step 2 | **R2a** |
| 131 | a spend of the `OP_3` coinbase coin of block 9, above step 2 | spend of scheme 3 |
| 141 | a spend of an `OP_3` output under the Vault branch ID | spend of scheme 3 |

The node with the height at 120 accepts only the six of these at 120 and above. See Deviations 3 for the two R2a blocks.

## Missing

Nothing of steps 1 to 5. Not delivered because they are outside the owned files or postponed: the switch itself; the diff of note (a); a home
for the recorded chain that BZ-5 replays (see Needed elsewhere).

## Deviations

1. **The switch lines are not set** (as instructed). So every "accepted" result is a scratch result. Scratch was the same working tree with
   `bool BonsaiBuilt() { return true; }` typed in, rebuilt, run, and reverted with `git checkout`; a second 12 GB build directory was not made.
2. **The forced-switch test binary could not be used from the owned files.** `test_pq_hooks` links `test/pq_hooks_forced.cpp`, which replaces
   `pq::BonsaiVerify` by a stub that answers what a test sets, and its source list is in `src/Makefile.test.include` (closed). A vector replay needs
   the real verifier. So `pq_bonsai_rule_tests` stays in `test_bitcoin` (where the foundation registered it) and **each case holds for both states
   of `pq::BonsaiBuilt()`**: in the pushed state it proves the beta6 verdicts, in scratch the Bonsai ones. The functional tests do the same: they
   read `getblockchaininfo.pqfeatures.bonsai` and expect beta6's verdict for every block where the build has no scheme.
3. **"May accept a block beta6 refused ONLY for a spend of scheme 3" is not exactly what the code does, and the plan says so**: an `OP_3` coinbase
   from step 2 is also accepted (plan section 5, R2a). The history test allows exactly these two reasons and asserts that both occur.
4. **X-10 as written ("not a template, so an ordinary output, at every height") is not the code.** From Vault on, the vault or intent *shape* with
   an `OP_3` owner is malformed and the block is refused (`bad-txns-vault-malformed`), in beta6 and now. Below Vault it is an ordinary output.
   The tests pin the code. X-10's text should be corrected.
5. `pq_bonsai_rule.py` runs two parts in one script: the YED part (six nodes, the standard YED chain) and the height part (two nodes). Its
   height node runs with `-disablesafemode`, because the test invalidates seven blocks.
6. `pq_bonsai_history.py` takes the old binary from `YCASHD_BETA6`. Without it (CI today) node 0 is this build on a network without a Bonsai
   height, and the first line of the output says so.
7. Build: the second `./zcutil/build.sh` needs the same make variables as the first, or it tries to fetch `libtinfo5` and stops. A plain
   `make -C src` stops at `yugen-cargo-build` (crates that ask for rustc 1.97); the targets `ycashd`, `test/test_bitcoin`, `test/test_pq_hooks`
   were built by name after the first full build. No tracked file changed for the build.

## Limits

- **Block reasons for scripts.** `submitblock` answers only `rejected` when a script of a block fails. The script reason is therefore read from
  the mempool of the same node.
- **Mempool reason below the height.** A build that has the scheme answers `pq-bonsai-not-yet` in the mempool below the Bonsai height, before it
  runs the script or the shielding rule; beta6 answers the script error or the shielding reason. Blocks keep beta6's answer. So "refused with
  today's reason" is proven for blocks, and for the mempool only in the pushed state.
- Spends in the functional tests are signed by the Python signer (`gen_pq_combined_vectors.BonsaiKey`, regular mode). Custody keys appear only
  in the vector rows.
- The block side of a bundled Yugen deposit (`ConnectBundleCoins`, B6) was not executed; it asks the same `DepositScriptOk` as
  `CheckDepositInputs`, which was.
- `pqBonsaiHeight = 510400` was compiled only in scratch, for the unit suites and the parameter tools. No fast-testnet data was replayed (TR-8b).
- Mainnet is proven on parameters (unit). No mainnet node was run; the start refusal of `-pqbonsaiheight` off regtest is the base test's.
- Only the two new functional tests were run, in both states. **The rest of the functional list was not run with the switch on.**
- One planted fault is not observable alone: see the table, row R3.

## Switch commit

The two lines, exactly:

```
src/crypto/pq/bonsai.cpp     -bool BonsaiBuilt() { return false; }
                             +bool BonsaiBuilt() { return true; }
src/chainparams.cpp          +        consensus.pqBonsaiHeight = 510400;      // in CTestNetFastParams::CTestNetFastParams()
```

With them (scratch, both lines, `b7/bz-rule` tests):

- `pq_bonsai_rule_tests` 14 of 14, `test_pq_hooks` 30 of 30, `pq_bonsai_rule.py` and `pq_bonsai_history.py` (with beta6) pass.
  `qa/test_yellowback_vault_params.py` 22 of 22, `qa/test_yellowback_release_heights.py` 26 of 26.
  `qa/yellowback-vault-params.py extract` gives `pq_bonsai_height` 510400 for the fast profile only.
- **`test_bitcoin` has 30 failures in 8 base cases that assert the off state. The switch commit must change them** (none is mine):
  `pq_bonsai_tests/not_switched_on` (3), `pq_bonsai_tests/refused_with_and_without_the_flag` (4), `pq_forms_tests/not_switched_on` (14),
  `pq_standard_tests/pqpkh_solver_failure` (4), `pq_script_tests/pq_coinbase_predicate_agrees_with_solver_and_pools` (2),
  `pq_channel_tests/pqchannel_cross_implementation_vectors` (1), `vault_policy_tests/pqpkh_dust_uses_the_real_spend_size` (1); and from the
  height line `pq_script_tests/pqready_flags_by_height` (1: the fast profile's flags at 510,400 now hold bit 14).
- The shim hash: `qa/yellowback-cross-line.manifest` row `shim src/crypto/pq/bonsai.cpp`, second value, and `qa/yellowback-cross-line-allow.txt`.
  Today `30db98c3…2b6b`; with only the one line changed `fe871352b7bf699fff90efdeb0877a9a541cfa70c7e78661136e48443841b97c`
  (it changes again if the file's "Not switched on" comment is edited). Pin twin on ycash-dd.

Tests that then must run: the whole `test_bitcoin` and `test_pq_hooks`; `pq_bonsai_rule.py`; `pq_bonsai_history.py` **with `YCASHD_BETA6` set**
(CI has no such binary today); `pq_features_peer_minimum.py`; the full functional list (not run here with the switch on); the gtest of the value
pools (IN-12); the two parameter-tool tests; the cross-line audit against the ycash-dd pin twin; the fuzz tier (`PQBonsai` is picked up by name).
Before it: IN-11, IN-12, IN-13, and a decision on note (a).

## Needed elsewhere

1. **Note (a), the diff** (files of IN-2a, IN-2b and BZ-2; `bonsai.h` is identical on both lines, so ycash-dd needs the two functions too, its
   `BonsaiForms()` answering false). Tried in scratch, see Notes. Changed lines only:

```
src/crypto/pq/bonsai.h
+// True where an OP_3 output is a post-quantum coin for addresses, the address index, the value pools and policy: this
+// node has Bonsai and the selected network has a Bonsai height. Not for consensus: that has script flag 14.
+bool BonsaiForms();
+void SetBonsaiNetwork(bool hasHeight);   // SelectParams and UpdateRegtestPQFeatures
src/crypto/pq/bonsai.cpp
+#include <atomic>
+static std::atomic<bool> fBonsaiNetwork{false};
+bool BonsaiForms() { return BonsaiBuilt() && fBonsaiNetwork.load(); }
+void SetBonsaiNetwork(bool hasHeight) { fBonsaiNetwork.store(hasHeight); }
src/chainparams.cpp
+#include "crypto/pq/bonsai.h"
 SelectParams():            +    pq::SetBonsaiNetwork(pCurrentParams->GetConsensus().pqBonsaiHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
 UpdateRegtestPQFeatures(): +    if (pCurrentParams == &regTestParams) pq::SetBonsaiNetwork(bonsaiHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
pq::BonsaiBuilt() -> pq::BonsaiForms(), one token each, in:
 src/script/script.cpp      IsPQPKHForIndex
 src/script/standard.cpp    MatchPayToPQKeyHash, GetScriptForPQKey (and the comment above the first)
 src/valuepools.cpp         ClassifyTransparentScript; the pq_by_scheme row becomes `if (pq::BonsaiForms())`
 src/policy/policy.cpp      the signature-operation count of a post-quantum input
 src/policy/pqfeatures.cpp  HasPQBonsaiInput
 src/main.cpp               IsPQCoinbaseSchemeUnusable
src/test/pq_hooks_forced.cpp
+bool pq::BonsaiForms() { return forced::bonsaiBuilt; }
+void pq::SetBonsaiNetwork(bool) {}
```
   Unchanged, on purpose: the interpreter and `IsPQFeatureBuilt` keep `pq::BonsaiBuilt()`; `key_io.cpp` already asks the chain it is given.
   One base case then needs its expected rows changed: `pq_hooks_forms_tests/rpc_transparent_pools`.
2. **The recorded chain for BZ-5.** `PQ_BONSAI_HISTORY_RECORD=<file> … pq_bonsai_history.py` writes `ycash-pq-bonsai-history-1`: the three nodes'
   arguments and 163 blocks (hex, about 200 KB of block data) with the three verdicts each. Made in scratch against beta6. It has no place in my
   file list; BZ-5 or IN-7a should name one (kogany `testdata/yellowback/`) and add its hash row.
3. **`00-integration.md` X-10**: correct the text (Deviations 4). **BZ section 5 / the BZ-3 step text**: name R2a beside "a spend" (Deviations 3).
4. **`doc/pqready.md`, Bonsai heading (BZ-6):** say that below the height the mempool answers `pq-bonsai-not-yet` and a block `rejected`.
5. **CI:** a 6.25.0-beta6 binary and `YCASHD_BETA6` for `pq_bonsai_history.py`, or the test compares this build with itself.
6. Nothing is needed in `src/Makefile.test.include` or `qa/pull-tester/rpc-tests.py`: the three files were registered by the foundation.

## Notes from the base review

**(a) A Bonsai-built node on a network without a Bonsai height.** Confirmed in scratch on regtest without `-pqbonsaiheight`, one coinbase
paying an `OP_3` script: `transparent_pq` 6.25 while `pq_by_scheme` has rows 1 and 2 at 0 and no row 3; `decodescript` and `getrawtransaction`
give `"type": "pqpubkeyhash", "addresses": [""]`; `getblockdeltas` gives `"address": ""`; the address itself is `isvalid: false`. With the height
set the same output has a `rqb…` address, row 3, and `getaddressbalance` / `getaddressutxos` find it.
Decision: **take the proposed rule, "no destination and class as before while the network has no height"**, as one predicate
`pq::BonsaiForms()` (diff above). It cannot be done by reading the chain parameters at each place, because `src/script/script.cpp` is in the
script library and has none; hence one flag set where the network is selected. Scratch result with the diff: the same probe gives
`transparent_ecc` 37.5, `transparent_pq` 0, `"type": "nonstandard"`, no `addresses` field, no `address` in the block deltas; with a height
nothing changes. `pq_bonsai_rule_tests` 14 of 14 (after commit `96153b419`, which makes its one affected case ask on a network that has a height);
`test_pq_hooks` 29 of 30 (`rpc_transparent_pools` expects the old row rule). Cost to weigh: on a network that gets a height later, coins made
before are classed as today's beta6 coins are, which is the case IN-12 already repairs.
Until it lands, the pushed tests do not depend on the choice.

**(b) `GetScriptForPQKey` gives a scheme-3 script once Bonsai is built.** Callers found by grep, and what refuses scheme 3 first:

| Caller | On the consensus path | Refuses scheme 3 by | Proven in |
|---|---|---|---|
| `yellowback::Payee::Script` (`tag.cpp:92`) | yes | no payee of kind 3 can be made: `Payee::IsValid`, `IsValidTag`, `Payee::FromScript` (the fee outputs of `state.cpp:429,494,651,777`), `Payee::FromDestination`, `Payee::Unserialize` (throws) | `no_tag_payee`, `consensus_callers_refuse_scheme_3_first` |
| YED state, RED-5 residual (`state.cpp:707`, through `GetScriptForDestination`) | yes | `vault::IsOwnerValid(owner)` on the line before | `no_yed_holder_and_no_mint_owner`, `consensus_callers_…` |
| `yellowback::YedVaultScript` → `vault::BuildVault` (MINT-3) | yes | `VaultParamsValid` → `IsOwnerValid`: empty script | same; functional `bad-mint-owner-key` |
| `vault::BuildVault`, `BuildIntent`, `ParseVault`, `ParseIntent` | yes | write and read the owner slot themselves; `TokOwner` and `IsOwnerValid` ask `pq::IsKnownScheme` | `no_vault_owner`; functional `bad-txns-vault-malformed` |
| `yellowback::HolderKey` / `HolderAllowed` | yes | read the bytes themselves, `OP_1` or `OP_2`; never call `GetScriptForPQKey` | `no_yed_holder_and_no_mint_owner`; functional `bad-yed-holder` |
| `GetScriptForPQChannel`, `MatchPQChannel` | yes (TOK-PQ) | `pq::IsKnownScheme`, `OP_1` or `OP_2`; stay at schemes 1 and 2 | `no_channel_client` (and the base case) |
| `GetScriptForDestination` visitor (`standard.cpp:334`) | only through RED-5 above | - | - |
| `miner.cpp:1097` (`-mineraddress`), `rpc/misc.cpp:668`, `rpc/vault.cpp:2908`, `yellowback/txbuilder.cpp:55,100`, `yellowback/wallet.cpp:518` | no: templates, RPC, wallet | - | not consensus; `miner.cpp` is behind `PQCoinbaseMinerAddressRefusal` (base case) |

The base case `consensus_callers_keep_two_schemes` runs under the forced switch with a stub verifier; mine runs the same callers in
`test_bitcoin`, in both states of the real switch.

## Rule, test, planted fault

Each fault was planted alone in the tree, the binaries rebuilt, the test run, and the file restored. "unit" is
`test_bitcoin --run_test=pq_bonsai_rule_tests`; the first failing check is quoted. All but the last row were planted in scratch (switch on).

| Rule | Test | Planted fault | Caught by |
|---|---|---|---|
| R1: scheme 3 needs flag 14 | `vectors_through_the_script_path`; `pq_bonsai_rule.py` | interpreter: the flag test removed | unit, 268 checks: `below == SCHEME_TEXT has failed [ != OP_CHECKPQSIG scheme unknown or not active]`. Functional: block 111 `holding that spend: expected 'rejected', got None` |
| R1: the scheme needs the build switch (pushed state) | `vectors_through_the_script_path` | interpreter: `\|\| !pq::BonsaiBuilt()` removed, **switch off** | unit, 277 checks: `own == below has failed [ != OP_CHECKPQSIG scheme unknown or not active]` |
| 4.2: flag 14 from the height | `vectors_under_the_flags_of_a_height` | `GetVaultScriptFlags`: flag wherever the network has a height | unit, 84: `(flags & SCRIPT_VERIFY_PQ_BONSAI) != 0 == active has failed [true != false]` |
| 4.2: no flag on a network without a height | same, `nothing_on_mainnet_parameters` | flag with PQREADY, unconditionally | unit, 266: same check |
| 4.2: `h >= pqBonsaiHeight` | same | `>= pqBonsaiHeight - 1` | unit, 20: `IsPQBonsaiActive(p, h) == active has failed [true != false]` |
| 4.1: the context `YcashT` | `vectors_through_the_script_path` | `src/rust/src/bonsai.rs`: `b"ZcashT"` | unit, 184: `own == s.result has failed [Script evaluated without error but finished with a false/empty top stack element != ]` |
| R2a, R2b: the coinbase list asks with the height | `coinbase_with_the_height_above_step_1`, `nothing_on_mainnet_parameters` | `IsPQCoinbaseScript`: scheme 3 without the height | unit, 60: `!IsPQCoinbaseScript(main, h, bonsai) has failed` |
| R2b: below the height an `OP_3` coinbase output is an ordinary one, never "inactive" | `pq_bonsai_history.py`; `coinbase_with_the_height_*` | the list without the height, and "inactive" below the height | history: `block 8 (a coinbase paying OP_3 alone, at step 1): the old node accepted, node 2 refuses: bad-cb-pq-scheme-inactive`. unit, 100 |
| R2c: the shielding waiver | `pq_bonsai_rule.py`; `coinbase_with_the_height_at_pqready` | no waiver for `OP_3` | functional: block 112 `holding the spend and the coinbase spend`: `bad-txns-coinbase-spend-has-transparent-outputs` instead of accepted. unit, 6: `IsCoinbaseShieldingWaived(p, h, bonsai) == …` |
| R3: vault and intent owners | `no_vault_owner`; both functional tests | `IsOwnerValid` and `TokOwner` take `IsPlainScheme` | unit, 17: `!vault::IsOwnerValid(CPQKeyID(BONSAI, HASH)) has failed`. rule: output type `vault` instead of `nonstandard`. history: `block 140 (creating the vault shape with an OP_3 owner at Vault): node 1 gives another answer` (`bad-txns-vault-app`) |
| R3, one half | `no_vault_owner` | `IsOwnerValid` alone | unit, 11: same check |
| R3, the other half | - | `TokOwner` alone | **NOT caught: no verdict changes.** `MatchVault` still refuses through `VaultParamsValid` → `IsOwnerValid`. The two tests are redundant; only together do they open the rule |
| R4: tags | `no_tag_payee`; YED part of `pq_bonsai_rule.py` | `Payee::IsValid` and `IsValidTag` take `IsPlainScheme` | unit, 6: `tag.payee.IsValid() == known has failed [true != false]`. functional: `node 0, a tag naming scheme 3` (found) |
| R4: fee payees | `no_tag_payee` | `Payee::FromScript` and `FromDestination` take `OP_3` | unit, 4: `yellowback::Payee::FromScript(PQPKH(scheme)).has_value() == known has failed [true != false]` |
| R5: YED holders | `no_yed_holder_and_no_mint_owner`; YED part | `HolderKey` and `HolderAllowed` take scheme 3 | unit, 5: `!yellowback::HolderKey(bonsai) has failed`. functional: `a MINT whose token output is an OP_3 script: accepted by the mempool` |
| R5: mint owners | same; YED part (`bad-mint-owner-key`) | `IsOwnerValid` (above) | unit, as R3 |
| R6: channels | `no_channel_client` | `GetScriptForPQChannel`, `MatchPQChannel` take scheme 3 | unit, 4: `GetScriptForPQChannel(CPQKeyID(BONSAI, HASH), server, 3000000).empty() has failed` |
| R7: bundled Yugen deposits | `no_bundled_yugen_deposit` | `DepositScriptOk` takes `0x53` | unit, 10: `!yugen::DepositScriptOk(bytes(PQPKH(BONSAI))) has failed` |
| The registry `IsKnownScheme` = {1, 2} | `no_vault_owner` and five more cases | `IsKnownScheme` takes 3 | unit, 28: `!pq::IsKnownScheme(BONSAI) has failed` |
| Mainnet has no height | `nothing_on_mainnet_parameters` | `pqBonsaiHeight = 510400` in mainnet's parameters | unit, 69: `main.pqBonsaiHeight == NEVER has failed [510400 != -1]` |
| No address without a height | `nothing_on_mainnet_parameters`, `vector_keys_and_addresses` | `key_io.cpp`: the height test removed | unit, 15: `!keyIO.IsValidDestinationString(k["addresses"]["main"].get_str()) has failed` |
| Step 4: relay waits for first use | `pq_bonsai_rule.py` | `AcceptToMemoryPool`: no `PQFeatureRelayRefusal` | functional: `expected 'pq-bonsai-not-yet', got '16: mandatory-script-verify-flag-failed (OP_CHECKPQSIG scheme unknown or not active)'` |
| Step 4: the template of `H_U - 1` | `pq_bonsai_rule.py` | `miner.cpp`: no `PQFeatureRelayRefusal` | functional: `the template of H_U - 1 holds a Bonsai spend` |
| Step 4: a reorganisation below the height empties the mempool | `pq_bonsai_rule.py` | `vault::RecheckMempool`: the Bonsai condition removed | functional: `Assertion failed: ['7e857fcb…ac4f']` (the spend is still in the mempool) |

23 faults planted (the mint-owner row reuses the R3 fault): 22 caught, 1 shown to be unobservable alone.

## Exact test totals

At head `b01ca7be4`, pushed state, build of this run (x86_64 Linux, clang from `depends`):

| Suite | Result |
|---|---|
| `src/test/test_bitcoin` (all) | 1158 cases, no errors (at `bbc7e6653`; the later commit changes two Python files only) |
| of which `pq_bonsai_rule_tests` | 14 cases, no errors (again after the last rebuild at `b01ca7be4`) |
| `src/test/test_pq_hooks` | 30 cases, no errors |
| `qa/pull-tester/rpc-tests.py --fail-on-skip -j4 pq_bonsai_rule pq_bonsai_history`, `YCASHD_BETA6` set | 2 of 2 passed, 0 skipped (374 s and 52 s) |
| `pq_bonsai_history.py` with beta6 | 163 blocks given to three nodes, 20 refused by beta6, 0 accepted by this build |
| `pq_bonsai_history.py` without `YCASHD_BETA6` | passed, same counts |
| `qa/yellowback-audit.sh --report-only` | exit 0; the cross-line leg NOT CHECKED (no ycash-dd here) |

Scratch, same head, **`BonsaiBuilt()` true** (regtest heights by `-pqbonsaiheight`):

| Suite | Result |
|---|---|
| `pq_bonsai_rule_tests` | 14 cases, no errors |
| `test_pq_hooks` | 30 cases, no errors |
| the same runner line, `YCASHD_BETA6` set | 2 of 2 passed, 0 skipped (375 s and 55 s) |
| `pq_bonsai_history.py` with beta6 | 163 blocks, 20 refused by beta6, **11 accepted by this build** (9 spends of scheme 3, 2 R2a), 9 refused with beta6's answer |
| `test_bitcoin` (all), run at `9d1246ebd` | 29 failures in 7 base cases that assert the off state (Switch commit); mine clean |

Scratch, **both lines**: `test_bitcoin` (all, at `96153b419`) 30 failures in the 8 base cases listed, and 1 in my own
`vector_keys_and_addresses`, which asked a `tqb…` address of the fast profile; `bbc7e6653` corrects the test, and `pq_bonsai_rule_tests` is then
14 of 14 with both lines. `test_pq_hooks` 30 of 30; the two parameter-tool tests 22 and 26, all passed.

## Not run

- `zcash-gtest` (no gtest source changed; four Sprout gtests cannot run here in any case).
- A libFuzzer or AFL build of `src/fuzzing/PQBonsai`. The harness ran only through the unit cases.
- The functional list other than the two new scripts, in either state.
- The cross-line audit leg, a kogany comparison, a fast-testnet or mainnet node.
- The note (a) diff against the functional tests (it was run against `pq_bonsai_rule_tests`, `test_pq_hooks` and the probe only).
- `pq_features_peer_minimum.py` and the other base scripts with the switch on.

## Pull request text

**Title:** Bonsai (scheme 3): the rule proven, the switch not set (BZ-3)

Tests and a fuzz target for scheme `0x03` of `OP_CHECKPQSIG`. No consensus file changes; `pq::BonsaiBuilt()` stays false and no network gets
a Bonsai height here. Every test holds in both states of the switch, so this can merge before the switch and proves it afterwards.

- `src/test/pq_bonsai_rule_tests.cpp`: `pq_bonsai_vectors.json` through `VerifyScript` (own flags, without flag 14, without PQREADY, under the
  flags of a height); mainnet parameters; the coinbase list, the scheme-inactive test and the shielding waiver with the Bonsai height at
  PQREADY's and above step 1; the places that keep schemes 1 and 2 (vault and intent owners, price tags, fee payees, YED holders, mint owners,
  channels, bundled Yugen deposits); the consensus callers of `GetScriptForPQKey`; the fuzz seeds and random inputs.
- `qa/rpc-tests/pq_bonsai_rule.py`: the height boundary in blocks, mempool, templates and across two reorganisations; `OP_3` coinbases; the
  template shapes with an `OP_3` owner at Vault; and, on a YED chain, a mint owner, a token holder and a price tag of scheme 3.
- `qa/rpc-tests/pq_bonsai_history.py`: a chain built and judged by 6.25.0-beta6 (`YCASHD_BETA6`), validated by this build with the Bonsai height
  at PQREADY's and above step 1. With the switch on (not in this pull request) this build accepts 11 of the 20 blocks beta6 refused: nine hold
  a spend of scheme 3, two pay an `OP_3` coinbase from step 2. It refuses none that beta6 accepted, and `vault_getinfo.statehash` is equal throughout.
- `src/fuzzing/PQBonsai/`: the interpreter and the real verifier against a second writing of the rule, 48 seeds.

Results in this state: `test_bitcoin` 1158 cases, `test_pq_hooks` 30 cases, the two scripts, all passed. With `BonsaiBuilt()` set to true by
hand: the new suite and both scripts pass; eight base cases that assert the off state fail and are the switch commit's to change.

**Four-part check** (for the switch these tests prove; plan beta7, Bonsai section 6, B4):

> Zakura verifies Bonsai in a separate evaluator for a new transaction version (`zakura-zcash-script` 0.0.4, `src/pq.rs`), using its own
> opcodes `0xba` to `0xbc` and its own digest.
> The Ycash equivalent is `OP_CHECKPQSIG` in version 4 scripts, which lacks all three.
> So the adaptation is: only the signature function is taken, as registry value `0x03` of the existing opcode, behind the parameter
> `pqBonsaiHeight` and script flag `SCRIPT_VERIFY_PQ_BONSAI` (bit 14), over the ZIP-243 digest an ordinary post-quantum input signs today,
> with the context `YcashT`.
>
> Tier and rung: within the network upgrade, a value in an existing template, the lowest rung there is. A lower tier will not do: an unknown
> scheme is an error today, so admitting one cannot be a soft fork. No opcode, script shape, transaction field, branch ID or state is added.
> `pq::IsKnownScheme` stays `{1, 2}`: vault owners, price tags, YED holders, mint owners, channels and bundled Yugen deposits do not move, and
> the tests in this pull request pin each of them.

Review: consensus proof work, two reviewers independent of the author. Not in this pull request, by decision of the lead: the two switch
lines, which wait for IN-11, IN-12 and IN-13.
