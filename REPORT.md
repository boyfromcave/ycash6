# Run ss-wallet: beta7 SS-3 and SS-4 on ycash6

Base `upgrade/pqready` at `e25b4502d`. Work branch `b7/ss-wallet`, two commits:

- `2d06ac70e` SS-3: signing helper and signrawtransaction
- `ab926771e` SS-4: the node wallet shares by itself

Plan: yellowback `docs/plans/beta7/sections/shared-signatures.md` (SS-3, SS-4) and `00-integration.md` (file owners
§6.2). No switch was flipped and no activation height was set. `PQSharedBuilt()` was already true (SS-1).

## SS-3: signing helper and signrawtransaction

Files: `src/script/pqsharedsign.cpp`, `src/rpc/rawtransaction.cpp`, `src/test/pq_shared_sign_tests.cpp`,
`qa/rpc-tests/signrawtransaction_pq_shared.py`.

- `SignPQSharedGroups`: for each address (TX_PQPKH, plain scheme) with two or more inputs not marked done and whose key
  the keystore holds: digest from a shape with the leader non-empty and the members empty (`PQSharedDigest`), sign,
  append `0x11`, fill the leader, clear the members, verify every group input with new precomputed data, and only then
  change the transaction and mark `done`. Refuses: missing or null spent coins, flags without `SCRIPT_VERIFY_PQ`, a
  version that cannot carry a group, a key that does not match its address, a failed check.
- `PQGroupInputBytes`: full PQ input for the first coin of each address, 41 for each further one, 150 for any other input.
- `signrawtransaction`: v4 spent coins gathered whenever all are known; new type `"ALL|PQSHARED"` (refused with
  RPC_INVALID_PARAMETER for an unknown coin or a prevtxs entry without amount); a given group whose leader verifies is
  kept under any type; under the other types a group whose leader fails is left as it is (reported on the leader);
  group inputs are not combined; the one-by-one inputs are signed from a copy with their scriptSigs cleared (§4.1 trap);
  `complete` comes from a check of the finished transaction with all spent coins.

## SS-4: node wallet

Files: `src/wallet/asyncrpcoperation_common.{h,cpp}`, `src/wallet/wallet_tx_builder.cpp`, `src/wallet/wallet.cpp`,
`src/wallet/rpcwallet.cpp`, `src/test/pq_wallet_tests.cpp`, `qa/rpc-tests/wallet_pq_shared.py`.

- Step 1: `PQShareSigs(h)` = `-pqsharesigs` (default 1, option from IN-1) and `IsPQFeatureUsable(SHARED, h)`.
- Step 2: `SignPQBuilderInputs` signs groups first (only its own inputs), then the rest; no lock held; the checks before
  and after also need the feature usable at the next block when sharing was used (step 8).
- Step 3: `PQFeeShape` leaves further coins empty, `CalcZIP317Fee` the same, `PolicySigOps` skips members.
- Step 4: `PQInputMarginalFee(scheme, further)`; z_sendmany coin selection and the z_mergetoaddress loop use it, and a
  coin below the full price is spent only beside a larger coin of its address (the merge takes PQ coins largest first).
- Step 5: z_shieldcoinbase from a PQ address counts sigops of the first coin only.
- Step 6: `CWallet::CreateTransaction` shares when it signs (see deviation 1 for the dummy form).
- Step 7: the Yugen leaf shares; the bundle deposit is untouched; its send checks the feature at the next block.

## Tests run

Build with the recipe of the task (the second `build.sh` also needed the same make arguments, and `hexdump`, installed
from `bsdextrautils`). Python 3.11 venv with `qa/yellowback-ci-requirements.txt` and the `pyblake2` shim.

| Test | Result |
|---|---|
| test_bitcoin `pq_shared_sign_tests` (6 cases) | pass |
| test_bitcoin `pq_wallet_tests`, `pq_shared_tests`, `pq_shared_policy_tests` (33 cases) | pass |
| test_bitcoin, full suite | 6 failed checks, all in `notify_wait_tests/an_operation_reports_the_lock_until_it_commits` (see below); everything else passes |
| `signrawtransaction_pq_shared.py` | pass |
| `wallet_pq_shared.py` | pass: every size and fee of the §1 table, exactly (Falcon 1/2/10/50/100, SLH-DSA 1/2/10/50), one signature each |
| `rawtransactions.py`, `regtest_signrawtransaction.py` | pass |
| `pq_shared_blocks.py`, `pq_shared_relay.py` | pass (relay: a first run lost its port to a parallel test; the rerun passed) |
| `wallet_pq_shieldcoinbase.py`, `wallet_pq_sendmany_lock.py`, `vault_pq_wallet.py`, `wallet_pq_address.py` | pass |
| `wallet_pq_fee_cap.py`, `wallet_pq_coinbase_spend.py` | **fail** with sharing on (below); **pass** with `-pqsharesigs=0` added (scratch copies, not committed) |
| `signrawtransactions.py`, `signrawtransaction_offline.py` | fail: a Zcash testnet address (`Invalid Ycash address`) and an unknown upgrade at start-up (`Invalid network upgrade (2bb40e60)`). Unrelated to this change; not checked against the base build |

### Existing tests that assume one signature per coin

These files are not owned by SS-3 or SS-4, so they were not changed. Each asserts one-by-one signing of two coins of
one address, which the plan replaces from the first-use height (regtest default: PQREADY):

1. `src/wallet/test/notify_wait_tests.cpp`, "Between two post-quantum signatures": the wallet locks at the second PQ key
   read; a shared group reads the key once, so the operation reaches its fee or commit error (-4) instead of -13.
2. `qa/rpc-tests/wallet_pq_fee_cap.py` (A-M2): 10,000-zat SLH-DSA coins are now merged beside a larger coin (4 coins,
   expected 1). This is SS-4 step 4 as written.
3. `qa/rpc-tests/wallet_pq_coinbase_spend.py:424`: two SLH-DSA rewards now pay the fee of one (28,000 = 28,000).

Their owners need to choose: run them with `-pqsharesigs=0` (or below the first-use height), or change the expected values.

## Deviations from the plan

1. **Dummy signing in `CreateTransaction` does not share.** Step 6 says "real and dummy signing". The only caller with
   dummy signing is `fundrawtransaction`, whose result is signed by `signrawtransaction`, and that signs one by one by
   default (SS-3 step 3). A shared dummy price would underpay that signature. So the dummy form prices every input in
   full. Real signing shares. No RPC reaches the real path with PQ coins today (audit M-1 keeps PQ coins out of
   sendtoaddress, sendmany and the atomic-swap calls), so that path has no functional test.
2. **SS-4 was done before IN-8 merged.** The plan lists IN-8 as a dependency; `pqrecipient.*` is not on the base. SS-4
   did not need any IN-8 function, but IN-8 owns `wallet.cpp` and `rpcwallet.cpp` too, so expect a merge there.
3. The merge (`z_mergetoaddress`) now orders post-quantum coins largest first in the places they hold, when sharing.
   The plan asks for "the largest coin must beat the full price"; this is how that is made true. ECC coins keep their order.
4. In z_sendmany, when the ordinary coins of an address have no coin above the full price, they are dropped before a
   mature coinbase could join them as leader. Some coins may be left unspent in that rare case (the safe direction).

## Not verified

- A YED coin at the same address is never pulled into a plain send: unchanged code paths (`DropYellowbackCoins`, coin
  locks), not tested with Yellowback running.
- A coin spent during signing (the existing check runs before and after; not provoked in a test).
- `notify_wait_tests` with `-pqsharesigs=0`: not run.
- `z_shieldcoinbase` fee against the table: only the signature count and input count were checked.
- The Yugen leaf with two coins of one address: no functional test (needs the Yugen prover).
- The two raw-transaction tests that fail: not run on a base build.
- Reviews: none (the plan asks for two independent ones for each package).
