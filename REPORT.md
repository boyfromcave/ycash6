# Run ss-lane2: beta7 SS-5 on ycash6, and the tests that assumed one signature per coin

Base: `b7/ss-wallet` at `ab926771e` (SS-3, SS-4 of run ss-wallet). Work added on top, nothing rewritten:

- `8330928` Shared signatures: vault and Yellowback builders (beta7 SS-5)
- `fd786a6` Shared signatures: tests that assumed one signature per coin (beta7 SS-4, SS-5)
- `65703c1` yellowback_pq_shared.py: fixes found by running it
- this REPORT commit, on branch `b7r/ss-lane2-report` only

Plan: yellowback `docs/plans/beta7/sections/shared-signatures.md` package SS-5, contract `00-integration.md`
(§5 rows X-11, X-12, X-18; §6.1 shim rule; §6.2 file owners). No switch was flipped and no activation height was set.
No pull request was opened.

## SS-5 (owned files: `src/yellowback/txbuilder.{h,cpp}`, `src/rpc/vault.cpp`, `qa/rpc-tests/yellowback_pq_shared.py`, the shim hashes of `txbuilder.*`)

- Step 1. `SignWalletOwnedInputs` (txbuilder) gives the signer the coin of every input, the vault, the carrier and the
  bond included. `V4TxData` takes the spent list (empty for the ordinary owner, carrier and bond signatures, whose
  ZIP-243 digest does not read it).
- Step 2. The three loops (`SignVaultSpend`, `Context::SignInputs`, the YED loop of `BuildTransfer`) are replaced by one
  call: groups first (`SignPQSharedGroups`, SS-3), then the other inputs one by one from data in which every group is
  complete and the inputs still to sign are cleared (§4.1 trap). The owner path and the carrier are signed as today.
  `BuildTransfer` now signs its YED and YEC inputs together, so tokens and a fee coin of one address share (X-12).
- Step 3. `YedEstimatedSize`, `YedNetworkFee` and `PQFeeFollower` take `share` and count `PQGroupInputBytes`;
  `PickYecCoins` counts a further coin of an address at 41 bytes against its byte cap; `Context::FeeOf` and
  `PlanPricedVaultSpend` price the further coins empty. `SharedMemberInputs` names them.
- The decision: `ShareSigsAt(h)` = `PQShareSigs(h)` (SS-4: `-pqsharesigs` and `IsPQFeatureUsable(SHARED, h)`), taken
  once per build in the context (`sharePQ`, next block) and kept in `BuiltTx::sharePQ`, so the price and the signature
  agree. `SignVaultSpend` refuses a shared build (`rules-changed: …`) when the next block no longer allows it (the
  Sapling shape is proved with no lock held), before it signs anything.
- Step 4. `vault_lock` "from" a post-quantum address: `DummySignedLockFrom` sizes one full input and empty members,
  the sigop count skips members, the input byte cap counts 41 per further coin, `SignLockFromInputs` shares,
  `CheckLockFromSigned` also requires the shared form usable at the next block.
- Step 5. `SignWalletInputs` (rpc/vault.cpp; vault_send, set_*, vault_release …, and the split of `ExactCoin`) shares
  when every spent coin is known, and is called after the inputs are final: after the set signatures (ANYONECANPAY,
  X-18) and after `Refee`, so the groups are made again from the final inputs.
- Shims: the ycash6 hashes of `txbuilder.{h,cpp}` in `qa/yellowback-cross-line.manifest` and
  `qa/yellowback-cross-line-allow.txt` are updated. The **pin twin on ycash-dd is not made** (see Deviations).

## The tests that assumed one signature per coin

Each now tests the shared behaviour from the first-use height (regtest: PQREADY) and keeps a `-pqsharesigs=0` case.

1. `src/wallet/test/notify_wait_tests.cpp`: a shared group reads its key once: the lock at that read gives the unlock
   error; a lock waiting for a second read never fires and the operation goes past the signature (sendmany: the commit's
   `SendTransaction:`; merge: `fell short of the`, its fee is fixed at 1,000 zat by the test); two addresses of two coins
   each lock between their two shared signatures; `-pqsharesigs=0`: the old case, unchanged.
2. `qa/rpc-tests/wallet_pq_fee_cap.py`: the three 0.0001 SLH-DSA coins are merged beside the larger coin with one
   signature; with only such coins nothing is merged or selected; `-pqsharesigs=0`: A-M2 as before. The M-2 case
   (expiring commit during ~8 s of signing) runs with `-pqsharesigs=0`: shared, the 24 coins sign in one signature and
   the window it needs is gone.
3. `qa/rpc-tests/wallet_pq_coinbase_spend.py`: pair 1 shares (two rewards: one signature, at most one ZIP-317 action
   (500 zat) more than one; the mixed and the FN-DSA two-reward sends: one signature); pair 2 runs with
   `-pqsharesigs=0` (each SLH-DSA input priced on its size, a signature per input).
4. Also changed (not in the task's list, broken by SS-5 otherwise): `qa/rpc-tests/vault_lock_from.py`. Shared, ten coins
   of one PQ source take one signature and a 9.5 lock is far below the input caps; the cap refusal runs with
   `-pqsharesigs=0`.

The three Python files are `identical` in the cross-line manifest. They ask the node whether it shares
(`getblockchaininfo.pqfeatures.sharedsignatures.nextblock`, and not started with `-pqsharesigs=0`), so the same bytes
check the one-by-one form on a line without the rule.

## Tests run

Build: the task's recipe (depends with the given options, then `./zcutil/build.sh -j4` with the same options), clean.
Python 3.11 venv with `qa/yellowback-ci-requirements.txt` and the `pyblake2` shim.

| Test | Result |
|---|---|
| test_bitcoin, full suite (1191 cases) | **pass**, no errors |
| test_bitcoin `yellowback_txbuilder_tests` (25 cases, 3 new: `ss5_shared_size_fee_and_selection`, `ss5_transfer_shares_the_tokens_and_the_fee_coin`, `ss5_claim_shares_its_fee_coins_beside_the_template_input`) | pass |
| test_bitcoin `notify_wait_tests` (18 cases) | pass |
| `yellowback_pq_shared.py` (SS-5) | **pass** (after the fixes of `65703c1`: first runs failed on a missing `scriptPubKey` field of `yed_validateaddress`, a too-small fee coin, the claimed vault past its term and a prevout lookup; all in the test) |
| `wallet_pq_shared.py` (SS-4) | pass |
| `signrawtransaction_pq_shared.py` (SS-3) | pass |
| `wallet_pq_fee_cap.py` | pass (shared and `-pqsharesigs=0` sections both ran) |
| `wallet_pq_coinbase_spend.py` | pass (pair 1 shared: True, pair 2 shared: False) |
| `vault_lock_from.py` | pass (the SS-5 section ran) |
| `yellowback_pq.py`, `yellowback_pq_dayone.py`, `vault_pq_wallet.py` | pass |
| `yellowback_fees.py` | pass |

What the new unit cases check: sizes (`YedEstimatedSize` shared = 1000 + `PQGroupInputBytes`, owner full), members,
the follower's 41-byte step, the byte cap of `PickYecCoins`; a transfer of ten Falcon tokens: fee coin at the same
address one signature, at another PQ address two, `-pqsharesigs=0` eleven, all inputs verify with all spent coins; one
changed token value (a spent coin's, an output's) makes the leader fail; without spent coins a member is refused; the
module (`ProcessTx`) accepts the shared, the two-signature and the one-by-one forms with the same balances; a vault
claim with two Falcon fee coins of one address: OP_4 template input, the YED input signed, leader and empty member,
every input verifies, the priced fee covers the signed size and is below the one-by-one price; the `rules-changed`
refusal; `-pqsharesigs=0`.

What `yellowback_pq_shared.py` checks (regtest, Falcon from the vault activation, 6 nodes): `pqfeatures` usable; a
plain z_sendmany from the token address never takes its YED coins (SS-4 open item); ten tokens and a fee coin of one
address: one signature, fee ≥ the ZIP-317 conventional fee of the signed transaction, relayed, mined, `transfer`, the
balances; the same with one token output or the YEC change one zatoshi lower: refused in a block; fee coin at another
PQ address: two signatures; `-pqsharesigs=0` (node restarted): eleven signatures, a higher fee; an in-term claim whose
fees three Falcon coins of one address pay: OP_4 template input, the coins of that address leader then empty members,
every other input signed, fee ≥ conventional, CLAIMING on every node; the Python model and equal state hashes.

## Deviations

1. **No pin twin on ycash-dd.** SS-5 changes the shims `txbuilder.*`; §6.1 rule 2 asks for a ycash-dd pull request of
   the same branch name changing only the hashes. This run has access to ycash6 only. Until the twin exists, the
   push tier's "Cross-line identity" compares with ycash-dd `upgrade/pqready` and fails on the two ycash6 hashes.
2. **The three Python tests (and `vault_lock_from.py`) are `identical` files**: ycash-dd needs the same bytes (a full
   twin). They are written to pass there unchanged (they detect the rule), but that was not run.
3. **`vault_lock_from.py` changed**, a fourth existing test outside the task's list: SS-5 step 4 moves its cap case
   (ten SLH-DSA coins now fit). Its owner should review it.
4. Plan step 2 names three loops by line; the YED loop of `BuildTransfer` and `SignInputs` are now one call over all
   inputs, so tokens and YEC of one address share (X-12, allowed and expected by the acceptance criterion).
5. Set-signed spends (X-18): the wallet funds them only with P2PKH coins (`Fund`, `ExactCoin`, `EligibleCoins` take
   `TX_PUBKEYHASH` only), so no group forms in the wallet's own vault spends today. `SignWalletInputs` shares when the
   given transaction has two or more of the wallet's PQ coins of one address; that path has no functional test.
6. The unit tests were added to `src/test/yellowback_txbuilder_tests.cpp` (no SS-5 unit file exists, and the build
   lists are closed).

## Not verified

- The ycash-dd side (pin twin, the identical Python files on that line).
- A Sapling-shape vault spend (Sapling destination) with shared YED inputs: the code path is the same
  `SignVaultSpend`, but no test proves it after `FinishSapling`.
- The `rules-changed` refusal through the RPC (only the unit test provokes it).
- Kogany: not touched.
- Reviews: none (the plan asks for two independent ones).
