# Run report: ms-lane (beta7 MS-6a, then MS-6b), ycash6

Branch `b7/ms-lane`: cut from `b7/ms-wallet` (`1bae2ede6`, MS-5), then `b7/in-wallet` (`a38804d`, IN-8) merged into it
with no conflict (`40cc7ea`). Neither branch was rewritten. Work commits: `c4ced10`, `767d2cd`, `325000e`. This report is
one commit on top of them, on `b7r/ms-lane-report`. No switch was flipped and no height was set:
`PQMultisigFormsBuilt()` is still false by default, and every test turns the forms on with the regtest option
`-pqmultisigforms`.

Status: **done** to the acceptance criteria of MS-6a and MS-6b. Not BLOCKED.

## What was done

### MS-6a: policies and keys (`src/wallet/pqmultisig.{h,cpp}`, `src/wallet/rpcpqmultisig.cpp`)

- **Co-signer keys** are stored as `pqkey2` / `cpqkey2` records with role 1 (IN-8's records), never as `pqkey`. They use
  their own derivation from spec 4.1 (`DerivePQCosignerSeed`, HKDF label `"Ycash PQ multisig key" || 0x02 || index BE`)
  and their own counter `next`. An unlocked wallet holds keys `0 .. next + 19` (`TopUpPQCosignerKeys`). A key that receives
  coins counts as handed out (`NotePQCosignerKeyUsed`), and so does a key found by a key search. The ordinary receive
  counter never moves.
- **RPCs:**
  - `pqmultisig_newkey` returns `{address, scheme, pubkey, keyhash, index}`.
  - `pqmultisig_getkey` refuses with `key-invalid`, `key-scheme` or `no-key`.
  - `pqmultisig_import record ( label rescan startheight keysearch )` reads the record with MS-5's `ReadRecord`, so its
    errors come in the spec's order. It saves the policy, watches its script (`AddWatchOnly`) and searches
    `0 .. next + keysearch - 1` for this wallet's seats (at most 10,000). It rescans from `startheight`. A locked wallet
    imports the policy and answers `searched: false` with a warning.
  - `pqmultisig_list` returns `{address, label, k, n, keys, mykeys, balance, unconfirmed, utxocount, record}`.
- **Export and import:** `ExportPQMultisig` / `ImportPQMultisig` are the bodies of IN-8's hooks. They write and read
  `pqmultisignext=`, `pqmultisigkey=2:<index>:<seed> <time>` and `pqmultisig=<policy hex> <birth> label=<…>` lines. A key
  of another seed is stored without an index, so it never moves `next`. Look-ahead keys are not exported.
- **Paying `sqk…` from every send RPC (step 3):**
  - `Payment`, `PQPayment` and `NetAmountPQRecipient` in `wallet_tx_builder.h` now hold a
    `PQRecipient = std::variant<CPQKeyID, CPQMultisigID>`.
  - `z_sendmany` and `z_mergetoaddress` pay a multisig address once multisig is usable. Before `H_U` they still refuse
    with IN-8's `pq-multisig-not-yet`. IN-8's text "cannot pay a Falcon multisig address in this version" is gone.
  - `sendtoaddress`, `sendmany` and the atomic-swap path go through IN-8's `EnsurePQRecipientPayable`; this was checked.
- **Coins paid to a co-signer key's `sqf…` address** are spendable. `listaddresses` and `listreceivedbyaddress` mark the
  address with `"cosignerkey": true`. `pqmultisig_list` does not count these coins.

### The lead architect's ruling: multisig coins are post-quantum

- `PQSchemeOfScript` (rpcwallet.cpp) now maps the output `20 <32> 52 c3` to scheme 2 (FN-DSA-512) where the forms are
  built. `GetWalletBalanceSplit`, `AvailableTransparentSplit` and `PQAmounts` therefore count a multisig coin as
  post-quantum, never as ECC.
- `getwalletinfo` uses `GetWalletBalanceSplit`, which counts spendable credit only. A multisig coin is watch-only, so it
  never appears there, as spec 4.3 requires.
- `z_gettotalbalance(minconf, true)` counts it in `transparent_pq` and in the FN-DSA-512 row of `pq_by_scheme`.
  `transparent_ecc` is unchanged.
- `listreceivedbyaddress` with watch-only lists the `rqk…` address with `pqscheme: 2`. Multisig addresses are now listed
  there without an address-book entry.
- Test: `pq_multisig_wallet.py`, part "the ruling".

### MS-6b: build and sign (`src/wallet/pqmultisigspend.{h,cpp}`, `src/wallet/rpcpqmultisig.cpp`)

- **`pqmultisig_newtx "sqk…" [{address, amount}] ( {fee, minconf, expirydelta, subtractfee, inputs} )`** returns
  `{container, fee, inputs, change, expiryheight, need, have}`:
  - Errors come in the spec's order: `not-active`, `unknown-policy`, `expirydelta-out-of-range`, `branch-changed`,
    `too-many-inputs`.
  - The expiry is `tip + 1 + expirydelta` (4 to 34,560, default 1,152), at most one block below the next network upgrade.
    If that upgrade leaves fewer than 4 blocks, the error is `branch-changed`.
  - nLockTime is 0 and every sequence is `0xffffffff`.
  - It takes the largest coins first, at most `min(100, 4000 / 20k)`. When the coin limit is what stops the payment, the
    error is `too-many-inputs`, and the text gives the limit and the most one payment can send. An explicit `inputs` list
    above the limit also gives `too-many-inputs`.
  - The fee is `max(PlainPQFeeRate() × size, ZIP-317 fee)`, priced with k signer records of the real size.
  - Change goes last, to the same address. Change below dust is added to the fee.
  - The chosen coins are locked in memory. A lock ends when the coin is spent, when the tip reaches the expiry height, on
    `lockunspent true`, or when the node stops. `ReleasePQMultisigLocks` runs from `CWallet::ChainTip`, `newtx` and
    `list`.
- **`pqmultisig_sign`** returns `{container, added, have, need, complete}`:
  - Errors come in the spec's order: the reader's, `not-active`, `branch-changed`, `expired`, `amount-mismatch`,
    `amounts-unknown`, `no-key`, then a locked wallet.
  - It never signs unless the amounts are `"checked"`.
  - Each record is verified with `pq::Verify` before it is kept. All inputs are signed, or none.
  - A valid record is never changed. The wallet's own invalid record is replaced, and the other signers' records are left
    alone. With nothing to do it returns `added: 0` and the unchanged container.
- `doc/pq-multisig.md`:
  - Step 5 now shows the real `newtx` result, the coin locks, the input limit and the fee rule.
  - New section "Backup and restore": the seed alone shows no multisig balance; `keysearch`; the dump lines; beta6.
  - More rows in the error table.

## Tests run and results (this box, the given recipe, `--enable-werror`)

| Test | Result |
|---|---|
| `src/test/test_bitcoin` (the whole binary) | **pass**, `*** No errors detected` |
| `src/test/test_pq_hooks` (whole binary; the wallet links against the forced switches) | pass |
| `test_bitcoin --run_test=pq_multisig_container_tests,pq_multisig_container_rpc_tests` (MS-5 container) with `rpc_table_tests,pq_wallet_records_tests,pq_wallet_records_db_tests,pq_multisig_tests,pq_multisig_policy_tests` | pass |
| `qa/rpc-tests/pq_multisig_wallet.py` (MS-6a), with `YCASHD_BETA6` = released 6.25.0-beta6 linux x86_64 (tarball SHA-256 `9b54f79e…8191` = the release's `SHA256SUMS`) | **Tests successful**, beta6 leg run (not skipped) |
| `qa/rpc-tests/pq_multisig_sign.py` (MS-6b) | **Tests successful** |
| `qa/rpc-tests/pq_multisig_policy.py` (MS-3), after the one-line change below | Tests successful |
| `qa/rpc-tests/wallet_pq_records.py` (IN-8), with `YCASHD_BETA6` | Tests successful, beta6 legs run |
| `wallet_balance_by_type.py`, `wallet_pq_address.py`, `wallet_pq_sendmany_lock.py`, `wallet_pq_fee_cap.py`, `wallet_address_matrix.py` | Tests successful |

What the two new functional tests prove:

- **`pq_multisig_wallet.py`:**
  - Derivation: on a wallet restored from the vector phrase (`-mnemonicfile`), `newkey` gives exactly the regtest
    addresses of `derivations` indexes 0 and 1 in `pq_multisig_static.json`.
  - The counters: a twin wallet of the same phrase with no co-signer keys gives the same next `pq` and `pqslh` receive
    addresses.
  - Joining: three wallets make the same `rqk…` address from their keys in any order, given as addresses or as a public
    key. Importing the record leaves `getbalance`, `z_gettotalbalance` and `getwalletinfo` unchanged.
  - REJECTED:
    - a record whose address does not match;
    - the same address with `k = 3`;
    - paying `rqk…` before `H_U` from `sendtoaddress`, `sendmany`, `z_sendmany` and `z_mergetoaddress`;
    - `pqmultisig_newtx` before `H_U`;
    - `vault_list` naming `rqk…`;
    - `yrk…`, which no decoder accepts.
  - Funding and balances: from `H_U` the address is funded by `sendtoaddress`, `z_sendmany` and `z_mergetoaddress`, and
    each of the three wallets lists the same balance.
  - The ruling, as described above.
  - Co-signer key paid: a coin sent to a co-signer key's own address is spendable, marked, not in `pqmultisig_list`,
    spent, and moves the co-signer counter.
  - Export and import: after `z_exportwallet` and `z_importwallet` into an empty wallet, the policy, label, keys and
    balance are the same.
  - Restore: from the seed alone there is no policy and no multisig balance. With the record and `keysearch` the balance
    and the seat are found, and the next co-signer key is index 1. A locked wallet imports the record without the search
    and gives the warning.
  - beta6: 6.25.0-beta6 and beta7 give the same balances and the same next `pq` / `pqslh` receive addresses on copies of
    one wallet file. After beta6 has run on the file, beta7 still has the policy, the key and the co-signer counter.
- **`pq_multisig_sign.py`:**
  - Each pair (0,1), (0,2) and (1,2) spends. One pair joins its signatures with `combine`, which gives the same result in
    both orders. A third wallet adds a signature after `k`.
  - Each spend is 3,410 bytes and mined. Change is last, to the same address.
  - A second `newtx` does not take the locked coin, and the lock ends with the spend.
  - Signing twice adds nothing.
  - 5-of-16 with one input and two outputs: finalized size **8,552** bytes (spec 3.4), mined.
  - REJECTED:
    - one signer alone (`incomplete`);
    - `k = 6` at `create`;
    - a false amount, at `decode` and at `sign` (`amount-mismatch`);
    - an unknown coin (`amounts-unknown`);
    - `no-key`;
    - `unknown-policy`;
    - `expirydelta` 3 and 34,561;
    - more than the address holds;
    - 41 inputs of a 5-of-16, both chosen and named (`too-many-inputs`); 40 are taken;
    - an expired container, at `sign` and at `finalize`; the lock ends at the expiry height;
    - `newtx` 4 blocks before the Vault upgrade, and `sign` after it (`branch-changed`);
    - a locked wallet.
  - Expiry below the upgrade: the expiry height is capped at `VAULT_H - 1`, and a new payment after the upgrade uses the
    Vault branch ID and is mined.

## Deviations from the plan

1. **Files outside MS-6a/MS-6b's lists.** The changes are small, and each is needed to meet an acceptance criterion or the
   ruling:
   - `src/wallet/wallet.cpp` (SS-4's after IN-8) gains three hook calls:
     - `TopUpPQKeys` → `TopUpPQCosignerKeys`;
     - `MarkPQKeyUsed` → `NotePQCosignerKeyUsed` for a role-1 key;
     - `ChainTip` → `ReleasePQMultisigLocks`.
   - `src/wallet/rpcwallet.cpp` (SS-4's):
     - the `z_sendmany` / `z_mergetoaddress` multisig paths;
     - `PQSchemeOfScript` (the ruling);
     - `cosignerkey` in `listaddresses` and `listreceivedbyaddress`;
     - multisig rows in `listreceivedbyaddress`;
     - `RegisterPQMultisigWalletRPCCommands` is called from `RegisterWalletRPCCommands`, because `init.cpp` is closed.
   - `src/wallet/wallet_tx_builder.{h,cpp}` (SS-4's): the `PQRecipient` variant. IN-8's report named this as needed.
   - `src/wallet/test/rpc_table_tests.cpp`: the six wallet RPC names are taken off `ROWS_NOT_REGISTERED_IN_THIS_BUILD`, as
     MS-5 did for its four.
   - `qa/rpc-tests/pq_multisig_policy.py` (MS-3's): one assertion expected `z_mergetoaddress` to `rqk…` to fail. MS-6a
     makes it a payment, so the line is replaced by a comment.
   - `doc/pq-multisig.md` (MS-5's): MS-6a's "the document says so" and the new results.
   - SS-4 will meet these as textual changes in its files.
2. **The co-signer counter `next`** is stored in an existing `"pqissued"` record under the reserved byte `0x82`, not in a
   new record type. §2.6 has no record for this counter, and `walletdb.cpp` is closed. 6.25.0-beta6 loads the byte into its
   issued map and never reads it; tested.
3. **The `import` result** adds `searched`, `found` and `warning` to `{address, k, n, mykeys}`, so that a locked wallet
   "says that it did not search".
4. **`pqmultisig_sign` refuses with `not-active`** while multisig is not usable at the next block, as `newtx` does. The
   spec lists `not-active` for `sign`; this is how it was read.
5. **`subtractfee`** is a boolean. The fee is taken from the payments in equal parts, and the remainder from the first
   payment. The spec names the option but not its form.
6. **An explicit `fee` below the computed fee is refused** ("Fee … is below the … this spend needs"). So is one above
   `PQMaxTxFee()`.
7. **Lock end on a spend in the mempool** takes effect at the next block, `newtx` or `list`, not at the moment the mempool
   takes the spend. A spent coin is never chosen in between.
8. **Dump format** is this package's choice: the three line types above. The plan leaves the text to MS-6a.

## Not verified

- **YED naming `sqk…`.** The `yed_*` wallet RPCs are registered only where Yellowback is live, and the new tests do not
  start the Yellowback module. The consensus refusal (`bad-yed-holder`) is MS-3's YED test, which passed.
- The functional tier as a whole and the CI tiers. Only the tests named above were run.
- An encrypted wallet that is **unlocked** while it creates co-signer keys (`cpqkey2` written directly): only the
  locked-import and locked-sign paths were run. IN-8's tests cover writing `cpqkey2`.
- A salvage (`-salvagewallet`) of a wallet with co-signer keys and policies.
- The ycash-dd twin (MS-8b, MS-8c), the cross-line comparison, kogany, YecWallet and YEW.
- `pq_multisig_mixed.py` and `pq_multisig_update.py` are MS-10's and still stubs.
