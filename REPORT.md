# IN-8 report: ycash6 wallet hooks (branch `b7/in-wallet`)

Package: beta7 `docs/plans/beta7/sections/00-integration.md` IN-8 (and §2.6), in the yellowback workspace
repository on `upgrade/pqready`. Base: ycash6 `upgrade/pqready` at `e25b4502d`. Work commits on `b7/in-wallet` (last: `a38804d`);
this report is one commit on top of them, on `b7r/in-wallet-report`. No switch is flipped and no height is set.

Status: **done to IN-8's acceptance criteria**, with the deviations and the open points listed below. Not BLOCKED.

## Contract provided

The names the sibling runs (SS-4 `b7/ss-wallet`, MS-6a `b7/ms-wallet`, BZ-4 `b7/bz-wallet`) call. Where the plan
gives a name it is used exactly; every other name below is new here and is the contract from now on.

### `src/wallet/pqrecipient.h` (new, IN-8's file)

```cpp
struct PQRefusal {
    enum class Kind { NOT_PAYABLE, DUST };   // RPC_INVALID_ADDRESS_OR_KEY / RPC_INVALID_PARAMETER
    Kind kind;
    std::string text;
};
std::optional<PQRefusal> PQRecipientRefusal(const CTxDestination& dest, std::optional<CAmount> amount, int nNextHeight);
std::optional<PQRefusal> PQAmountDustRefusal(const CTxDestination& dest, CAmount amount);
bool IsPQRecipientDestination(const CTxDestination& dest);          // CPQKeyID or CPQMultisigID
std::vector<uint8_t> WalletPQSchemes();                             // {1, 2}, and 3 where pq::BonsaiBuilt()
void EnsurePQRecipientPayable(const CTxDestination& dest);          // moved here from rpcwallet.cpp; throws
void EnsurePQAmountNotDust(const CTxDestination& dest, CAmount amount); // moved here from rpcwallet.cpp; throws
```

`PQRecipientRefusal` rules (policy only, `IsPQFeatureUsable`, never `Active`): a CPQKeyID before PQREADY at
`nNextHeight` (today's text), scheme 2 before Falcon (today's text), scheme 3 while Bonsai is not usable:
`"pq-bonsai-not-yet: …"`; a CPQMultisigID while multisig is not usable: `"pq-multisig-not-yet: …"`; then, with an
amount, the dust threshold of the real output (`GetPQDustThreshold`, multisig included). `rpcwallet.h` includes
`pqrecipient.h`, so `atomicswap.cpp` and `wallet_tx_builder.cpp` call the same functions unchanged.

### Records (`src/wallet/walletdb.h`, `crypter.h`, `wallet.h`)

| Record | Key | Value |
|---|---|---|
| `pqkey2` / `cpqkey2` | `CPQKeyID` | `CPQKey2Record { int nVersion = 1; uint8_t role; uint8_t mode; uint32_t index; vector pk; Secret secret; int64 nCreateTime }` (secret = the seed, plain, or encrypted under the master key with IV = the id's hash, as `cpqkey`) |
| `pqmultisig` | `uint256` policy hash | `CPQMultisigRecord { int nVersion = 1; vector policy; string label; int nBirthHeight }` |
| `pqsigcount` | `CPQKeyID` | `CPQSigCountRecord { int nVersion = 1; uint64 nUsed; bool fExact }` |

Constants (`crypter.h`): `PQKEY2_ROLE_OWN = 0`, `PQKEY2_ROLE_COSIGNER = 1`, `PQKEY2_MODE_REGULAR = 0`,
`PQKEY2_MODE_CUSTODY = 1`; `struct CPQKey2Meta { role, mode, index, pk }`. Known combinations
(`IsKnownPQKey2(scheme, meta)`): role 1 = scheme 2, mode 0; role 0 = scheme 3, mode 0 or 1. Any other record, or a
later `nVersion`, is kept in the file and not loaded.

Key store (`CCryptoKeyStore`, `crypter.h`):

```cpp
bool AddPQKey2(const CPQKeyID&, const CPQKey2Meta&, const CPQKey::Secret& seed);
virtual bool AddCryptedPQKey2(const CPQKeyID&, const CPQKey2Meta&, const std::vector<unsigned char>& cryptedSeed);
bool LoadPlainPQKey2(...); bool LoadCryptedPQKey2(...);
bool HavePQKey2(const CPQKeyID&) const;
bool GetPQKey2Meta(const CPQKeyID&, CPQKey2Meta&) const;
bool GetPQKey2Seed(const CPQKeyID&, CPQKey::Secret&) const;        // false while encrypted and locked
std::set<CPQKeyID> GetPQKey2s(std::optional<uint8_t> role = std::nullopt) const;
std::set<CPQKeyID> PlainPQKey2sInCryptedStore() const;
bool EncryptPlainPQKey2s();
// free functions
bool IsKnownPQKey2(uint8_t scheme, const CPQKey2Meta&);
bool CheckPQKey2Seed(const CPQKeyID&, const CPQKey2Meta&, const CPQKey::Secret&);  // Falcon: CPQKey::Set; Bonsai: pq::BonsaiKeyGen
bool MakePQKey2(const CPQKeyID&, const CPQKey2Meta&, const CPQKey::Secret&, CPQKey&);  // Bonsai through SetPQBonsaiKey
```

A pqkey2 key is the wallet's: `HavePQKey`, `GetPQKey` (signing key; Bonsai only once `SetPQBonsaiKey` can make
it) and `GetPQPubKey` see it. It is never an ordinary key: `GetPQKeys()`, `GetPQKeyInfo()`, `NotePQIndex`,
`SeedPQIssued`, `PQIssued`, `TopUpPQKeys`' scheme 1/2 loop and `MarkPQKeyUsed` leave it out (role field; IN-8
step 3). So the next receive key never moves for a co-signer or Bonsai key, here or in 6.25.0-beta6.

Wallet (`CWallet`, `wallet.h`):

```cpp
bool AddPQKey2(const CPQKeyID&, const CPQKey2Meta&, const CPQKey::Secret& seed, int64_t nCreateTime);  // writes pqkey2 or cpqkey2
bool AddCryptedPQKey2(const CPQKeyID&, const CPQKey2Meta&, const std::vector<unsigned char>&);        // writes cpqkey2, erases pqkey2
bool LoadPQKey2(...); bool LoadCryptedPQKey2(...);
uint32_t PQCosignerNext() const;                    // one past the highest co-signer index held (its own counter from 0)
bool AddPQMultisigPolicy(const CPQMultisigRecord&); // checks the form, keys it by its hash, writes it
bool LoadPQMultisigPolicy(const uint256&, const CPQMultisigRecord&);
bool SetPQSigCount(const CPQKeyID&, const CPQSigCountRecord&);  // written and flushed before it returns
void LoadPQSigCount(const CPQKeyID&, const CPQSigCountRecord&);
std::map<uint256, CPQMultisigRecord> mapPQMultisig;
std::map<CPQKeyID, CPQSigCountRecord> mapPQSigCount;
```

`CWalletDB`: `WritePQKey2`, `WriteCryptedPQKey2`, `WritePQMultisig`, `ErasePQMultisig`, `WritePQSigCount`.

### Hooks in the sibling files (declared in their headers; the call sites are IN-8's)

`src/wallet/pqmultisig.h` (MS-6a fills the bodies):

```cpp
bool ExportPQMultisig(const CWallet& wallet, std::ostream& file);   // true when this build exported them
std::optional<bool> ImportPQMultisig(CWallet& wallet, const std::string& line, int64_t& nTimeBegin);
//   nullopt: not a multisig line; true: imported or present; false: refused
```

`src/wallet/pqbonsai.h` (BZ-4 fills the bodies):

```cpp
bool SetPQBonsaiKey(CPQKey& key, uint8_t mode, const CPQKey::Secret& seed, uint32_t index);
bool GetNewPQBonsaiKey(CWallet& wallet, uint8_t mode, CPQKeyID& idOut, std::string& error);
void TopUpPQBonsaiKeys(CWallet& wallet);                         // from CWallet::TopUpPQKeys, where Bonsai is built
void NotePQBonsaiKeyUsed(CWallet& wallet, const CPQKeyID& id);   // from CWallet::MarkPQKeyUsed for a Bonsai key
bool ExportPQBonsai(const CWallet& wallet, std::ostream& file);  // true when this build exported them
std::optional<bool> ImportPQBonsai(CWallet& wallet, const std::string& line, int64_t& nTimeBegin, CPQKeyID* idOut = nullptr);
```

Call sites: `z_exportwallet` (`WriteWalletDumpToFile`, after the pqseed lines) calls both exports and, if one
returns false while the wallet holds such records, writes a `# WARNING:` comment saying what the dump leaves out
(a backup is never silently incomplete). `z_importwallet` / `importwallet` pass every line to `ImportPQMultisig`
then `ImportPQBonsai` before any other parsing. `z_importpqkey` passes a `"3:…"` argument to `ImportPQBonsai` where
`pq::BonsaiBuilt()` (elsewhere it is refused as an unknown scheme, as before). `getnewaddress "pqbonsai"` is refused
with `pqbonsai-not-active` while `IsPQFeatureUsable(BONSAI, tip + 1)` is false, then calls `GetNewPQBonsaiKey` with
the mode of `-pqbonsaicustody`.

## What was done

Files changed: `src/wallet/{wallet,rpcwallet,walletdb,rpcdump,crypter}.{h,cpp}`, `src/wallet/pqrecipient.{h,cpp}`
(new), the two sibling headers and their `.cpp` bodies (see Deviations), `src/Makefile.am`,
`src/Makefile.test.include`, `qa/pull-tester/rpc-tests.py`, and two new tests.

1. Step 1: the bodies of `EnsurePQRecipientPayable` and `EnsurePQAmountNotDust` moved into `pqrecipient.cpp`,
   with scheme 3 and `CPQMultisigID` "only when usable". `sendtoaddress`, `sendmany`, `z_sendmany`,
   `z_mergetoaddress`, `claimswap` and `refundswap` all reach it. `z_sendmany` and `z_mergetoaddress` now recognise
   a multisig address first (it used to fall through to "unknown address format"): refused with
   `pq-multisig-not-yet` below `H_U`, and with a plain "cannot pay a Falcon multisig address in this version" where
   it is usable (see Not done).
2. Step 2: the four record types: read, written, encrypted with the wallet (`EncryptWallet` through
   `EncryptKeys` → `AddCryptedPQKey2`, and keys added to an unlocked encrypted wallet), checked at load (the seed
   must make the stored key: Falcon by `CPQKey::Set`, Bonsai by `pq::BonsaiKeyGen` with the mode; an encrypted one
   by its public key's hash, its seed at the first unlock), kept by a salvage (`pqkey2`/`cpqkey2` are key types,
   `pqmultisig`/`pqsigcount` salvaged types). A pqkey2 record that does not match its id is a corrupt wallet, as
   for `pqkey`; a policy record that does not hash to its key is a non-critical error.
3. Step 3: the role field keeps pqkey2 keys out of `NotePQIndex`, `SeedPQIssued`, `PQIssued`, the look-ahead and
   `MarkPQKeyUsed` (the Bonsai look-ahead and counter are BZ-4's hooks).
4. Step 4: balance splits (`getwalletinfo`, `z_gettotalbalance`, the per-scheme rows) loop over `WalletPQSchemes()`,
   `PQSchemeName(3)` is `"Bonsai"`, the per-script scheme test admits `OP_3` where Bonsai is built. With nothing
   built every output is as before.
5. Step 5: a `pqkey2` in plain text in an encrypted wallet: `LoadWallet` warns (log and the UI warning
   `This encrypted wallet holds N post-quantum keys in plain text …`), `CWallet::Unlock` encrypts it
   (`cpqkey2` written, `pqkey2` erased).

## Tests run and results

Build: the box recipe (`BUILD_STAGE=depends …` then `./zcutil/build.sh -j4 …`), `--enable-werror`: clean.

Unit (`src/test/test_bitcoin`), all `*** No errors detected`:
- new `pq_wallet_records_tests` (3 cases: known roles/modes; the key store keeps pqkey2 apart, encrypts, locks,
  unlocks, refuses a wrong seed, mode or role; `PQRecipientRefusal` on regtest: PQREADY, `pq-bonsai-not-yet`,
  `pq-multisig-not-yet` below `H_U`, dust, non-PQ) and `pq_wallet_records_db_tests` (3 cases: write/reload of all
  four records, the receive counter unchanged by co-signer index 5 and Bonsai index 7, `PQCosignerNext`, the
  wallet's policy check equal to `ParsePQMultisigPolicy` on 8 policies and its hash to `PQMultisigPolicyHash`,
  `EncryptWallet` turns `pqkey2` into `cpqkey2`, a key added while unlocked is `cpqkey2`; a plain record in an
  encrypted wallet warns and is encrypted at the unlock; later version / unknown role kept and not loaded, a bad
  policy is `DB_NONCRITICAL_ERROR`, a bad key `DB_CORRUPT`).
- existing wallet suites: `wallet_tests`, `wallet_crypto`, `rpc_wallet_tests`, `rpc_table_tests`,
  `notify_wait_tests`, `pq_wallet_tests`, `pq_wallet_db_tests`, `yellowback_wallet_tests`,
  `legacy_tkey_lookahead_tests`, `legacy_tkey_lookahead_db_tests`. (`pq_bonsai_wallet_tests` is still the IN-2a
  stub with no test case.)
- `src/test/test_pq_hooks` (the forced-switch binary): passes.

Functional (python3.11 venv with `qa/yellowback-ci-requirements.txt` and the pyblake2 shim):
- new `qa/rpc-tests/wallet_pq_records.py`, with `YCASHD_BETA6` = the released 6.25.0-beta6 linux x86_64 `ycashd`
  (SHA-256 of the tarball checked against the release's `SHA256SUMS`): **Tests successful**. It proves:
  REJECTED `rqk…` with `pq-multisig-not-yet` (forms on, `H_U` above the chain) and `rqb…` as invalid in
  `sendtoaddress`, `sendmany`, `z_sendmany`, `z_mergetoaddress`, `claimswap`, `refundswap`; `getnewaddress
  "pqbonsai"` REJECTED with `pqbonsai-not-active`, `z_importpqkey "3:…"` REJECTED as before; a wallet with a hand-made `pqkey2`
  (co-signer, role 1), `pqmultisig` and `pqsigcount` record (written with the depends BDB 6.2 `db_dump`/`db_load`)
  loads in beta7 with the co-signer key `ismine`, and **6.25.0-beta6 loads it too with the same balances and next
  receive address as the same wallet without the records**, and keeps all three records; beta7 encrypting it
  writes `cpqkey2` and no `pqkey2`; **after beta6 has encrypted such a wallet the record is still plain, beta7
  warns at load and encrypts it at the next `walletpassphrase`**.
  Run again without `YCASHD_BETA6` (the CI path, the two beta6 legs print SKIPPED): **Tests successful**.
- existing, on the final binary: `wallet_pq_address.py`, `wallet_address_matrix.py`, `wallet_balance_by_type.py`,
  `walletbackup.py`, `key_import_export.py`: **pass**. `wallet_import_export.py` and `zkey_import_export.py`
  **fail, and fail the same way with the released 6.25.0-beta6 `ycashd`** (the first: `walletconfirmbackup` says the
  cached wallet holds imported keys; the second: a Sapling `z_sendmany` fee above 4 × the conventional fee), so
  neither failure comes from this package. Not investigated further.
- `wallet_pq_address.py` first failed on this branch: it expects `z_importpqkey "3:<hex>"` to say "unknown
  post-quantum scheme"; the Bonsai route is now taken only where Bonsai is built, and the old text stands.

## Deviations from the plan

1. **Sibling `.cpp` bodies.** IN-8 owns only its files, but the call sites must link. The hooks are declared in
   `wallet/pqmultisig.h` and `wallet/pqbonsai.h` as the plan names them, and `wallet/pqmultisig.cpp` /
   `wallet/pqbonsai.cpp` (IN-2a's empty stubs) now hold the bodies of a wallet without the feature: they export
   nothing (and return false, so the dump warns), import nothing (`nullopt`), make no key. That is the plan's
   behaviour for a feature that is not built, not a placeholder, but MS-6a and BZ-4 replace these bodies; expect a
   textual conflict in those four files and keep the sibling's version with the declarations above.
2. **Build and runner lines.** `src/Makefile.am` (pqrecipient), `src/Makefile.test.include`
   (`test/pq_wallet_records_tests.cpp`) and `qa/pull-tester/rpc-tests.py` (`wallet_pq_records.py`) are closed after
   the foundation, but IN-8 is itself a foundation package and its new files must be listed (the audit refuses an
   unregistered test).
3. **`z_importpqkey "3:…"`** is refused as before ("unknown post-quantum scheme", or "pqseed must be" for the
   four-field text form) while Bonsai is not built, not with `pqbonsai-not-active`: an existing test's expected value
   would otherwise change (common proof (a)). Where Bonsai is built the argument goes to `ImportPQBonsai`.
4. **More names than the plan gives.** The plan names `PQRecipientRefusal`, the four records, `ExportPQMultisig` /
   `ImportPQMultisig` / `ExportPQBonsai` / `ImportPQBonsai`. Their argument types, and `SetPQBonsaiKey`,
   `GetNewPQBonsaiKey`, `TopUpPQBonsaiKeys`, `NotePQBonsaiKeyUsed`, the key-store and `CWallet` functions above,
   are this package's choice (Contract provided). The z_importpqkey hook and the export return value were needed so
   that `rpcdump.cpp` can stay closed.
5. **Step 4's `{1, 2}` loop in `TopUpPQKeys`** stays `{1, 2}`: a Bonsai key is a `pqkey2` record of its own chain
   with a mode, not the `pqkey` derivation, so scheme 3 goes to `TopUpPQBonsaiKeys` where Bonsai is built.
6. **The wallet checks a policy itself** (`IsWellFormedPQMultisigPolicy`, `WalletPQMultisigPolicyHash` in
   `wallet.cpp`) instead of calling `ParsePQMultisigPolicy` / `PQMultisigPolicyHash`: calling them links
   `script/pqmultisig.o` into `test_pq_hooks`, whose forced switches then collide (duplicate symbols). The unit test
   compares the two on eight policies.
7. **Falcon multisig is "built" already.** `PQMultisigBuilt()` returns true since MS-2, so on regtest with Falcon a
   multisig address is usable unless `H_U` is above the chain; the functional test sets `-pqfeaturesuseheight`.

## Not done / for the sibling packages

- `z_sendmany` and `z_mergetoaddress` cannot pay a multisig address where it is usable: `Payment`
  (`wallet_tx_builder.h`, SS-4's file) holds only a `CPQKeyID`. They refuse it with a clear text. MS-6a's acceptance
  ("fund `sqk…` from `z_sendmany` … and `z_mergetoaddress`") needs a `CPQMultisigID` arm in `Payment` and the
  builders; `sendtoaddress` and `sendmany` already pay it (they use the output script).
- Bonsai keys enter the key store only through `MakePQKey2` → `SetPQBonsaiKey` (BZ-4): until then a Bonsai key is
  held, encrypted, exported-with-a-warning, but cannot sign. `CCryptedPQKey` (keystore.h, closed) has no mode, which
  is why Bonsai keys never use the `cpqkey` map.
- The dump text formats of policies, co-signer keys, Bonsai keys and counters are MS-6a's and BZ-4's.

## Not verified

- A Bonsai `pqkey2` record through 6.25.0-beta6: the functional test hand-makes a co-signer record (a Falcon key
  moved to role 1); the Bonsai record is covered by the unit tests only. beta6 skips both record types alike.
- The UI warning in YecWallet (only the log line and the daemon's warning text were checked).
- A wallet salvage (`-salvagewallet`) with the new records: the type lists were read, not run.
- The ycash-dd twin (IN-9) and kogany are not touched here.
- A full `test_bitcoin` run and the full functional tier were not run; only the suites listed above.
