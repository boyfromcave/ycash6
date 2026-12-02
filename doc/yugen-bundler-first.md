# Yugen: transfers and deposits go to a bundler first (beta6)

Decision record, 2026-12-02.

**Lead architect's ruling (2026-12-02):** sending Yugen transactions to a bundler first is THE
design: the only way Yugen scales without denying service to the Ycash network. The single-leaf
broadcast stays only as a narrow fallback, with the limits stated in rule 5.

Status: adopted for beta6; implemented
on `yugen/bundler-first` in ycash6, yew (the `yewd-yugen` engine and yewd), kogany and
yugen-bundler.

## Lead architect's rulings (2026-12-02, second round)

1. **Sapling-sourced deposit.** The wallet waits for the hop coin to confirm (about one block), then
   sends the deposit through the bundler; it is never broadcast as a leaf. If the hop does not confirm
   within `-yugenbundlerwait` blocks, or no bundler gets the deposit mined, the wallet reports it and the
   coins stay at its own transparent hop address. ycash6 (`z_sendmany` from a Sapling address); yewd
   takes no Sapling-sourced deposit, so nothing changes there.
2. **Capacity refusals are temporary.** `bad-yugen-value-cap` (the pool's value cap) and
   `bad-yugen-tree-full` (the note tree is full) are not malformed: they share the refusal code
   `capacity`, the bundler's `TransferRefusal::Capacity`, and the wallet waits and submits again (up to
   `-yugenbundlerwait` blocks), with no leaf fallback (the node would refuse the leaf for the same
   reason). One code table on ycash6 (`YugenRefusalCode`), kogany (`refusal_code`) and the bundler
   (`refusal_of`, contract §2.1).
3. **No service-bit gate for bundle-proof relay in beta6.** ycash6 #172 and kogany #59 stay as they
   are (`doc/yugen-node.md` N-D19).

## Problem

Every Yugen transfer leaves the wallet as a full leaf transaction (about 1.41 MB, both wallet proofs
inline) for its node's mempool. It relays on P2P and the bundler sidecar scrapes it from the
mempool. A default mempool (80 MB cost limit) holds about 56 leaves and a block fits one. Anyone can
fill every mempool on the network with a few dozen leaves: a denial-of-service profile.

Deposits cannot be bundled at all: the wallet signs each deposit input over the leaf transaction's
ZIP-243 digest, and the bundler refuses a leaf deposit (`bundler-node/src/tx.rs`, `TxError::LeafDeposit`),
although consensus accepts a bundled deposit whose inputs sign `dep_sighash` (spec §15.5, SPEC-235,
the `bad-yugen-bundle-deposit-*` rejections).

## Decision

1. **Bundler first.** A wallet hands every Yugen transfer and every deposit to a bundler. The
   mempool sees the small bundle transaction (`submitbundle`), never the leaf. A leaf broadcast is a
   fallback only (rule 5).

2. **Endpoint: the bundler's existing JSON-RPC `submittransfer`** (contract.md §2.1), now served by
   `yugen-bundlerd` in node mode, with two routes:
   - `{"route":"leaf","tx":hex}`: a transfer, the leaf transaction exactly as the wallet would
     broadcast it (the bundler reads the record and the two proofs out of it);
   - `{"route":"deposit","tx":hex}` (new): a deposit in the same leaf envelope whose input
     scriptSigs sign `dep_sighash` (§15.5) instead of the ZIP-243 digest. Such a transaction is not
     valid as a leaf; it is only a carrier for the record `transfer || vout || vin`.

   `gettransferstatus "nf1"` answers as before. Options considered: a new `submitdeposit` method
   (one more method for the same shape), or the existing `bundle` route with the bare record (the
   wallet would have to serialise a §15.1 record itself and the route refuses `LEAFFEE`, which the
   wallet's deposits carry). Taken: one method, one envelope the wallet already writes.

3. **The bundler's node verifies.** `yugen-bundlerd` has no wallet-proof verifier of its own (it
   trusts the node, N-VERIFY) and cannot run Ycash scripts. Before it admits a submitted transfer it
   calls a new read-only node RPC, `yugen_checktransfer {"tx":hex,"route":"leaf"|"deposit"}`: the
   node's mempool admission checks for a Yugen transaction (decode, anchor, nullifiers on chain and
   in the mempool, both wallet proofs through the leaf verifier) and, for a deposit, the §15.5 input
   rule (each coin unspent in the chain-plus-mempool view, each scriptSig verified with
   `DepositSignatureChecker`, SPEC-220 balance). It answers `{"ok":true,"nf1"}` or the reject reason;
   it never enters the mempool and never relays. It is served by both node lines (ycash6 and
   kogany). Given up: one more node RPC; taken because the alternative (proofs and scripts in the
   bundler) duplicates consensus code in a third place.

4. **Discovery: configuration, HTTPS.** No automatic discovery in beta6.
   - ycashd: `-yugenbundler=<url>[,<url>...]`; yewd and the engine: the same list in their
     configuration (`yugen_bundlers`). Tried in order; the first acceptance wins; one bundler at a
     time (never fanned out, rule 7).
   - A URL must be `https://`, except `http://` to a loopback address (a bundler beside the node,
     regtest). Credentials, if any, ride in the URL's user part (HTTP basic, the bundler's `--auth`).
   - HTTPS lives in the Rust helpers, not in ycashd: ycashd calls `yugen-sendbuild submit`
     (`-yugenbuilder`), which already speaks HTTPS to the mailbox hosts.
   - Unset: the wallet broadcasts the leaf as today and logs once that no bundler is configured.

5. **Fallback rule.** The wallet broadcasts the leaf (`submittransfer` route `leaf` to its node, or
   `sendrawtransaction`) only when:
   - no bundler is configured; or
   - every configured bundler failed at the transport level (connect 10 s, reply 120 s each) or
     answered `busy`; or
   - a bundler accepted it but it is not mined within `-yugenbundlerwait` blocks (default 8), or the
     bundler reports it `dropped` (expired, evicted, reorg, mode-change), while its anchor window
     still allows a leaf.
   A refusal that is a verdict (`malformed`, `bad-proof`, `spent`, `conflict`, `anchor-window`,
   `fee-too-low`) is final: the wallet reports it and does not fall back (a leaf would be refused
   for the same reason, and resending a refused transfer to the P2P network is the abuse this record
   removes). `duplicate` is an acceptance.

   **Limits of the fallback** (the ruling's "narrow"):
   - at most one leaf per transfer, and only after the bundler path has failed as above; never sent
     in parallel with a bundler submission, never retried in a loop;
   - only within the transfer's anchor window; after it the transfer fails, it is not rebuilt as a
     leaf automatically;
   - it carries the leaf fee (`BASE_FEE + LEAF_PROOF_FEE`) and is subject to the node's mempool
     limits: with about 56 leaves per default mempool and one per block it is a last resort, not a
     second channel, and a node may tighten leaf policy later without breaking wallets;
   - every fallback is logged and shown in the operation's result (`"route":"leaf-fallback"`) so
     that operators see when the bundler path is failing.

6. **Deposit signing.** A deposit is signed over `dep_sighash` (§15.5: SIGHASH_ALL, the transfer
   hash, all prevouts, input k, its amount and scriptCode, under the Yugen branch id) for the
   bundler. The wallet proofs do not commit to the scriptSigs, so the fallback re-signs the same
   transaction under ZIP-243 (milliseconds, no re-proving) and broadcasts it as a leaf. The coins stay
   locked in the wallet from the build to the outcome.

7. **Privacy.** A bundler learns the submitter's IP address and the transfer at the moment of
   submission: no more than the first P2P peer of a leaf learns today, and it learns it alone,
   instead of the whole network. The wallet talks to one bundler at a time; an operator who wants no
   third party runs a bundler beside the node (`http://127.0.0.1`). A Tor proxy for these calls is not
   in beta6.

8. **If the bundler drops it.** The same nullifiers (and, for a deposit, the same coins) make a
   bundled copy and a leaf mutually exclusive in consensus, so a late fallback can never pay twice;
   whichever is mined first wins and the other is refused. A transfer that is dropped after its
   anchor window can hold a leaf is reported failed; its notes (or coins) are freed and the user
   sends again.

9. **Pool cap.** The bundler keeps a deposit that rule S3 would skip at the pool cap out of
   bundles (yugen-bundler #1). Such a deposit stays pending at the bundler and reaches the fallback
   by rule 5; a leaf deposit at the cap is refused by the node for the same reason, and the wallet
   reports that refusal. A transfer the node itself refuses at the cap (or with the note tree full) is
   refused with the code `capacity`, which the wallet treats as temporary (ruling 2).

## What would reverse it

A P2P relay of transfers between bundlers (the overlay of contract.md §5) would let a node accept a
transfer from its wallet and hand it on without a URL list; discovery would then come from the
overlay, and `-yugenbundler` would become optional. A leaf mempool limit (a separate node policy)
would make the fallback rarer still; neither changes the wallet's order of preference.

## Implementation on ycash6

- **`yugen_checktransfer {"tx":hex,"route":"leaf"|"deposit"}`** (`src/rpc/yugen.cpp`): answers
  `{"ok":true,"nf1":hex}`; a refusal is a JSON-RPC error whose message is `<code>: <node reason>`, the
  code one of the shared set below (-26, -27 for `duplicate`), and -25 `busy` while another check runs
  (one at a time). Checks, in
  AcceptToMemoryPool's order: `CheckTransaction`, `ContextualCheckTransaction`,
  `yugen::PreCheckMempoolTx`, expiring-soon, mempool conflicts, the coins (route `leaf`: the
  chain-plus-mempool view; route `deposit`: the confirmed UTXO set only, item 4);
  then route `leaf` runs the inputs' scripts (`ContextualCheckInputs`, standard and vault flags) and route
  `deposit` runs `yugen::CheckDepositInputs` (§15.5 with `DepositSignatureChecker`, no coinbase coin,
  P2PKH or TX_PQPKH, SPEC-220 balance) against the transfer hash the verifier helper computes
  (`yugen-leafverify transferhash`, new); last, `yugen::CheckMempoolTx` (both proofs). Not run: the
  mempool fee and size policy, ancestor limits, the YED module's mempool check, and `BundleFailure`
  (record outputs the vault primitive or the module would read): those are the bundler's or the
  block's.
- **Wallet** (`z_sendmany` to a Yugen address from transparent or Sapling funds): `-yugenbundler` and
  `-yugenbundlerwait` (default 8). The builder now also returns `transfer_hash`; the inputs are signed
  over `dep_sighash` (`yugen::SignDepositInputs`), and the leaf of the fallback is signed under ZIP-243
  at the same time (not for a Sapling source, ruling 1); the deposit is handed to `yugen-sendbuild submit`.
  Results: `"route":"bundle"` with `"state":"submitted"` (or `"capacity-wait"`), `bundler`, `nf1` and
  `"txid":"pending"`; `"route":"leaf-fallback"` (with `fallback_reason`; logged) when every bundler failed
  at the transport level; unset `-yugenbundler`: no `route` field, today's leaf. The bundle's txid and
  any later fallback are read with `yugen_depositstatus` (below).
- **Deposit tracking** (defect found by the beta6 end-to-end run, 2026-12-02): ycashd runs one async
  operation at a time (`-rpcasyncthreads`, default 1), and a bundled deposit's operation used to wait
  until the deposit was mined, so a second deposit, or any `z_*` call, waited up to `-yugenbundlerwait`
  blocks behind it. The operation now ends once a bundler has the deposit (accepted, or refused for
  `capacity`); a background wallet thread (`ThreadYugenDeposits`, started with `-yugenbuilder`) follows
  it, as yewd's signature log does: it watches for the nullifier on chain (its own Yugen state; the
  txid from the block record), asks the bundler `gettransferstatus` every 5 s, submits a
  `capacity-wait` deposit again every 30 s (up to `-yugenbundlerwait` blocks, then `failed`), and runs
  rule 5's fallback (the pre-signed leaf, once, within its anchor window; a Sapling source is
  `failed` with its hop address, ruling 1). The records live in `<datadir>/yugen-deposits.json`
  (written atomically); a restart reads them and locks the open deposits' coins again; a deposit's
  coins stay locked until its outcome (`mined` once the block reached the wallet, `leaf-fallback`,
  `failed`). **`yugen_depositstatus ( "nf1" )`** answers one record or all of them: `state`
  (`capacity-wait`, `submitted`, `mined`, `leaf-fallback`, `failed`), `route`, `txid` (the bundle's
  once known, the leaf's after a fallback, else `pending`), `bundler`, `operationid`,
  `accepted_height`, `fallback_reason`, `reason`, `hop_address`. The account's own transfers
  (`z_sendmany` from the Yugen account) already ended at the bundler's acceptance (the engine keeps
  them in its state), but ycashd never gave the engine its bundlers: it now passes `-yugenbundler` in
  the engine's environment (`YEWD_YUGEN_BUNDLERS`; the engine refuses it on the command line) and
  `-yugenbundlerwait` as an argument. Still blocking: a Sapling source's hop confirmation (ruling 1,
  about one block) runs inside the operation. Test: `qa/rpc-tests/yugen_deposit_async.py` (stub
  builder and engine; two deposits and an account transfer back to back on one async worker, restart,
  capacity, fallback).
- **`yugen-sendbuild submit|status`**: JSON-RPC 2.0 over HTTPS (rustls with ring, the Mozilla roots
  compiled in: the helper had no TLS before, so this adds `rustls`, `webpki-roots` and their
  dependencies to its lock file) or plain HTTP to loopback.
- **Wallet reads bundle records** (`src/wallet/yugenaccount.cpp`, `yugenwallet::MinedRecordView`): a bundle
  has no transparent inputs or outputs of its own; its applied deposits spend their records' coins and its
  records create outputs at the bundle's txid, indexed across all records. When a block connects (and on a
  rescan) the wallet reads each bundle's applied mask from the block's undo data (`yugen::UndoMask`) and
  holds the bundle as its record view: vin = the applied records' prevouts (`yugen::RecordPrevouts`), vout
  = the record outputs (`yugen::RecordOutputs`, a skipped record's slot a zero-value placeholder). So the
  balance shows the deposit's spend and the change, and the change is spendable. The view is kept in
  `mapValue["yugenview"]` (wallet.dat keeps the bundle as mined, so its txid reads back and no chain state
  is needed on load); a disconnect clears it (the coins are the wallet's again) and a reconnect sets it
  again. The inputs a bundled deposit spends stay locked in memory until the block reaches the wallet.
- **Item 4:** route `deposit` refuses an input that is not unspent in the confirmed UTXO set
  (`deposit-unconfirmed` for a mempool-only output, `spent` for a missing one, `conflict` for one a pooled
  transaction spends), and the wallet's bundler route selects coins with one confirmation or more. A
  Sapling source pays its hop in a transaction just sent, so with `-yugenbundler` set the wallet waits for
  the hop to confirm and then sends the deposit through the bundler, never as a leaf (ruling 1).

### Refusal codes (shared: ycash6 #173, kogany #58, yugen-bundler #2)

A refusal's message is exactly `<code>` or `<code>: <detail>`; the code is the text before the first
": " (or the whole message) and is one of the closed set below. Clients match the code exactly (never a
substring); an unknown code is treated as `malformed`. The node maps its reject reason to the code by an
explicit table (`YugenRefusalCode`, kogany `refusal_code`); a reason not in it is `malformed`.

| code                | error | meaning                                                    | bundler TransferRefusal |
|---------------------|-------|------------------------------------------------------------|-------------------------|
| busy                | -25   | another check is running                                   | Busy                    |
| not-active          | -26   | Yugen not active at the next block                         | Busy                    |
| node-fault          | -26   | the verifier helper / pool state failed (not a verdict)    | Busy                    |
| malformed           | -26   | decode, structure, size, reserved flags, any other reason  | Malformed               |
| wrong-route         | -26   | LEAFFEE/route mismatch, not a deposit on route deposit     | WrongRoute              |
| fee-too-low         | -26   | fee below the class or admission rule                      | FeeTooLow               |
| anchor-window       | -26   | anchor outside the window / expiring soon                  | AnchorWindow            |
| spent               | -26   | a nullifier spent on chain, or an input missing or spent   | Spent                   |
| conflict            | -26   | conflicts with the mempool (nullifier or input)            | Conflict                |
| duplicate           | -27   | the transaction is already in the mempool                  | Conflict                |
| bad-proof           | -26   | proof A or B does not verify                               | BadProof                |
| deposit-unconfirmed | -26   | a deposit input is not a confirmed coin (mempool-only)     | Spent                   |
| deposit-coin        | -26   | a deposit input is coinbase or not P2PKH/TX_PQPKH          | Malformed               |
| deposit-script      | -26   | a deposit scriptSig fails under spec 15.5 dep_sighash      | Malformed               |
| deposit-balance     | -26   | inputs != deposit + outputs (SPEC-220)                     | Malformed               |
| capacity            | -26   | pool value cap reached or note tree full (temporary)       | Capacity                |