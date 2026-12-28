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
     (`-yugenbuilder`), which speaks HTTPS to the bundlers, and the engine (`yewd-yugen`) speaks HTTPS
     to the mailbox hosts itself (since 6.25.0-beta7: no local forwarder). A certificate that is not
     valid for the host under the Mozilla roots is refused.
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
overlay, and `-yugenbundler` would become optional. A leaf mempool limit (a separate node policy,
since 2026-12-04 `-yugenleafpoolbytes`, `doc/yugen-node.md`) makes the fallback rarer still; neither
changes the wallet's order of preference.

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
- **Deposit tracking** (defect found by the beta6 end-to-end run, 2026-12-02; revised after the two
  reviews, 2026-12-03): ycashd runs one async operation at a time (`-rpcasyncthreads`, default 1), and a
  bundled deposit's operation used to wait until the deposit was mined, so a second deposit, or any `z_*`
  call, waited up to `-yugenbundlerwait` blocks behind it. The operation now ends after the first
  bundler call; a background wallet thread (`ThreadYugenDeposits`) follows every deposit, as yewd's
  signature log does. One record per deposit (by nf1) in `<datadir>/yugen-deposits.json`, written to a
  temporary file, synced, renamed (checked) and the directory synced; each record is read on its own (a
  damaged one is logged and skipped, an unreadable file is kept as `.bad`). The file is read at startup
  whenever it exists, before the first RPC, and the open deposits' coins are locked again, with or
  without `-yugenbuilder`. States:
  - `hop-wait`: a Sapling source paid its hop (ruling 1); the thread, not the async worker, waits for
    the hop coin to confirm, then builds the deposit and hands it to the bundler under the same operation
    id (the hop record ends `forwarded`; if the hop does not confirm within `-yugenbundlerwait` blocks it
    is `failed` with the hop address, the coins being the wallet's own);
  - `submitting`: written before the bundler is called, so a crash between the call and the answer
    leaves a record the thread submits again;
  - `retry`: every bundler failed at the transport level or was busy (the helper already moves past a
    busy bundler), a bundler accepted under another nf1 (compared with ours), or the bundler answered
    `dropped` or `unknown` (a restarted bundler): submitted again with a back-off (5 s doubling to 120 s),
    and only after `-yugenbundlerwait` blocks of that does rule 5's leaf fallback run;
  - `capacity-wait`: refused for `capacity` (ruling 2), submitted again every 30 s for up to
    `-yugenbundlerwait` blocks, then `failed` (never taken, not mineable as sent);
  - `submitted`: a bundler holds it; `gettransferstatus` every 5 s (a `mined` answer is advisory: it
    names the txid, the record ends only when the nullifier is on this node's chain); after
    `-yugenbundlerwait` blocks, the fallback;
  - `leaf-fallback`: the pre-signed leaf (ZIP-243, signed with the deposit so no key is needed later) was
    accepted by the node;
  - `unsent`: no leaf could be sent (a Sapling source, ruling 1; the anchor window closing; the node
    refusing the leaf; a resubmission refused after an earlier acceptance). **No deposit is `failed` while
    it can still be mined** (review F1): `unsent`, `submitted` and `leaf-fallback` stay open, coins
    locked, until the nullifier is on chain (`mined`, coins released once the block reached the wallet)
    or the tip is past the transaction's expiry height plus 10 blocks, then `failed` and released;
  - a verdict at the first submission is final: the operation fails with it and the coins are released.
    A submission that went out and may be held (accepted, or no answer) marks the record `may_be_held`;
    after that a capacity timeout or a verdict leaves it `unsent`, not `failed` (review follow-up).
  **`yugen_depositstatus ( "nf1" )`** answers one record or all of them: `state`, `route`, `txid` (the
  bundle's once known, the leaf's after a fallback, else `pending`), `bundler`, `operationid`,
  `accepted_height`, `expiry_height`, `fallback_reason`, `reason`, `hop_address`. ycashd gives the engine
  its bundlers in its environment (`YEWD_YUGEN_BUNDLERS`, set at startup before any thread runs; the
  engine refuses it on the command line) and `-yugenbundlerwait` as an argument, for an engine that
  submits to the bundlers itself (yew #70). `yugen_checktransfer` has its own token-bucket budget (`-yugencheckrate`, calls per minute,
  default 60; empty: `busy`, -25) and releases the mempool lock before the proof step; `cs_main` stays held
  through it, as in AcceptToMemoryPool, because the verifier trial reads the pool state it guards (so
  the tip and the nullifiers cannot move under the check, and no re-check is needed). Test:
  `qa/rpc-tests/yugen_deposit_async.py` (stub builder, stub bundler and stub engine: two deposits and an
  account transfer back to back on one async worker, an advisory `mined`, a bundler answering another
  nf1, restart with the locks checked before any RPC, a crash during the bundler call, capacity, the
  fallback refused leading to `unsent` and `failed` only past expiry + margin, a damaged and an empty
  record file). Not covered by the stubs (their proofs are not valid): a deposit actually mined in a
  bundle and a leaf fallback the node accepts; the real-proof end-to-end run covers the first.
- **Account transfers** (defect found on the beta6 fastnet, 2026-12-04: the engine then pinned, yew
  `ab5007faa`, had no bundler client and submitted every transfer and withdrawal to its node as a leaf, and
  the engine of yew #70 refused the seed ycashd hands it; since 6.25.0-beta7 the pinned engine is yew
  `43b8245b`, built with `node-seed`): the node routes them. Each engine call gets a
  per-call RPC credential (`__yugenengine:<random>`, valid while that engine call runs, in a 0600
  cookie-format file removed after it; it replaces the node's own rpcpassword or cookie the engine was
  given before, `src/httprpc.cpp` `AddYugenEngineCredential`). A `submittransfer` authorised by it, with
  `-yugenbundler` and `-yugenbuilder` set, goes to `yugen-sendbuild submit` with route `leaf` (the
  bundler takes the leaf itself; withdrawals too: a record carries `vout`) and is followed by the deposit
  thread as a record of kind `"transfer"` (`yugen_depositstatus`: `"kind":"transfer"`, `transfer_txid`):
  the same `submitting`, `retry` back-off, `submitted` status polls, fallback after `-yugenbundlerwait`
  blocks (`sendrawtransaction` of the leaf, logged) and `unsent` until expiry + 10. The engine is
  answered `{"txid","nf1","route":"bundle","state","bundler"}` and keeps the notes pending.
  - The same transaction submitted again is answered from its record; another transaction with the same
    first nullifier (the engine rebuilt it after an error, a kill or a restart) is refused (-26) while
    the held one is open, naming the held txid: a reply never names a transaction the node does not hold.
  - A capacity refusal or a stated verdict at the first submission is the engine's error (-26: nothing
    sent, and the node's record ends `failed`). The pinned engine keeps the refused transfer on its own
    record: its notes stay pending and its later scans submit the same bytes again, until it is mined or
    its expiry height and 100 more blocks are scanned; only then are the notes spendable again. The
    error names the transfer: check before paying again. No answer (the helper's time limit, 140 s per
    bundler + 30 s, a crash, no output) is not a verdict: `retry`, `may_be_held`, for deposits and
    transfers alike.
  - The pinned engine clears a pending note only when its nullifier is mined or its own record of the
    transfer ends (expiry and 100 more blocks scanned), and has no call to release one, so a transfer
    record that ends `failed` (past expiry + 10, not on chain; or never taken) clears the notes'
    `pending` in the engine's `wallet.json` itself (`yugenwallet::ReleasePendingSpend`, between engine
    runs; `released` in the record).
  - Yugen -> Sapling (a withdrawal to the wallet's own transparent hop, then a Sapling send) waits for
    the bundle (or the fallback leaf) to reach the wallet, at most `-yugenbundlerwait` + 2 blocks, and
    stops on shutdown or cancellation; past that it fails naming the hop address the coins will reach
    (the withdrawal itself is still followed). It holds the async worker meanwhile, as the leaf hop
    held it for its mempool copy.
  Any other caller's `submittransfer` is the leaf route, unchanged. Wallet and RPC only, no consensus
  change. Test: `qa/rpc-tests/yugen_transfer_bundler.py`.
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
| anchor-window       | -26   | anchor outside the window / expiring or expired            | AnchorWindow            |
| spent               | -26   | a nullifier spent on chain, or an input missing or spent   | Spent                   |
| conflict            | -26   | conflicts with the mempool (nullifier or input)            | Conflict                |
| duplicate           | -27   | the transaction is already in the mempool                  | Conflict                |
| bad-proof           | -26   | proof A or B does not verify                               | BadProof                |
| deposit-unconfirmed | -26   | a deposit input is not a confirmed coin (mempool-only)     | Spent                   |
| deposit-coin        | -26   | a deposit input is coinbase or not P2PKH/TX_PQPKH          | Malformed               |
| deposit-script      | -26   | a deposit scriptSig fails under spec 15.5 dep_sighash      | Malformed               |
| deposit-balance     | -26   | inputs != deposit + outputs (SPEC-220)                     | Malformed               |
| capacity            | -26   | pool value cap reached or note tree full (temporary)       | Capacity                |
## Admit first, verify behind: `yugen_checktransfer` modes (2026-12-08)

The lead architect's target (2026-12-08): 100 transactions admitted by a bundler in under 5 s. One full
check costs ~1.6 s, most of it the two wallet proofs, and one ran at a time. The bundler's decision record is
yugen-bundler `docs/admit-first.md`; the node side:

- `yugen_checktransfer` takes `"checks"`: `"all"` (default, unchanged: one at a time, `-yugencheckrate`),
  `"cheap"` (every check but the two wallet proofs; `-yugencheckcheaprate` per minute, default 6000, several at
  once; ~10 ms) and `"proofs"` (the same cheap checks, then the proofs on the persistent verifier pool, outside
  cs_main). The result echoes `"checks"`. `-25 busy` when the mode's budget or every worker is taken.
- The pool: `-yugencheckworkers` (default 2, 0 disables `"proofs"`) processes of `yugen-leafverify serve`, which
  builds the System A and B setups once (~0.7 s, ~0.8 GB each) and answers one request per line with the
  one-shot `verify` answer. A worker that dies, times out (`-yugenmempoolverifytimeout`) or answers out of
  protocol is killed and restarted on its next use; its answer is `node-fault`, never `bad-proof`.
- The cheap checks skip the proofs through `yugen::LeafProofDeferScope` (state.cpp `VerifyProofs` hands back
  the request's context, `LeafProofRequest`, instead of running the helper), opened under cs_main only by this
  RPC. The request itself (~2.8 MB of hex, ~8 ms to format) is formatted by `"proofs"` after cs_main is released
  (`LeafProofRequestDoc`) and never by `"cheap"`. A `"cheap"`/`"proofs"`
  result enters no cache (`g_verified`, `g_refused`), the mempool or a block. Block connection and mempool
  admission keep the one-shot helper: switching them to the pool is a separate decision.
- `"proof-a"` and `"proof-b"`: `"proofs"` with one wallet proof only, on the same pool and the same cheap checks
  first. System A costs ~35 ms of CPU, System B ~0.7 s (Apple M5, 100 real transfers), so a bundler can
  admit a transfer to its planner after `"proof-a"` and learn System B's verdict from `"proof-b"` behind. Every
  result carries `"systems"`, the wallet proofs that call verified: `["a","b"]` for `"all"` and `"proofs"`,
  `["a"]`, `["b"]`, or `[]` for `"cheap"`. Only `["a","b"]` (or one `["a"]` and one `["b"]` for the same bytes)
  means both proofs passed, each against the chain context (anchor, registry root) of its own call; the
  mempool and the block still verify both against theirs. The worker answers `ACCEPT a` / `ACCEPT b` for a one-proof request and the node
  takes only the line it asked for as a pass, so a one-proof pass can never read as a full one. Mempool
  admission and block validation are unchanged and always verify both.
- Combining one-proof passes: every result that verified a proof also carries `"txid"`, `"proof_sha256"`
  (`{"a": hex, "b": hex}`, SHA-256 of each proof verified, as the proofs are outside the txid), `"anchor_height"`,
  `"reg_root"`, `"tip_height"` and `"tip_hash"` (the chain tip the check ran against). A caller may treat a
  transfer as fully checked only if it holds an `"a"` pass and a `"b"` pass whose `txid`, `anchor_height`,
  `reg_root`, `tip_height` and `tip_hash` are equal, and whose `proof_sha256` values are those of the bytes it
  will relay. Mempool admission and block validation verify both proofs regardless.
- No hex on the node's own hops: `"proofs"` hands the worker the request's fields as a line and the transfer, vout
  and both proofs as raw bytes after it (`serve`'s `verifybin`, `PoolVerifyBin`); a worker that answers a failure
  after raw bytes is restarted. A caller on the same host may pass `{"txfile": name, "sha256": hex}` instead of
  `"tx"`: the serialized transaction in the file `name` directly inside `-yugencheckdir` (a plain name only, opened
  without following a symbolic link or blocking, a regular file of at most a transaction's size, read once and hashed; any mismatch is
  a `malformed` refusal, never a pass). The file must hold exactly one transaction (no trailing bytes) and `sha256` is its lowercase or uppercase hex digest. The hex `"tx"` form is unchanged. For a bundler to use it: share a
  directory with the node (the same host or a shared volume), write each submitted transaction's bytes there once
  (for example as `<sha256>.bin`, written to a temporary name and renamed), call `"cheap"` and then `"proofs"`
  with `txfile`/`sha256` instead of `tx`, and delete the file after the `"proofs"` answer.
- `-rpcthreads` (default 4) bounds how many calls run at once; a bundler using N proof workers wants
  `-rpcthreads` of at least N + 2.

Measured on the 8-core arm64 Mac (load ~6), real fast-testnet leaves: one-shot `verify` 1.61 s per check; `serve`
0.70 s per check with 1 worker, 0.19 s per check (throughput; 0.74 s latency) with 4; `transferhash` 5 ms.

Where a warm check's time goes (2026-12-08, Apple M5, 100 real fast-testnet transfers, one `serve` worker, 0.70 s
each, all ACCEPT): request parse and hex ~10 ms, System A 22 ms, System B 0.66 s, of which ~85 % is the wiring
claim (binius `WiringEvalClaim::check_native`, a sparse multilinear evaluation over every operand term of the
leaf circuit at a point drawn from the proof's transcript) on one core. No setup is rebuilt per check: both setups
are built once per worker (`a::cached`, `b::cached`), and System A's canonical-program check is cached per process.
So one check costs ~0.7 core-seconds and does not shrink with more workers: 20 checks a second need ~14 cores of
this speed for the workers alone, beside the node, the bundler and its own verifiers. A worker uses one core;
workers beyond the host's physical cores only queue. A bundle check held cs_main for its whole length in
`submitbundle` before `-yugenbundleworkers` (~17 s with the one-shot b2verify), and `"proofs"` needs cs_main for
its cheap checks: set `-yugenbundleworkers` on a bundler's node. The hex hops cost little beside the proofs: parsing a
1.41 MB transfer's JSON-RPC body and its hex ~8.5 ms a call (two calls a transfer), formatting the worker's request
~8 ms and parsing it in the worker ~5 ms; ~35 ms of a ~0.7 s check, ~5 %.
