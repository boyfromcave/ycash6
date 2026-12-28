# Yugen on the ycash6 line: design notes

## Decision N-D1: proofs verified by a helper process, not linked into ycashd
Options: (a) link yugen-ref + both proof crates into src/rust (cxx); (b) a separate binary run per
transaction. Chosen (b), `contrib/yugen-leafverify`. Reasons: the proof crates need Rust 1.98.1
(ycash6 pins 1.96.0); proof-a's vendored leanMultisig and proof-b2's Binius64 bring their own
workspaces and lock files that would enter ycashd's offline vendored build; the helper uses the
wallet's exact pins and verifier setup (Y-W3) so both sides cannot drift. Costs: a process start
and verifier setup per transaction (results cached by request hash, so mempool -> template ->
block verifies once); the note-tree root also comes from the helper (`root`). Reverse when the
verifier crates build on the node's toolchain inside its vendored set (then call through cxx).

## Decision N-D2: pool state in memory, rebuilt from blocks (superseded by M-3 below)
The state (tree, nullifiers, roots per block) is rebuilt from the active chain whenever its tip is
not the parent of the block being connected; this covers restart and reorganisation with no undo
records. Proofs are not re-verified on a rebuild. Adequate for devnets; N-4's persistent undo
data, turnstile and pool balance are open.

## Decision N-D3: proofs inline for M1
Proofs travel in the Yugen field and count to block bytes (stricter than spec §16.2, which
excludes them from the 2,000,000). One leaf (≤ 1,556,000 bytes) fits a block. Sidecar in M2
(pool agent's wire form accepted for then). The txid covers the proofs (v4 rule), so a proof is
malleable into a new txid until the sidecar; recorded as open.

## Decision N-D4: the bundle transaction and the proof sidecar (M2)
A bundle transaction is the Yugen group with the §15.1 encoding in the `transfer` field and both
inline proof fields empty (a leaf always has both). Options for the proofs: (a) inline, as leaves;
(b) sidecar after the block's transactions, yolo's `proof_section` form. Chosen (b),
the spec's form (§15.1: re-proving changes the txid only through the committed hashes). Network and
RPC streams carry the sidecar (`CBlock::vYugenProofs`, read only from a CDataStream with bytes left);
block files do not: the sidecar is saved at receipt as `<datadir>/yugen/proofs/blk-<hash>.bin` and
mempool bundles' proofs as `<txid>.bin`; `ReadBlockFromDisk` re-attaches them. A missing, malformed
or substituted proof (hash mismatch) is `BodyCorruption::Possible`, never a verdict on the block.
Leaves keep their proofs inline (N-D3). Reverse when peer messages for proofs (Appendix B) land.

## Decision N-D5: M2 scope of the bundle rules
Built: B0 (no frozen/pause/halt state exists yet), B1 (helper, yugen-ref `Bundle::decode`), B2
(roots, registry root, block hash), B3/B4 (helper, yugen-ref functions with the network's
activation height; yugen-ref's `resolve_anchor` fixes ACTIVATION_HEIGHT 4096), B5 (System A in the
helper as bundler-verify's SystemA; System B through `b2verify root` at yugen-proof-b2 3e7a5d0, proof B
wire = `LE32(n) || n LE64 public words || proof`, rate 2, kind t/t0, digest = bstmt), B6 S1 skips,
B7, B8 pay (yugen-ref `bundle_pay`), record run checked as the coinbase's last outputs, W1, W3, W5
with the run term; since spec 0.5.4 the VB records (N-D10: B1's record rules, B1a, B6 S2, deposit
coins and scripts, record outputs, sigops, B9), S3 (the pool cap) and for a leaf the cap rule
(N-D11). Since spec 0.6.0 nothing limits a withdrawal but the turnstile: there is no per-withdrawal
maximum, no window, no classification, no maturity, no queue and no lock (N-D11), and the record run
is paid unscaled (the coinbase claims all applied Yugen fees). Peer relay of a finished bundle with its
proofs: N-D19.
Test-only: `-yugenteststubproofs` (regtest only, refused elsewhere) accepts stub proofs that bind
`bstmt`; the helper's `testbundle` builds bundles of random transfers with them. Real bundle proofs are
not yet run through the node in its tests: System B root verification needs a 9.6 GB memory footprint,
and no real bundle proved over a regtest anchor exists yet.

## Decision N-D19: peer relay of a mempool bundle with its proofs (2026-12-02)
Problem: a bundle's two root proofs were kept only by the node `submitbundle` was called on
(`PutProofs`); every peer refused the relayed transaction with `bad-yugen-bundle-proofs-missing`, so
only a miner on the bundler's own node could mine a bundle.
Options: (a) a new P2P message (`ybundle`: transaction and proofs) announced and fetched beside `tx`;
(b) the proofs fetched on their own by hash (`getyproofs`/`yproofs`) after the `tx` arrives; (c) the
`tx` message of a bundle carries the proofs after the transaction, exactly as the `block` message
carries its sidecar (N-D4).
Taken: (c). One round trip, no new message, inv type or service bit; a bundle and its proofs cannot
be split by a peer; the receiver reads them with the code that reads a block's sidecar; a node that
does not know them ignores trailing bytes as upstream does (both C++ lines and kogany read `tx` so).
(b) costs a second round trip and a window in which the transaction is held without its proofs; (a)
duplicates the `tx` path (inv, AlreadyHave, AskFor, the Yugen back-off) for one transaction kind.
Wire format: `tx || CompactSize(2) || CompactSize(len_A) || proof_A || CompactSize(len_B) || proof_B`,
only for a transaction whose Yugen field is a bundle (the encoding of `std::vector<std::vector<uint8_t>>`,
the proof store's own). Sent when the store holds both proofs and the message is at most
`MAX_PROTOCOL_MESSAGE_LENGTH` (4.25 MiB; the template budget, N-D20, keeps every poolable bundle below
it), else the transaction goes alone.
Receiving (DoS rules): trailing bytes that do not read as two proofs of 1 to `PROOF_BYTES_MAX` bytes
are ignored, as a block's sidecar is (no new ban entry point; the bundle is then refused as
proof-less, which keeps no copy out). The
peer's proofs stand in for the store's while the candidate is judged (`CandidateProofsScope`), so the
refusal cache (`KnownRefused`, keyed on the proofs too), the per-peer back-off, the shared
verification budget (`-yugenpeerverifyrate`, the token taken only after the cheap checks) and the
full mempool check (verify before relay: proofs A and B through the helper) apply unchanged; the store
keeps the proofs only once the pool accepted the bundle, so a bad copy never overwrites good proofs,
and the bundle is announced onward only then. A copy without proofs (`bad-yugen-bundle-proofs-missing`)
is now `BodyCorruption::Possible`: its wtxid stays out of `recentRejects`, so the copy with proofs from
another peer is still fetched. So is `yugen-bundle-over-template-budget` (review 2): the proofs are
outside the txid and wtxid, so a peer that pads an honest bundle's proofs over the budget would
otherwise put the honest wtxid in `recentRejects` and censor it for free. Refusals remain DoS 0 (they
depend on the tip). A bundle is never kept as an orphan (no Yugen transaction enters `mapOrphans`, so
`ProcessOrphanTx` never verifies proofs outside a `PeerVerifyScope`), so there are no relayed proofs to
keep with one: a bundle whose inputs are missing is refused, and fetched again once announced.
Given up: the proofs are sent to every peer that asks, Yugen-aware or not (up to ~2.4 MB a bundle to a
pre-relay node, which ignores them); a version or service-bit gate would save that bandwidth at the cost
of a negotiation. Verification stays under `cs_main` (review fixes above). The phase-2 proven-subtree
relay of the specification's Appendix B (`NODE_BUNDLE`, `bninv`/`getbn`/`bnode`/`notbn`) is a different
thing, for unfinished subtrees between bundlers, and is not built.
Reverse if: the bandwidth to old nodes matters (gate on a service bit), or Appendix B's phase 2 lands
and subsumes finished bundles.
Status: proposed (2026-12-02), kogany carries the same format.
Lead architect's ruling (2026-12-02): no service-bit gate for bundle-proof relay in beta6; this PR
and kogany #59 stay as they are (ycash6 `doc/yugen-bundler-first.md`, rulings, item 3).

## Decision N-D20: one template budget for the template, the mempool, submitbundle and the bundler (2026-12-02)
The template (`miner.cpp`) keeps `TEMPLATE_COINBASE_RESERVE` (50,000 bytes) free for the coinbase beside
W5's weight bound, but the bundler's `fits_block` (yugen-bundler `statement.rs`) and `submitbundle`
checked W5 alone: a bundle within 50,000 bytes of the bound was pooled and relayed and never mined.
Options: (a) drop the reserve from the template (the coinbase could then crowd out the bundle, or the
template fail its own test); (b) keep the reserve and apply it everywhere, refusing loudly.
Taken: (b). `yugen::FitsTemplateBudget`: transaction bytes + proof bytes + the record run's upper bound
(`TxRunBytesMax`) + 50,000 <= `BLOCK_WEIGHT_MAX - LEAF_RESERVE`, and transaction bytes + run <=
`BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE`. The budget is the default template's: a miner that sets
`-blockmaxsize` below the default builds smaller templates, so a bundle the
pool accepted can still be left out of that miner's template (it stays in the pool for others). The mempool check refuses a bundle over it
(`yugen-bundle-over-template-budget`, DoS 0), so `submitbundle` fails with that reason and no peer
pools it; the bundler's `fits_block` adds the same reserve. Consensus (W5) is unchanged.
Given up: 50,000 bytes of W5's room per bundle, which no template could use anyway.
Status: proposed (2026-12-02).

## Decision N-D6: the turnstile B, seeded at 0 (review H-3; spec 0.5.2 §7.9 rule 4, §13.3.2)
`PoolState::balance` is B. Each applied leaf or bundled transfer debits `vb + fee`
(`Transfer::TransparentDelta`; = minus `vb_in - vb_out - fee`); a skipped bundled transfer moves
nothing. A block (or mempool candidate) that takes B below 0, or above MAX_MONEY, at any
transaction is `bad-yugen-turnstile` (DoS 100). The miner keeps a running debit and skips a
transaction the pool cannot cover; `StaleInPool` evicts one after a reorganisation lowers B.
Exposed as `yugen_getinfo.pool_balance[_zat]`, `yugen_getblockdata.pool_balance_{before,after}_zat`
and a `yugen` entry appended to `valuePools` in `getblockchaininfo` and `getblock` (after orchard,
only where Yugen has a height), so Sapling -> transparent -> Yugen flows are auditable pool by pool.
Options: (a) seed B = CANARY_VALUE as §13.3.2 says; (b) seed B = 0 until the funded canary exists.
Taken: (b). The funded canary note and its funding (§13.2, §13.3.4) are not built on this line:
cm* is a constant leaf 0 with no value behind it, so (a) would let `CANARY_VALUE` be withdrawn
that no deposit backs. With (b) withdrawals are bounded by deposits, Theorem V' holds with the
canary term 0. Reverse when §13.2's funded canary lands: the activation block credits its
funding to B in the same change.
Status: accepted (2026-11-24).

## Decision N-D7: the txid does not cover the leaf proofs (review M-4)
The spec is silent on the leaf txid. Options: (a) txid over the serialization with the proofs
replaced by their hashes (the review's text); (b) txid over the serialization with both proof
fields empty, auth digest the proofs' hash; (c) as (b), auth digest left at the pre-NU5
placeholder. (a) still changes with a re-randomised proof. (b) breaks relay: v4 inventory is
MSG_TX, whose `hashAux` is the placeholder, and getdata matches it against the auth digest.
Taken: (c). The txid now covers exactly what the signature hash covers (ZIP-243 + hashYugen over
the transfer bytes). Consequences, handled: a block's leaf proofs are no longer pinned by
`hashMerkleRoot`, so every proof-derived refusal (`bad-yugen-proof`, `-proof-missing`,
`-proof-too-long`, `-leaf-weight`) is `BodyCorruption::Possible` (the block is not marked invalid
for good; a body with valid proofs can still be accepted), as the bundle sidecar already is; a
Yugen tx refused with corruption possible is not put in `recentRejects`, so a bad-proof copy
cannot keep the valid one out. A bundle (proofs empty) hashes as before. Only regtest has a
Yugen height, so only regtest sees the change. Open for the wallet: yewd-yugen's fallback
`Tx::txid()` (yew `yewd/yugen/wallet/src/tx.rs`) hashes the proofs; it is used only when the node
returns no txid. Reverse if the spec defines a leaf txid or an auth-data commitment.
Status: accepted for regtest (2026-11-24); proposed for spec 0.5.3 in
`doc/yugen-spec-proposal-0.5.3-txid.md`.

## Decision N-D8: the kind of a Yugen transaction is read from committed bytes (independent review)
N-D4 told a bundle from a leaf by its proof fields being empty, and N-D7 put those fields outside the
txid, so a relay could empty a leaf's proofs (or add one to a bundle) and have the node judge the
honest txid as the other kind: a refusal with DoS 100 and no `BodyCorruption::Possible`, the block
marked `BLOCK_FAILED_VALID` (a chain split against a node that saw the honest copy), and the shared
wtxid put in `recentRejects` (the honest copy censored). The spec does not mark the kind: §15.1
defines the bundle field and §7.1 the transfer, and a leaf of fee class 0 begins with `0x00` like a
bundle's version byte (spec vector `transfer.json` 0 does), so the first byte is no marker.
Options: (a) a bundle iff `transfer[0] = 0x00` (misreads every fee-class-0 leaf); (b) a leaf iff the
bytes decode under §7.1 with `LEAFFEE` (an honest bundle of a leaf's exact length and suitable
slot/root bytes reads as a leaf, about one in 10^5); (c) a new version group for bundles (a new
transaction format); (d) a bundle iff the bytes parse as §15.1 through the tree and the record
lengths (a leaf's nullifier and commitment bytes would have to form a valid tree and exact length:
at most 3.98e-10, about 2^-31.2, per fee-class-0 leaf, 0 without a package, computed exactly in
`doc/yugen-spec-proposal-0.5.3-envelope-kind.md` by `qa/yugen/kind_misread_rate.py`, not "far
below 2^-30"); (e) an explicit marker in the spec. Taken at
first: (d), no format change. **Since spec 0.5.3 (lead architect, 2026-11-25): (e).** §15.1 sets
`bundle_version` = `0x80`; a Yugen field whose first byte is `0x80` is a bundle and any other a leaf
(whose first byte is `fee_class`, at most 3), so `yugen::IsBundleEncoding` is `b[0] == 0x80` and
`DecodeBundleTransfers` refuses any other version. The heuristic and its misread rate are gone: no
honest leaf can be read as a bundle, and kogany needs only the byte test. With it: a bundle with
an inline proof is `bad-yugen-bundle-inline-proofs` and a leaf without its proofs
`bad-yugen-proof-missing`, both `BodyCorruption::Possible`; `bad-yugen-block-weight` (it counts leaf
proofs and the sidecar) is `Possible` too. The mempool was not exposed on this line: a mempool
`CValidationState` has no merkle root checked, so `BodyCorruption::Default` is corruption-possible
there (`consensus/validation.h`) and the N-D7 gate already kept every Yugen refusal out of
`recentRejects`; the orphan path's unconditional insert is unreachable for a leaf (over the
99,999-byte orphan bound) and for a bundle (no inputs). The sidecar
exists only from `UPGRADE_YUGEN`: earlier, bytes after `vtx` are ignored, as upstream ignores
trailing bytes (since the review of 2026-11-25; before it such a block was refused as a body), and
nothing is saved or re-attached. Every txid is
unchanged. Tests: `qa/rpc-tests/yugen_strip.py`, gtest `Yugen.KindFromCommittedBytes`,
`Yugen.KindOfSpecVectors`, `Yugen.KindMarkerIsFirstByte`. (The 0.5.2-era "reverse if the spec gives
the field an explicit kind" happened: 0.5.3.)
Status: accepted for regtest (2026-11-25); needs review by two people independent of the author.

Relay order: `CompareInvMempoolOrder` announces a Yugen transaction's in-pool ancestors first only
for Yugen transactions and their descendants (`CTxMemPool::YugenRelayDepth`); every other transaction
has key 0 and keeps upstream's order (`CompareDepthAndScore`).

Proof verification under `cs_main` (open, documented, not restructured): a leaf's helper run happens
under `cs_main` in `AcceptToMemoryPool` and in `ConnectBlock`. Exposure reduced, not removed: the
proofs run last, after decode, anchors, nullifiers, inputs and fees; a refused proof scores DoS 100;
and a peer whose Yugen transaction was refused gets no other one judged for 10 s (asked for again by
`AskFor`'s two-minute retry instead). Removing it needs verification outside `cs_main` (a
verification queue with revalidation at admission), a restructuring of `AcceptToMemoryPool` left for
the proof-relay work (Appendix B).

## Review fixes (internal review, 2026-11-24)
H-1: the helper is three-valued (0 accept, 10 reject since the review of 2026-11-25, else
failure); a failure is not a verdict (block not marked invalid; see that review below for what a
connect does with it), DoS 0 in the mempool. M-2: fork/execv, no shell, `-yugenverifytimeout`
(default 600 s, a B root verification is tens of seconds), timeout = failure. The helper still runs
under cs_main: block validation holds it throughout on this code base; releasing it is not a
contained change. M-1: `PreCheckMempoolTx` (decode, anchors, nullifiers) where the old call was;
the helper after the script checks. H-2: `mapYugenNullifiers` in the mempool (admission,
`removeConflicts`), `removeYugenStale` on connect (spent nullifiers, anchors leaving the window)
and disconnect (anchors at or above the disconnected height), miner skips stale Yugen txs. Left
for a follow-up: H-3, M-3, M-4, L-1..L-3, now done on yugen/turnstile:
H-3: N-D6. M-3: each `BlockRecord` carries its undo data (block hash, nullifiers added, commitment
count, B before and after); `yugen::DisconnectBlock` (from `DisconnectBlock`, beside the vault
database) reverses the tip from it; the state is saved to `<datadir>/yugen/state.dat` (checksummed,
atomic rename) at every chainstate flush and loaded once at startup; on a mismatch the state undoes
records back to the active chain and replays only the blocks it lacks; from activation only when
the file is missing or corrupt. `Ensure` never throws: a state fault is `state.Error` in
ConnectBlock (not a verdict), DoS 0 in the mempool. ApplyBlock is all or nothing, and checks
(fJustCheck, mempool, template) apply in place and undo, with no copy of the state. Still open:
the root helper takes the full commitment list (the review's `root-append` frontier), one helper
run per block with commitments. M-4: N-D7. L-1: not reproduced on this line: 6.x `IsStandardTx`
has no transaction size cap (leaf transactions relay without `-acceptnonstdtxn`, yugen_leaf.py);
nothing changed. L-2: the verified-document cache is bounded (50,000, oldest out). L-3:
`bad-yugen-vb-range` in `CheckLeafTransferStructure` when `|vb| + fee > MAX_MONEY`.


## Decision N-D9: a leaf's unsigned fields are fixed (independent review M-1)
§7.3 binds `vout` only through `tout_hash`, which is zero without flag `VB`, and a leaf with no
transparent input carries no signature, so `vin`, `vout`, `nLockTime` and `nExpiryHeight` were
unbound there: a relay could add an output paying itself the fee, or change the lock time, and get
a new txid spending the same nullifiers. Spec 0.5.2 defined the transfer, not the enclosing
transaction; the rule is spec 0.5.3 **§7.9 rule 1a** (the leaf envelope; proposed in
`doc/yugen-spec-proposal-0.5.3-envelope-kind.md`, approved by the lead architect 2026-11-25).
Rule (`yugen::CheckLeafEnvelope`, from
`ContextualCheckTransaction`, DoS 100, a verdict: the fields are committed by the txid): a leaf
without `VB` has no transparent input and no transparent output
(`bad-yugen-leaf-transparent-without-vb`); a leaf with no transparent input has `nLockTime` 0
(`bad-yugen-leaf-locktime`) and `nExpiryHeight = h_a + ANCHOR_WINDOW` for its anchor height at the
block's height (`bad-yugen-leaf-expiry`). It is what the wallet engine writes (yew
`yewd/yugen/wallet/src/tx.rs` and `engine.rs`: lock time 0, `expiry_height(ha)`; deposits carry `vin`
and no `vout`, withdrawals `vout` and no `vin`, shielded sends neither), so no honest transaction
changes. A deposit's other fields are covered by its inputs' signatures. Test: gtest
`Yugen.LeafEnvelopeIsFixed`. Status: needs review by two people independent of the author.

## Decision N-D10: VB records in a bundle (spec 0.5.4 §15.1, §15.5, §15.6)
- Decoding (`DecodeBundleTransfers`, `DecodeRecord`): each record exactly as §15.1, in field order,
  first error wins, with bundle.json's names (`bundle-truncated`, `bundle-vout`, `bundle-vin`,
  `bundle-withdrawal-sum`); canary flags are refused in the same pass. The rest of B1 (payee table,
  tree limits, anchor order and use, `nf*`, mixed schemes) stays in the helper (yugen-ref
  `Bundle::decode`), so the node's own reason matches the spec's error wherever the first failure is
  in a part it decodes (test `Yugen.BundleVectors` lists the cases).
- Where the coins move. Options: (a) in `yugen::ConnectBlock`, after main.cpp's transaction loop;
  (b) in the loop, at the bundle's place. Chosen (b), `ConnectBundleCoins` after `UpdateCoins`: B6
  evaluates each transfer against the state left by every earlier transaction, so a later
  transaction spending a deposited coin must fail and a record output must be spendable later in the
  block; (a) cannot give either. It decides S1 (pool and block nullifiers) and S2 (coin unspent,
  any coinbase coin since N-D13), checks the coin templates and the balance, spends the inputs and creates the
  outputs at the txid (indices across all records; a skipped record's are null). The script check
  needs the transfer hash, which only the helper computes (§7.3), so it runs in `yugen::ConnectBlock`
  after B5 (`DepositSignatureChecker`: `dep_sighash`, SIGHASH_ALL only, the flags in force plus
  STRICTENC, LOW_S, SIGPUSHONLY, MINIMALDATA, CLEANSTACK); the helper's `bundle` result carries each
  transfer's `transfer_hash`. Reverse if the node gains its own transfer hash.
- Undo (B9): the bundle's `CTxUndo` starts with one entry whose script is `OP_RETURN` and one byte per
  transfer (the applied mask), then the coins spent; `DisconnectBlock` reads the mask to restore
  exactly those inputs and remove exactly those outputs, and a replay of the pool state takes the
  masks from the undo data (a pruned node cannot replay a bundle with a deposit).
- Sigops: `GetLegacySigOpCount` adds the legacy count of every record output script.
- Value pools: the block's transparent value moves by the outputs created less the coins spent.
- Pool policy: a bundle's deposit coins must be confirmed, mature and spent by no pooled
  transaction (a leaf the bundle supersedes excepted) and no other pooled bundle; a transaction that
  spends a coin a pooled bundle deposits is refused (`bad-yugen-bundle-deposit-in-mempool`); a block
  that spends one evicts the bundle (`removeConflicts`, `StaleInPool`). So every template's bundles
  apply in full. A record output of a pooled bundle is not visible to the pool's coins (a child waits
  for the block). Not built: the wallet does not see record outputs or record inputs; the address
  and spent indexes do not index them ("Known issues for beta4", K-3).
- Tests: gtest `Yugen.BundleVectors` (every bundle.json 0.5.4 case the node decides) and
  `Yugen.BundleVbRecordsConnect`; `qa/rpc-tests/yugen_bundle_vb.py` (deposit and withdrawal mined,
  outputs spent, disconnect and reconnect, replay from undo data).

## Decision N-D11: the pool cap schedule and free movement out of the pool (spec 0.6.0 §13.3.6, §15.6 S3; SPEC-226 to SPEC-228)
The lead architect's ruling of 2026-11-30: no limit, wait or lock on value leaving Yugen; the pool
keeps a flat cap on its total value, 1,000,000 YEC, which a later release can raise up to
21,000,000 YEC.
- **The cap schedule.** `Consensus::Params::vYugenPoolCap` (`src/consensus/params.h`): entries
  (height, cap in zatoshi). Well formed (`yugen::CapScheduleValid`, checked at startup: a node does
  not start on a malformed one): not empty; the first height 0, which applies from Yugen's
  activation whatever that height is; heights strictly rising; caps never falling; every cap in
  `[0, MAX_MONEY]`. `cap(h)` is the cap of the last entry at or below `h` (`yugen::PoolCap`,
  `src/primitives/yugen.h`). Every network: `{(0, 100,000,000,000,000)}`, 1,000,000 YEC.
- **What reads it.** A leaf deposit after which `B > cap(h)` is `bad-yugen-value-cap` (DoS 100; the
  turnstile is checked first, so with a cap of `MAX_MONEY` only `bad-yugen-turnstile` can fire). A
  bundled deposit with `B − (vb + fee) > cap(h)` is skipped (S3), `B` as the block's earlier Yugen
  transfers left it (`BlockCoins::debited` in `ConnectBundleCoins`; `ApplyBlockInner` checks that
  the decision agrees). A withdrawal is never refused or skipped by the cap. Policy: the pool and
  the miner refuse a leaf deposit the cap no longer admits at the next height (`StaleInPool`,
  `CreateNewBlock`); the pool refuses a bundle with a skip (`bad-yugen-bundle-skips`), S3 included.
- **A raise** is one added entry (raise height, new cap) in `chainparams.cpp`, in a later release,
  with no new branch ID. It loosens a rule at a height: a node without the entry rejects the first
  block in which `B` passes the old cap and leaves the chain there, so **every node must run the
  raising release before the raise height**. A constant instead of a schedule could not be raised:
  the cap decides S3, and a node re-validating old blocks under a larger constant would apply
  deposits the chain skipped. A lower cap is never scheduled.
- **The running debit (SPEC-228).** The block's running debit `D` (the sum of `vb + fee` over its
  leaf transfers and its applied bundled transfers, in block order) stays in
  `[−MAX_MONEY, MAX_MONEY]`; else `bad-yugen-turnstile` (DoS 100), from the coins pass
  (`yugen::AddDebit` in `ConnectBundleCoins`). The turnstile implies it; it is checked where the
  sum is formed because the coins pass runs before the turnstile, and it keeps `D`, `B − D` and
  S3's `B − D − delta` inside 64 bits at any cap. `PoolDebit` (the pool, the miner) saturates one
  past the money range the same way.
- **Free movement.** The per-withdrawal maximum `K` of 6.23.0-beta4 (`bad-yugen-withdrawal-above-k`,
  `bad-yugen-bundle-withdrawal-above-k`) is removed with its constants. A withdrawal of any amount
  up to `B` is valid in the first block whose anchor grid admits the spent note (at most 16 blocks
  after the deposit; a bundle's record needs no wait of its own), and its outputs are ordinary coins
  at once. Nothing else limits it: the fee, the transfer's shape (two notes in, two out), block
  space, and ordinary confirmation.
- **Regtest.** `-yugentestvaluecap=<zat>[,<height>:<zat>...]` (TEST ONLY, refused elsewhere and when
  malformed) replaces the schedule: the cap from activation, then raises. Regtest's supply cannot
  reach 1,000,000 YEC.
- **RPC.** `yugen_getinfo.pool_cap_zat`: the cap in force at the tip; `pool_cap_next_zat`: the cap a
  deposit in the next block is tested against (they differ only when the next height is a raise).
- **What the rules guarantee, and what they do not** (spec 0.6.0 §13.3.10, SPEC-229). The pool
  cannot pay out more than was paid in (the turnstile). The rest of the supply is safe whatever
  happens inside the pool (N-D14: the supply identity). The exposure is at most the cap in force
  and never more than what users deposited. But if the proof systems or the binding hashes are
  broken, a forger can withdraw value that belongs to honest holders, up to all of `B`, at once: in
  one block, with no delay, no alarm and no recall. There is no pause, no freeze and no settlement;
  the only response to a break is a new release. Canary claims stay refused
  (`bad-yugen-canary-unsupported`, `bundle-canary`) and their flag bits reserved; hash-only exits
  are not built.
- Tests: gtests `Yugen.PoolCapSchedule`, `Yugen.PoolCapVectors` (safety.json kind `pool-cap`),
  `Yugen.LeafValueCapAndFreeWithdrawal`, `Yugen.BundledDepositAtTheCapAndRunningDebit`,
  `Yugen.BundleVbRecordsConnect` (S3 skip); `qa/rpc-tests/yugen_free_movement.py` (a raise height,
  the whole pool withdrawn in the block after the deposit, the output shielded to Sapling, a
  reorganisation across the raise height, a state file of another version refused and the chain
  reindexed), `yugen_template_trial.py` (S3 in a template).

## Decision N-D14: the leaf balance rules, no Yugen coinbase, the supply identity (spec 0.6.0 SPEC-219, 220, 221, 233)
- **Leaf withdrawal shape (§7.9 rule 1b, SPEC-219).** A leaf withdrawal has no transparent input,
  and its outputs sum to exactly `value_balance`, as a bundled one's do (rule B1):
  `bad-yugen-leaf-withdrawal-inputs`, `bad-yugen-leaf-withdrawal-outputs` (DoS 100),
  `CheckLeafTransferStructure`, in a block and in the pool. Its transaction fee is then exactly the
  transfer's declared fee.
- **Leaf deposit balance (§7.9 rule 1c, SPEC-220).** A leaf deposit's inputs equal its outputs
  plus `vb_in`: `bad-yugen-leaf-deposit-balance` (DoS 100), `CheckLeafDepositBalance` from
  `Consensus::CheckTxInputs`. `z_sendmany` makes any change an output; a selection whose change
  would be dust takes the next coin or is refused.
- **No Yugen coinbase (rule CB-2, SPEC-221).** A coinbase is never a Yugen transaction:
  `bad-yugen-coinbase` (DoS 100), `ContextualCheckTransaction`. The record run is plain outputs of
  an ordinary coinbase.
- **The supply identity (ZIP 209, SPEC-233).** `ConnectBlock`'s chain supply check counts the Yugen
  pool: total supply = transparent + Sprout + Sapling + Orchard + `B`, with `B` after the block =
  `PoolBalanceAfter(parent)` − `BlockCoins::debited`. The fees of skipped bundled transfers are
  added back to the block's supply delta (`BlockCoins::skippedFees`): nothing pays them, and the
  coinbase limit excludes them (`nFees -= skippedFees`). The Yugen rpc tests run with
  `-regtestenablezip209`.
- **State unavailable is a node fault.** If the pool state cannot be brought to a block's parent in
  the coins pass, or the pool balance cannot be read for the supply check, the connect ends as a
  node fault (N-D17): retriable, never a verdict, never an applied bundle, never a skipped check.
- **Fees.** The coinbase may claim all applied Yugen fees as ordinary fees; the record run (CB-1,
  the provers' pay `P_s`, unscaled) is the coinbase's last outputs, paid out of them. No reserve,
  no fee budget, no miner income output.
- **Template policy (not consensus).** `TemplateCoinbaseTail` tries the template's Yugen
  transactions as one block: it returns the record run and the skipped transfers' fees, which the
  coinbase does not claim (T-1); on a failed trial `CreateNewBlock` leaves out the refused
  transaction with its dependents and tries again (at most once per Yugen transaction); for a
  failure that names none, twice at most the transaction the trial was at (a verifier fault) or the
  bundle selected last (a refusal of the block as a whole), and only then every Yugen transaction
  (T-2; N-D17, "Template policy"). `getcoinbasetemplatefor` reports `yugenrun` and `yugenwithheld`
  (`amount = subsidy − fund + fees − yugenrun − yugenwithheld`; `fund` no longer includes the run)
  and answers −1 `yugen-template-trial-failed: <reason>` for a set that fails
  (`doc/yellowback-mining.md`, "Templates with Yugen transactions").
- **The state file** is version 8 (the layout of beta4's version 1; 2 to 7 were written by
  unpublished builds, 7 by those of this line from before rule B1b). A file of another version was
  written under other rules: the node refuses to start on it unless the chain is validated again
  (`-reindex`, `-reindex-chainstate`), and then sets it aside as `state.dat.stale`, N-D17.
- **Datadirs.** A regtest or devnet chain built by 6.23.0-beta4 may hold transactions these rules
  refuse and blocks whose supply deltas lack the Yugen term: start such networks from a new chain.
- Tests: gtests `Yugen.LeafWithdrawalOutputsSumToValueBalance`,
  `Yugen.LeafDepositInputsAreOutputsPlusDeposit`, `Yugen.CoinbaseIsNeverYugen`,
  `Yugen.BundleCoinsUndecidedIsANodeFault`; rpc tests `yugen_turnstile.py`, `yugen_coinbase.py`,
  `yugen_template_trial.py`.

## Decision N-D16: a bundle transaction is mined at most once (spec 0.6.0 §15.6 rule B1b, SPEC-234)

Found by an adversarial review of this line (2026-11-30), confirmed on regtest.

- **The defect.** A bundle's spent nullifier is a skip (S1), not a failure. So a bundle `T` that a
  block applied in part (a transfer skipped by S1, S2 or S3) could be mined again in a later block
  inside its anchor window: the transfers applied the first time were skipped, and a deposit
  skipped the first time could apply. Whether the second block was valid rested on BIP 30 (no
  unspent output at `T`'s txid), an implicit rule that depends on what was spent since and that the
  Rust node line does not have: a chain-split candidate, and a way for a miner to execute a deposit
  the wallet saw skipped. The same bundle twice in one block (`[coinbase, T, T]`) made the second
  copy overwrite the first's decision and coins; the block pass then disagreed with the coins pass
  ("S1 differs") and the node treated an attacker-chosen block as its own fault, never a verdict.
- **The rule.** Let `W_once = ANCHOR_WINDOW − 1 = 95`. A block at height `h` is invalid if it holds a
  bundle transaction with txid `t` and (a) an earlier transaction of the same block has txid `t`, or
  (b) a block of the same chain at a height `h'` with `h − 95 ≤ h' ≤ h − 1` holds a transaction with
  txid `t`. Reject reason `bad-yugen-bundle-duplicate`, DoS 100, a verdict (the txids are in the
  Merkle root). It reads the chain's txids only, never whether an output is spent.
- **Where.** `yugen::ConnectBundleCoins` (the coins pass), for each bundle in block order, after the
  state is at the parent and before anything of the bundle is decided, spent or created: clause (a)
  from the block's earlier bundle decisions (an earlier transaction with the same txid has the same
  bytes, so it is a bundle), clause (b) from the block records of the 95 heights below
  (`yugen::MinedWithin`). The coins pass of the whole block runs before the block pass, so no pass
  can reach a "differs" fault through a repeated txid. The mempool and the template trial run the
  same function at the next height.
- **Why 95 blocks, and no stored state.** A bundle's bytes fix its expiry height `E` (B1a:
  `E = h_a + ANCHOR_WINDOW`, `h_a < h` the height its first anchor slot resolves to). It is valid
  only at heights `E − 95` to `E` (B1a and B2 below, the expiry rule above): two heights at which
  one txid can be valid differ by at most 95, so an older copy never matters (the later copy is
  invalid by B1a or B2 whatever this rule says) and the rule equals "a bundle txid is mined at most
  once in a chain". Every Yugen transaction of a connected block has at least one applied transfer
  (B7 for a bundle), and the block record already lists each applied transfer with its txid
  (`BlockRecord::transfers`), so the txids of the last 95 blocks are in the pool state as it is: no
  new field in the state file, and undoing a block (its record erased) removes its txids exactly. A
  replay rebuilds the records from blocks. Each record also keeps the set of its distinct txids
  (`BlockRecord::txids`, derived when the record enters the state, never saved), so the rule costs
  one lookup per block of the window instead of a pass over every transfer of 95 blocks; gtest
  `Yugen.MinedWithinMatchesTheScan` holds the two to the same answer.
- **Leaves need no such rule.** A leaf always adds its two nullifiers, and a leaf whose nullifier
  is in the set makes the block invalid (`bad-yugen-nullifier-spent`), in one block or two: the
  nullifier rule, which reads chain data only, already forbids a second copy.
- **What the rule closes, and what it does not.** It closes the same-txid route only: a transfer
  skipped in `T` is never applied later through `T` itself. It does not retire a skipped deposit.
  The same signed deposit record can be placed in a new bundle, with a new txid, and applied
  wherever the condition that skipped it no longer holds, at any height up to its expiry
  `E = anchor height + 96`, by the host that built `T` or by anyone who holds the signed record.
  Whether a holder of only `T`'s published proofs can do the same through a merge is unverified.
  A wallet therefore treats a skipped bundled deposit as pending until `E` has passed or one of its
  input coins is spent, and does not retry it with other coins before then (release notes, "Known
  limits"). Whether a skip should retire the record is an open design decision; no code changes
  for it here.
- **Mutated transaction lists: the Merkle guard answers first.** An odd level of the Merkle tree
  repeats its last node, so `[coinbase, X, T, T]` has the root, and the block hash, of
  `[coinbase, X, T]`, and `[coinbase, T, T, T]` that of `[coinbase, T, T]`. `CheckBlock` refuses a
  list whose last two nodes of an even level are equal as `bad-txns-duplicate`, DoS 100,
  body-replaceable (`BodyCorruption::Possible`: the block is not marked failed, since another body
  of that hash may be valid), before any Yugen rule; such a list never reaches B1b.
  `[coinbase, T, T]` is not such a list: it reaches clause (a) and is a verdict on the block hash,
  which is safe because the only lists with that root are itself and `[coinbase, T, T, T]`, both
  invalid. A node that applied clause (a) to `[coinbase, X, T, T]` first and marked the hash
  failed would then refuse the valid `[coinbase, X, T]`. Between B1b, BIP 30 (`bad-txns-BIP30`) and
  the Merkle guard only "this body is invalid" is common; the reasons differ, and for a mutated
  list so does the class.
- Tests: gtests `Yugen.BundleMinedOnce`, `Yugen.BundleOnceVectors` (bundle_rules.json kind
  `bundle-once`), `Yugen.MutatedTransactionListIsBodyReplaceable`;
  `qa/rpc-tests/yugen_bundle_once.py` (both cases, the record undone with its block, and
  `[coinbase, X, T, T]` refused without marking the hash that `[coinbase, X, T]` then connects
  under).

## Decision N-D17: one node-fault path, late refusals undone, a stale state refused (reviews, 2026-11-30)

- **One fault path.** A fault of this node while a block connects is never a verdict and takes one
  path, `yugen::NodeFault`: the block is not marked invalid and its body is reset and fetched again
  (`yugen-verifier-failed`). Failures are counted **per body**: the block hash, the sidecar and the
  leaf transfers' inline proofs, since what can make the verifier fail lies outside the block hash
  (a count per hash let a peer use up a valid block's five tries with bodies of its own, and the
  node then stalled until a restart). One body failing `HELPER_RETRIES_MAX` (5) times pauses
  requests for the block for `HELPER_GIVEUP_SECONDS` (600; `yugen-verifier-gave-up`, a line in the
  node's warnings: `getinfo` and `getmininginfo` `errors`, `getnetworkinfo` `warnings`); then the
  block is requested again with a new count. Another body of the same block is counted on its own
  and never pauses it. A verifier failure on the same body a second time scores its sender 10,
  once; a state fault scores no one (it is this node's alone). A trial (`fJustCheck`: a template's
  validity test) counts nothing. Known limit: bodies that differ each time are each checked once,
  unscored, as any new block's body is. The faults: a verifier helper failure or timeout and a state
  fault in `yugen::ConnectBlock` (as before); a bundle whose coins could not be decided because the
  state was unavailable (`CheckBlockCoinsDecided`; before, a bare `state.Error` with no accounting);
  and the pool balance unavailable to the chain supply check (before, the ZIP 209 identity was
  skipped with a log line, and a later replay could connect the block with the identity unchecked).
  The YED module's "unknown" answer keeps its own path (the node stops: N-D12).
- **A block refused after its transfers were applied (review M-3).** `yugen::ConnectBlock` applies
  the block to the pool state before the coinbase limit, the script checks, the vault rules and the
  YED module run (its result, the skipped fees, feeds the coinbase limit). When one of those
  refuses the block, `main.cpp` now takes the state back to the parent at once
  (`yugen::AbandonBlock`, a guard released only on ConnectBlock's success). Before, the state stayed
  at the refused block until the next `Ensure` undid it; that heal was correct (the record of the
  refused block is its undo data, and every reader either goes through `Ensure` or compares the
  block hash), and it remains as the second line.
- **A stale state file.** `yugen/state.dat` of another format number was written under other Yugen
  rules. Replaying it from blocks verifies nothing (a replay trusts connected blocks), so a beta4
  chain would be accepted silently. The node refuses to start on such a file unless the blocks are
  validated again (`-reindex` or `-reindex-chainstate`); once such a start is accepted the file is
  renamed `state.dat.stale`, so a reindex that is interrupted and resumed without the option does
  not meet it again. The message names the file's format number and this release's (the file may
  be older or newer); a file whose number is off and whose checksum fails too is reported as
  damaged, with the same remedy. The number is 8: 7 was also written by unpublished builds of
  this line from before rule B1b, and the number is the only thing that tells such a file apart.
  A data directory whose state file was deleted is not detected: Yugen chains restart for beta5
  (release notes).
- **The mempool sweep under a state fault.** When the state cannot be brought to the tip, the
  sweep judges nothing stale (a cleared state would make every withdrawal look unfunded and evict
  it); the candidates' decisions against the tip (`CoinsAtTip`) fail as a node fault rather than
  use an undecided bundle. `-yugentestfault=coins:<n>|balance:<n>` is consumed by block connects
  only, never by a mempool or template trial.
- **Template policy (review H-2, M-2; not consensus).** The record run a bundle may add to the
  coinbase is reserved when the bundle is selected (an upper bound from its payee table,
  `TxRunBytesMax`), and counts with the sidecar bytes against the block size and the weight for
  every transaction added after it, Yugen or not. The run's outputs also count legacy signature
  operations in the block, as any coinbase output does (consensus: `GetLegacySigOpCount` over
  every transaction against `MAX_BLOCK_SIGOPS`), so their upper bound (`TxRunSigOpsMax`) is
  reserved the same way: without it a bundle with a sigop-heavy payee table beside 19,800 sigops
  of cheap transactions made every template fail `bad-blk-sigops`. `TxRunBytesMax` counts the
  outputs as serialized (a 3-byte compact size for a script of 253 bytes or more, and for 253
  outputs or more), and W5's byte bound is tested beside its weight. If the finished block still
  fails its validity test and holds Yugen transactions, the likely cause is left out and the block
  built again: first the bundle selected last, then the later half of the Yugen transactions that
  remain, until the block is valid or none is left; what was left out is not selected again until
  the tip moves, so the next template of that tip is built once, and never is every Yugen
  transaction dropped from every template.
  `getblocktemplate` reports a bundle's fee and `coinbasetxn.fee` without the skipped transfers'
  fees. A pooled bundle with a deposit the cap would skip at the tip is evicted when the tip moves
  and is never selected (`StaleInPool`, `DepositsFit`: it was accepted only because every transfer
  applied, as for S1 and S2); a bundle whose deposit only the template's earlier transactions crowd
  out is still selected, its deposit skipped in the block and that fee withheld (T-1). A deposit is
  a transfer with `value_balance < 0`, as consensus tests it.
- Tests: gtests `Yugen.BundleCoinsUndecidedIsANodeFault`, `Yugen.AbandonedBlockIsUndone`,
  `Yugen.DepositsFitThePoolCap`, `Yugen.NodeFaultsAreCountedPerBody`, `Yugen.StateFaultScoresNoPeer`,
  `Yugen.SweepJudgesNothingOnAStateFault`, `Yugen.RunReserveBoundsTheCoinbase`,
  `Yugen.StaleStateFileIsToldApart`; `qa/rpc-tests/yugen_bundle_once.py` (bad-cb-amount after the
  transfers were applied; both state faults with `-yugentestfault`, TEST ONLY, regtest),
  `yugen_free_movement.py` (the stale state file, set aside, and a reindex killed and resumed),
  `yugen_template_trial.py` (the run's sigops; `-yugentestfault=template:<n>`, a failed validity
  test).

## Decision N-D18: a bundled deposit by the kind of coin it names (cross-node review, 2026-11-30)

ycashd's behaviour is the rule (spec §15.6 S2, SPEC-235); nothing changed here, the tests pin it.
The coins view never holds a provably unspendable output: `CCoins::FromTx` clears every output
whose script begins with `OP_RETURN` or is longer than 10,000 bytes (`CScript::IsUnspendable`),
and a bundle's record outputs are cleared the same way when they are created. A deposit naming
such an output therefore finds no coin, exactly as for a missing or spent outpoint.

| The deposit's input names | Outcome |
|---|---|
| no such output, a spent output | S2 skip |
| an output whose script begins with `OP_RETURN` or is longer than 10,000 bytes (a record output of an earlier bundle included) | S2 skip |
| a coinbase coin, mature or not (N-D13) | S2 skip |
| a coin created in the same block | S2 skip |
| a coin the YED module tracks after the parent (a vault, an intent, a token, a bond; N-D12) | S2 skip (module "unknown": a node fault) |
| any other unspent coin, P2PKH or post-quantum key hash | applies if S3 lets it (then the values must balance, and the script verify) |
| any other unspent coin of another script kind (P2SH, a script of exactly 10,000 bytes, an untracked vault shape) | the bundle is invalid: `bad-yugen-bundle-deposit-coin`, DoS 100, unless S1 or S3 skipped the transfer first |

Test: gtest `Yugen.BundleDepositCoinKinds` (each row).

## Decision N-D12: a bundle's VB records never touch what the vault primitive or the YED module tracks (review, 2026-11-25; revised 2026-11-26)
The defect: a bundle's record inputs and outputs (B1a: the bundle transaction has no `vin`/`vout`) are
spent and created in `ConnectBundleCoins`, but the vault primitive (`vault::ApplyBlock`, `IsVaultRelevant`,
`TouchesTemplate`) and the YED module (`ProcessTx`) read `tx.vin`/`tx.vout` only. `DepositScriptOk`
admits P2PKH and TX_PQPKH, exactly where YED tokens sit, so a bundled deposit of a token coin left the
module's `TokenRecord` and `Totals` counting a spent outpoint; and record output scripts were free, so a
V- or I-shaped output (or an act) could be created past the primitive's and the module's creation rules.

Four-part check. The leaf path does X (spends a token coin as an ordinary input: the module reads it,
IN-1, and burns the YED; creates V/I/act outputs in `tx.vout`: the primitive and the module judge them)
in `src/yellowback/state.cpp` `ProcessTxImpl` and `src/vault/state.cpp` using mechanism M (both read the
transaction's own `vin`/`vout`). The bundle path is Z (records outside `vin`/`vout`), which lacks M. So
the adaptation W keeps such coins and outputs out of bundles; they go by a leaf, whose outcome is
unchanged (as `DepositScriptOk`'s "any other coin deposits by a leaf transfer"):
- **Inputs: a skip (S2), never a failure.** A deposit whose coin was created in the bundle's own block,
  or which the module tracks in its state after the parent (a token, a vault, an intent, an attestor
  bond; `YellowbackIndex::TracksAtParent` through `yugen::g_moduleTracks`), is skipped exactly as a
  missing or immature coin: the record is not applied, its coin stays unspent, its fee follows the
  existing skip rules, the undo mask records the decision and a replay reads it from there. A skipped
  record is never checked against the module (§15.5: a skipped deposit is not verified), and the module
  itself never looks at record inputs.
- **Outputs: a failure.** A record output that is an act or V- or I-shaped (`MatchVault`/`MatchIntent`
  not `NONE`, any tag, malformed included) fails the bundle, skipped or not, as B6's `K` does
  (`bad-yugen-bundle-record-output`).
The vault primitive's own coins need no input rule: vaults and intents are templates and bonds are
P2SH, all refused by `DepositScriptOk` already.

Why a skip. The first version (6cf7dc15b) made a tracked record input invalidate the bundle under the
module and claimed that a later transaction could not trigger it. That was false: a coin's token status
is fixed once the coin exists, but a bundle may name a coin that does not exist yet. A holder of a
signed, unbroadcast YED transaction knows its txid; a host bundles a deposit of `(txid, 0)` (harmless
then: an S2 skip), the YED transaction is broadcast, and every node would refuse the whole bundle,
losing its proving work. As a skip, the same sequence only skips that one record (unless every other
transfer of the bundle is skipped too: `bad-yugen-bundle-none-applied`, see the host policy).

Why the parent's state and the same-block skip. The coins move in `ConnectBundleCoins`, inside
main.cpp's transaction loop; the module evaluates the block after it, so its in-order pass cannot
decide a coin's fate in time. Every coin from an earlier block is decided exactly by the module's state
after the parent (a token's status is set when its coin is created; a token spent earlier in the block
is a spent coin, S2 already). Only a coin created in the same block could have become a token at an
earlier position, and the same-block skip covers it without the module's in-block state (stricter than
needed; the pool already takes only confirmed deposit coins). The block connect, the template's and the
pool's dry runs (`CoinsAtTip`, both at the tip) and the replay (the undo mask) therefore decide alike.
The module's answer has three states (review, 2026-11-26): tracked, not tracked, or unknown. It is unknown
when the index is stopped or unhealthy (any storage failure makes it so, the hooks' and also
`MempoolCheck`'s, `AddAttestation`'s and `BuildBundle`'s, after which the node runs on), when it is empty
at or past its start height, or when its tip is not the parent. Unknown is never "not tracked": a block
being connected stops the node with a node failure (`AbortNode`, as `CheckConnect`'s own failure does), so
the block is not marked invalid and connects once the index is rebuilt (`-reindex-yellowback`); the pool
and the template refuse the bundle for the moment. The first version answered "not tracked", so an
unhealthy node applied a deposit the others skip (and never verify) and could mark a valid block
`BLOCK_FAILED_VALID` for good. The one place where unknown is expected is a re-verification of an
active-chain block (`VerifyDB`, `verifychain`, K6): the module's state after its parent is gone, so
`ConnectBlock` reads the block's undo data and `ConnectBundleCoins` takes the module's decision from the
recorded applied mask (a record that every other rule would apply and the mask records skipped was the
module's skip); every other rule is re-decided and checked as before. The hook is set when the module is
known to be live (before `VerifyDB` runs at startup), and one call per bundle asks for all its deposit
coins (one lock, one tip read).

Nodes without an attestor set. Where the module is not live (`g_yellowbackLive` false) the hook is unset
and nothing is tracked, so such a node applies a deposit a live node skips: the two would hold different
coins, a split. It cannot happen on a public network: the attestor set is a chain parameter there
(`ParamsForNetwork`, testnet-yb-fast's `TEST_FAST_ATTESTOR_SET_ID`), so every node of a network is live
or none is, and where none is no coin is ever tracked (a YED vault is created only under the set,
`ValidateCreate`'s `bad-yellowback-vault-set`, so the tracked coins are a function of the set and cannot
be maintained without it). On regtest the set is a node parameter (01/V-7, until P8): nodes started with
and without it already compute different module state and may now also split on a bundle's deposit of a
tracked coin; a regtest network that uses YED and Yugen together must give every node the set
(`yugen_bundle_vb_module.py` uses exactly this difference to build its block).

Why a failure for outputs, and that it is not griefable. Record outputs are bytes the bundle author
writes at build time, and the test is a pure function of the script (no chain state, no height), so no
later transaction can change the verdict; a host checks its own bundles before proving.

Host policy (yugen-bundler, any bundling host): accept only deposit coins that are confirmed and that
the module does not track at the tip (the pool refuses any bundle with a skip,
`bad-yugen-bundle-skips`); a deposit voided later by a YED transaction is then a skip, not a loss of
the bundle. A skip saves the bundle only while one transfer stays applied: a bundle whose every transfer
is a deposit its depositors can turn into skips (a coin they make tracked or spend, or one created in
the bundle's block) still fails as a whole (`bad-yugen-bundle-none-applied`), so the griefing above is
narrowed, not closed. A host does not build a bundle made only of deposits from one untrusted source, and
screens every deposit as confirmed and untracked.

Cost. `TracksAtParent` takes the index lock and reads the tip record once per bundle, then up to four keys
per deposit input it is asked about, at the bundle's admission to the pool, per block template and at the
block's connection; never on the per-tip pool re-check (`StaleInPool`, `RemoveInvalidVaultSpends`). It is
asked only about the deposits that can reach its test: before the first transfer that fails the bundle
(B6's `K`, a record output), with unspent nullifiers, and whose every coin exists in the coins view,
unspent, mature and from an earlier block. Any other deposit is skipped (or never reached) whatever the
module says, so the decisions are unchanged, and a peer's deposits of outpoints that do not exist cost one
coins lookup each, not four module lookups (`Yugen.BundleVbRecordsConnect` counts the coins asked). For a
~53,000-input bundle of real coins that is still ~212,000 LevelDB reads per evaluation, mostly cached: a
known issue for beta4 (one prefix lookup would cut it).

Re-verification trusts the recorded mask. When the module cannot answer during `VerifyDB` (K6), a deposit
that every other rule would apply follows the applied mask in the block's undo data. By design this
cannot detect a wrong module skip: a mask recorded by a node whose module state was wrong is re-read, not
re-decided, so `verifychain` passes over it; only a rebuild from the chain (`-reindex`) re-decides it.
The caveat above for regtest nodes without an attestor set stands: they may split from live nodes.

Spec status: both rules are pending a spec proposal for 0.5.5
(`doc/yugen-spec-proposal-0.5.5-vb-module-coins.md`); the output rule narrows §15.1's "any bytes".

Tier: within the network upgrade (Yugen's activation), the smallest rung: a skip and a refusal on the
bundle path, no new field, no new state; both bind only post-activation blocks. kogany will need the
same rules when it implements VB records (record it in the kogany plan's findings log until then).
Tests: gtest `Yugen.BundleVbRecordsConnect` (a tracked coin and a same-block coin skipped; an unknown
answer a local error, never invalid, and a recorded mask followed; a V-shaped record output, YED and
other tag, refused), `Yugen.BundleRecordInputTrackedByModule` (the module does not refuse the bundle; the
leaf way burns); test_bitcoin `yellowback_index_tests/tracks_at_parent_unknown_unless_at_parent`; rpc
`yugen_bundle_vb_module.py` (a block whose bundle deposits a token with a broken signature: an unhealthy
index stops the node and the block is not invalid, the block connects with the deposit skipped, and
`verifychain 4` passes over it; both failed before the fix). `-yellowbacktestfault=storage:mempool`
(regtest) makes the next `MempoolCheck` fail, leaving the node running with an unhealthy index. Only a
storage failure (`dbwrapper_error`) does that: any other exception while `MempoolCheck` or the template's
`FilterTemplate` evaluates a transaction refuses that transaction (`yellowback-check-error`) or skips the
candidate and leaves the index healthy, so a crafted peer transaction cannot make the next block stop the
node (`-yellowbacktestfault=error:mempool`; test_bitcoin
`yellowback_index_tests/mempool_non_storage_exception_refuses_without_unhealthy`).

## Review fixes (C-1, P-1, 2026-11-26)
- C-1: `DecodeRecord` found a repeated deposit input by scanning the record's earlier inputs, quadratic
  in the input count: ~53,000 inputs in a ~1.96 MB bundle took ~725 ms per decode, twice under `cs_main`
  per relayed transaction. A set of the prevouts seen (yugen-ref `Bundle::decode`'s `BTreeSet`, per
  record, the same `bundle-vin` verdict at the same input) makes it O(n log n). Test:
  `Yugen.DecodeRecordManyInputsIsFast`.
- P-1: the helper (`contrib/yugen-leafverify`, `bundle`) cleared `proofs_bound` before
  `Bundle::decode` and `bundle_views`, so a bundle the node's reading accepts but the reference
  refuses (B1: anchor order, payee table, unused anchor, mixed schemes, a sixth merge level, more
  than 16,384 transfers; B2 to B4: anchors) came back as a possibly corrupt body: the block was
  refetched forever while the peers that served it were banned. The bundle bytes are committed by the
  txid and the height by the block, so such a refusal now reports `proofs_bound` (a verdict on the
  block); only a missing request field does not. The node's own reading now has the reference's
  limits too: a merge needs budget left (`BUNDLE_DEPTH_MAX` = 5 merge levels, was 6) and at most
  `BUNDLE_TRANSFERS_MAX` = 16,384 transfers (unreachable under the arity limits, kept for parity), so
  `depth-six` is refused by the node itself. Tests: the helper's
  `tests::structurally_invalid_bundle_is_bound` (`cargo test --release`), `Yugen.BundleVectors`.

## Decision N-D13: a bundle's deposit of a coinbase coin is skipped (lead architect, 2026-11-26; was K-2)
The issue (K-2): ycashd's `fCoinbaseMustBeShielded` (mainnet and testnet) is a rule of `CheckInputs` on a
transaction's own `vout`; a bundle has none (B1a), so a record could deposit a coinbase coin and keep
transparent change, which a leaf deposit cannot on mainnet. Spec 0.5.4 §15.6 S2 names only coinbase
maturity.

Four-part check. The leaf path does X (spends a coinbase coin only with no transparent output) in
`src/main.cpp` `CheckInputs` (coinbase maturity and the shielding rule, ~3041) and `ContextualCheckTransaction` using mechanism M (the
transaction's own `vout`, read by the shielding rule). The bundle path is Z (record inputs and outputs
outside `vin`/`vout`), which lacks M. So the adaptation W: a deposit whose spent coin is a coinbase
output, mature or not, is skipped (S2) exactly as an immature one was: not applied, not verified, the coin
left unspent, recorded in the undo mask, and the replay reads it from there. Coinbase coins deposit by a
leaf, where the shielding rule applies unchanged.

Tier answer: a rule on the existing VB record's S2 decision, from the coin view's `IsCoinBase` (no new
field, no new index lookup, no new state). A failure (B6) was the alternative; the skip is chosen for the
same reason as N-D12's: a bundle may name an outpoint before it exists, and a coin's coinbase status is a
property of the coin, not of the bundle's bytes, so a failure would let a third party void a bundle.

Where. `ConnectBundleCoins` (block connect, `CoinsAtTip` for the pool's and the template's dry runs, the
`VerifyDB` re-connect: the rule is re-decided from the view, never taken from the recorded mask) and
`StaleInPool` (a pooled bundle whose deposit is a coinbase coin is stale; the pool refuses such a bundle,
`bad-yugen-bundle-skips`). The module's pre-scan leaves a coinbase deposit out, so it is never asked about.
Like N-D12's same-block skip, this is stricter than spec 0.5.4 (a spec node applies a mature coinbase
deposit, a split): no public network activates Yugen on this line (K-1), and the rule is proposed for the
specification beside N-D12's (`doc/yugen-spec-proposal-0.5.5-vb-module-coins.md`). On the other node
lines the same rule is to follow (shared-defect rule); kogany must carry it before any network shared
between the lines, or the lines split on a mature coinbase deposit.

The rule has no activation gate of its own: it applies from Yugen's activation. A regtest or devnet
datadir built by an older binary that applied a mature coinbase deposit in a bundle must be wiped:
`verifychain` or `-reindex` would re-decide that deposit as skipped and disagree with the state-file
replay. A record-run payout that sits at the end of the coinbase (a coinbase output) can only be deposited
by a leaf, never by a bundle.

Tests: gtest `Yugen.BundleCoinbaseDepositSkipped` (mature coinbase coins skipped, never spent, never asked,
undo mask; a recorded mask saying applied does not override it), `Yugen.BundleImmatureCoinbaseDeposit`;
`qa/rpc-tests/yugen_bundle_vb_coinbase.py` (the pool refuses the bundle; an assembled block with the
deposit connects with it skipped; `verifychain 4`; invalidate and reconsider; replay without the state
file).

## Known issues for beta4
- **K-1: closed by the ruling of 2026-11-30** (N-D11). The withdrawal classification, maturity, the
  queue and the fee budgets of spec 0.5.x are withdrawn (spec 0.6.0); they are not built and not
  planned. Every withdrawal's outputs are ordinary coins at once.
- **K-2: closed by N-D13** (lead architect, 2026-11-26): a bundled deposit of a coinbase coin is an S2
  skip, so the question of a coinbase coin with transparent change in a record no longer arises.
- **K-3, wallet and indexes: record coins are not tracked.** A bundle's inputs and outputs are not
  in its `vin`/`vout`, and the wallet and the insight indexes read only those. What a user sees:
  (a) a withdrawal (`z_sendmany` from the Yugen account to a transparent address of this wallet, or
  the Yugen -> Sapling hop to a keypool address) that a host carries in a bundle is never credited:
  `getbalance`, `listunspent` and `z_listunspent` do not show it, coin selection cannot use it, and
  the leaf transaction the wallet stored, and for the Sapling hop the Sapling transaction that spends
  it, stay unconfirmed (the bundle superseded both in the pool), so the Sapling recipient is not paid
  by that operation; (b) the transfer itself is final and the Yugen account sees it (by nullifier,
  `gettransferstatus`). The coin is not lost: it is in the UTXO set at the bundle's txid
  (`gettxout <bundle txid> <index>`, indices across all records, `yugen_getblockdata` `bundles`), at
  an address whose key the wallet holds, and spends with `createrawtransaction`,
  `signrawtransaction` and `sendrawtransaction`. (c) A deposit whose coin is a wallet coin (not the
  Yugen engine's deposit address) is spent by a bundle the wallet does not see: the wallet keeps the
  leaf as unconfirmed, and if it never stored a leaf it counts the coin as unspent and a send that
  selects it is refused (`bad-txns-inputs-missingorspent`). (d) `getaddressbalance`,
  `getaddressutxos`, `getaddressdeltas` and `getspentinfo` (`-insightexplorer`) do not list record
  outputs or the coins a bundle spent, so an explorer shows neither. Fixing it needs the wallet and the
  indexes to read a bundle's applied records (the undo mask) where they read `vin`/`vout`; not small,
  left for beta5.
- **K-4, availability: a helper run holds `cs_main` for up to 120 s.** A mempool candidate's helper
  runs inside `CheckMempoolTx`, under `cs_main`, with the deadline `-yugenmempoolverifytimeout`
  (default 120 s). With the shared budget of 6 runs a minute (`-yugenpeerverifyrate`), Sybil peers
  sending bytes that stall the helper until the deadline could keep `cs_main` busy most of the time:
  block connection, RPCs and other relay wait behind it. Each such copy costs its sender a refusal in
  the back-off, and the budget's per-peer share limits one peer, but not many. Running the helper
  outside `cs_main` (check the bytes, then take the lock and re-check against the tip) is deferred
  past beta4.

## Review fixes (independent review of the consensus commit, 2026-11-25)
- H-1, C-1 (sidecar swap): the helper checks B5 (both proofs non-empty, within `PROOF_BYTES_MAX`,
  hashing to the committed hashes) before anything else about the proofs, and no longer applies a
  leaf's `LEAF_PROOF_MAX_B` to a bundle's proof B (honest bundle proofs up to `PROOF_BYTES_MAX` were
  refused). Its bundle reject is `REJECT {"proofs_bound":b,"reason":r}`; ycashd treats a reject as a
  verdict (`bad-yugen-bundle-proof`) only when `proofs_bound` is true, else
  `bad-yugen-bundle-proof-unbound`, `BodyCorruption::Possible`.
- H-2 (local fault as a verdict): the helper's verdict exit is 10. Exit 1 (a Rust `main` returning
  `Err`), 101 (a panic) and every other code is a failure; request fields the node writes are
  failures when missing; b2verify's exit 1 is a verdict only with its `REJECT <label>` line.
- H-1 stall: a failure while a block connects (helper, timeout, out of memory, a state fault) is
  `yugen-verifier-failed`, DoS 0, `BodyCorruption::Possible`: the block is not marked invalid, its
  sender is not scored, and its body is reset, so it is fetched again from any peer and checked again.
- M-2: a global budget of Yugen transactions from peers judged per minute, whitelisted peers
  included (`-yugenpeerverifyrate`, default 6; others wait for `AskFor`'s retry); a mempool
  candidate's helper deadline `-yugenmempoolverifytimeout` (default 120 s; a bundle's System B root
  verification takes 30 to 100 s on the devnet, a leaf's verification about 1.5 s).
- Mempool replay (item 4): a refused candidate is remembered by its txid, wtxid, proofs (inline or
  from the store) and the tip (bounded, 20,000), and an identical copy from any peer is dropped
  before any check or budget is spent. Failures are not remembered.
- M-3: every refusal in `CheckMempoolTx` (anchors, nullifiers, turnstile, proofs, all judged at the
  node's tip) is DoS 0; structure stays DoS 100 in `CheckTransaction`.
- M-4: no root helper run for a trial (mempool candidate, template, `fJustCheck`); the proof cache
  (16 entries; the files are the store), the bundle result cache (4,096) and the refusal cache are
  bounded. Open: the root is still recomputed from the whole commitment list once per connected
  block with commitments (an incremental frontier needs a helper command and state for it); the
  proof files (`<txid>.bin`, `blk-<hash>.bin`) and `PoolState::blocks` are never pruned.
- C-2 and the stale sidecar: `SaveSidecar` replaces any stored sidecar of the block (a copy without
  one removes it), a body reset deletes it (`ResetBodyStateForSubtree`), `AttachSidecar` prefers a
  stored sidecar only when it fits the block (one entry per bundle of the block, two proofs each),
  and a block is served with its sidecar only once it connected (`BLOCK_VALID_CONSENSUS`).
- Item 5: with a Yugen height, `-yugenb2verify` and `-yugenbplan` are required at startup (a file
  and a directory); on regtest they may both be left out (leaf-only suites, stub bundle proofs), with
  a warning in the log.
- Bundle workers (`-yugenbundleworkers=<n>`, default 0, at most 8): each a `yugen-leafverify serve
  --bplan <-yugenbplan>` that loads System B's root verifier once (about 9.6 GB, the plan load
  `b2verify root` repeats on every call) and answers `bundle` requests with the line the one-shot
  `yugen-leafverify bundle` prints. The node maps that line exactly as it maps the one-shot output;
  the request, the cache (`g_bundleOk`), the timeouts and where the check runs (under `cs_main`) are
  unchanged. A check waits for a free worker up to its timeout; a worker that dies, times out or
  never says READY (no plan) is a failure (`HELPER_NOT_RUN` or a timeout where it never ran), never a
  pass, and is restarted on its next use. Init starts the workers on a thread the pool owns (`StartBundleWorkers`); a check during the load waits for its worker up to its own timeout, and a worker that fails to start is started again by its next check. Interrupt ends checks waiting on a worker (`InterruptBundleWorkers`, a helper that never ran); Shutdown, after `StopNode`, joins the starter thread and kills the workers (`StopBundleWorkers`). The workers load one after another, about 14-40 s each. An answer line may be up to 256 MiB (the one-shot path reads without a cap; a 28-transfer bundle answers 125 KB). The served helper also keeps System A's bundle programs (`ba::cached`, about 1.3-1.9 s to build) for its life. With 0, a bundle check
  runs the helper, and the helper b2verify, per check as before. The served verifier is the
  `yugen-proof-b2` library the helper pins (`contrib/yugen-leafverify/PINS`), called as `b2verify root
  <plan> 2 0 <t|t0> <inout> <proof> <bstmt>` calls it; `-yugenb2verify` is still required and is
  what the one-shot path runs.
- Item 6: `YugenRelayDepth` answers 0 at once for a transaction that is neither Yugen nor has a Yugen
  ancestor in the pool (a set kept at admission) and walks at most 100 ancestors otherwise.
- Lows: `bad-yugen-leaf-weight` is a verdict when the excess is in committed bytes; bytes after
  `vtx` before activation are ignored, as upstream does, and bytes after `vtx` that do not read as a
  sidecar are ignored at any height; the regtest restriction of `-yugenteststubproofs` and the
  Vault-before-Yugen check are part of the consensus commit (the stub check also inside
  `yugen/state.cpp`).
- The classifier (`IsBundleEncoding`, N-D8): since spec 0.5.3 the first byte, `bundle_version`
  `0x80`; the structural heuristic and its misread rate (recorded in
  `doc/yugen-spec-proposal-0.5.3-envelope-kind.md`) are gone.
Tests: `qa/yugen/test_leafverify.py` (helper contract), helper unit test
`b2verify_exit_one_without_a_reject_line_is_a_failure`, gtests `Yugen.LeafEnvelopeIsFixed`,
`Yugen.LeafWeightClass`, `Yugen.PeerVerifyBudget`, and new cases in `yugen_bundle.py` and
`yugen_strip.py`.

## Review fixes (third round, 2026-11-25)
- Block size (high): `CheckBlock` measures `MAX_BLOCK_SIZE` (W2) on the block without its sidecar
  (`SER_DISK`, which never carries it); W3 bounds block and sidecar together in `yugen::ConnectBlock`.
  The 4.25 MiB message limit (`net.h`) moved into the consensus commit, so that commit alone relays a
  W3-sized block. Test: gtest `Yugen.BlockSizeExcludesSidecar` (1.99 MB block, 0.8 MB sidecar).
- Lost verdicts (medium): `yugen::ConnectBlock`'s inner state starts as a copy of the caller's, so
  it inherits the body-commitment flags; a spent nullifier, the turnstile, an anchor or a bound
  bundle proof is a verdict again (`BLOCK_FAILED_VALID`). Test: `Yugen.DoubleSpendBlockIsAVerdict`.
- Relay budget (high): the token is taken in `yugen::CheckMempoolTx`, after `CheckTransaction`, the
  structure, `PreCheckMempoolTx`, inputs and scripts and the refusal cache, just before the helper
  (`yugen::PeerVerifyScope` names the peer; no token is `yugen-verify-deferred`, re-asked in two
  minutes, never a refusal). A peer that took its share (`-yugenpeerverifyrate` / the peers that
  asked within the minute) takes a token only while one is left for each other peer that waited. A peer's
  back-off after a refusal doubles per refusal in a row, 10 s to 10 min, and restarts after 20 quiet
  minutes. Only a refusal after a token was taken (the helper's judgement) or a replay of a refused
  copy counts. A helper failure or timeout after the token (`yugen-verifier-failed`: a panic, an exit
  other than 0 and 10, a timeout) counts too: the peer's proof bytes can cause one, so a peer must not
  have the helper run for free (as it could while such a failure cleared the mark). Only a fault that
  kept the helper from running on the bytes judged nothing and does not count: a pipe, fork or exec
  failure or a temp-file write failure (`helper not run: `), the YED module cannot say which coins it
  tracks (`CoinsAtTip`), or the pool state itself fails. The refusal cache takes every refusal
  (`bad-yugen-bundle-skips` included) and a helper failure that is a verdict on the bytes (the helper
  ran and failed, or answered malformed), its reason cut to 200 characters; not a timeout or a
  `helper not run` fault (node-local, retried; `HelperResult::fault` says which, not the reason
  string), and not a helper failure outside a peer scope (`sendrawtransaction`, the wallet's
  rebroadcast). Nor is the cache read outside a peer scope: the node's own transaction is always
  checked, so neither a transient fault nor a failure a peer's copy caused ever refuses it. A helper
  exit 3 is still a verdict on the bytes even when its cause is local to this node: a missing
  `-yugenb2verify`, the helper's own temp-file write errors, b2verify's exit 2; the helper does not
  tell them apart from a failure on the input, so such a fault defers honest peers' copies until the
  tip changes (fixing the node's configuration and the next block end it). The cache is emptied
  whenever the active tip moves (`UpdateTip`, after `ConnectTip` or `DisconnectTip`, so a reorg back
  to the same tip reuses nothing), not by a block that a later check of `ConnectBlock` still refuses,
  nor by an `fJustCheck` or `VerifyDB` connect, so the same bytes replayed by other (Sybil) peers do not run the
  helper again at this tip; a copy with other proofs has another key and is judged on its own. Known
  trade-off: an attacker who exploits a difference of helper version or hardware (bytes that fail on
  some nodes only) can have honest relayers of those bytes deferred, never banned: each refused copy,
  first or replayed, is one refusal in the relayer's back-off (10 s doubling to 10 min, reset after 20
  quiet minutes), so a relayer fed such bytes is deferred for as long as they keep coming, past the
  next block. A broken local helper thus
  backs off honest peers too (a delay, never a ban score); the block path's `HELPER_SAME_BODY_DOS`
  is not mirrored here, since every peer relays the same honest leaves and a broken local helper would
  then score them all. Every refusal after the token is `BodyCorruption::Possible` explicitly (the
  proofs are outside the wtxid, N-D7), so its wtxid stays out of `recentRejects` and the refusal cache
  is keyed by the proofs too: a peer that sends a victim's leaf with corrupted proofs, or proofs that
  make the helper fail, keeps no copy with other proofs out, from any peer. A refusal by the cheap checks costs no
  verification, and an honest peer sends one whenever it answers a stale request (a leaf confirmed
  inside a bundle leaves no coin, so `AlreadyHave` misses it and the two-minute retry fetches it:
  `bad-yugen-nullifier-spent`). Counting those deferred the peer's next real transaction by two
  minutes (spend_matrix `Mempool sync failed`).
  Tests: `Yugen.PeerVerifyBudgetFairShare`, `Yugen.RefusalBackoffDoubles`,
  `Yugen.MempoolHelperFailureIsRemembered` (a second peer's copy of failing bytes runs no helper, a copy
  with other proofs does), `Yugen.MempoolModuleFaultIsNotJudged` (a node-local fault starts no back-off),
  `Yugen.MempoolLocalHelperFaultIsNotRemembered` (a missing helper binary: no back-off, not cached; a
  timeout: back-off, not cached; a failure of the node's own transaction: not cached),
  `Yugen.MempoolBundleSkipsIsRemembered`,
  rpc `yugen_stale_relay` (a helper that panics starts the back-off; the same bytes from another peer
  are refused until the tip changes, then taken; a leaf first sent with a flipped proof byte keeps no
  honest copy from another peer out).
  A malformed `ACCEPT` from the bundle helper is a helper failure (`yugen-verifier-failed`), never an
  exception.
- Orphan Yugen transactions (high, relay policy): a leaf whose transparent input names a parent the
  node does not know passed the cheap checks and stopped at the missing input, so it went to the
  orphan pool; `ProcessOrphanTx` later accepts orphans outside any `PeerVerifyScope`, and the helper
  verified its proofs with no token taken and no back-off. A Yugen transaction is no longer kept as
  an orphan (`main.cpp`, beside the shielded exclusion): it is dropped with no ban and no back-off,
  its wtxid in `recentRejects` until the next tip. An honest leaf (proofs of about 1.4 MB) is over
  the orphan pool's 100,000-byte limit anyway; a copy with short proofs is not, and reached the
  helper when its parent arrived. Test: rpc `yugen_stale_relay` (such a copy is not stored as an
  orphan and never reaches the helper).
- Helper retries (medium; revised by N-D17's second fix pass: counted per body, a pause of 600 s
  instead of "until a restart"): `HELPER_RETRIES_MAX` (5) verifier failures of one body, then the
  block is not requested (`FindNextBlocksToDownload`) for `HELPER_GIVEUP_SECONDS`, with a log line; the
  same body (block hash, sidecar and leaf proofs) failing a second time scores its sender 10 (`HELPER_SAME_BODY_DOS`), once
  per body, so a broken local helper cannot get honest peers banned.
  A leaf proof check and the registry root at connect time get the mempool timeout (at least 120 s,
  at most `-yugenverifytimeout`); a bundle and the note-tree root keep the full timeout. Test:
  `Yugen.HelperFailureRetriesAreBounded`.
- Proof store (low): no write for a trial (mempool candidate, template, `fJustCheck`), none when the
  file already holds the same proofs, and a bundle's own file is removed once its block is
  `MAX_REORG_LENGTH` deep and the block's sidecar file holds the proofs. The bundle result cache key
  includes `-yugenb2verify` and `-yugenbplan`. Tests: `Yugen.BundleTrialWritesNoProofFile`,
  `Yugen.BundleCacheKeyHasVerifierOptions`.
- Open (low, recorded with numbers): `Flush` writes the whole pool state each time (per nullifier
  68 bytes with its height, per commitment 48, per applied transfer its 232 or more bytes and txid,
  per block record about 150 bytes): about 0.5 GB at one million transfers. `ComputeRoot` passes the
  whole commitment list to the helper once per connected block with commitments (97 bytes a
  commitment as a hex line): about 190 MB a block at two million commitments. Both need state the
  helper does not keep today (a frontier command, an append-only state file), so they wait for the
  helper crate's next revision.
- Footprint: `runCommand` is upstream's again (`system()`); the fork helpers moved to
  `src/yugen/spawn.{h,cpp}` for Yugen code only, and every Yugen pipe is created close-on-exec
  (`PipeCloexec`), so a notify command's child never holds one. Residual: where `pipe2` is missing
  (macOS), a notify command forked between `pipe` and `fcntl` inherits that pipe (the window is two
  system calls, under `SpawnMutex` for Yugen forks only).
- The reset-root fix is `RestoreHeaderCommitment` (main.cpp, main.h), the shape the vault line
  carries, with its gtest `Validation.ResetBodyStateKeepsHeaderCommitment`.
- Spec 0.5.4 (approved; `doc/yugen-spec-proposal-0.5.4-bundle-envelope.md`): a bundle transaction's
  lock time is 0 and its expiry height `h_a + ANCHOR_WINDOW` for its first anchor table entry
  (`CheckLeafEnvelope`; test `Yugen.BundleEnvelopeIsFixed`, and `bundle_tx` in the functional
  tests writes it). Value balances in a bundle (§15.1 `VB` records, §15.5): built, N-D10. Open:
  kogany parity.

## B-RPC-2: `bundles` in `yugen_getblockdata` (yugen/brpc2)
RPC only; existing fields unchanged. Per bundle transaction of the block, in block order:
`{"txid", "stmt" (bstmt hex32: the helper's statement, proofs not re-checked; null if the helper
cannot say), "proof_hash_a", "proof_hash_b" (the encoding's last 64 bytes), "transfers" (n encoded),
"applied" (n not skipped, §15.6 S1), "transfer_indexes" (positions of the applied ones in
`transfers`, whose `txid` is the bundle's), "nf1" (per applied transfer), "proof_a_bytes",
"proof_b_bytes" (null if the proofs are not held), "fee_zat" (applied fees), "skipped_fee_zat"}`.
Bundled transfers have no txid of their own: the leaf transactions a bundle absorbed are matched
by `nf1` (as `gettransferstatus`). The block is read from disk on each call; `stmt` costs one
helper run per bundle (cached in process). Empty array for a block without bundles.

## Y-RPC-TX: the `yugen` object of a verbose transaction (beta6)
RPC only, read-only, no consensus change. `getrawtransaction <txid> 1`, `decoderawtransaction` and
each transaction of `getblock <block> 2` carry a `yugen` object when the transaction is Yugen
(version group 0x59474E47); any other transaction has no `yugen` key. kogany writes the same object
(`zakura-rpc` `methods/types/ycash_yugen.rs`), and its fields are those the explorer's decoder reads
(Inzyght `src/yugen/YugenDecode.h`). The shared vector `src/test/data/yugen_rpc_decode.json`
(kogany `testdata/yugen/rpc/yugen_rpc_decode.json`, byte-identical; sha256 in the PR) holds the
bytes-only object of the six transactions of the yv vectors; gtest `YugenRpc.DecodeVector` and
kogany's `yugen_rpc_decode_vector` check it, rpc `yugen_bundle_vb` the node's fields.

Every transfer, a leaf's (in the object itself) and each bundled one (in `records`), has:
`fee_class`, `fee_zat` (§2, `LEAFFEE` included), `value_balance_zat`, `amount_zat` (what crosses
the pool's edge where public: a deposit's credit to the pool, `-value_balance - fee`; a withdrawal's
payout, `value_balance`; null for a shielded transfer), `scheme` (always
`"FN-DSA-512"`: Yugen accounts sign with Falcon-512; flag `SCHEME2` is reserved and clear),
`nullifiers` (both, hex as stored, as `gettransferstatus` takes them), `anchor_slot`, `anchor_height` (§8.2 at the containing block's height, or at the next
block's for a pooled transaction; null from `decoderawtransaction`), `packages`, `memos`.

A leaf: `{"kind": "leaf-transfer" | "leaf-deposit" | "leaf-withdrawal" | "leaf-canary",
"field_bytes", <transfer fields>, "proof_a_bytes", "proof_b_bytes" (inline), "weight" (the
transaction's bytes, its proofs inline)}`. Its transparent inputs and outputs are the
transaction's own `vin` and `vout`.

A bundle: `{"kind": "bundle", "field_bytes", "statement" (bstmt hex32 as `yugen_getblockdata`'s
`stmt`; null unless mined on the active chain, or if the helper cannot say), "anchors" (table
entries), "payees" (payee table entries), "transfers", "applied" (count; null unless mined on the
active chain), "fee_zat" (the applied transfers' fees; all of them while the mask is unknown),
"skipped_fee_zat" (null unless mined), "proof_hash_a", "proof_hash_b", "proof_a_bytes",
"proof_b_bytes" (the sidecar proofs; null if not held, always from `decoderawtransaction`),
"weight" (W5: the transaction's bytes plus both proofs; null if the proofs are not held),
"records": [ {"index", "kind" ("transfer" | "deposit" | "withdrawal"), "applied" (bool; null
unless mined), <transfer fields>, "outputs": [ {"value_zat", "script" (hex), "address" (null if
the script has none)} ], "inputs" (a deposit's coins): [ {"txid", "vout", "scriptsig_bytes",
"address", "value_zat" (both null unless the node finds the spent coin's transaction in the mempool
or through `-txindex`, never by a block scan, at most 64 coins a call; never from
`decoderawtransaction`)} ]} ]}`. A mined bundle's proofs are read from its block's sidecar (they
outlive the proof store's pruning), a pooled one's from the store. The statement does not depend on
the applied mask: the helper computes bstmt (mode 0) before the mask, which only decides the pay. A
block off the active chain gives anchors at its height and its proofs, never a mask or statement.

A Yugen field that does not decode (never in a valid block) gives `{"kind": "invalid", "reason",
"field_bytes"}`; the reason text is the node's own and differs between ycashd and kogany. ycashd
writes the keys in the order listed; kogany's JSON may order them differently, so a client reads
them by name (the shared vector compares values). rpcversion: unchanged here; the field is additive to stock calls, so it is counted in
the beta6 step at integration, as B3-D5 counted beta3's (one step per run, not per change).

## Bundling is optional (rule; walk m4, 2026-11-25)

Rule: the chain's liveness and validity never depend on bundling. Bundle provers and
`yugen-bundlerd` are optional fee earners. A block with no bundle is valid, a template is built
from the mempool without waiting on any bundle, and every Yugen transfer can confirm as a leaf
within `LEAF_RESERVE` (`src/primitives/yugen.h`); the bundle limit (`miner.cpp`,
`BLOCK_WEIGHT_MAX - LEAF_RESERVE`) only caps bundles, never leaves. Removing the bundler at any
time leaves no state that blocks templates: bundles are not part of the pool state carried
between blocks, and a node rebuilds that state from blocks alone.

A miner may give bundles a head start (`-yugenleafwait=<seconds>`, default 0: off; `miner.cpp`,
mining policy, no consensus rule). A leaf transfer then stays out of this node's templates for its
first seconds in the pool, and is taken as a leaf after them whether or not a bundle came; a leaf
deposit never waits (no bundle record can carry it, §15.5). The rule above holds: the wait is
bounded, chosen by the miner, and no template waits on a bundler. Reason (fast testnet, 2026-12-02):
three transfers a bundler was proving were mined one a block as 1.41 MB leaves before their bundle
was finished, and a bundle one of whose transfers is already mined is refused whole. A waiting
leaf enters the template when it is next rebuilt (a pool change or a new tip), so it is mined up
to one block after its wait ends. Not built: peer relay of a bundle's proofs, so only the node
`submitbundle` was called on has the bundle in its templates (a pool must mine from that node).
Test: rpc `yugen_leaf_wait`.

### Leaf byte cap in the mempool (`-yugenleafpoolbytes`; lead architect, 2026-12-04)

Mempool policy, no consensus rule. A leaf is about 1.41 MB, so about 56 of them fill the 80 MB
default `-mempooltxcostlimit`, and one fits a block: a few dozen leaves crowd every pool on the
network. The per-peer back-off, the refused-before cache and `-yugenpeerverifyrate` bound the
*verification* peers can cause, not the *bytes* leaves hold; `-yugenleafwait` only affects mining.
So `AcceptToMemoryPool` caps the bytes of the pooled leaves (every Yugen transaction that is not a
bundle: transfers and deposits): `yugen::CheckLeafPoolCap`, right after the already-in-pool check,
before the inputs and the proofs, so a full leaf pool costs no proof verification and no
verification token.
- Default 16,000,000 bytes: about 11 leaves, a fifth of the default pool, and about 11 blocks of
  leaf room; `0` turns the cap off; a value below one leaf makes a bundles-only node.
- Bundles are never counted and never refused by it: bundler-first is the route that scales, and a
  bundle that supersedes pooled leaves frees their bytes.
- Over the cap a leaf is refused `yugen-leaf-pool-full` with DoS 0, as capacity, not as a verdict:
  not in `recentRejects`, not in the refused-before cache, no back-off for the peer, and not asked
  for again (a full pool must not cost repeated 1.4 MB downloads). It is taken when it arrives
  again once there is room: another peer's announcement, the wallet's resend, `sendrawtransaction`.
  The peer that sent it does not announce it twice, so from that peer alone it does not come back.
- The cap does not weigh fees (no leaf replaces another): whoever pays the fees of about 11 valid
  leaves keeps other leaves out until blocks take them. Bounded, cleared block by block, and bundles
  still enter, which is the route bundler-first wants; recorded as accepted.
- The cap applies to every path into the pool, the node's own wallet and leaves returned by a
  disconnected block included: a refused one is the wallet's to resend, or the bundler's to carry.
- `-yugenpeerverifyrate` keeps its default of 6 a minute: it is the CPU bound on proof checks and is
  spent by bundles too, which the cap does not touch; lowering it would slow bundles, and the byte
  flood it did not stop is now stopped by the cap.
Tests: gtest `Yugen.LeafPoolCapCountsLeavesOnly`, rpc `yugen_leaf_pool_cap` (a bundles-only node
takes no leaf from its peer and gives no ban score; with room for one leaf, a second is refused, a
bundle is accepted at the cap and supersedes the first, and the refused leaf is then taken and mined).

Evidence: a regtest devnet walk (2026-11-25; ycashd 27ad58ee1, yolo + stratum miner, two nodes, yewd
wallets, no bundle prover at any point):
- a) 321 blocks mined by yolo, 310 after Yugen activation (height 112); tips agree at every
  check; `getblocktemplate` 21-80 ms throughout.
- d) blocks 114..323: 210 blocks with zero Yugen transfers and bundles, all valid; turnstile
  `pool_balance_zat` 0 -> 0 on both nodes.
- b) wallet-proved shield (deposit), Yugen -> Yugen and withdrawal (`yugen_withdraw`) each mined
  as a leaf (230-240 leaf bytes, no bundle in the block); fee 255,600 zat each; withdrawal debits
  the turnstile by 2 YEC plus fee.
- c) `yugen-bundlerd` started with a leaf transfer pending and no prover, the chain mined 3
  blocks under it, a deposit queued, bundlerd SIGKILLed: both transfers confirmed as leaves,
  templates unaffected.
- e) both nodes restarted (tip and turnstile unchanged), node B wiped and resynced from genesis
  to the same tip and turnstile (1,098,722,000 zat).

Observed: each Yugen transfer confirmed one block after the block following submission. Cause
(read from code, not separately tested): yolo re-issues work only when its change key moves
(`src/template.rs` `ChangeKey`: height, target, header root, flags); the tx set is not in it, so a
transfer arriving after a job is issued waits for the next height. Not a node or bundling issue;
the fix is in yolo (a digest of template txids in `ChangeKey`, rate-limited).

## The wallet's Yugen account (yugen/account, 2026-11-25)

Design rule (decision Y-9): ycashd's own wallet has full Yugen functionality, as easy as Sapling (UX
non-negotiable). Built: `src/wallet/yugenaccount.{h,cpp}`, RPC changes in `src/wallet/rpcwallet.cpp`,
`src/wallet/rpcdump.cpp`, `src/init.cpp`.

What a user does:
- `z_getnewaddress yugen` -> the account's default short address (`yqrf…` on regtest, decision Y-15), the
  same on every call (its record is published at both hosts on each call); `z_getnewaddress yugen
  '{"onetime": true}'` -> the one-time form (short address + a fresh single-payer payment request).
- `z_getbalance <yq address> (minconf inZat)`: spendable notes (under the wallet anchor); minconf 0
  adds pending ones. `z_gettotalbalance`: `yugen` (in `total`), `yugen_pending`,
  `yugen_outgoing_pending` (queued payments to short addresses), `yugen_error` if the engine failed, and
  whether these amounts are all of it: `yugen_status`, `yugen_scanned_height`, `yugen_last_sync`,
  `yugen_sync_incomplete` (N-A6).
- `z_listaddresses` lists the account's addresses; `z_listunspent` adds rows with `"pool": "yugen"`
  (a filter of Yugen addresses lists only them; a mixed filter is refused);
  `z_listreceivedbyaddress <yq address>` lists every note with `memo` (hex) and `memoStr`;
  `listtransactions` adds `receive`/`send` rows with `"pool": "yugen"` (newest first; a send row's
  amount = notes spent - change - transfer fee); `gettransaction` answers a Yugen-only txid and adds a
  `yugen` object to a wallet transaction that is also a Yugen transfer of the account.
- `z_sendmany <yq address> [{one recipient}]`, one operation id: to a Yugen address (short, full or
  one-time) a leaf transfer from the account's notes (a short address not yet resolved is queued:
  `z_getoperationstatus` says `"pending"` until the scheduled sync resolves and sends it); to a
  transparent address (P2PKH, SLH-DSA, FN-DSA) a withdrawal through the turnstile; to a Sapling address
  a withdrawal of amount + 1,000 zat to a fresh keypool address of this wallet, then a stock
  `z_sendmany` of exactly that coin with the memo (`AllowRevealedSenders`); the result names
  `withdraw_txid` and `sapling_txid`. A memo is UTF-8 text (the engine's form); to a transparent
  address it is refused. The fee is the fixed transfer fee (255,600 zat).
- Receiving: the scheduler thread runs the engine's `sync` once per 16-block boundary after a random
  delay in [0, `-yugensyncdelay`] (default 60 s) (decision Y-16; spec §17.8 item 1): the engine's two-host
  session sends exactly its fixed number of address queries to each host (real ones for queued
  payments, the rest cover) and fetches the package buckets of every epoch since its last session;
  it retries while the hosts have not taken the boundary's snapshot. Notes are found by trial
  decryption of the note packages (hosts) and of the chain (requests, change).
- Backup: `dumpwallet`/`z_exportwallet` write `yugenseed=<hex> # yugenaddr=<address>`;
  `importwallet`/`z_importwallet` create the account from that line when the wallet has none (refused
  if it has one with another seed). `-rescan` clears the account's chain and host state (keeps seed,
  counters, issued requests, resolved addresses, queued sends); the next call rebuilds it.

Flags: `-yugenprover` (the yewd-yugen binary, already used by z_sendmany) is the engine; `-yugenwallet`
overrides it. `-yugenhosts` as before. State: `<datadir>/<net>/yugenwallet/` (`wallet.json`, the
engine's store; `ycashd-addresses.txt`, the addresses handed out).

### Decision N-A1: the engine is yewd's Yugen wallet, run as a child process per call
Options: (a) link the yew `yewd-yugen` crate into ycashd's Rust library (path dependency, cxx bridge);
(b) a child process per call, the same binary `-yugenprover` already names, as `yugen-sendbuild` does
(N-S1); (c) port keys, scan, host client and builder to C++. (c) duplicates the specification's
reference code and the wallet in a second language. (a) brings the wallet's workspace, toolchain
(1.98.1) and the vendored proof crates into ycashd's offline vendored build (the reason N-D1 keeps the
verifier out); the provers would share ycashd's address space (Y-W2 isolates them). Chosen (b): the
account is the yewd engine byte for byte (same keys, scan, host sessions, cover queries, builder,
provers); ycashd adds RPC shapes, the scheduler and backup. Costs: a process start and a chain scan
(`yugen_getblockdata` per new block) per call; the engine calls back into this node's RPC, so every
call is made with no lock held (`yugenaccount.h` LOCKING), and calls are serialised (one `wallet.json`),
so a send that is proving (minutes) delays balance calls. The engine authenticates with `-rpcuser`/
`-rpcpassword` when set (visible in `ps` on the host), else the cookie file. Reversed when the
wallet crate builds inside ycashd's vendored set: then call it through cxx, same RPC layer.

### Decision N-A2: the account seed from the wallet's mnemonic seed
`yugen_seed = BLAKE2b-256(personal "Ycash_YugenSeed_", BIP 39 seed (64 bytes))`, then the spec's
`derive_account(yugen_seed, network, 0)` (spec §4; yewd's `Account::from_seed`). The same mnemonic gives
the same Yugen addresses in any wallet applying this rule. yewd today creates its Yugen seed from 32
random bytes (`Engine::open`), so yewd must adopt this rule for the same-seed property (open item for
the wallet agent: derive from yewd's own BIP 39 seed the same way). Options: (a) this derivation;
(b) a ZIP-32-style path under the Sapling master key (ties Yugen to Sapling key code); (c) a random
seed kept only in the backup line. (a) chosen: one hash, independent of Sapling, recoverable from the
mnemonic alone. The derived seed never goes on the engine's command line: when the account
is created (wallet unlocked) ycashd writes it into a new `wallet.json` (mode 0600) and the engine
opens that. RPC credentials reach the engine as a cookie file (the node's own, or a 0600 file holding
`-rpcuser:-rpcpassword`, removed after the call). Reversed by a seed sealed in the wallet database.

(The plaintext-seed limitation recorded here before is closed by N-A5.)

### Decision N-A5: the seed at rest (yew `yewd/yugen/docs/yugen-seed-at-rest.md`, Y-W12)
The Yugen seed lives only in `wallet.dat`: record `yugenseed` in a plain wallet, `cyugenseed` (AES-256-CBC
under the master key, IV = `BLAKE2b-256("Ycash_YugenSd_FP", seed)`, the mnemonic seed's scheme) in an
encrypted one (`CCryptoKeyStore::{Set,Get,Have}YugenSeed`; `EncryptKeys` encrypts it, the crypted write
erases the plain record; `encryptwallet` ends with the stock `CDB::Rewrite`; `walletpassphrasechange`
re-wraps only the master key). Per engine call, only while unlocked, the seed goes to `yewd-yugen` on a
pipe dup'ed to fd 3 (`-seedfd=3`): never argv, env or a file. `wallet.json` holds `seed_fp` and no seed,
written 0600 atomically (tmp, fsync, rename, directory fsync). Locked: balances and listings read the
last state (no engine call, no scheduled sync); `z_sendmany` from the account and `z_getnewaddress
"yugen"` fail with -13 ("Please enter the wallet passphrase with walletpassphrase first."). Migration: a
`seed` field in `wallet.json` moves into `wallet.dat` at start (plain wallet), `walletpassphrase`,
`encryptwallet` (before encrypting; refused if it cannot) or the next call, and the file is rewritten
without it, the old content overwritten with zeros first. These never wait for a running engine call
(try-lock: the engine's RPC callbacks need cs_main). Backup unchanged: `yugenseed=` (needs unlock).
The overwrite is best effort only: on APFS (copy-on-write) and on SSDs (remapping) the old blocks may
survive until reused, so a seed that was ever in a plaintext state file must be treated as exposed to
anyone who could image the disk; no temporary or renamed copy is left (the qa test walks every file
under the data directory). Found and fixed on the way: stock `encryptwallet` left the plain
`mnemonicphrase` record in `wallet.dat` (and so in the BDB log after the restart); the crypted write
now erases it, like `yugenseed`.

Review fixes (2026-11-25; Original, the Ycash developers): (1) `-rescan` runs the migration first
(`ResetChainState` returns false and init stops with "-rescan refused" while it cannot, e.g. a locked
wallet: start without `-rescan`, unlock once, restart with it); it never drops a seed. (2) The seed
record is durable before any other copy is destroyed: `CWallet::YugenSeedDurable` flushes the BDB log,
takes a checkpoint (the environment runs `DB_TXN_WRITE_NOSYNC`), syncs `wallet.dat`, `database/` and
the data directory (`F_FULLFSYNC` on macOS), and reads the record back and compares it; only then is
the state file rewritten. (3) `WritePrivate` opens the old file first (`O_NOFOLLOW`, regular files
only), renames the new one over it, syncs the directory, and only then zeroes the old inode through
the still-open descriptor. (4) `z_exportwallet` refuses (before creating the file) when the account
exists and its seed is not available; it never writes a dump without it. (5) The seed stays in
`SecureString`/`CKeyingMaterial` on dump, import and migration (the import line and its split words
are cleansed; the state file is read into a secure buffer and the parsed seed string cleansed);
comparisons are constant time. (6) The seed pipe is created close-on-exec (`pipe2` where present,
else `pipe` + `FD_CLOEXEC` under `SpawnMutex`, which every Yugen fork holds; every Yugen child closes
inherited descriptors from 3 up; `runCommand` is upstream's, see the third review round); the
seed is framed as hex and `'\n'` and the engine reads to the newline. (7) `gettransferstatus`
matches either nullifier of a pending transfer. (8) While a locked encrypted wallet leaves a plaintext
legacy seed in the state file a warning is logged (at start, at a failed migration, hourly from the
sync thread). Test: `qa/rpc-tests/yugen_wallet_rescan.py` (imported-seed legacy file + `-rescan`,
then a spend; locked refusal; dump refusal).

### Decision N-A3: z_sendmany from the account, one call for every destination
Yugen -> Yugen and Yugen -> transparent are the engine's `send`/`withdraw`. Yugen -> Sapling is two
transactions (a Yugen transaction has no Sapling part, W-TX): withdrawal to a fresh keypool address,
then the stock Sapling send of that whole coin; the same shape as yewd's Y-W9 and the reverse of N-S3,
and as visible (the hop links the two; decision Y-10's turnstile crossing). One operation id. Yugen ->
Sapling ends at the Sapling no-deposit height (the second transaction is a deposit into Sapling): refused
at the call from then on, and an operation whose Sapling leg meets the boundary fails with the withdrawal's
txid and the transparent address that holds the coins ("Sapling no-deposit" below).

### Decision N-A4: backup by the seed line; counters on restore
The mnemonic alone restores the account (N-A2); the `yugenseed=` line also restores an account whose
seed is not the mnemonic's (an account imported from elsewhere). Finding: the engine derives a dummy
spend's nullifier from `dummy_counter`, which a seed-only restore cannot recover, so a restored
account starting at 0 would repeat an earlier dummy nullifier and have its transfer refused (the same
holds for yewd restoring from its seed). Fix here: a restore starts `dummy_counter` and `next_change`
at a random point in [2^24, 2^31). Fixed in the engine (yew yugen/seedsafe): the dummy counter is per anchor
height (spec §5.6) and a counter whose dummy nullifier the node reports mined or pending
(`gettransferstatus`) is skipped, so ycashd no longer randomises `dummy_counter` (`next_change` still is).

### Decision N-A6: the account is made and scanned without a call; an unfinished scan is not a balance
**The account.** Once Yugen is active at the node's tip, the background thread (`ThreadScheduledSync`) makes the account
of every wallet with a recovery phrase (N-A2); for a locked wallet, at the next `walletpassphrase`. It writes the Yugen
seed record (N-A5) and the state file, no other key or key counter, and lists no address until one is asked for. An
older release reads both. A state file without its seed in `wallet.dat` is taken over if it is the phrase's own account.

**The scan** holds no lock and runs one engine process at a time, in steps of `-yugenscanchunk` blocks (default 1,000, 1 to
100,000; `yugen_getinfo` shows the engine the chain up to the step's end). A step that takes over 30 s halves the next one;
one that takes 300 s is stopped and repeated with a quarter of the blocks. A stop or crash loses at most one step. The first
session with the mailbox hosts follows at once; later ones keep Y-16's schedule and delay.

**The state against the chain.** Before every engine run and every answer ycashd compares `yugenwallet/wallet.json` with its
own note tree: the tree size after each scanned block, the commitments in order, each note against the leaf at its place,
each spend. The result does not depend on how the file came to be (a run that failed after it saved, a crash, an older
release, a reorganisation, a copy). A state that differs is not final; it goes back to the fork if no Yugen output was
scanned above it, else the account is scanned again from the activation height, as with `-rescan`. An engine that keeps
block hashes goes back by itself where it sees the fork. A state of another wallet file (`seed_fp`) is never shown, changed
or scanned. The same holds for a file that the engine cannot read (a missing or repeated field, a value of another type):
no engine runs on it, and the status is `no_account` with the reason. Move the directory aside then: the account
is made and scanned again; payments still queued for a short address are not, send those again.

**What ycashd adds to the state file.** After each run and in each answer ycashd marks the notes that its own nullifier set
holds as spent, and takes a note's height and transaction from its place in the tree. A note beyond the scanned blocks (the
hosts can be ahead) is not shown.

**Outgoing tags.** The engine finds the change of the account's own payments by their outgoing tags (spec §7.5) and tries 20
beyond its counter of the period of 8,064 blocks, which a restored wallet does not have. Before each run ycashd derives the
account's tags (`src/wallet/yugentags.h`), looks for them in the blocks the engine is about to read, up to 4,096 beyond the
last one found, and sets the counter. So all change is found, and no tag on the chain is used again after a restore.

**Payments from the account.** An engine run can fail after its transfer was handed to the node (`submittransfer`). The payment
is then reported as sent, with its transaction. If the run ended while the node was still handing it on, `z_sendmany` fails with
"it is not known whether the payment was sent" and the last block that can hold it; pay again only if `listtransactions` does
not show it after that block. After the end of a run nothing it asked for is sent. If a session with the hosts ends so, the
payments still queued are taken off the queue with the same answer, and not sent again. The engine's scan
submits a transfer of an earlier run again when the node no longer knows it (it left the mempool): ycashd knows such a transfer
by its txid in the `submitted` list the state held before the run, and counts it as no payment of that run. It is never
the transaction a failed payment is answered with, and it takes no payment off the queue. The engine records a queued
payment and its transfer in one write, before it hands the transfer over. A state of an earlier engine can hold the transfer
without the payment's own record (a run that stopped in between): before each run ycashd gives such a payment its recorded
transfer (`queued` is the payment's id), so it follows that transfer and is not sent a second time.

A transfer that was handed over stays the payment until it can no longer be mined, whatever the answer was. If the node or
a bundler refuses it, `z_sendmany` of a direct payment fails with the refusal and "the transfer <txid> is followed" (a queued
payment answers its txid, below): its notes stay pending and
the engine's later scans submit the same transaction again. The transfer ends `unmined` only when it can no longer be
mined: its expiry height and 100 more blocks are scanned without it (10 blocks for a transfer the node handed to a bundler,
`doc/yugen-bundler-first.md`, "Account transfers"); then its notes are spendable again. After a failed payment that names
a transaction, pay again only if `listtransactions` does not show it after that block.

`z_sendmany` of a queued payment ends when the payment's transfer is submitted, and answers its txid: it does not wait for
the block. If that transfer ends `unmined`, the payment's record ends `unmined` too: it was not paid, and the engine does
not send it again. The finished `z_sendmany` operation does not report this, so check `listtransactions` after the
transfer's expiry height plus 100 blocks, and pay again with a new `z_sendmany`. Only a payment that still waits while its recorded transfer is `unmined` (a state of
an earlier engine) stays queued and is sent again, as a new transfer.

**One-time addresses.** A state lists only the one-time addresses its own wallet gave out, not those given out before a restore
or by another wallet with the same phrase. Before each run ycashd therefore looks itself for payments to the numbers of each
day whose addresses can still be paid, up to 256 beyond the highest paid one (spec §9.3, SPEC-62), in the blocks the engine is
about to read, and lists the paid ones for it. `z_getnewaddress` gives out no number further on (error -4 until one of the last
256 is paid and has 10 confirmations, or the next day of 1,152 blocks). So every payment to a one-time address of this release
is found, after any number of restores and with several wallets of one phrase.

The search takes about 1.2 ms per transfer on one core: 2 s for a block with 1,500 transfers, 9 s for one with 8,600, as many
as the size rule allows. It runs before the engine, in the thread that needs the scan, and holds no lock of the node except
while it copies the tags of one block (0.2 ms for 8,600 transfers), so new blocks do not wait for it. A scan step ends after 5,000 transfers
(or one block); a balance call that would need more leaves the scan to the background thread.

The engine reads the blocks after the search. `ycashd-searched.txt` names the searched blocks and the hash of the last one, from
before the engine starts until its run is checked: if that block has left the chain by then, what the engine scanned above the
first searched block is dropped and searched again, and no answer made from it in between is final.

In the first scan of an account, of every state an earlier release made, and after `-rescan`, the numbers 0 to 19 of the day are
listed too, and 20 beyond a paid one that this wallet did not give out, so that they are not given out again. An unpaid address
of another wallet with this phrase, or of the time before a restore, can still be given out a second time: both payments
arrive, but the two payers can see that they paid the same address. `ycashd-firstscan.txt` holds the progress,
`ycashd-gap.txt` the numbers ycashd listed.

Not found: a payment made more than 7 days after the address was given out (the engine's sender refuses it), and one to a number
more than 256 beyond the highest paid one of its day, which only an earlier release or other software gave out.

**`z_gettotalbalance`** adds four fields; `last_sync` and `sync_incomplete` are the engine's names.

| field | value |
|---|---|
| `yugen_status` | see below |
| `yugen_scanned_height` | the chain is scanned for the account up to this block, or null |
| `yugen_last_sync` | the hosts of `-yugenhosts` are read up to this block, or null |
| `yugen_sync_incomplete` | why the amounts may not be all (text); null with `complete` and `inactive` |

| `yugen_status` | meaning |
|---|---|
| `inactive` | Yugen is not active yet and nothing was scanned; the amounts (0) are final |
| `no_account` | no account yet, or the state file is another wallet's; the amounts are 0 and say nothing |
| `locked` | the wallet is locked, and the account is not made or not scanned to the tip; the amounts are as of the last scan and may be wrong after a reorganisation |
| `scanning` | the same in an unlocked wallet, which goes on by itself: the first scan, blocks or a host session still to be read, a state that does not hold the node's chain, or the node more than 3 blocks behind its headers |
| `incomplete` | as `complete`, but without `-yugenhosts`: payments to a short address are not found |
| `complete` | the state holds the node's chain to at most 3 blocks below the tip, and the hosts are read to the last 16-block boundary |

A client takes only `complete` and `inactive` for a balance. After every 16th block the status is `scanning` until the
session with the hosts has run (about a minute). A session reads at most 1,536 blocks and there is one per 16 blocks: after a
month offline the status is `scanning` for about 8 hours.

**`z_getbalance`** of a Yugen address gives an amount with `complete`, `incomplete` and `inactive`, and between a 16-block
boundary and its session if the hosts were read to the boundary before; payments to the short address of the last 32 blocks
can be missing then. Else it fails (-4, "the balance is not known yet"), also in a locked wallet more than 3 blocks behind.

A note spent by a transaction in the mempool, or by a transfer this node still follows, is not spendable, whatever the state
file says. Its change is counted once the payment is mined: until then the amounts, `yugen_pending` too, are lower by the
whole note, also with `complete`.

**Waiting.** An RPC call waits about 10 s for a running engine call and runs a scan of its own for at most 10 s; longer scans
are the background thread's. At most half of `-rpcthreads` wait, further calls do not: the balance and list calls answer from
the last state, `z_getnewaddress "yugen"` fails (-4, busy). The engine's calls into the node have an HTTP worker of their
own. A payment from the account is refused until the account is scanned. The lists (`z_listunspent`, `listtransactions`, ...)
do not say that they are unfinished: the newest rows can be missing. When the engine fails, the amounts are the last known
ones, with `yugen_error`.

**Backups.** Every dump of a wallet with an account has the `yugenseed=` line, marked `unused=1` if nobody can have an address
of it. An import with another Yugen seed takes the place of such an account only: the wallet's phrase was made in this data
directory (`ycashd-unused.txt`, removed before the first engine call that is not a scan), no address was given out, and the
finished scan found no note (or the account is not made yet). Otherwise the wallet keeps its account, imports and scans for
everything else, and fails with the reason. An account marked `unused=1` never takes the place of the wallet's own; the import
then succeeds and returns a `warning`. The mark is as of the dump: if that wallet was used since, restore its recovery phrase.
An account that came with a dump is not the one of this wallet's phrase: back it up with a new dump. A copy of the data
directory made before the first use passes for unused until its scan finds a payment. `importwallet` of a file with that line,
and `encryptwallet`, wait up to a minute for a running engine call (they fail at once, with nothing changed, while half of the
RPC threads wait already); `importwallet` another minute for the scan of an account it may replace.

`listtransactions` and `gettransaction` rows of the account carry `time` (and `blocktime`).

Options not taken: a scan in the node itself (a second implementation of the engine); making the account at the first
balance call (a read would write keys); a new RPC for the status (balance readers would not see it).

### Not done / open
- yewd adopts N-A2 (yew yugen/seedsafe: the signer derives it; shared vector `3a3287aa…d538c` for the phrase
  "abandon x11 about" in yewd-signer, yewd-yugen and qa/rpc-tests/yugen_wallet_encrypted.py). Same addresses
  across yewd and ycashd follow from the same seed; not run end to end through yewd.
- After a phrase restore, `z_getbalance <old address>` answers "not found" until `z_getnewaddress yugen` returns that
  address again.
- `listtransactions` merges Yugen rows by confirmations before from/count paging; `asOfHeight` omits Yugen rows; no
  `listsinceblock`/`z_viewtransaction` rows.


## Helper build

`make` (and so `./zcutil/build.sh`) builds the three helper processes and copies them next to ycashd
(`src/Makefile.yugen.include`; `--disable-yugen-helpers` skips them):

| binary in `src/` | crate | ycashd option | default |
|---|---|---|---|
| `yugen-leafverify` | `contrib/yugen-leafverify` | `-yugenverifier` | `src/yugen-leafverify` beside ycashd if present, else `yugen-leafverify` on PATH |
| `yugen-sendbuild` | `contrib/yugen-sendbuild` | `-yugenbuilder` | `src/yugen-sendbuild` beside ycashd if present |
| `yewd-yugen` | the wallet's `yewd/yugen` workspace (yew, pinned) | `-yugenprover` | none: without it the node keeps no Yugen account (N-A1) |

- Each is its own Cargo workspace with its own lock and toolchain (`rust-toolchain.toml`, Rust
  1.98.1), so it is built with the rustup `cargo` (`YUGEN_CARGO`), not ycashd's `$(CARGO)`, with
  `--release --locked` (plus `--offline` unless `--enable-online-rust`, as ycashd's Rust build),
  into one target directory, `target/yugen-helpers/`, whatever `CARGO_TARGET_DIR` says.
- Dependencies are Yugen repositories checked out at the full commits in `contrib/yugen-*/PINS`
  into `contrib/yugen-*/deps/` (git-ignored) by `contrib/yugen-pins.sh` (called by
  `contrib/yugen-*/scripts/deps.sh`): from the public URL in PINS, or from `$YUGEN_LOCAL_ROOT/<path>`
  when that is set (local development; layout `yugen-spec`, `yugen-falcon`, `yugen-proof-a`,
  `yugen-proof-b2`, `yew`). A checkout already at its pin is reused without a fetch.
  `yugen-sendbuild` and `yewd-yugen` build from the wallet (yew), whose `yewd/yugen/deps` is pointed
  at the same checkouts.
  `yewd-yugen` is built with the cargo feature `node-seed`, the one build that takes the seed ycashd
  hands it (`-seedfd=3`); yew's default build refuses it. yew's own `yewd/yugen/PINS` names older
  `yugen-spec` and `yugen-proof-b2` revisions than `contrib/yugen-sendbuild/PINS`; ycashd builds
  with its own PINS, so ycash6's revisions win.
- Offline (default configure): depends vendors the helpers' crates.io dependencies into ycashd's
  vendored directory (`depends/Makefile`, `NO_YUGEN_HELPERS=1` to skip), so the helpers build from
  a cold cargo cache; see `doc/yugen-release.md`.
- `yugen-leafverify` is built with whole-program LTO and one codegen unit (its `Cargo.toml`), and
  with its own `.cargo/config.toml` flags, since the makefile unsets `RUSTFLAGS`: `+pclmulqdq,+sse4.1`
  on x86-64 and `+aes` (which brings PMULL) on aarch64 Linux, so System B's binary-field products use
  the carry-less multiply instruction and not the software fallback (Binius64 picks its multiplier at
  compile time). **Minimum CPU:** x86-64 with PCLMULQDQ and SSE4.1 (Intel Westmere 2010, AMD
  Bulldozer 2011, or later), or aarch64 with the Cryptographic Extension (AWS Graviton, Ampere,
  Apple silicon; not the Raspberry Pi 4). On a CPU without them the helper prints
  `FAIL cpu: ...` (on stdout and stderr) and exits 3 before any check, so ycashd sees a failed
  helper, never a verdict. `b2verify` is built with the same target flags (the release build compiles it inside
  `contrib/yugen-leafverify/`, the image copies the config next to it), with its own manifest's thin
  LTO, and refuses a CPU without them the same way. ycashd probes it at start-up (`b2verify cpu`,
  `init.cpp`) and refuses to start with its answer; a `b2verify` older than yugen-proof-b2 `15a6d68`
  lacks the subcommand and is refused too, so the two are upgraded together. ycashd's start-up error then names the helper
  and debug.log has its `FAIL cpu` line. `CARGO_ENCODED_RUSTFLAGS` is unset like `RUSTFLAGS`, since
  either would silently replace these flags.
- Tests: `qa/rpc-tests/test_framework/yugen_util.py` points every Yugen test at `src/<helper>`;
  `YUGEN_LEAFVERIFY`, `YUGEN_SENDBUILD` and `YEWD_YUGEN` still override.
- Spend matrix: `qa/yugen/run-spend-matrix.sh <1-4>` runs one part of `spend_matrix.py` (optionally
  under a `$HEAVY_SLOT` wrapper), output in `target/logs/matrix-part<N>.{log,md}`.
  Its node 3 is a yewd pair: `make -C src yewd-pair` builds `yewd` and `yewd-signer` from the same
  pinned yew checkout as `yewd-yugen` and copies them to `src/` (`YEWD_BIN` overrides). It is not
  part of `make`: the yewd workspace takes git dependencies that depends does not vendor, so it
  needs the network or a warm cargo cache. The harness starts yewd under a longer datadir alias
  when its signer socket would be 97 to 100 bytes (`test_framework/kogany.py` `yewd_datadir`):
  yewd-signer binds a temporary name a few bytes longer than the socket, which overflows macOS's
  sun_path ("the signer did not start").

## Sapling no-deposit (PQREADY plan PQ-D8, PQ-D13, N-6)

(The rule was called withdraw-only up to 6.25.0-beta6; only the name and the names made from it
changed, no height and no verdict.)

From a height of its own, `nSaplingNoDepositHeight`, value may leave the Sapling pool and may not
enter it. The rule belongs to YUGEN's scope (PQ-D8) but is no upgrade: a height, with no branch ID and
no epoch, like the two steps of the PQREADY coinbase rule (doc/pqready.md). It is unset on every
network but the fast testnet, which compiles 536,224: step 2 plus 1,152 blocks, about a day at 75 s
(PQ-D29). No mainnet height. Pages that describe Yugen say "from the no-deposit height", not "from Yugen"
(PQREADY plan §4.3): between the Yugen height and this one Sapling still takes deposits.

The form is ZIP 219's, as upstream Zakura carries it from NU8 (`disabled_add_to_sapling_pool`, zakura-core
commit `e9ef67982`, "stop new value entering the Sapling pool from NU8"; it is not in kogany's pin `b44ec121d`,
which has only the Orchard counterpart `disabled_add_to_orchard_pool`): the Sapling value balance must not be
negative. Ycash keys it on its own height `W`, never on NU8 (which Ycash does not activate), and takes only that
check: upstream's companion `coinbase_has_no_sapling_outputs` is not ported, because from `B` the PQREADY
coinbase rule already refuses any Sapling output in a coinbase (rule 4). Sapling outputs stay allowed where the
transaction's own Sapling spends cover them, so a send from Sapling keeps its Sapling change and
Sapling-to-Sapling payments continue; a wallet never has to sweep whole notes.

### Cross-line contract

The consensus rule as every node line implements it (ycash6 and koganyd; ycash-dd has no Yugen and no
part in it), word for word. `W` is the no-deposit height, `B` the step 2 height of the PQREADY
coinbase rule, `Y` the Yugen height. A height that is not set is never reached (ycashd's
`NO_ACTIVATION_HEIGHT` sentinel is not a height; kogany's is an absent `Option<Height>`). `h` is the height the
rule is evaluated at: **in a block, that block's height; in the mempool (and for a block template), the
height of the next block, tip + 1.** *vb(tx)* is the signed `valueBalanceSapling` field exactly as serialized
(zatoshi: the v4 `valueBalance` field, `valueBalanceSapling` in a v5 transaction; ycashd
`CTransaction::GetValueBalanceSapling()`, kogany `tx.sapling_value_balance().sapling_amount()`, the
`sapling_shielded_data` value balance), which is the value of the transaction's Sapling spends less the value of
its Sapling outputs. It is **not** the change of the chain's Sapling value pool, which has the opposite sign.
A transaction with no Sapling spends and no Sapling outputs has vb(tx) = 0, because
`bad-txns-valuebalance-nonzero` refuses anything else first.

1. **A transaction at height `h >= W` with vb(tx) < 0 is invalid: `bad-txns-sapling-no-deposit`.**
   vb(tx) == 0 is valid under this rule, with or without Sapling outputs; vb(tx) > 0 is valid. The test is
   keyed on `W` alone: no network upgrade, branch ID or epoch enters it. **Every transaction in the block is
   examined, whatever its version group** (coinbase, vault/YED, Yugen leaf and bundle, any other); a Yugen
   transaction has no Sapling part (`bad-yugen-tx-shielded-parts`), so its vb is 0. A contextual transaction
   check: it is not repeated when the block connects. ycashd skips it, like every transaction check, only
   with `-ibdskiptxverification` (off by default) and only for blocks at or below the last checkpoint during
   initial download; kogany's checkpoint verifier skips every transaction rule up to its checkpoint. So each
   line's checkpoints must stay below `W`: neither line may add a checkpoint at or above `W` unless the
   other adds the same one. A consensus failure of the block (DoS 100). A mempool refusal scores
   no peer (ycashd DoS 0, kogany a cooldown, never a ban): `W` has no branch ID and no protocol version, so a
   peer whose tip is a block behind `W`, or a wallet resending a deposit it made below `W`, relays such a
   transaction honestly. Peer scoring is not a consensus rule; the block verdict is the same on both lines. With
   `-whitelistforcerelay` (on by default) ycashd relays such a deposit from a whitelisted peer onwards,
   since it relays every refusal scored 0 from one (`src/main.cpp`, "Force relaying tx"); the exposure is
   that of every DoS-0 refusal, and each receiver refuses the deposit in turn.
2. **Nothing else changes.** No new test on Sapling spends, Sprout (closed to deposits since Canopy,
   `bad-txns-vpub_old-nonzero`), Orchard (no NU5 on Ycash), transparent or post-quantum outputs, or Yugen
   transactions. Sapling to Yugen moves through a transparent or post-quantum hop, which is a withdrawal
   from Sapling (vb > 0).
3. **Below `W`**, or on a network without `W`, nothing changes: a Sapling deposit is valid as before,
   also between `Y` and `W`.
4. **Coinbase.** This rule adds no coinbase-specific test. From `B` the PQREADY coinbase rule
   (`bad-cb-pq-only-shielded-output`, checked first) refuses any Sapling output in a coinbase, a zero-valued
   one included, and `W >= B` (rule 5), so at `h >= W` a coinbase that pays Sapling is refused with that
   reason. From `B` no coinbase coin needs to be shielded before it is spent, so closing Sapling strands no
   coinbase coin, old or new (PQ-D13).
5. **Schedules a node refuses to start with**, binding on both lines identically (a schedule one line
   refuses and the other accepts fails the release train's parameter comparison): `W` set and `B` not;
   `W < B`; `W` set and `Y` not; `W < Y`. `W = Y` and `W = B` are allowed. (`W >= Y` is decided by the
   Yellowback lead architect, 2026-12-13: Sapling is not closed while there is no other shielded pool to
   move to. Node-local schedule validation, not consensus: a later release can relax it without a fork.)
6. **Policy that follows the rule** (not consensus; each line words its own messages). The mempool
   applies rule 1 at the next block's height. **When the block at `W - 1` connects** (the next block is
   `W`), the mempool removes every transaction with vb < 0 and its descendants; **after a reorg** whose
   next height is `>= W` it does the same. A reorg to a next height below `W` removes nothing for this
   rule (it refuses less there); nothing removed is kept aside, it is accepted again only when sent
   again below `W`. The node's block template never holds such a transaction from `W` (it is taken from
   the mempool).
7. **Known differences in reject reason** (both nodes refuse): where a transaction or block breaks this
   rule and one a line checks earlier, each names its earlier rule. ycashd checks this rule in
   `ContextualCheckTransaction` after the expired-transaction test, the version and size tests, the
   PQREADY coinbase checks and the Canopy `vpub_old` rule; the pre-NU5 `bad-tx-expiry-height-too-high`
   test, the NU5 rules and the Sapling proof and signature checks come later (so a transaction with
   `nExpiryHeight` at or above 500,000,000 and vb < 0 at `h >= W` gets `bad-txns-sapling-no-deposit`
   from ycashd).

**Shared vectors.** `src/test/data/sapling_no_deposit_vectors.json` (format
`ycash-sapling-no-deposit-vectors-1`): raw v4 Sapling transactions on regtest with their vb, Sapling spend
and output counts, and rule 1's verdict at `W - 1`, `W` and `W + 1` (`W` = 20; the same in a block and in the
mempool; every case valid with no `W`). The cases are the sign's boundary (vb = -1 invalid from `W`; vb = 0
with Sapling outputs valid; vb = +1 valid), a transparent-to-Sapling deposit, a withdrawal with Sapling
change, a Sapling-to-Sapling payment and a transaction with no Sapling part. The inputs are not real coins:
the verdict is this rule's alone, as a contextual transaction check gives it. kogany pins the file
byte-identical (`testdata/yellowback/PIN`, audit leg (c); to be added on kogany) and replays it, calling
the rule directly (the vectors' schedule sets `W` alone, which rule 5 refuses at start-up); the file changes only with the rule
(`src/gtest/test_sapling_no_deposit.cpp` writes it, and checks it in `SaplingNoDeposit.SharedVectors`).

A second file, `src/test/data/sapling_no_deposit_vectors_2.json` (format `ycash-sapling-no-deposit-vectors-2`),
holds the cases that need a schedule rule 5 accepts (PQREADY and Vault 10, Yugen 16, step 1 12, step 2 = `W` = 20)
and the whole transaction check: coinbases with a Sapling output, one of value 0 among them; Yugen-group
transactions with a Sapling part (vb below, at and above 0); vault and YED outputs beside a deposit or a
withdrawal; a vault coin spent by its owner into Sapling and to a transparent address; a JoinSplit that funds a
Sapling output, and one that takes value into Sprout beside a deposit; vb not 0 with no Sapling spend or output,
which no parser accepts; vb = 0 with an output and no spend. Each check has the verdict with `W` and without it,
and each line's own reason (rule 7). It is written and checked by `SaplingNoDepositV2` in the same test, and
pinned by kogany like the first. A replay refuses a field it does not know.

### This node

- Consensus: `Consensus::Params::nSaplingNoDepositHeight` (`src/consensus/params.h`),
  `IsSaplingNoDepositActive` (`src/main.h`), the check in `ContextualCheckTransaction`
  (`src/main.cpp`).
- Start-up (`src/init.cpp`): rule 5; regtest sets the height with `-saplingnodepositheight=<h>`
  (refused on other networks). The block tree records the height the chain was validated under
  (`saplingnodepositheight`, beside the coinbase heights' record; where that key is absent, the key of
  releases up to 6.25.0-beta6 is read, the new one is written, and the old one stays as it is; both present with
  different heights: refused, naming `-reindex`): where it differs and the chain
  holds a block at or above the smaller of the old and new heights, or there is no record and the chain
  reaches the height, the node refuses to start and names `-reindex`. Not a consensus rule.
- Mempool: `CTxMemPool::removeSaplingDeposits` (`src/txmempool.cpp`), called from `ConnectTip` at the
  block before `W` (as the Orchard soft fork's removal) and from `removeForReorg` where the next height
  is `>= W`.
- RPC: `getblockchaininfo` carries `"saplingNoDeposit": {"height": n, "nextblock": bool}` only on a
  network that has the height (no change where it is unset; rpcversion stays 14, PQ-D16).
- Mempool log: each transaction removed at the boundary or after a reorg is logged always (not only under
  `-debug=mempool`), with its txid and the number removed with it. It stays unmined: the sender's wallet keeps
  its inputs marked spent until it expires (its `expiryheight`, 40 blocks after the block it was made for by
  default, `-txexpirydelta`; this wallet has no `abandontransaction`), and the payment is then sent again to a
  transparent, post-quantum or Yugen address (pq_payment_matrix.py checks the balance comes back at expiry). Its
  descendants may belong to other wallets.
- Wallet: refused by name (`Sapling no longer accepts new funds: ... (bad-txns-sapling-no-deposit)`) where the next
  block is at or above `W`, before any proof is made: `z_sendmany` from a transparent, post-quantum or
  `ANY_TADDR` source to a Sapling address (at the call), or to a unified address whose receiver the wallet
  picks is Sapling (in the operation, `TransactionEffects::ApproveAndBuild`); a `z_sendmany` from a Sapling
  or unified source whose Sapling outputs, change included, exceed the Sapling notes it spends (in the
  operation; for a Sapling address source this cannot happen: its notes cover its payments and change);
  `z_shieldcoinbase` into Sapling, from a transparent or a post-quantum address, and `z_mergetoaddress` into
  Sapling (at the call; a merge of Sapling notes alone into Sapling is allowed); `z_sendmany` from the Yugen
  account to a Sapling address (at the call: its Sapling leg is a deposit); `yed_redeem` (and its VOID
  release), `yed_claim` and `yed_withdrawbond` with a Sapling `to` (`bad-address: to: Sapling no longer accepts new funds
  ...`, at the call, before any carrier or coin selection; `src/rpc/yellowbackwallet.cpp`, since
  `src/yellowback` is shared byte for byte with ycash-dd). `yed_sweepcarriers` never pays Sapling. Sapling to transparent, post-quantum or Yugen sends, with
  Sapling change, are unchanged.
- Change from `W`: a source that can hold transparent coins and Sapling notes together (a unified address or
  viewing key) sends its change to its transparent receiver instead of Sapling where the Sapling notes it
  spends might not cover the change (the bound leaves out the fee, so it errs towards transparent). Where
  the privacy policy allows transparent change and the key has a transparent part, the wallet therefore
  never refuses on change alone a send the node would accept; otherwise the change stays Sapling and such a
  send is refused by name. The change address is chosen once, at the first coin selection (unreachable on
  Ycash today: no unified address or viewing key can be a source). A Sapling address's change stays at that address, a transparent address's is
  transparent, and unified accounts need NU5, which Ycash does not activate.
- Yugen to Sapling across `W`: the Sapling leg is a second transaction made after the withdrawal (for a
  bundled withdrawal, after its bundle is mined). If the boundary passes meanwhile, the Sapling leg is
  refused and the operation fails with the withdrawal's txid and the wallet's own transparent address that
  holds the coins (spendable there, with no manual key steps); a Sapling leg accepted just before `W` and
  dropped at the boundary leaves them at that address too.
- `-migration` (Sprout to Sapling): makes and sends no batch whose block is at or above `W`, logged once;
  Sprout funds leave with `z_sendmany` to a transparent or post-quantum address.
- Tests: `src/gtest/test_sapling_no_deposit.cpp` (rules 1 to 3, the sign's boundary, the mempool removal
  with a descendant, and the shared vectors), `src/test/sapling_no_deposit_params_tests.cpp` (the compiled heights and the record's
  two keys), `qa/rpc-tests/sapling_no_deposit.py` (before, at and after
  `W`, the boundary in both mempools, the wallet refusals including a unified address, the Yugen account and
  a post-quantum coinbase, a real Sapling change note, the stranding test with step 2, a reorg across `W`,
  and three bundled deposits into Yugen after `W`: from the Sapling withdrawal's transparent coin, from a
  legacy coinbase coin taken to transparent, and from a post-quantum coin),
  `qa/rpc-tests/sapling_no_deposit_heights.py` (rule 5 and the changed-height guard). Both scripts
  need the Yugen verifier helper (the first also the account engine and TEST-ONLY bundle proofs) and run in
  the Yugen job.

### Operators and releases

`W` has no branch ID, so it ships in a mandatory release well before the height, together with `B`: a node on
an older release would accept a block at or above `W` that holds a Sapling deposit and keep relaying deposits
(an upgraded peer scores each one DoS 10). A node that reaches `W` on an older release and is then upgraded
validates the chain again with `-reindex` (the start-up guard says so; `-reindex-chainstate` is not enough,
because it does not run the contextual checks again). Pools and wallets pay transparent, post-quantum or
Yugen addresses from `W` (doc/pool-operators-pq-payouts.md, doc/yellowback-mining.md).

### The four-part check and the in-tier answer

DigiByte has no shielded pool and so no rule on a pool's inflow; nothing is ported. The reference is
Zcash's own form as Ycash carries it: Canopy closed Sprout to deposits with one contextual test of each
JoinSplit's `vpub_old` (`ContextualCheckTransaction`, `src/main.cpp`), keyed on an upgrade; and upstream
Zakura closes Sapling from NU8 with a test that the Sapling value balance is not negative (ZIP 219,
`disabled_add_to_sapling_pool`, zakura-core `e9ef67982`; kogany map §3d). The
Ycash equivalent is `ContextualCheckTransaction` with the block's height, which lacks an upgrade for this
rule (W is a height without a branch ID, PQ-D13). So the adaptation is one height-gated test of
`valueBalanceSapling` beside the Sprout one, a start-up order of the heights, and the mempool's removal at
the boundary.

In-tier: a height-gated check of a field every Sapling transaction already commits to; no opcode, no
transaction field, no state. Nothing cheaper expresses it: no script sees the Sapling value balance, and
a policy rule would not bind miners. Given up for the smaller footprint: a uniform "from Yugen"
statement (one more height per network), and any carve-out for coinbase coins (option B of §4.3, refused:
it would leave Sapling open for as long as legacy coinbase exists).

## Design decisions referenced in the code (Y-n)

Numbered decisions of the Yugen node design, cited in comments as "decision Y-n":
- Y-3: ycash-dd (the v4.5.0 line) recognises the Yugen upgrade and refuses Yugen transactions and
  blocks after activation; ycash6 is the full Yugen line.
- Y-6: the Yugen RPCs are rpcversion 12; rpcversion 13 since 6.23.0-beta5 (free movement: the pool cap fields, the coinbase template's record run);
  rpcversion 14 with the PQREADY coinbase rule (doc/pqready.md; no `yugen_*` shape change, the constant follows `yed_getinfo.rpcversion`). rpcversion 15 with the
  post-quantum features of 6.25.0-beta7 (doc/yellowback-rpc.md; again no `yugen_*` shape change).
- Y-9: Yugen is as easy to use as Sapling: (a) one "Yugen address" in every wallet interface, the
  wallet choosing static address or payment request; (b) `z_sendmany` builds a Yugen payment directly
  in one transaction from transparent (ECC, SLH-DSA, Falcon) coins, and Sapling <-> Yugen is one user
  action with the transparent hop done by the wallet.
- Y-10: the turnstile is enforced (spec §7.9 rule 4, §13.3.2): the pool balance is tracked and
  enforced, including between Sapling and Yugen.
- Y-13: the old test address strings (`yug1…`, `yugreq1…`) are refused everywhere.
- Y-14: every Yugen address carries "q": Falcon-512 `yqf` (mainnet), `yqtf` (testnet), `yqrf`
  (regtest); Falcon-1024 `yqk`/`yqtk`/`yqrk` reserved and refused until enabled.
- Y-15: the address shown by default is the 66-character short Yugen address; a one-time option
  gives the address plus a payment request.
- Y-16: wallets follow the spec's fixed sync schedule (every 16 blocks, cover queries, spec §17.8);
  a payment to a short address is pending until the next sync.
- Y-18: Yugen ships on its own branch and version line (6.23.x); parity: ycash6 and kogany agree on
  every block, ycash-dd agrees up to Yugen activation and refuses Yugen after it.

Activation: Yugen has no mainnet or testnet height; regtest activates it with `-nuparams`, and it
requires Vault active at or below its height. Transaction format (N-TX): the Yugen version group
(`YUGEN_VERSION_GROUP_ID`, ASCII "YGNG") is nVersion 4 with the Yugen field; its signature hash is
ZIP-243 extended by `hashYugen` over the transfer bytes.
