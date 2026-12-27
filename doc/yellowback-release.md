# Releasing ycashd with Ycash Yellowback (YED)

How a tagged version of this fork (`boyfromcave/ycash6`) becomes a GitHub release with one binary
package per platform, in the layout of upstream Ycash's releases
(<https://github.com/ycashfoundation/ycash/releases>). This branch, `upgrade/vault`, carries the
vault upgrade (a network upgrade, `UPGRADE_VAULT`, branch ID `0x6d5b7a31`) and releases the
**6.22.x** series; the `harden/yellowback` branch, which needs no network upgrade, releases
**6.21.x**. The automation is
[`.github/workflows/yellowback-release.yml`](../.github/workflows/yellowback-release.yml); this file
is the procedure around it.

## What a release contains

| Asset | Built on | Tier |
|---|---|---|
| `ycashd_v<V>_linux_x86_64.tar.gz` | ubuntu-22.04, native (glibc 2.35 floor) | 1 |
| `ycashd_v<V>_linux_aarch64.tar.gz` | ubuntu-22.04-arm, native | 1 |
| `ycashd_v<V>_macos_aarch64.tar.gz` | macos-15, native, `MACOSX_DEPLOYMENT_TARGET=11.0` | 1 |
| `ycashd_v<V>_windows.zip` | ubuntu-22.04, cross (`HOST=x86_64-w64-mingw32`, llvm-mingw from depends) | 1 |
| `ycashd_v<V>_ubuntu_18.04_x86_64.tar.gz` | `contrib/legacy-glibc-build` (18.04 image, glibc ≤ 2.27) | 2 |
| `ycashd_v<V>_macos_x86_64.tar.gz` | macos-15-intel, native | 2 |
| `ycashd_v<V>_<platform>.spdx.json` | an SPDX SBOM of each package (syft) | |
| `SHA256SUMS` | the sha256 of every package and SBOM | |
| `SHA256SUMS.cosign.bundle` | a keyless Sigstore signature of `SHA256SUMS` | |
| `SHA256SUMS.minisig` | the Yellowback lead architect's minisign signature of `SHA256SUMS`, added on the draft (below) | |

Each package is a directory `ycashd_v<V>_<platform>/` holding stripped `ycashd`, `ycash-cli`,
`ycash-tx`, `ycashd-wallet-tool` (`.exe` on Windows) and `COPYING`. No zk parameters ship or need
fetching: 6.20.0 builds the Sapling parameters and the Sprout verifying key into `ycashd`. Tier 1 must build and pass its smoke test for a
release to be drafted. Tier 2 jobs may fail; their asset is then missing from the release.

Every build runs `qa/yellowback-release-smoke.sh` on the packaged binaries: each binary's version
banner must be `v<V>`, and a throwaway regtest node must start on the vault upgrade, create a YED
attestor set, restart naming it (so Yellowback is live), answer `getnetworkinfo` and `yed_getinfo`
(`rpcversion` equal to `YELLOWBACK_RPC_VERSION` in `src/rpc/yellowback.cpp` of the same tree; upgrade active), and stop. The Windows `.exe` files are run on windows-latest
(version banners only). The 18.04 package's smoke test runs inside an `ubuntu:18.04` container,
which also proves its glibc floor.

There is **no separate mining-pool package** (see "Mining pools" below).

Binaries are not code-signed, as upstream's are not, and builds are not reproducible (the inherited
gitian descriptors are not maintained; Guix builds are a mainnet-launch item, testnet plan T-11).

## Signatures and provenance (testnet plan §5.2, T-6)

In plain words: anyone can check that a download is the file this repository's release workflow
built, and that the Yellowback lead architect vouched for it, without trusting the download site.

- **Build provenance.** Every package, every SBOM and `SHA256SUMS` carries a GitHub build
  provenance attestation (SLSA build level 2), checked against the release workflow at the tag:

  ```
  gh attestation verify <file> -R boyfromcave/ycash6 --source-ref refs/tags/v<V> \
    --signer-workflow boyfromcave/ycash6/.github/workflows/yellowback-release.yml
  ```

  Without `--source-ref` the check also accepts a proving run's files (attested at a branch).
- **Keyless cosign.** `SHA256SUMS.cosign.bundle` signs `SHA256SUMS`; its certificate names this
  workflow at the tag:

  ```
  cosign verify-blob --bundle SHA256SUMS.cosign.bundle \
    --certificate-identity https://github.com/boyfromcave/ycash6/.github/workflows/yellowback-release.yml@refs/tags/v<V> \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
  ```
- **The Yellowback lead architect's minisign key** (key id `02C923A6C593AF18`, public key
  `RWQYr5PFpiPJAigk86vf89bPYrJCXj5tskgRAPRYFsEXyciZo8dveOGQ`, also ycash-infra
  `keys/ycash-release.pub`) signs `SHA256SUMS` on the draft. The signature is not made here: the
  private ycash-ops repository's `sign-release` workflow (repo `ycash6`, tag `v<V>`, asset
  `SHA256SUMS`) checks the file's provenance, signs it, verifies the signature against the pinned
  key and uploads `SHA256SUMS.minisig`; its `scripts/sign-release.sh` does the same by hand. Check:
  `minisign -Vm SHA256SUMS -P RWQYr5PFpiPJAigk86vf89bPYrJCXj5tskgRAPRYFsEXyciZo8dveOGQ`.
- **SBOMs.** `ycashd_v<V>_<platform>.spdx.json` lists what syft finds in each package. The C++
  depends are linked statically and carry no metadata syft can read; the Rust crates are pinned in
  the tag's `Cargo.lock`.

The draft release's notes carry these commands, after the notes of step 2.

## Version numbers

`configure.ac` encodes the stage in `_CLIENT_VERSION_BUILD`: 0–24 is `-beta<BUILD+1>`, 25–49 is
`-rc<BUILD−24>`, 50 is the final release, above 50 is `-<BUILD−50>`. `src/clientversion.h` carries
the same four numbers. There is one release series per node line, and the release workflow refuses
a tag from the wrong one (it tells them apart by `src/vault/`):

- **6.22.x** — this line, `upgrade/vault`: the vault upgrade and YED as its rule module.
- **6.21.x** — the `harden/yellowback` line, the fallback that needs no network upgrade.
- **6.24.x** — the Yugen line, `upgrade/yugen` (`src/yugen/`; 6.23.x until beta5; `doc/yugen-release.md`).
- **6.25.x** — the PQREADY line, `upgrade/pqready` (`src/yugen/` and `UPGRADE_PQREADY` in
  `src/consensus/params.h`): the PQREADY slot before Vault (`doc/pqready.md`), with Vault and Yugen.
  It packages as the Yugen line. Without a pairing tag, a strict proving run compares with ycash-dd's
  `upgrade/pqready`, not its `upgrade/vault`. 6.25.0-beta6 is MINOR 25, REVISION 0, BUILD 5; 6.25.0-beta7 is BUILD 6.

Both are minor bumps over 6.20.0 because 6.20.x patch numbers belong to the upstream 6.20 line
(miodragpop/ycash).

| Release | MINOR | REVISION | BUILD | Tag |
|---|---|---|---|---|
| 6.22.0-beta1 | 22 | 0 | 0 | `v6.22.0-beta1` |
| 6.22.0-beta2 | 22 | 0 | 1 | `v6.22.0-beta2` |
| 6.22.0-beta3 | 22 | 0 | 2 | `v6.22.0-beta3` |
| 6.22.0-rc1 | 22 | 0 | 25 | `v6.22.0-rc1` |
| 6.22.0-rc2 | 22 | 0 | 26 | `v6.22.0-rc2` |
| 6.22.0 | 22 | 0 | 50 | `v6.22.0` |
| 6.22.1 | 22 | 1 | 50 | `v6.22.1` |

`configure.ac` is in the frozen set. `qa/yellowback-audit.sh` allows exactly the four
`_CLIENT_VERSION_*` defines to change there and fails on any other line.

## Procedure

For a 6.25.x release read `upgrade/pqready` for `upgrade/vault` in the steps below, on ycash6 and on ycash-dd: ycash-dd's
guard accepts the 6.25.x pairing tag `vault-params/v<V>` and compares with ycash6 `upgrade/pqready` while `v<V>` does not
exist.

1. **Bump the version** on a branch off `upgrade/vault`: the four numbers in `configure.ac`
   and `src/clientversion.h`, plus the title line of `README.md`. Run `qa/yellowback-audit.sh`.
2. **Write the notes** at `doc/release-notes/release-notes-<V>.md`. The release job refuses to run
   without them. Start from the previous one.
3. **Proving run (dry run).** Push the branch and merge it to `upgrade/vault` once `yellowback tests`
   is green. Then run the workflow by hand on `upgrade/vault`:
   `gh workflow run yellowback-release.yml -R boyfromcave/ycash6 --ref upgrade/vault` (input
   `strict`, default true). A strict dispatch refuses exactly what the tag would (the version and
   line, the stage rules, Vault parity with ycash-dd's pairing tag, or with ycash-dd `upgrade/vault`
   while that tag does not exist), builds depends from source as the tag does (no cache; only
   `strict=false` restores one), builds and smoke-tests every package, signs `SHA256SUMS`
   (identity: the branch), and its `release-dry-run` job checks the signed set and the notes file
   and prints the release the tag would create. It never creates a release: that job runs
   on a pushed tag only, and a dispatch on a tag ref is refused (it would sign with the tag's
   identity). `release-dry-run` runs only when strict. Download and spot-check at least one
   package. Then prove the qualification on the same artifacts ("Release candidates" below).
4. **Release train.** Add `releases/v<V>.yaml` to the workspace (`boyfromcave/yellowback`,
   its `releases/README.md`) by pull request: every component at the commit this release is
   qualified with, ycash6 at the commit you are about to tag (it may be ahead of the dry run's
   commit by test, doc and workflow changes only). Its `release-train` check must pass.
5. **Tag and push**, ycash-dd's pairing tag first (Network parameters, below):
   ```
   git tag -a v<V> -m "ycashd v<V> (Yellowback)" <commit>
   git push origin v<V>
   ```
   The `version` job fails if the tag differs from what `configure.ac` renders, if it is not a
   6.22 version, or if the rules of its stage fail.
6. **Draft, then qualification.** The workflow drafts the release (pre-release for
   `-rc`/`-beta`) with every package, SBOM, `SHA256SUMS`, `SHA256SUMS.cosign.bundle` and the notes
   from step 2. Then qualify it from the workspace (below) and wait for its record.
7. **The lead architect's signature.** In ycash-ops: Actions → *sign-release* → repo `ycash6`, tag `v<V>`,
   asset `SHA256SUMS`. It checks the provenance, signs and uploads `SHA256SUMS.minisig` to the draft.
8. **Testnets (release candidates; manual, from ycash-ops).** Deploy the rc image to
   testnet-yb-fast, then testnet-yb-slow; testnet-legacy runs the same rc with Vault off (below).
9. **Publish** the draft by hand once the testnets hold.

A bad tag is fixed with a new number, never by moving a published tag; a red `rc-qualify` also
means a new rc number.

## Release candidates (testnet plan §5.3, Revision 3)

In plain words: a release candidate is tested as released, with every other Yellowback program, and
then run on the three practice networks before anyone is asked to install it.

**Qualification.** The harness lives in the workspace repository, not here (beta3 process
requirement P-1): [`boyfromcave/yellowback` `qualify/`](https://github.com/boyfromcave/yellowback/tree/upgrade/vault/qualify)
and its `rc-qualify.yml`, with the release trains beside it in `releases/`. A fix to the harness
moves the workspace's commit, never this repository's, so the commit under qualification stays
put; every record names both (`commit`, `harness_commit`). Its README has the commands, the steps
and what a pass is. In short:

1. the node's own suites, tier `all`, at the commit (`gh workflow run yellowback-tests.yml -R
   boyfromcave/ycash6 --ref v<V> -f tier=all`): step 1 of the qualification is this run, by id;
2. `gh workflow run rc-qualify.yml -R boyfromcave/yellowback --ref upgrade/vault -f
   train=releases/v<V>.yaml -f node_suites_run=<id>`; before the tag, add `-f proving_run=<id>`
   (the strict dry run of step 3; the train's `ycash6.commit` is the commit the tag will be cut
   at, the built one or ahead of it by `qa/`, `doc/`, `.github/` files the release build does not
   read).

It takes the files of the release (or of the proving run), checks `SHA256SUMS`, the cosign
signature and the build provenance, and runs every client at its train pin against the package,
ycash-dd nodes beside it and the ceremony rehearsal, with this repository's own tools (the devnet,
the attest agent, `contrib/testnet/ceremony`, `qa/rpc-tests`) read at the train's commit. Its
record `rc-qualify.json` is attached to a draft release as `rc-qualify-<run id>.json`. Step 5, the
24-hour canary from rc2 on, needs the live testnet and is part of the deploy below.

**Testnets (manual gate; deploys run from the private ycash-ops).** After a qualified record and
the Yellowback lead architect's signature:
1. Build the rc's node image at the tag's commit (ycash-infra `node-image`, until the release image
   of §5.5 exists) and pin its digest in ycash-ops.
2. ycash-ops *deploy*: network `yb-fast`, action `upgrade`. Watch it: no fork, no state-hash
   divergence between our nodes, peers kept; from rc2 on, the 24-hour canary.
3. Then network `yb-slow`, the soak the gates read. The rc that first sets testnet-yb-slow's
   `UPGRADE_VAULT` height rehearses the activation there; its attestor set is created after the
   activation and named by a later rc.
4. Network `legacy` runs the same rc with Vault off (no height, ever): the upgrade code, inactive,
   must not change today's rules.
5. Publish the pre-release. A failure at any point means a new rc number.

## Mining pools (the former "wr" build)

Upstream's `_MINING_POOLS_ycashd_wr_*` packages were a "witness rework" build. For pools, it added
wallet transaction deletion, a witness-cache rework and Sapling note consolidation. In ycashd
6.20.0 these became runtime options of the one binary, all off by default (miodragpop commits
`ae23774b3`, `9aa430aa3`). The witness-cache half was dropped as obsolete. A pool runs the normal
package and sets:

| Option | Effect |
|---|---|
| `-deletetx=1` | periodically purge fully-spent, deeply-confirmed wallet transactions |
| `-deletetxinterval=<n>` | purge every n blocks (default 2000) |
| `-keeptxfornblocks=<n>` | minimum depth before purge (default 10000) |
| `-keeptxnum=<n>` | always keep the n newest transactions (default 200) |
| `-deletetxconflict` | also purge conflicted/expired transactions (default on under `-deletetx`) |
| `-bdbcache=<MiB>` | BerkeleyDB cache for large wallets (1..1024) |
| `-consolidation=1` | sweep many small Sapling notes of an address into one (built at height ≡ 45, committed at ≡ 49 mod 100) |
| `-consolidatesaplingaddress=<zaddr>` | restrict consolidation to these addresses |

Deleted transactions are recorded as `extx` tombstones in `wallet.dat`, so a rescan does not
re-add them. A wallet opened by an older build loses the tombstones.

**With Yellowback.** Yellowback's balances, coins, positions and confirmed history come from the
Yellowback index and `<datadir>/yellowback/`, never from `wallet.dat`, so a purge does not touch
them. `qa/rpc-tests/yellowback_wr_flags.py` runs a Yellowback wallet with all of these options on.
It covers consolidation racing Sapling-funded mints in both directions, purges under open
positions, a restart, and redeeming afterwards. One accepted difference: under
`-deletetxconflict`, a purged *expired* Yellowback transaction is no longer listed as `"expired"`
by `yed_listtransactions` / `yed_gettxinfo`. It never confirmed, so it left nothing in the index;
the operation is simply re-run.

A second accepted difference: a consolidation batch takes a random 10–44 notes, so it can hold
every note of an address. While it is unconfirmed, a Yellowback operation funded from that address
is refused with `insufficient-yec` (never built on a note the mempool already spends) and goes
through one block later. A pool that funds Yellowback from a Sapling address should list only its
other addresses with `-consolidatesaplingaddress`.

Pools reach the node only through the stock mining RPCs (`getblocktemplate`, `submitblock`), which
none of these options affect.

## Network parameters (the UPGRADE_VAULT height and the YED attestor set)

Yellowback is live on a network from its `UPGRADE_VAULT` activation height (`src/chainparams.cpp`)
once that network names its YED attestor set (`attestorSetId` in `src/yellowback/params.cpp`). Both
are consensus parameters, so they ship only in a release, never as an operator flag. Neither is set
on mainnet yet: they are set by the release that passes the launch gates. The re-forked testnet
(testnet plan §2.1, §2.2) has three compiled-in profiles (`-testnet -testnetprofile=fast|slow|legacy`,
Revision 3). testnet-yb-fast has a placeholder height (510,400) and no set: its launch ceremony fixes
the height and creates the set, and its rc1 names it (until then R7 refuses a tag). testnet-yb-slow
has neither until its first rc sets both. testnet-legacy never activates Vault. testnet-yb-slow and
testnet-legacy are shadow forks of mainnet (`doc/yellowback-testnet-shadow-fork.md`): a tag needs
their split height H_S (`TESTNET_SHADOW_SPLIT_HEIGHT`) and their own branch IDs (R8).

When setting them in a release:
- The activation height leaves time for every node to upgrade: a node that has not upgraded by
  then stops following the chain. Take the tip from a live node or
  <https://explorer.ycash.xyz/api/v1/network/info>, and leave slack for the time between the
  commit and the tag.
- The attestor set must exist on chain before the release can name it.
- Set the same Vault parameters on `ycash-dd`. Tag `ycash-dd` `vault-params/v<V>` first. Its guard
  (`.github/workflows/yellowback-release-guard.yml`) runs `qa/yellowback-release-heights.sh` and
  refuses the tag unless the version is a 6.22.x release version and the rules of its stage hold
  (below). It also refuses any compared Vault field that differs from ycash6 (`v<V>` when that tag
  already exists, otherwise `upgrade/vault`). Prove it before tagging: dispatch the guard on
  ycash-dd `upgrade/vault` with `-f release_version=<V>`; it checks that commit exactly as the tag
  would be checked (without the input a dispatch only warns).
- Then tag ycash6 `v<V>`. This release workflow refuses the tag when `vault-params/v<V>` is
  missing on ycash-dd, when the stage's rules fail, or when any compared Vault field differs
  (`qa/yellowback-release-heights.sh --release-version <V>`). A `workflow_dispatch` run (the
  proving run, `strict` by default) applies the same rules, comparing with the pairing tag when it
  exists, else with ycash-dd `upgrade/vault`; with `strict=false` it only warns.

The rules (audit W3-P-1; testnet plan §5.1, T-8):

| Rule | What it requires |
|---|---|
| R1 | a positive mainnet `UPGRADE_VAULT` activation height |
| R2 | a non-zero mainnet attestor set (`MainParams` `attestorSetId`) |
| R3 | mainnet `UPGRADE_VAULT.nProtocolVersion` above 270013, the live network's protocol version |
| R4 | `PROTOCOL_VERSION` at least that value |
| R5 | `MIN_PEER_PROTO_VERSION` at or below 270013 (never the Vault version: it would refuse every stock peer before activation) |
| R6 | mainnet `pqFalconHeight` 0 |
| R7 | per testnet profile, the height and that network's own attestor set both set or both unset; testnet-legacy never has a height |
| R8 | the shadow forks (testnet-yb-slow, testnet-legacy): their split height H_S set, and branch IDs of their own after it, distinct from each other and from mainnet's, slow's Vault ID included |
| R9 | testnet-yb-fast's development-fund mandate end (`TESTNET_FAST_YDF_MANDATE_END_HEIGHT`, beta3 item 5) set and not the provisional 600,000 the tree carries until the release-candidate cut, which sets it to the fast-testnet tip plus 400 blocks (B3-D4; `qa/yellowback-vault-params.py`). Binds every tag from 6.22.0-beta3 on, betas included: a beta is what the fast testnet runs, and one that kept 600,000 would never end the mandate there. The 6.22.0-beta1 and -beta2 tags predate the rule and stay valid |
| R10 | the release notes the tag publishes (`doc/release-notes/release-notes-<version>.md`; on ycash-dd, the `Changes in <version> (ycash-dd tag …)` section of `doc/release-notes.md`) exist and hold none of the cut's placeholders (`set at the release candidate`, `<HEIGHT`, `<YEW COMMIT`, `<H_END>`, `TO CONFIRM`, `placeholder`, `TBD`): the release job publishes them as they are (`qa/yellowback-vault-params.py notes`). Binds wherever R9 does, given the version |
| R11 | a network with an `UPGRADE_VAULT` height has an `UPGRADE_PQREADY` height at or below it |
| R12 | from 6.25.0-beta7 on: testnet-yb-fast's first-use height of the post-quantum features (`nPQFeaturesUseHeight`) above 536,224 and its `nPQFeaturesProtocolVersion` exactly 270400; mainnet, testnet-yb-slow and testnet-legacy name neither, nor a Bonsai height |

Which rules a tag needs depends on the stage its version names:

| Tag | Required | Not required |
|---|---|---|
| `v6.22.N-betaM` | parity with ycash-dd, the mainnet set maturity, the 6.22 line; testnet-legacy without a height; R8's branch IDs; R9 and R10 from 6.22.0-beta3 on; R11; R12 | heights (H_S included), sets, protocol version |
| `v6.22.N-rcM` | the above; R3–R6; R7 for the testnet: testnet-yb-fast's height **and** set; testnet-yb-slow's set only with its height (a height alone is its pending activation, T-15); mainnet's height and set both or neither; R8 (H_S and the checkpoint at H_S set); R9–R12 | R1 and R2: mainnet's height and set stay unset on an rc unless the Yellowback lead architect sets both |
| `v6.22.N` (final) | R1–R12 | — |

`qa/yellowback-release-heights.sh` reads the stage from `--release-version` (or `--stage`); with
neither it applies the final rules, the strictest.

**Protocol version (taken with rc1, T-8; upgrade plan P8 part D).** `UPGRADE_VAULT.nProtocolVersion`
is 270200 on main, every testnet profile and regtest, and `PROTOCOL_VERSION` is 270200, on both
lines. `MIN_PEER_PROTO_VERSION` stays at the live floor (270013 here; 170002 on ycash-dd, which R5
allows). Before Vault activates nothing changes for peers. Once Vault is the current epoch a node
disconnects a peer below 270200, so the testnets are the first place the epoch gate drops a stale
peer: a drill before mainnet.

| Network | `UPGRADE_VAULT` height | `attestorSetId` | Set in |
|---|---|---|---|
| main | unset | unset | not yet: the release that passes the launch gates |
| test, profile fast | 510,400 (placeholder, N1) | unset (`TestFastParams`) | its launch ceremony; its rc1 names the set (an rc refuses to tag until then) |
| test, profile slow | unset (branch ID `0xe1f1cc08`, its own) | unset (`TestParams`) | its first rc sets the height, about a week of blocks after the split (T-15); a later rc names the set, created after the activation |
| test, profile legacy | never | none | never: the control network, YED off |

| Shadow fork (slow, legacy) | Value | Set in |
|---|---|---|
| H_S, `TESTNET_SHADOW_SPLIT_HEIGHT`, and the checkpoint at H_S, `TESTNET_SHADOW_SPLIT_HASH` (`src/chainparams.cpp`) | 3,079,999, `000005030be4…e4bef` (lead architect, 2026-11-04) | from the mainnet history harvest (`mainnet-prefix-v1`) |
| `UPGRADE_SHADOW` branch ID | slow `0x57a24d5d`, legacy `0x35706728` | fixed (`src/consensus/upgrades.h`) |

Release notes for the vault rules tightened on 2026-10-12 (audit 01/V-1, 01/V-5, 01/N-1, both node lines):
- **S-0 and V-1's APP clause are retroactive on private chains.** They apply from the activation
  block, so a regtest, devnet or kind chain built by an earlier build that holds a template spend of
  a pre-activation coin, or a V with an APP branch on a tag no module governs, fails the vault
  database's replay on restart (the error names the cause) and a fresh node splits from it: restart
  such a chain from scratch. Mainnet has no activation height, so nothing there changes; the re-forked
  testnet starts after these rules.
- **`-prune` keeps every block from `H_V − 288`** wherever `UPGRADE_VAULT` has an activation height
  (the vault prune floor, which replaced audit 01/N-1's refusal; `doc/vault-rpc.md`). A node that
  pruned before its network set a height starts normally on the release that sets it, and keeps
  every block from the floor on; a datadir that lacks one (pruned past the floor by an earlier
  binary) is refused at start-up and recovers with `-reindex`, which re-downloads the chain.

## Parameter changes

A YED parameter set is consensus from the activation height and has no end height: there is no
sunset, no renewal release and no freeze. Changing a consensus value is a network upgrade like any
other, coordinated through a new consensus branch ID. Until one ships, a defect is contained by the
rules themselves: a claim at a wrong price is cancelled by the YED attestor set within
`CLAIM_DELAY`, and an owner can always redeem by the owner branch.

## Release notes: plain-YEC post-quantum addresses (`sq…`)

The quantum line's releases (D-Q-20) carry the chain-wide `sq…`/`tq…`/`rq…` address. Say in the
release notes:

- **Inputs spending PQ coins name their address** (since beta3, item 6) in `getrawtransaction`
  (verbose `vin[].address`), `getblock` verbosity 2, `getblockdeltas` and REST `/rest/tx`, in the
  D-9 form: the insight index keys a spent output by a Hash160 that cannot be inverted, so the node
  reads the address from the spent output and checks it against the index key. Before beta3 these
  inputs carried no address. `getspentinfo` names none for any input. `getaddressdeltas` (and
  `getaddressutxos`/`getaddressbalance`/`getaddresstxids`) name them as requested, by `sq…`/`tq…`/`rq…`
  or the PQ `yb…`/`yt…`/`yr…` form.
- **`-reindex` once** on a node with `-insightexplorer` or `-lightwalletd` that synced before this
  build: the address index of earlier blocks holds no `TX_PQPKH` outputs until it is rebuilt.
- **`createrawtransaction` takes an `sq…` output** without the wallet's payability checks (Falcon
  activation, the PQ dust threshold); relay policy still refuses a non-standard or dust output. Prefer `sendtoaddress`/`sendmany`, which check.
- **`yed_getnewaddress "pq"` now files holder keys in the address book** (under the `sq…` form, so
  the YEC their token outputs carry is not taken for change); holder keys issued by an earlier build
  are not added retroactively (`getnewaddress "" "pq"` files plain-YEC PQ keys; `"pqowner"` keys stay
  out).
- **`z_sendmany` / `z_mergetoaddress` pay an `sq…` recipient and spend from an `sq…` address** (beta2 D-2, D-4, D-6: a post-quantum party is a transparent output beside the `libzcash::PaymentAddress` model; PQ change returns to its source address); `z_shieldcoinbase` still refuses a PQ source. Limits and error strings: `doc/yellowback-rpc.md`.
- **Seed-only restore (`-mnemonicfile`)** restores the seed's transparent addresses (those
  `getnewaddress` handed out, and its change and mining keys) **as long as no more than `-keypool`
  (default 100) unused addresses in a row were handed out**, its first legacy Sapling address, and its
  post-quantum keys up to a gap of `PQ_KEY_LOOKAHEAD` = 20 unused keys per scheme: a key beyond the
  gap is not re-found. The transparent gap limit is the **restoring** node's `-keypool`: restore with
  the original wallet's `-keypool` or larger (a wallet that ran with a larger `-keypool` can leave
  longer runs of unused keys on its change chain). The wallet holds `-keypool` + 1 transparent keys of
  each HD chain ahead of the last one it issued or saw paid (in memory, not in `wallet.dat`), and the
  restore's rescan reads the scanned blocks again, to the tip, while a pass moves that window or
  finds a transaction, so addresses paid (and coins spent) out of order are found too. The cost: the
  restore reads the chain from genesis about twice on mainnet for a wallet that used its addresses in
  order, three times or more when it used them out of chain order (one more read for each level of keys
  found only by a re-read; on the 444-block test chain of `wallet_seed_restore_ecc.py`, five reads).
  The restore files each re-found address it sees paid under `receive` in the address book, as
  `getnewaddress` did: it cannot tell those from the addresses the original wallet kept out of the
  book (the vault RPCs' funding change and split outputs), so these list as receiving addresses after
  a restore; a Yellowback holder address (`yed_getnewaddress`, purpose `yellowback-receive`) is filed
  as `receive` too, so `yed_listaddresses` with `includeEmpty` does not list it once it is empty. A
  wallet never files an address it issued itself.
  An interrupted restore resumes (review M-c): the restore writes a marker (`restorescan`) into the
  new wallet file, and until a scan from genesis has completed (every re-pass included, with the node
  out of initial block download) every start of the node scans from genesis again, whatever the
  wallet's best block and its keys' birthday (the time of the restore); `getwalletinfo`
  `restore_in_progress` is true meanwhile. A restore made on a node that does not have the chain yet
  completes at the first restart after the sync; once the node has synced, `getinfo` `errors` says
  `Wallet restore in progress: restart the node after it has synced to finish scanning for older coins`. Beta4 (item 2b,
  as yewd, yew #58): on a chain no new block extends the node stays in initial block download (its tip is older than
  `-maxtipage`); a restore whose scan reached that tip, every re-pass included, completes once the node stays at its
  header tip (blocks >= headers) with that tip and with peers for 60 s, on regtest at once (`The restore's scan from
  height 0 is complete (the node is at its header tip, which no new block has extended)`); a node still downloading
  (headers ahead of blocks), or a block connected after the scan, keeps the marker for the next start
  (`wallet_restore_parked_chain.py`). A shutdown request stops a pass at a block boundary
  (`Still rescanning (pass n)` in the log every minute). An older binary ignores the marker: it
  starts from the wallet's best block and the keys' birthday, so it does not resume an unfinished
  restore (coins not found before the interruption stay unseen there), and it leaves the marker in
  place for this binary to resume.
  Recover keys past a gap by issuing addresses past it (`getnewaddress`, `getnewaddress "" "pq"`,
  `z_getnewaddress`) and restarting with `-rescan` (this line has no `rescanblockchain`). An
  encrypted wallet holds the transparent keys past those it issued only while unlocked, and its
  `-rescan` runs locked. Locked, it watches the next `-keypool` + 1 addresses of each HD chain by
  their **key IDs** (the hash160 a P2PKH address encodes), which every unlocked top-up (an issued
  address, a paid one, `walletpassphrase`, the load of an unencrypted wallet) recomputes from the seed
  and stores in clear (`legacytlookahead`; a stored record that does not match the seed is rewritten,
  with a warning in the log). A payment to one is the wallet's own coin, listed as watch-only
  (`listunspent` with `spendable` false, `getbalance` with `includeWatchonly`,
  `listtransactions` with `includeWatchonly`), never spendable or handed out while locked;
  `walletpassphrase` derives its key, marks it and moves the window past it, and the coin is
  spendable. A payment shown as watch-only while locked to a key ID the seed does not derive (a
  tampered `legacytlookahead` record) disappears from the listings after the unlock, which rebuilds
  the window from the seed; its transaction stays in `wallet.dat` with no output of the wallet's.
  `getnewaddress` refuses while the wallet is locked (`Please enter the wallet passphrase with
  walletpassphrase first.`), so a locked wallet hands out no transparent address at all.
  **What the file reveals:** the wallet's next `-keypool` + 1 transparent addresses per
  chain, nothing more: no chain code and no public key of the account or a chain is stored, so no
  other key and no outgoing viewing key can be derived from the file, even with one exported private
  key. (An intermediate build of this release stored the legacy account's extended public key in
  clear, `legacytaccountpub`; with one leaked private key it gave every legacy transparent key, and
  alone the legacy shielding OVKs. This release erases that record from the wallet's database at load,
  logging `erased the transparent account's extended public key`, and does not force a rewrite of
  `wallet.dat`; the erased bytes may remain in free pages of the file and in the database log until
  the file is next rewritten or compacted, and in any copy or backup made before. No released build
  wrote the record: anyone who ran an intermediate build on a wallet they care about should restore
  the recovery phrase into a new wallet file.) The window cannot move while locked, so
  `getwalletinfo` `lookahead_incomplete` is set when a payment leaves fewer than `-keypool` + 1
  addresses the wallet holds or watches beyond it on its chain: a later payment past them (another
  wallet of the same seed issued them) would be missed. An ordinary block, the wallet's own
  start-up rescan and a wallet whose seed no other wallet uses set nothing. (A wallet without stored
  key IDs, encrypted by an older release and not unlocked since, cannot tell: it is flagged by a
  block it had not processed before with an output it cannot check.) The flag is kept in
  `wallet.dat` and cleared by a scan from at or below that height with the wallet unlocked: an
  import RPC with rescan run while unlocked (`importprivkey`, `importpubkey`, `importaddress`,
  `importwallet`, `z_importkey`, `z_importviewingkey`, `z_importwallet`); an encrypted wallet's
  start-up scan, `-rescan` included, always runs locked. Restoring the recovery phrase into a new
  wallet file (`-wallet=<new file> -mnemonicfile=<file>`) finds the coin.
  On an existing wallet the option is ignored when the seed matches (checked by fingerprint, so a
  locked wallet starts too) and refused when it does not.
- **`-sendchangeback=1`** returns a PQ input's change to its `sq…` address; the change's dust check
  uses the PQ spend size (`GetPQDustThreshold`), as relay policy does.
- **`z_importpqkey`** takes a dump's whole `pqseed=` line and refuses it when its `owner=`/`addr=`/
  `yecaddr=` do not name the key the seed makes under the line's scheme (the scheme decides the key;
  both schemes take a 48-byte seed). **`vault_release`** refuses a 66-hex pqkeyid as the recipient
  (pass the address or the script).

## Release notes: post-quantum fees and the ZIP-317 opt-in (audit 04/N-1)

Say in the release notes, and in the operator section of the announcement:

- **Relays and pools keep `-txunpaidactionlimit` / `-blockunpaidactionlimit` at their defaults**
  (`SIZE_MAX`, ZIP-317's unpaid-action rule off; `doc/yellowback-mining.md` §2, §3.2). A node that opts
  in (`=0`) refuses a post-quantum spend paying less than its ZIP-317 conventional fee (~27,000 zat for
  an SLH-DSA input, ~5,500 for a Falcon one), which every other node relays; and the ZIP-401 limiter
  ranks such spends first for eviction under `-mempooltxcostlimit` pressure on every 6.20.0 node.
- **Wallets pay at least the conventional fee for a PQ input on both lines** (6.20.0 since the quantum
  line; ycash-dd since audit 04/N-1). Clients that build their own PQ spends (YEW, Hawkeye; x402 already
  does) should pay `max(their fee, the ZIP-317 conventional fee)`.

## Wallet (YecWallet) releases

YecWallet bundles `ycashd`. Its release should take these packages as inputs rather than rebuild
the node, so a node release comes first.
