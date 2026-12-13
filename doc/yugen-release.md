# Yugen release build (6.24.x)

The Yugen line (`upgrade/yugen`, `src/yugen/` present) releases **6.24.x** from 6.24.0-beta6 (`_CLIENT_VERSION_BUILD 5`; the point release 6.24.1-beta6 is `_CLIENT_VERSION_REVISION 1`); 6.23.0-beta4 and -beta5 were
6.23.x. It builds as the vault line does (`doc/yellowback-release.md`,
`.github/workflows/yellowback-release.yml`), plus the three Yugen helpers
(`src/Makefile.yugen.include`, `doc/yugen-node.md` "Helper build").

## Version guard

- The release workflow's version step selects the line from the tree: `src/yugen/` gives 6.24
  (6.25 when `src/consensus/params.h` also has `UPGRADE_PQREADY`: the PQREADY line, `upgrade/pqready`,
  from 6.25.0-beta6, packaged as this line), else `src/vault/` gives 6.22, else 6.21. A tag must equal configure.ac's version and lie on the
  line; otherwise it is refused (a strict proving run likewise).
- `qa/yellowback-release-heights.sh --release-version` applies the same rule to the tree it reads
  (`qa/test_yellowback_release_heights.py`, `test_yugen_tree_releases_6_24`, `test_pqready_tree_releases_6_25`).
- Activation: `UPGRADE_YUGEN` activates on the fast testnet (testnet-yb-fast) only, at 513,488 from
  6.23.0-beta5 (`CTestNetFastParams`, `src/chainparams.cpp`; the fastnet tip at the cut, 513,080, plus
  400, rounded up to a multiple of 16). Mainnet, the other testnet profiles and regtest keep
  `NO_ACTIVATION_HEIGHT`; regtest and devnets activate it only by `-nuparams=59474e30:<h>`. The
  release workflow's version job refuses, at every stage and on a proving run, a tree in which any
  chain-parameter class other than `CTestNetFastParams` gives `UPGRADE_YUGEN` a height
  (`qa/yugen/release-activation.py`). The earlier refusal of every height (known issue K-1) is closed
  by the 2026-11-30 free-movement ruling. koganyd's fast testnet parameters carry the same height.
- The Vault fields are compared with ycash-dd's pairing tag `vault-params/v<V>` as on the vault line
  (`doc/yellowback-release.md`, Network parameters), so that tag must exist before `v<V>` is pushed.

## Platforms

The helpers are built with the runner's own rustup toolchain and are not cross-built, so the Yugen
line packages the native builds only:

| Asset | Built on | Tier |
|---|---|---|
| `ycashd_v<V>_linux_x86_64.tar.gz` | ubuntu-22.04, native (glibc 2.35 floor) | 1 |
| `ycashd_v<V>_linux_aarch64.tar.gz` | ubuntu-22.04-arm, native | 1 |
| `ycashd_v<V>_macos_aarch64.tar.gz` | macos-15, native, `MACOSX_DEPLOYMENT_TARGET=11.0` | 1 |
| `ycashd_v<V>_macos_x86_64.tar.gz` | macos-15-intel, native | 2 |

No Windows and no Ubuntu 18.04 package (the version job renders the matrix per line). Each package
holds `ycashd`, `ycash-cli`, `ycash-tx`, `ycashd-wallet-tool`, `yugen-leafverify`, `yugen-sendbuild`,
`yewd-yugen`, `b2verify` and `COPYING`; ycashd takes the first two from its own directory as the defaults of
`-yugenverifier` and `-yugenbuilder`, and `-yugenprover=<dir>/yewd-yugen` turns on the wallet's Yugen
account. The signing job refuses a package without the three helpers and `b2verify`. `b2verify` is System B's
root verifier (`-yugenb2verify`), built since 6.24.0-beta6 from yugen-proof-b2 at the commit in
`contrib/yugen-leafverify/PINS` with the features its `docs/b2verify.md` names (`cat1t,blake3`), with
that repository's own toolchain and its own `Cargo.lock` (fetched online in the release job; it is not
part of the offline vendored build). Not packaged: its verifying plan (`-yugenbplan`, about 6.9 GB),
which only a node verifying real bundle proofs needs; regtest runs without them (a warning). A fastnet
node, which has a Yugen height, needs both.

The smoke test (`qa/yellowback-release-smoke.sh`) also starts each helper (usage exit), restarts the
node with `-nuparams=59474e30:<h>`, and checks that Yugen activates with the packaged verifier
(`yugen_getinfo`: active, `tree_size` 1, a root).

## Sources

Every source is a public URL at an exact commit:

| what | where pinned | repository |
|---|---|---|
| librustzcash6 (`zcash_*`, `f4jumble`) | `Cargo.toml` `[patch.crates-io]`, `Cargo.lock`, `.cargo/config.toml.offline` | `https://github.com/boyfromcave/librustzcash6.git` @ `97476c8f4190` (contains bfd5027b and the PQREADY slot, 95c05d77) |
| Yugen specification and `yugen-ref` | `contrib/yugen-*/PINS` | `https://github.com/boyfromcave/yugen-spec.git` @ `4166114c6131` (0.6.0) |
| Falcon | same | `https://github.com/boyfromcave/yugen-falcon.git` @ `874438b9f6c1` |
| proof system A | same | `https://github.com/boyfromcave/yugen-proof-a.git` @ `bbe5c5f6441a` |
| proof system B2 | same | `https://github.com/boyfromcave/yugen-proof-b2.git` @ `468a6c3b0dba` |
| wallet (yew, `upgrade/yugen`) | `contrib/yugen-sendbuild/PINS` | `https://github.com/boyfromcave/yew.git` @ the commit on the `clones/yew` line of that file (the one place it is set) |

When the librustzcash6 commit moves, change it in all three files together.

## Offline build

1. `make -C depends` (online): builds the toolchain, checks out the PINS repositories into
   `contrib/yugen-*/deps/`, and runs `cargo vendor --locked` over ycashd's lock and the three
   helper locks (`contrib/yugen-leafverify`, `contrib/yugen-sendbuild`,
   `contrib/yugen-sendbuild/deps/clones/yew/yewd/yugen`) into `depends/<host>/vendored-sources`.
2. `./configure` (no `--enable-online-rust`) and `make`: `.cargo/config.toml` maps crates.io and the
   librustzcash6 git source to that directory; ycashd and the helpers build with `--locked --offline`.
   Proof run: an empty `CARGO_HOME`, `CARGO_NET_OFFLINE=true` (`target/logs/cold-build.sh` in a
   working tree).

The helpers need rustup with the toolchain in `contrib/yugen-*/rust-toolchain.toml` installed.

## Building before publication

Until the repositories above are public, local builds redirect them:

- helpers: `export YUGEN_LOCAL_ROOT=<directory holding local checkouts>` (the PINS paths under it);
- librustzcash6 (depends' `cargo vendor`, or `--enable-online-rust`):
  `export CARGO_NET_GIT_FETCH_WITH_CLI=true GIT_CONFIG_COUNT=1
  GIT_CONFIG_KEY_0=url.file://<local librustzcash6 clone>.insteadOf
  GIT_CONFIG_VALUE_0=https://github.com/boyfromcave/librustzcash6.git`.

Neither changes a tracked file; `cargo vendor --locked` under them checks `Cargo.lock` against the
public URL form.
