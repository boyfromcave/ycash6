DONE 30f0f2f2ae3182d1b61d2b85439349e565cd54a9

Branch b7/y6-followups2, cut from origin/b7/batch-1 (21bf6d1). Two commits: e6c864f, 30f0f2f. Tests, tools and docs only, no node code.

## What changed

1. qa/rpc-tests/pq_bonsai_update.py: the loose `'6.25.0' in subversion` check now requires the release's exact version strings:
   `getnetworkinfo.subversion == '/YcashCpp:6.25.0-beta6/'` (as in golden/pq_bonsai_history_beta6.json) **and**
   `getinfo.build == 'v6.25.0-beta6-0378051b2'` (0378051b2 is the commit of tag v6.25.0-beta6). This tree's own ycashd
   also reports `/YcashCpp:6.25.0-beta6/` (configure.ac still has CLIENT_VERSION_BUILD 5), so the subversion alone cannot
   tell this build from the release. The build string can (this build reports `v6.25.0-beta6-e6c864f`).
2. qa/yellowback-cross-line.py: the shim drift error now reads
   `shim drifted: <path> (ycash-dd now <h>, pinned <h>; ycash6 now <h>, pinned <h>)`, the same as yellowback-cross-line-trees.py.
   qa/test_yellowback_cross_line.py asserts both hashes and both pins, run from each line.
   **Follow-up:** the manifest pins qa/yellowback-cross-line.py as `identical`, so ycash-dd needs the same one-line edit
   before the cross-line check passes again. That repo is outside this session's scope.
3. qa/rpc-tests/legacy_upgrade.py: **NOT DONE.** The file isn't on origin/b7/batch-1. It exists only on the unmerged
   branch b7/legacy-upgrade (9371850, 3 commits on top of 03b46b2). Bringing that branch's work into this one would
   duplicate it, so I left it alone. The 60 s fail-fast for an unexpected 4.5.0 start belongs on b7/legacy-upgrade, or
   here after it merges into b7/batch-1.
4. doc/pqready.md: a new paragraph, "Several groups in one transaction", above "Shared signatures: relay policy". There is
   one group per address. Each group is signed once, so a Bonsai key spends one count per group however many coins the group
   holds, and counts are per key. If a later group's key is at its limit, the call returns `pqbonsai-signature-limit` and the
   transaction is left unsigned, but a count an earlier group already used is not given back. Each group's leader counts 20
   policy signature operations. Source: src/script/pqsharedsign.cpp and src/test/pq_bonsai_wallet_tests.cpp.

## Commands and results

- `python3 qa/yellowback-cross-line.py --help`: exit 0, usage printed.
- `python3 qa/test_*.py` (kogany_mixed_shards, yellowback_cross_line (7 tests), yellowback_cross_line_trees (7),
  yellowback_release_heights, yellowback_rpcversion, yellowback_vault_params): all OK.
- Build: `apt-get install -y libxml2`, then `BUILD_STAGE=depends ./zcutil/build.sh -j4 <overrides as given>`: depends OK.
  The plain second `./zcutil/build.sh -j4` then failed. It re-resolved depends with the default package list and fetched
  native_libtinfo5 from download.z.cash, which this network blocks (HTTP 403). I reran it with the same depends overrides
  (still no tracked file changed). configure then needed `hexdump`, so I installed bsdextrautils (after apt-get update).
  Third run: BUILD_EXIT=0. `src/ycashd --version`: `v6.25.0-beta6-e6c864f`.
- Functional tests: python3.11 venv with qa/yellowback-ci-requirements.txt and a pyblake2 shim.
  YCASHD_BETA6 is the release asset ycashd_v6.25.0-beta6_linux_x86_64.tar.gz, checked against the workflow's
  BETA6_YCASHD_SHA256 9b54f79e…; the binary's sha256 is 99021abe…, which is pq_bonsai_history.py's BETA6_SHA256.
  - `YCASHD_BETA6=<release> ZCASHD=src/ycashd pq_bonsai_update.py`: **Tests successful** (steps 1–4; the koganyd leg
    skipped because KOGANY_BETA6_BIN and KOGANY_BETA7_BIN are not set).
  - Negative: `YCASHD_BETA6=src/ycashd` (this build): fails at step 1 with
    `YCASHD_BETA6 is not the 6.25.0-beta6 release`, left `v6.25.0-beta6-e6c864f`, right `v6.25.0-beta6-0378051b2`.
    The old check would have accepted it.
