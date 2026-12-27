DONE eaca72d887c798a70e6be2734485db1acf86b257
Branch ci/sidecar-fanout-pqready (base origin/upgrade/pqready 03b46b2), file .github/workflows/yellowback-tests.yml.
Note: the branch already held 07a60ed (pushed earlier on 2026-12-26), which changed bin-refresh, the mixed push branch lists, and pinned yew at f3ddfb05c (not the current tip). eaca72d887c798a70e6be2734485db1acf86b257 is a fast-forward on top of it whose tree is upgrade/pqready plus only the changes below. Nothing was force-pushed.
Step 1 (sidecar-fanout targets upgrade/pqready, with schedule-fanout's tip-already-green skip): lines 379-397 (step name 386; branch, sha, done_before check and dispatch 390-397).
Step 2 (comments that describe it): lines 83-89 (top trigger notes) and 374-378 (the job's header comment).
Step 3 (mixed tier pins at the upgrade/pqready tips, from git ls-remote): kogany 2dc4f38ca299b2172de9425e394d5e7332ecce93 at lines 325 (comment) and 329; yew 969f69da75c220597dbd8b4720d79d5770d7be07 at lines 331 (comment) and 332.
Step 4 (bin-refresh unchanged): lines 405-435, identical to upgrade/pqready.
Acceptance: git grep kogany-compat in the workflow finds only the history notes (72, 89, 375, 1094, 1365) and the mixed tier's push branch lists plus their comments (81, 743, 754, 802). actionlint (latest, built with go install) passes with exit code 0. No workflow was dispatched and no PR was opened.
