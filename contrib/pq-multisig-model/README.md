# The reference model of Falcon multisig, copied

`pq_multisig.py` and `pq_addr_prefix.py` are byte-for-byte copies of `scripts/` in the workspace repository
(`boyfromcave/yellowback`). **Do not edit them here**: the model changes there first, together with its specification
(`docs/plans/yellowback-pq-multisig-spec.md`).

They are here so that `gen_pq_combined_vectors.py --check` runs in this repository's CI with no other checkout and no network.

| File | Workspace commit | SHA-256 |
|---|---|---|
| `pq_multisig.py` | `9ecbaa7` | see `SHA256SUMS` |
| `pq_addr_prefix.py` | `9ecbaa7` | see `SHA256SUMS` |

Three checks keep the copies honest:

- `test_framework/pqcombined.py` refuses to load a file whose hash is not the one in `SHA256SUMS`.
- `gen_pq_combined_vectors.py --workspace DIR` compares both files with a workspace checkout. Run it when either side changes.
- The workspace's CI (`scripts/check-model-copy.sh` there) compares its files with `SHA256SUMS` on `upgrade/pqready`, or on the
  branch here that has the name of its pull request's branch.

To take a new version: copy both files, write `SHA256SUMS` again (`shasum -a 256 *.py`), update the commit above, and run
the generator. If the vector file changes, the contract changed: stop and settle that first.
