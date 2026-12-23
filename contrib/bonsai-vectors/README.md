# Bonsai test vectors

Test data for post-quantum scheme `0x03`, Bonsai (ZPQ-B2SB-160), and the program that writes it. Nothing here is built into
`ycashd`. The scheme is for the fast testnet; it has no mainnet height.

| File | What it is |
|---|---|
| `src/test/data/pq_bonsai_kat.json` | The library's own `vectors/kat.json`, unchanged: 36 cases, each with its own context |
| `src/test/data/pq_bonsai_vectors.json` | The Ycash vectors, written by this program |
| `qa/rpc-tests/test_framework/bonsai_verify.py` | The library's separate Python verifier, with a header added |
| `check.py` | Checks both files without the code that wrote them |

```sh
cd contrib/bonsai-vectors
cargo run --release --locked              # write the file; every run gives the same bytes
cargo run --release --locked -- --check   # compare only
cd ../.. && .venv/bin/python contrib/bonsai-vectors/check.py
```

## Source and licence

The library is [valargroup/bonsai](https://github.com/valargroup/bonsai), tag `zpq-blake2-160-v0.4.0`, commit
`59e93709de8ea62b3c11ec6251fa40c044c924e6`; the published crate names the same commit. Apache License 2.0: `LICENSE-APACHE`
covers the vector file and the Python verifier.

| | SHA-256 |
|---|---|
| crate `zpq-blake2-160` 0.4.0 | `07ca987b8fa532bd7443a30e8fd5043617cf4ccbb2111ecf0e9137f13d100308` |
| `vectors/kat.json` | `fa06fb28292d49c3011a534a690dcce866311c1bcc60281a1870cebc550a0dbb` |
| `host/verify.py` | `8421fa8a68ae7353267be6f1aae52f17601d63688e294fff8f613d74a0ca62dd` |

Upstream calls Bonsai scheme 1. On Ycash it is scheme 3.

## Format `ycash-pq-bonsai-vectors-1`

All byte strings are lower-case hex, in the order of the bytes on the wire or in memory. Digests are not reversed.

- `keys`: `name`, `walletSeed`, `index`, `mode` (0 regular, 1 custody), `seed` (60 bytes), `export` (the text form of the key), `pk`,
  `keyhash`, `script`, `addresses` for `main`, `test`, `regtest`.
- `spends`: `name`, `comment`, `signer`, `branchId`, `flags`, `tx`, `nIn`, `spent` (value and script of each input's coin), `scriptSig`,
  `digest`, `result`.
  - `tx` has empty scriptSigs. `scriptSig` belongs in input `nIn`.
  - `digest` is the ZIP-243 digest under `branchId` for the hash type at the end of the signature (`SIGHASH_ALL` if there is none).
  - `result` is the text of `ScriptErrorString`, or empty for success. `flags` are the names of `SCRIPT_VERIFY_*`.
  - `signer` names the key that made the scriptSig honestly. Signing is deterministic, so a signer must reproduce these bytes. It is
    null in every other row, also in `second-counter`, which is valid for consensus but which a signer must never make.
  - A node without the scheme runs each row without `PQ_BONSAI`: an accepted row with that flag then gives the scheme error.
  `addressesNeedBonsaiHeight`: the three addresses decode only on a chain that has a Bonsai height, there at every block height.
- `invalid_addresses`: `network`, `bonsaiHeight`, `reason`, `address`. A decoder for `network` refuses them: the rows with `bonsaiHeight`
  `any` always, the rows with `none` on a chain without a Bonsai height (`chain` names it). `reserved-yed` are the `ybb`,
  `ytb` and `yrb` forms; `network-<other>` is a good address of another network.
