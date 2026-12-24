// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Writes src/test/data/pq_bonsai_vectors.json: the Ycash vectors of post-quantum scheme 0x03
//! (Bonsai, ZPQ-B2SB-160). Format: README.md. Every input is fixed and signing is deterministic, so
//! the file is the same on every run. Transactions, digests and addresses are built here from the
//! specification; check.py checks each of them with independent Python code.
//!
//!     cargo run --release --locked            # write the file
//!     cargo run --release --locked -- --check # compare only

mod second;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zpq_blake2_160::{is_canonical, verify, KeyMode, SigningKey};

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../src/test/data/");

const SCHEME: u8 = 3;
/// The signing context of every Ycash spend.
const CONTEXT: &[u8] = b"YcashT";
const MAX_CHUNK: usize = 520;

// Branch IDs of the three upgrades.
const PQREADY: u32 = 0x5051_5231;
const VAULT: u32 = 0x6d5b_7a31;
const YUGEN: u32 = 0x5947_4e30;

// ScriptErrorString texts.
const OK: &str = "";
const FALSE: &str = "Script evaluated without error but finished with a false/empty top stack element";
const BAD_OPCODE: &str = "Opcode missing or not understood";
const MINIMALDATA: &str = "Data push larger than necessary";
const HASHTYPE: &str = "Signature hash type missing or not understood";
const PQ_SCHEME: &str = "OP_CHECKPQSIG scheme unknown or not active";
const PQ_CHUNK: &str = "OP_CHECKPQSIG key or signature chunking not canonical";
const PQ_SIZE: &str = "OP_CHECKPQSIG key, key hash or signature of the wrong size";
const PQ_COUNT: &str = "More than one OP_CHECKPQSIG in a script evaluation";

const OP_CHECKPQSIG: u8 = 0xc2;

const NETWORKS: [(&str, [u8; 3], [u8; 3]); 3] = [
    // network, address version, reserved YED version (never produced or accepted)
    ("main", [0x4d, 0xdc, 0x8c], [0x56, 0xae, 0x66]),
    ("test", [0x4f, 0x64, 0xa1], [0x57, 0x21, 0x52]),
    ("regtest", [0x4c, 0x54, 0x77], [0x57, 0x13, 0xcd]),
];

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    parts.iter().for_each(|p| hash.update(p));
    hash.finalize().into()
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    assert!(key.len() <= 64);
    let pad = |byte: u8| {
        let mut block = [byte; 64];
        block.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
        block
    };
    let mut inner = pad(0x36).to_vec();
    parts.iter().for_each(|p| inner.extend(*p));
    sha256(&[&pad(0x5c), &sha256(&[&inner])])
}

/// HKDF-SHA256 (RFC 5869), empty salt, 60 bytes.
fn derive_seed(wallet_seed: &[u8], index: u32) -> [u8; 60] {
    let prk = hmac_sha256(&[0; 32], &[wallet_seed]);
    let info = [b"Ycash PQ key", &[SCHEME][..], &index.to_be_bytes()].concat();
    let t1 = hmac_sha256(&prk, &[&info, &[1]]);
    let t2 = hmac_sha256(&prk, &[&t1, &info, &[2]]);
    [t1, t2].concat()[..60].try_into().unwrap()
}

fn base58check(payload: &[u8]) -> String {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let checksum = sha256(&[&sha256(&[payload])]);
    let data = [payload, &checksum[..4]].concat();
    assert_ne!(data[0], 0);
    let mut digits: Vec<u32> = Vec::new(); // base 58, least significant first
    for byte in data {
        let mut carry = u32::from(byte);
        for digit in digits.iter_mut() {
            carry += *digit << 8;
            *digit = carry % 58;
            carry /= 58;
        }
        while carry > 0 {
            digits.push(carry % 58);
            carry /= 58;
        }
    }
    digits.iter().rev().map(|d| ALPHABET[*d as usize] as char).collect()
}

struct Key {
    name: &'static str,
    wallet_seed: Vec<u8>,
    index: u32,
    mode: KeyMode,
    seed: [u8; 60],
    key: SigningKey,
    pk: [u8; 40],
}

impl Key {
    fn new(name: &'static str, wallet_seed: &[u8], index: u32, mode: KeyMode) -> Self {
        let seed = derive_seed(wallet_seed, index);
        let mut secret = seed[..40].try_into().unwrap();
        let key = SigningKey::from_seed(mode, &mut secret, seed[40..].try_into().unwrap());
        let pk = key.public_key();
        Key { name, wallet_seed: wallet_seed.to_vec(), index, mode, seed, key, pk }
    }

    fn key_hash(&self) -> [u8; 32] {
        sha256(&[&[SCHEME], &self.pk])
    }

    fn script(&self) -> Vec<u8> {
        pqpkh(SCHEME, &self.key_hash())
    }

    /// Signs as the product does: twice, compared, and checked for the smallest counters.
    fn sign(&self, message: &[u8], context: &[u8]) -> [u8; 7812] {
        let signature = self.key.sign(message, context).unwrap();
        assert!(signature == self.key.sign(message, context).unwrap());
        assert!(is_canonical(&self.pk, message, context, &signature));
        signature
    }

    fn json(&self) -> Value {
        let mut addresses = json!({});
        for (network, version, _) in NETWORKS {
            addresses[network] = base58check(&[&version[..], &self.key_hash()].concat()).into();
        }
        json!({
            "name": self.name,
            "walletSeed": hex::encode(&self.wallet_seed),
            "index": self.index,
            "mode": self.mode as u8,
            "seed": hex::encode(self.seed),
            "export": format!("{}:{}:{}:{}", SCHEME, self.mode as u8, self.index, hex::encode(self.seed)),
            "pk": hex::encode(self.pk),
            "keyhash": hex::encode(self.key_hash()),
            "script": hex::encode(self.script()),
            "addresses": addresses,
            "addressesNeedBonsaiHeight": true,
        })
    }
}

/// `20 <hash:32> OP_<scheme> OP_CHECKPQSIG`
fn pqpkh(scheme: u8, hash: &[u8; 32]) -> Vec<u8> {
    [&[32], &hash[..], &[0x50 + scheme, OP_CHECKPQSIG]].concat()
}

fn push(data: &[u8]) -> Vec<u8> {
    let len = data.len();
    let mut out = match len {
        1..=75 => vec![len as u8],
        76..=255 => vec![0x4c, len as u8],
        _ => vec![0x4d, len as u8, (len >> 8) as u8],
    };
    out.extend(data);
    out
}

fn push_chunks(chunks: &[&[u8]]) -> Vec<u8> {
    let mut out: Vec<u8> = chunks.iter().flat_map(|c| push(c)).collect();
    out.push(0x50 + chunks.len() as u8); // OP_1 .. OP_16
    out
}

/// The canonical scriptSig: the signature's chunks and their number, the key's chunks and their number.
fn script_sig(signature: &[u8], pk: &[u8]) -> Vec<u8> {
    let chunks = |data| <[u8]>::chunks(data, MAX_CHUNK).collect::<Vec<_>>();
    [push_chunks(&chunks(signature)), push_chunks(&chunks(pk))].concat()
}

#[derive(Clone)]
struct Tx {
    inputs: Vec<([u8; 32], u32, u32)>, // previous transaction, output index, sequence
    outputs: Vec<(u64, Vec<u8>)>,
    lock_time: u32,
    expiry: u32,
}

const HEADER: u32 = 0x8000_0004;
const SAPLING_VERSION_GROUP: u32 = 0x892f_2085;

impl Tx {
    fn output(&self, i: usize) -> Vec<u8> {
        let (value, script) = &self.outputs[i];
        assert!(script.len() < 253);
        [&value.to_le_bytes()[..], &[script.len() as u8], script].concat()
    }

    fn all_outputs(&self) -> Vec<u8> {
        (0..self.outputs.len()).flat_map(|i| self.output(i)).collect()
    }

    fn outpoint(&self, i: usize) -> Vec<u8> {
        [&self.inputs[i].0[..], &self.inputs[i].1.to_le_bytes()].concat()
    }

    /// The v4 form, with every scriptSig empty.
    fn serialize(&self) -> Vec<u8> {
        let mut out = [HEADER.to_le_bytes(), SAPLING_VERSION_GROUP.to_le_bytes()].concat();
        out.push(self.inputs.len() as u8);
        for i in 0..self.inputs.len() {
            out.extend(self.outpoint(i));
            out.push(0);
            out.extend(self.inputs[i].2.to_le_bytes());
        }
        out.push(self.outputs.len() as u8);
        out.extend(self.all_outputs());
        out.extend(self.lock_time.to_le_bytes());
        out.extend(self.expiry.to_le_bytes());
        out.extend([0; 8 + 3]); // value balance; no Sapling spend, no Sapling output, no JoinSplit
        out
    }

    /// The ZIP-243 digest of input `n`, in memory order.
    fn digest(&self, n: usize, spent: &(u64, Vec<u8>), branch: u32, hash_type: u8) -> [u8; 32] {
        let hash = |person: &[u8], data: &[u8]| -> [u8; 32] {
            let hash = blake2b_simd::Params::new().hash_length(32).personal(person).hash(data);
            hash.as_bytes().try_into().unwrap()
        };
        let (base, anyone) = (hash_type & 0x1f, hash_type & 0x80 != 0);
        let all: Vec<usize> = (0..self.inputs.len()).collect();
        let prevouts: Vec<u8> = all.iter().flat_map(|i| self.outpoint(*i)).collect();
        let sequences: Vec<u8> = all.iter().flat_map(|i| self.inputs[*i].2.to_le_bytes()).collect();
        let zero = [0; 32];

        let mut data = [HEADER.to_le_bytes(), SAPLING_VERSION_GROUP.to_le_bytes()].concat();
        data.extend(if anyone { zero } else { hash(b"ZcashPrevoutHash", &prevouts) });
        let sequence = !anyone && base != 2 && base != 3;
        data.extend(if sequence { hash(b"ZcashSequencHash", &sequences) } else { zero });
        data.extend(match base {
            2 => zero,
            3 if n < self.outputs.len() => hash(b"ZcashOutputsHash", &self.output(n)),
            3 => zero,
            _ => hash(b"ZcashOutputsHash", &self.all_outputs()),
        });
        data.extend([0; 3 * 32]); // no JoinSplit, no Sapling spend, no Sapling output
        data.extend(self.lock_time.to_le_bytes());
        data.extend(self.expiry.to_le_bytes());
        data.extend([0; 8]);
        data.extend(u32::from(hash_type).to_le_bytes());
        data.extend(self.outpoint(n));
        assert!(spent.1.len() < 253);
        data.push(spent.1.len() as u8);
        data.extend(&spent.1);
        data.extend(spent.0.to_le_bytes());
        data.extend(self.inputs[n].2.to_le_bytes());
        hash(&[b"ZcashSigHash", &branch.to_le_bytes()[..]].concat(), &data)
    }
}

/// One row of `spends`. It starts as an honest spend; `resigned` and `bent` make the other rows of it.
struct Spend<'a> {
    name: &'static str,
    note: &'static str,
    signer: Option<&'a Key>,
    tx: Tx,
    n: usize,
    spent: Vec<(u64, Vec<u8>)>,
    branch: u32,
    flags: Vec<&'static str>,
    hash_type: u8,
    script_sig: Vec<u8>,
    result: &'static str,
}

fn p2pkh(byte: u8) -> Vec<u8> {
    [&[0x76, 0xa9, 20], &[byte; 20][..], &[0x88, 0xac]].concat()
}

fn flags(branch: u32) -> Vec<&'static str> {
    let mut flags = vec!["P2SH", "CHECKLOCKTIMEVERIFY"];
    if branch != PQREADY {
        flags.extend(["CHECKSEQUENCEVERIFY", "VAULT"]);
    }
    flags.extend(["PQ", "PQ_FALCON", "PQ_BONSAI"]);
    flags
}

impl<'a> Spend<'a> {
    fn new(name: &'static str, note: &'static str, key: &'a Key) -> Self {
        let id = |label: &str| sha256(&[b"ycash bonsai vector ", label.as_bytes()]);
        let mut spend = Spend {
            name,
            note,
            signer: Some(key),
            tx: Tx {
                inputs: vec![(id("coin 0"), 1, 0xffff_fffe)],
                outputs: vec![(120_000_000, p2pkh(0x11)), (4_990_000, key.script())],
                lock_time: 0,
                expiry: 510_440,
            },
            n: 0,
            spent: vec![(125_000_000, key.script())],
            branch: PQREADY,
            flags: flags(PQREADY),
            hash_type: 1,
            script_sig: vec![],
            result: OK,
        };
        spend.sign();
        spend
    }

    fn digest(&self) -> [u8; 32] {
        self.tx.digest(self.n, &self.spent[self.n], self.branch, self.hash_type)
    }

    /// `key`'s signature of what the spend is now, with the hash type at its end.
    fn signature(&self, key: &Key, context: &[u8]) -> Vec<u8> {
        [&key.sign(&self.digest(), context)[..], &[self.hash_type]].concat()
    }

    fn sign(&mut self) {
        let key = self.signer.unwrap();
        self.script_sig = script_sig(&self.signature(key, CONTEXT), &key.pk);
        assert_eq!(self.script_sig.len(), 7902);
    }

    /// Another spend, signed again by the same key: `signer` stays in the row.
    fn resigned(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self.sign();
        self
    }

    /// Anything else. The row names no signer: nobody must reproduce these bytes by signing.
    fn bent(mut self, result: &'static str, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self.signer = None;
        self.result = result;
        self
    }

    fn json(&self) -> Value {
        json!({
            "name": self.name,
            "comment": self.note,
            "signer": self.signer.map(|k| k.name),
            "branchId": format!("{:08x}", self.branch),
            "flags": self.flags,
            "tx": hex::encode(self.tx.serialize()),
            "nIn": self.n,
            "spent": self.spent.iter().map(|(value, script)| {
                json!({"value": value, "script": hex::encode(script)})
            }).collect::<Vec<_>>(),
            "scriptSig": hex::encode(&self.script_sig),
            "digest": hex::encode(self.digest()),
            "result": self.result,
        })
    }
}

/// The rows of bent.py.
const BENT: [&str; 5] =
    ["root-first-byte", "root-last-byte", "second-counter-layer-1", "second-counter-layer-2", "digit-sum-233-layer-2"];

fn spends(keys: &[Key]) -> Vec<Value> {
    let (key, custody, other) = (&keys[0], &keys[1], &keys[2]);
    let mut rows = Vec::new();
    let mut add = |spend: Spend| rows.push(spend.json());

    // Accepted.
    add(Spend::new("all-regular", "one coin, SIGHASH_ALL, a regular key", key));
    add(Spend::new("all-custody", "the same spend by the custody key of the same seed", custody));
    add(Spend::new("vault-branch", "the branch ID and flags of the Vault upgrade", key).resigned(|s| {
        s.branch = VAULT;
        s.flags = flags(VAULT);
    }));
    add(Spend::new("yugen-branch", "the branch ID of the Yugen upgrade", key).resigned(|s| {
        s.branch = YUGEN;
        s.flags = flags(YUGEN);
    }));
    let middle = |s: &mut Spend| {
        let coin = s.tx.inputs[0];
        s.tx.inputs = vec![(sha256(&[b"first"]), 0, 0xffff_ffff), coin, (sha256(&[b"last"]), 7, 0)];
        s.spent = vec![(1, p2pkh(0x22)), s.spent[0].clone(), (3_000_000_000, p2pkh(0x33))];
        s.n = 1;
        s.tx.lock_time = 510_401;
    };
    add(Spend::new("middle-input", "the second of three inputs, between two P2PKH coins", key).resigned(middle));
    for (name, note, hash_type) in [
        ("hash-type-none", "SIGHASH_NONE", 2),
        ("hash-type-single", "SIGHASH_SINGLE", 3),
        ("hash-type-all-anyonecanpay", "SIGHASH_ALL|SIGHASH_ANYONECANPAY", 0x81),
    ] {
        add(Spend::new(name, note, key).resigned(|s| {
            middle(s);
            s.hash_type = hash_type;
        }));
    }
    add(Spend::new(
        "hash-type-single-no-output",
        "SIGHASH_SINGLE on input 1 of a transaction with one output: ZIP-243 puts 32 zero bytes for the outputs",
        key,
    )
    .resigned(|s| {
        middle(s);
        s.tx.outputs.truncate(1);
        s.hash_type = 3;
    }));
    add(Spend::new(
        "hash-type-undefined",
        "hash type 0x04 without STRICTENC: valid by consensus, as for the other schemes",
        key,
    )
    .resigned(|s| s.hash_type = 4));
    add(Spend::new(
        "second-counter",
        "the second qualifying counter in the bottom layer: consensus accepts it, our signer never makes it",
        key,
    )
    .bent(OK, |s| {
        let digest = s.digest();
        let honest = key.sign(&digest, CONTEXT);
        let bent = second::second_counter(&key.seed[..40], 0, &key.pk, &digest, CONTEXT, &honest);
        assert!(bent != honest && verify(&key.pk, &digest, CONTEXT, &bent));
        assert!(!is_canonical(&key.pk, &digest, CONTEXT, &bent));
        s.script_sig = script_sig(&[&bent[..], &[1]].concat(), &key.pk);
    }));
    let non_minimal = |s: &mut Spend| {
        // The signature's count as the push 01 10 instead of OP_16.
        let at = s.script_sig.len() - 43;
        assert_eq!(s.script_sig[at], 0x60);
        s.script_sig.splice(at..=at, [1, 16]);
    };
    add(Spend::new("count-not-minimal", "the chunk count pushed as 01 10: valid by consensus", key)
        .bent(OK, non_minimal));
    let scheme_pushed_as_data = |s: &mut Spend| {
        // 20 <keyHash> 01 03 c2: the same stack element as OP_3, but not a TX_PQPKH.
        s.spent[0].1.splice(33..34, [1, SCHEME]);
        assert_eq!(s.spent[0].1.len(), 36);
        s.script_sig = script_sig(&s.signature(key, CONTEXT), &key.pk);
    };
    add(Spend::new("scheme-not-minimal", "the scheme pushed as 01 03 in the output: valid by consensus", key)
        .bent(OK, scheme_pushed_as_data));
    add(Spend::new(
        "not-executed",
        "a scheme-3 check in a branch that is not taken is not looked at, with or without the flag",
        key,
    )
    .bent(OK, |s| {
        s.spent[0].1 = [&[0x00, 0x63], &key.script()[..], &[0x68, 0x51]].concat(); // 0 IF .. ENDIF 1
        s.script_sig.clear();
        s.flags.retain(|f| *f != "PQ_BONSAI");
    }));

    // Refused: activation.
    add(Spend::new("bonsai-flag-off", "a good spend below the Bonsai height", key)
        .bent(PQ_SCHEME, |s| s.flags.retain(|f| *f != "PQ_BONSAI")));
    add(Spend::new("pqready-flag-off", "a good spend below PQREADY", key)
        .bent(BAD_OPCODE, |s| s.flags.retain(|f| !f.starts_with("PQ"))));
    add(Spend::new("scheme-4", "scheme byte 4, which no height activates", key)
        .bent(PQ_SCHEME, |s| s.spent[0].1 = pqpkh(4, &sha256(&[&[4], &key.pk]))));

    // Refused: another key or scheme.
    add(Spend::new("another-key", "signed by and showing the key of another coin", other).bent(FALSE, |s| {
        s.spent[0].1 = key.script();
        s.script_sig = script_sig(&s.signature(other, CONTEXT), &other.pk);
    }));
    add(Spend::new("custody-key-for-regular", "the custody key of the same seed is a different key", custody).bent(
        FALSE,
        |s| {
            s.spent[0].1 = key.script();
            s.script_sig = script_sig(&s.signature(custody, CONTEXT), &custody.pk);
        },
    ));
    add(Spend::new("key-hash-of-scheme-2", "the key hash computed with scheme byte 2", key).bent(FALSE, |s| {
        s.spent[0].1 = pqpkh(SCHEME, &sha256(&[&[2], &key.pk]));
        s.script_sig = script_sig(&s.signature(key, CONTEXT), &key.pk);
    }));
    add(Spend::new("scheme-1-key", "a 32-byte SLH-DSA key in a scheme-3 output", key).bent(PQ_SIZE, |s| {
        s.spent[0].1 = pqpkh(SCHEME, &sha256(&[&[SCHEME], &[7; 32]]));
        s.script_sig = script_sig(&s.signature(key, CONTEXT), &[7; 32]);
    }));
    for (name, note, scheme, result) in [
        ("scheme-1-output", "a Bonsai key and signature in a scheme-1 output", 1, PQ_SIZE),
        ("scheme-2-output", "a Bonsai key and signature in a scheme-2 output", 2, PQ_CHUNK),
    ] {
        add(Spend::new(name, note, key).bent(result, |s| {
            s.spent[0].1 = pqpkh(scheme, &sha256(&[&[scheme], &key.pk]));
            s.script_sig = script_sig(&s.signature(key, CONTEXT), &key.pk);
        }));
    }

    // Refused: one changed bit.
    add(Spend::new("key-bit", "one bit of the key in the scriptSig", key).bent(FALSE, |s| {
        let at = s.script_sig.len() - 2;
        s.script_sig[at] ^= 1;
    }));
    add(Spend::new(
        "key-bit-committed",
        "one bit of the key, in the output's key hash too: only the signature refuses it",
        key,
    )
    .bent(FALSE, |s| {
        let mut pk = key.pk;
        pk[39] ^= 1;
        s.spent[0].1 = pqpkh(SCHEME, &sha256(&[&[SCHEME], &pk]));
        s.script_sig = script_sig(&s.signature(key, CONTEXT), &pk);
    }));
    add(Spend::new("signature-bit-first", "the first bit of the signature (the randomizer)", key)
        .bent(FALSE, |s| s.script_sig[3] ^= 0x80));
    add(Spend::new("signature-bit-last", "the last bit of the signature (the top path)", key).bent(FALSE, |s| {
        let at = s.script_sig.len() - 45;
        s.script_sig[at] ^= 1;
    }));
    add(Spend::new("changed-output", "one zatoshi less in an output: another digest", key)
        .bent(FALSE, |s| s.tx.outputs[1].0 -= 1));
    add(Spend::new("changed-spent-value", "another value of the spent coin: another digest", key)
        .bent(FALSE, |s| s.spent[0].0 += 1));
    add(Spend::new("changed-hash-type", "the hash type byte changed after signing", key).bent(FALSE, |s| {
        s.hash_type = 2;
        let at = s.script_sig.len() - 44;
        s.script_sig[at] = 2;
    }));
    add(Spend::new("wrong-branch-id", "signed for PQREADY, spent under Vault", key).bent(FALSE, |s| {
        s.branch = VAULT;
        s.flags = flags(VAULT);
    }));

    // Refused: another context.
    for (name, note, context) in [
        ("context-empty", "signed with the empty context", &b""[..]),
        ("context-zcash", "signed with Zcash's context ZcashT", b"ZcashT"),
    ] {
        add(Spend::new(name, note, key).bent(FALSE, |s| s.script_sig = script_sig(&s.signature(key, context), &key.pk)));
    }

    // Refused: form.
    add(Spend::new("chunk-short-first", "the first chunk holds 519 bytes, the last 14", key).bent(PQ_CHUNK, |s| {
        let signature = s.signature(key, CONTEXT);
        let mut chunks = vec![&signature[..519]];
        chunks.extend(signature[519..519 + 14 * 520].chunks(520));
        chunks.push(&signature[519 + 14 * 520..]);
        assert_eq!((chunks.len(), chunks[15].len()), (16, 14));
        s.script_sig = [push_chunks(&chunks), push_chunks(&[&key.pk])].concat();
    }));
    add(Spend::new("chunk-key-split", "the key in two chunks of 20 bytes", key).bent(PQ_CHUNK, |s| {
        let signature = s.signature(key, CONTEXT);
        let chunks: Vec<&[u8]> = signature.chunks(520).collect();
        s.script_sig = [push_chunks(&chunks), push_chunks(&[&key.pk[..20], &key.pk[20..]])].concat();
    }));
    add(Spend::new("signature-short", "one byte of the signature missing", key).bent(PQ_SIZE, |s| {
        let mut signature = s.signature(key, CONTEXT);
        signature.remove(7811);
        s.script_sig = script_sig(&signature, &key.pk);
    }));
    add(Spend::new("signature-long", "one byte more before the hash type", key).bent(PQ_SIZE, |s| {
        let mut signature = s.signature(key, CONTEXT);
        signature.insert(7812, 0);
        s.script_sig = script_sig(&signature, &key.pk);
    }));
    add(Spend::new("two-checks", "a script that executes two post-quantum checks", key).bent(PQ_COUNT, |s| {
        s.spent[0].1 = [key.script(), vec![0x75], key.script()].concat(); // <check> OP_DROP <check>
        s.script_sig = script_sig(&s.signature(key, CONTEXT), &key.pk);
    }));

    // Refused by policy flags only.
    add(Spend::new("hash-type-undefined-strictenc", "hash type 0x04 with STRICTENC", key).bent(HASHTYPE, |s| {
        s.hash_type = 4;
        s.script_sig = script_sig(&s.signature(key, CONTEXT), &key.pk);
        s.flags.push("STRICTENC");
    }));
    add(Spend::new("count-not-minimal-minimaldata", "the chunk count pushed as 01 10, with MINIMALDATA", key).bent(
        MINIMALDATA,
        |s| {
            non_minimal(s);
            s.flags.push("MINIMALDATA");
        },
    ));
    add(Spend::new(
        "scheme-not-minimal-minimaldata",
        "the scheme pushed as 01 03 in the output, with MINIMALDATA",
        key,
    )
    .bent(MINIMALDATA, |s| {
        scheme_pushed_as_data(s);
        s.flags.push("MINIMALDATA");
    }));
    rows
}

fn invalid_addresses(key: &Key) -> Vec<Value> {
    let hash = key.key_hash();
    let mut rows = Vec::new();
    for (i, (network, version, reserved)) in NETWORKS.into_iter().enumerate() {
        let mut add = |reason: &str, address: String| {
            rows.push(json!({"network": network, "bonsaiHeight": "any", "reason": reason, "address": address}))
        };
        let good = base58check(&[&version[..], &hash].concat());
        let last = if good.ends_with('2') { '3' } else { '2' };
        let next = [version[0], version[1], version[2] + 1];
        add("reserved-yed", base58check(&[&reserved[..], &hash].concat()));
        add("bad-checksum", format!("{}{last}", &good[..good.len() - 1]));
        add("truncated", base58check(&[&version[..], &hash[..31]].concat()));
        add("extended", base58check(&[&version[..], &hash, &[0]].concat()));
        add("unknown-version", base58check(&[&next[..], &hash].concat()));
        for (_, (other, version, _)) in NETWORKS.iter().enumerate().filter(|(j, _)| *j != i) {
            add(&format!("network-{other}"), base58check(&[&version[..], &hash].concat()));
        }
    }
    // Good addresses, on the chains without a Bonsai height: refused there, and only there.
    for (chain, (network, version, _)) in
        ["mainnet", "slow testnet", "regtest without -pqbonsaiheight"].iter().zip(NETWORKS)
    {
        rows.push(json!({
            "network": network,
            "bonsaiHeight": "none",
            "chain": chain,
            "reason": "no-bonsai-height",
            "address": base58check(&[&version[..], &hash].concat()),
        }));
    }
    rows
}

fn main() {
    // The two wallet seeds of pq_wallet_vectors.json: a v4.5.0 HD seed, and the BIP39 seed of a 6.x wallet.
    let wallet: Value =
        serde_json::from_slice(&std::fs::read(format!("{DATA}pq_wallet_vectors.json")).unwrap()).unwrap();
    let seed = |name: &str| hex::decode(wallet[name]["ikm"].as_str().unwrap()).unwrap();
    let (hd, mnemonic) = (seed("hdSeed"), seed("mnemonic"));
    use KeyMode::{Custody, Regular};
    let keys = [
        Key::new("hd-0", &hd, 0, Regular),
        Key::new("hd-0-custody", &hd, 0, Custody),
        Key::new("hd-1", &hd, 1, Regular),
        Key::new("mnemonic-0", &mnemonic, 0, Regular),
        Key::new("mnemonic-0-custody", &mnemonic, 0, Custody),
        Key::new("mnemonic-index-bytes", &mnemonic, 0x0102_0304, Regular),
    ];
    // bent.py puts its rows after ours (a Python signer makes them, the library cannot): they are kept as they are.
    let out = format!("{DATA}pq_bonsai_vectors.json");
    let mut rows = spends(&keys);
    if let Ok(old) = std::fs::read(&out) {
        let old: Value = serde_json::from_slice(&old).unwrap();
        let bent = |row: &&Value| BENT.contains(&row["name"].as_str().unwrap());
        rows.extend(old["spends"].as_array().unwrap().iter().filter(bent).cloned());
    }
    let document = json!({
        "_comment": "Ycash vectors of post-quantum scheme 0x03, Bonsai (ZPQ-B2SB-160), quantum spec 2.1a. Generated by contrib/bonsai-vectors, whose README.md has the format; do not edit. Hex is in the order of the bytes on the wire or in memory. tx carries empty scriptSigs: scriptSig belongs in input nIn. result is the ScriptErrorString text, empty for success. signer names the key whose honest, deterministic signature the scriptSig holds.",
        "format": "ycash-pq-bonsai-vectors-1",
        "scheme": SCHEME,
        "context": hex::encode(CONTEXT),
        "keys": keys.iter().map(Key::json).collect::<Vec<_>>(),
        "spends": rows,
        "invalid_addresses": invalid_addresses(&keys[0]),
    });
    let mut text = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b" ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut text, formatter);
    serde::Serialize::serialize(&document, &mut serializer).unwrap();
    text.push(b'\n');
    if std::env::args().any(|a| a == "--check") {
        assert!(std::fs::read(&out).unwrap() == text, "pq_bonsai_vectors.json is not what this program writes");
        println!("pq_bonsai_vectors.json up to date");
    } else {
        std::fs::write(&out, text).unwrap();
        println!("wrote {out}");
    }
}
