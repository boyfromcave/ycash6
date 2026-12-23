// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The one signature an honest signer never makes: the same signature with the SECOND qualifying
//! counter in the bottom one-time layer. It verifies (consensus does not ask for the smallest
//! counter) and `is_canonical` refuses it. The library makes such a signature only in its own tests,
//! so the bottom layer is rebuilt here from the published specification (docs/spec.md sections 3 to
//! 6 of zpq-blake2-160 0.4.0). The caller checks the result with the library's verifier.
//! Test material only: a real key must never sign with two counters.

const N: usize = 20;
const FORS_TREES: usize = 18;
const FORS_HEIGHT: usize = 10;
const CHAINS: usize = 53;
const DIGIT_SUM: u32 = 232;
/// BLAKE2b-512 of the parameter block (`parameter_block_blake2b` in vectors/kat.json).
const PARAMETERS: &str = "edf0bd5e5b93b2839f6da2094599800ae7c964a6c3e366dc357a8a1d2bce8907\
                          b64afd357038e3baad5daeba66cb9a457399ce166d23bcb9a26c48f7df1a3e8a";

type Node = [u8; N];

fn node(bytes: &[u8]) -> Node {
    bytes[..N].try_into().unwrap()
}

/// A layer-0 address: layer(1) tree(8) type(1) and three words, big-endian.
fn address(tree: u32, kind: u8, words: [u32; 3]) -> Vec<u8> {
    let mut a = vec![0];
    a.extend(u64::from(tree).to_be_bytes());
    a.push(kind);
    words.iter().for_each(|w| a.extend(w.to_be_bytes()));
    a
}

/// F and H: BLAKE2s-256 over the padded public seed, the address and the data.
fn small(seed: &Node, address: Vec<u8>, data: &[&[u8]]) -> Node {
    let mut state = blake2s_simd::State::new();
    state.update(seed).update(&[0; 64 - N]).update(&address);
    data.iter().for_each(|d| {
        state.update(d);
    });
    node(state.finalize().as_bytes())
}

fn message_stage(person: &[u8; 8], parts: &[&[u8]]) -> [u8; 64] {
    let mut state = blake2b_simd::Params::new().hash_length(64).personal(person).to_state();
    parts.iter().for_each(|p| {
        state.update(p);
    });
    *state.finalize().as_array()
}

fn bits(data: &[u8], start: usize, count: usize) -> u32 {
    (start..start + count).fold(0, |v, i| v << 1 | u32::from(data[i / 8] >> (7 - i % 8) & 1))
}

/// `secret` and `seed` are the 40 and 20 bytes the key was made from, `mode` its mode byte.
pub fn second_counter(
    secret: &[u8],
    mode: u8,
    public_key: &[u8; 40],
    message: &[u8],
    context: &[u8],
    signature: &[u8; 7812],
) -> [u8; 7812] {
    let seed = node(public_key);
    let sk_seed = node(
        blake2b_simd::Params::new()
            .hash_length(64)
            .key(secret)
            .to_state()
            .update(&[mode, 0])
            .update(&hex::decode(PARAMETERS).unwrap())
            .finalize()
            .as_bytes(),
    );

    // The FORS key the bottom layer signs, recovered as a verifier does.
    let r = &signature[..N];
    let context_length = [0, context.len() as u8];
    let first = message_stage(b"ZPQMSGv1", &[r, public_key, &context_length, context, message]);
    let digest = message_stage(b"ZPQDGSv1", &[r, &seed, &first]);
    let index = bits(&digest, FORS_TREES * FORS_HEIGHT, 32);
    let (tree, leaf) = (index >> 8, index & 255);
    let mut at = N;
    let mut take = |len: usize| {
        at += len;
        &signature[at - len..at]
    };
    let mut roots = blake2b_simd::Params::new().hash_length(64).to_state();
    roots.update(&seed).update(&[0; 128 - N]).update(&address(tree, 4, [leaf, 0, 0]));
    for t in 0..FORS_TREES {
        let mut i = (t as u32) << FORS_HEIGHT | bits(&digest, t * FORS_HEIGHT, FORS_HEIGHT);
        let mut value = small(&seed, address(tree, 3, [leaf, 0, i]), &[take(N)]);
        for height in 1..=FORS_HEIGHT as u32 {
            let sibling = take(N);
            let pair = if i & 1 == 1 { [sibling, &value[..]] } else { [&value[..], sibling] };
            i >>= 1;
            value = small(&seed, address(tree, 3, [leaf, height, i]), &pair);
        }
        roots.update(&value);
    }
    let signed = node(roots.finalize().as_bytes());

    let digits = |counter: u32| {
        let g = blake2s_simd::Params::new()
            .personal(b"ZPQWOTv1")
            .to_state()
            .update(&seed)
            .update(&address(tree, 0, [leaf, 0, 0]))
            .update(&signed)
            .update(&counter.to_be_bytes())
            .finalize();
        let digits: Vec<u32> = (0..CHAINS).map(|i| bits(g.as_bytes(), 1 + 3 * i, 3)).collect();
        (bits(g.as_bytes(), 0, 1) == 0 && digits.iter().sum::<u32>() == DIGIT_SUM).then_some(digits)
    };
    let used = u32::from_be_bytes(signature[at..at + 4].try_into().unwrap());
    assert!(digits(used).is_some());
    let (counter, digits) = (used + 1..).find_map(|c| digits(c).map(|d| (c, d))).unwrap();

    let mut out = *signature;
    out[at..at + 4].copy_from_slice(&counter.to_be_bytes());
    for (i, digit) in digits.into_iter().enumerate() {
        let chain = i as u32;
        let mut value = small(&seed, address(tree, 5, [leaf, chain, 0]), &[&sk_seed]);
        for step in 0..digit {
            value = small(&seed, address(tree, 0, [leaf, chain, step]), &[&value]);
        }
        out[at + 4 + i * N..at + 4 + (i + 1) * N].copy_from_slice(&value);
    }
    out
}
