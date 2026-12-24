// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Bonsai (ZPQ-B2SB-160), post-quantum scheme 0x03: the bridge to the `zpq-blake2-160` crate.
//!
//! `bonsai_verify` is consensus code. Key setup and signing serve the wallet only.
//! Every product entry uses the context `YcashT`; only the `test_only_` entries take another.

use std::convert::TryInto;
use std::panic::{catch_unwind, AssertUnwindSafe};

use zeroize::{Zeroize, Zeroizing};
use zpq_blake2_160::{
    is_canonical, verify, KeyMode, SigningKey, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
};

/// The signing context of every Ycash Bonsai signature. Zcash uses `ZcashT`.
const CONTEXT: &[u8] = b"YcashT";

/// Bytes of a key's seed: the 40-byte secret, then the 20-byte public seed.
const SEED_BYTES: usize = 60;
const SECRET_BYTES: usize = 40;

// What signing returns. crypto/pq/bonsai.cpp reads these numbers.
const SIGN_OK: u8 = 0;
/// A seed, mode, context or output buffer the signer cannot use.
const SIGN_BAD_INPUT: u8 = 1;
/// Two runs disagreed, or the result is not canonical. Nothing is released.
const SIGN_FAULT: u8 = 2;
const SIGN_PANIC: u8 = 3;

/// Runs `f` and turns a panic into `on_panic`, so that none unwinds into C++.
///
/// The release profile is built with `panic = 'abort'` (Cargo.toml): there a panic ends the
/// process at once and this catch never runs.
fn guard<T>(what: &str, on_panic: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| {
        tracing::error!("Bonsai: panic in {}", what);
        on_panic
    })
}

/// Wipes the seed it borrows when it goes out of scope, on return and on unwind.
struct Wiped<'a>(&'a mut [u8; SEED_BYTES]);

impl Drop for Wiped<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

fn key_mode(mode: u8) -> Option<KeyMode> {
    match mode {
        0 => Some(KeyMode::Regular),
        1 => Some(KeyMode::Custody),
        _ => None,
    }
}

/// Builds the signing key, which prepares the key's top tree: 512 one-time keys in regular
/// mode, 65,536 on every CPU in custody mode. `seed` is wiped before this returns.
fn signing_key(seed: &mut [u8; SEED_BYTES], mode: u8) -> Option<SigningKey> {
    let seed = Wiped(seed);
    let mode = key_mode(mode)?;
    let (secret, pk_seed) = seed.0.split_at_mut(SECRET_BYTES);
    let secret: &mut [u8; SECRET_BYTES] = secret.try_into().ok()?;
    let pk_seed = (&*pk_seed).try_into().ok()?;
    Some(SigningKey::from_seed(mode, secret, pk_seed))
}

/// Copies the caller's seed into `copy`, which the callee then wipes. False for another length.
fn copy_seed(seed: &[u8], copy: &mut [u8; SEED_BYTES]) -> bool {
    let fits = seed.len() == SEED_BYTES;
    if fits {
        copy.copy_from_slice(seed);
    }
    fits
}

/// The rule for letting a signature out: both runs gave the same bytes, and the signature
/// verifies under `public_key` with the smallest counter in every one-time signature. A second
/// counter under one one-time key would bring a forgery within reach.
fn release(
    public_key: &[u8],
    msg: &[u8],
    context: &[u8],
    first: &[u8],
    second: &[u8],
    out: &mut [u8],
) -> u8 {
    if out.len() != SIGNATURE_BYTES {
        return SIGN_BAD_INPUT;
    }
    if first != second || !is_canonical(public_key, msg, context, first) {
        return SIGN_FAULT;
    }
    out.copy_from_slice(first);
    SIGN_OK
}

/// Sets the key up from `seed`, signs twice and applies [`release`]. `seed` is wiped.
///
/// `after_run` sees the signature of run 1 and of run 2 before they are compared. The product
/// passes [`untouched`]; a test changes one run to stand in for a fault.
fn sign_with(
    seed: &mut [u8; SEED_BYTES],
    mode: u8,
    msg: &[u8],
    context: &[u8],
    out: &mut [u8],
    after_run: impl Fn(u8, &mut [u8; SIGNATURE_BYTES]),
) -> u8 {
    let Some(key) = signing_key(seed, mode) else {
        return SIGN_BAD_INPUT;
    };
    // A signature that is not released is wiped: a faulty run may have put secrets in it.
    let run = |number| {
        let mut signature = Zeroizing::new(key.sign(msg, context).ok()?);
        after_run(number, &mut signature);
        Some(signature)
    };
    let (Some(first), Some(second)) = (run(1), run(2)) else {
        return SIGN_BAD_INPUT;
    };
    let public_key = key.public_key();
    release(&public_key, msg, context, &first[..], &second[..], out)
}

fn untouched(_run: u8, _signature: &mut [u8; SIGNATURE_BYTES]) {}

/// Consensus. False for a key that is not 40 bytes or a signature that is not 7,812 bytes.
/// A signature with a larger qualifying counter verifies: only our signer refuses to make one.
pub(crate) fn bonsai_verify(public_key: &[u8], msg: &[u8; 32], signature: &[u8]) -> bool {
    guard("verify", false, || {
        verify(public_key, msg, CONTEXT, signature)
    })
}

/// The public key of `seed` in `mode` (0 regular, 1 custody). False for another mode or a seed
/// that is not 60 bytes.
pub(crate) fn bonsai_keygen(
    seed: &[u8],
    mode: u8,
    public_key: &mut [u8; PUBLIC_KEY_BYTES],
) -> bool {
    let mut copy = [0; SEED_BYTES];
    if !copy_seed(seed, &mut copy) {
        return false;
    }
    guard("key setup", false, || match signing_key(&mut copy, mode) {
        Some(key) => {
            *public_key = key.public_key();
            true
        }
        None => false,
    })
}

/// Signs the 32-byte digest. `signature` must hold 7,812 bytes and is written only on 0.
/// Returns 0, or 1 bad input, 2 signer fault, 3 panic.
pub(crate) fn bonsai_sign(seed: &[u8], mode: u8, msg: &[u8; 32], signature: &mut [u8]) -> u8 {
    let mut copy = [0; SEED_BYTES];
    if !copy_seed(seed, &mut copy) {
        return SIGN_BAD_INPUT;
    }
    guard("signing", SIGN_PANIC, || {
        sign_with(&mut copy, mode, msg, CONTEXT, signature, untouched)
    })
}

/// `zpq_blake2_160::verify` with the caller's context, for the library's known answers.
pub(crate) fn test_only_bonsai_verify(
    public_key: &[u8],
    msg: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    verify(public_key, msg, context, signature)
}

/// `zpq_blake2_160::is_canonical` with the caller's context.
pub(crate) fn test_only_bonsai_is_canonical(
    public_key: &[u8],
    msg: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    is_canonical(public_key, msg, context, signature)
}

/// [`bonsai_sign`] with the caller's message and context. `spoil_run` 1 or 2 flips one bit in
/// that run's signature; 0 changes nothing.
pub(crate) fn test_only_bonsai_sign(
    seed: &[u8],
    mode: u8,
    msg: &[u8],
    context: &[u8],
    spoil_run: u8,
    signature: &mut [u8],
) -> u8 {
    let mut copy = [0; SEED_BYTES];
    if !copy_seed(seed, &mut copy) {
        return SIGN_BAD_INPUT;
    }
    sign_with(&mut copy, mode, msg, context, signature, |run, made| {
        if run == spoil_run {
            made[SIGNATURE_BYTES / 2] ^= 1;
        }
    })
}

/// The release rule of [`bonsai_sign`] on two given signatures, with the product context.
pub(crate) fn test_only_bonsai_release(
    public_key: &[u8],
    msg: &[u8],
    first: &[u8],
    second: &[u8],
    out: &mut [u8],
) -> u8 {
    release(public_key, msg, CONTEXT, first, second, out)
}

/// True if key setup and signing each leave their copy of `seed` zero, whatever they return.
pub(crate) fn test_only_bonsai_seed_wiped(seed: &[u8], mode: u8) -> bool {
    let (mut for_key, mut for_signature) = ([0; SEED_BYTES], [0; SEED_BYTES]);
    if !copy_seed(seed, &mut for_key) || !copy_seed(seed, &mut for_signature) {
        return false;
    }
    drop(signing_key(&mut for_key, mode));
    let mut signature = [0; SIGNATURE_BYTES];
    sign_with(
        &mut for_signature,
        mode,
        &[0; 32],
        CONTEXT,
        &mut signature,
        untouched,
    );
    for_key == [0; SEED_BYTES] && for_signature == [0; SEED_BYTES]
}

#[cfg(test)]
mod tests {
    use super::guard;

    #[test]
    fn a_panic_becomes_the_failure_value() {
        assert!(guard("test", false, || true));
        assert!(!guard("test", false, || panic!("signer")));
    }
}
