// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! ML-DSA-87 signatures (spec section 6.7) on the `ml-dsa` crate: pure
//! ML-DSA (FIPS 204, Algorithms 2 and 3) with a context string, hedged.

use crate::rng::DrawRng;
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa87, Signature, VerifyingKey};

pub(crate) const PUBLIC_KEY_LENGTH: usize = 2592;
pub(crate) const SEED_LENGTH: usize = 32;

/// The expanded signing key for a 32-byte seed `xi` (FIPS 204 Algorithm 6).
/// Zeroized on drop by the `ml-dsa` crate.
pub(crate) fn signing_key(seed: &[u8; SEED_LENGTH]) -> ExpandedSigningKey<MlDsa87> {
    let mut xi = zeroize::Zeroizing::new(ml_dsa::Seed::default());
    xi.copy_from_slice(seed);
    ExpandedSigningKey::from_seed(&xi)
}

pub(crate) fn public_key_bytes(sk: &ExpandedSigningKey<MlDsa87>) -> Vec<u8> {
    sk.verifying_key().encode().to_vec()
}

/// Decodes a public key; `None` unless it has exactly 2592 bytes.
pub(crate) fn verifying_key(bytes: &[u8]) -> Option<VerifyingKey<MlDsa87>> {
    let enc = EncodedVerifyingKey::<MlDsa87>::try_from(bytes).ok()?;
    Some(VerifyingKey::decode(&enc))
}

/// `ML-DSA.Sign(sk, message, ctx)` with the 32-byte `rnd` drawn from `rng`.
pub(crate) fn sign(
    sk: &ExpandedSigningKey<MlDsa87>,
    message: &[u8],
    ctx: &[u8],
    rng: &mut DrawRng,
) -> Option<Vec<u8>> {
    sk.sign_randomized(message, ctx, rng)
        .ok()
        .map(|s| s.encode().to_vec())
}

/// `ML-DSA.Verify(pk, message, signature, ctx)`; any malformed input is
/// `false`.
pub(crate) fn verify(
    pk: &VerifyingKey<MlDsa87>,
    message: &[u8],
    ctx: &[u8],
    signature: &[u8],
) -> bool {
    match Signature::<MlDsa87>::try_from(signature) {
        Ok(sig) => pk.verify_with_context(message, ctx, &sig),
        Err(_) => false,
    }
}
