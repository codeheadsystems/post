// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! SLH-DSA-SHAKE-256s signatures (S-0x0002, ADR 0059) on the `slh-dsa`
//! crate: pure SLH-DSA (FIPS 205, Algorithms 22 and 24) with a context
//! string, hedged.

use crate::rng::DrawRng;
use rand_core::TryRng;
use slh_dsa::{Shake256s, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

/// `n` for SLH-DSA-SHAKE-256s: the length of each seed and of `opt_rand`.
const N: usize = 32;
/// `PK.seed || PK.root`.
pub(crate) const PUBLIC_KEY_LENGTH: usize = 2 * N;
/// `SK.seed || SK.prf || PK.seed`, the inputs of FIPS 205 Algorithm 18.
pub(crate) const SEED_LENGTH: usize = 3 * N;

/// The signing key for a 96-byte seed (`slh_keygen_internal`, FIPS 205
/// Algorithm 18), which computes `PK.root`. The crate erases `SK.seed` and
/// `SK.prf` on drop (its `zeroize` feature).
pub(crate) fn signing_key(seed: &[u8; SEED_LENGTH]) -> SigningKey<Shake256s> {
    SigningKey::slh_keygen_internal(&seed[..N], &seed[N..2 * N], &seed[2 * N..])
}

pub(crate) fn public_key_bytes(sk: &SigningKey<Shake256s>) -> Vec<u8> {
    let vk: &VerifyingKey<Shake256s> = sk.as_ref();
    vk.to_bytes().to_vec()
}

/// Decodes a public key; `None` unless it has exactly 64 bytes.
pub(crate) fn verifying_key(bytes: &[u8]) -> Option<VerifyingKey<Shake256s>> {
    VerifyingKey::try_from(bytes).ok()
}

/// `slh_sign(M, ctx, SK)` with the 32-byte `opt_rand` drawn from `rng`.
pub(crate) fn sign(
    sk: &SigningKey<Shake256s>,
    message: &[u8],
    ctx: &[u8],
    rng: &mut DrawRng,
) -> Option<Vec<u8>> {
    let mut opt_rand = Zeroizing::new([0u8; N]);
    let Ok(()) = rng.try_fill_bytes(opt_rand.as_mut());
    sk.try_sign_with_context(message, ctx, Some(opt_rand.as_ref()))
        .ok()
        .map(|s| s.to_bytes().to_vec())
}

/// `slh_verify(M, SIG, ctx, PK)`; any malformed input is `false`.
pub(crate) fn verify(
    pk: &VerifyingKey<Shake256s>,
    message: &[u8],
    ctx: &[u8],
    signature: &[u8],
) -> bool {
    Signature::<Shake256s>::try_from(signature)
        .is_ok_and(|s| pk.try_verify_with_context(message, ctx, &s).is_ok())
}
