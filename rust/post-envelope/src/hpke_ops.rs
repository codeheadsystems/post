// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Stanza seal and open (spec section 6.4) on the `hpke` crate, dispatched
//! by the HPKE suite the registry gives each wrap suite.

use crate::WrapSuite;
use crate::rng::DrawRng;
use hpke::aead::{Aead, AesGcm128, AesGcm256};
use hpke::kdf::{HkdfSha256, HkdfSha384, Kdf as KdfTrait};
use hpke::kem::{MlKem768P256, MlKem1024, MlKem1024P384};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, PskBundle, Serializable};
use zeroize::Zeroizing;

/// The HPKE suites post uses: (KEM, KDF, AEAD) IDs.
const P384_SHA384_AES256: (u16, u16, u16) = (0x0051, 0x0002, 0x0002);
const MLKEM1024_SHA384_AES256: (u16, u16, u16) = (0x0042, 0x0002, 0x0002);
const P256_SHA256_AES128: (u16, u16, u16) = (0x0050, 0x0001, 0x0001);

fn hpke_suite(suite: WrapSuite) -> (u16, u16, u16) {
    (suite.hpke_kem(), suite.hpke_kdf(), suite.hpke_aead())
}

/// Whether this library implements the wrap suite's HPKE suite. Every suite
/// in the registry snapshot must be supported (a test checks this).
pub(crate) fn supports(suite: WrapSuite) -> bool {
    matches!(
        hpke_suite(suite),
        P384_SHA384_AES256 | MLKEM1024_SHA384_AES256 | P256_SHA256_AES128
    )
}

/// A validated recipient public key of one of the supported KEMs.
#[derive(Clone)]
pub(crate) enum KemPublicKey {
    MlKem1024P384(<MlKem1024P384 as Kem>::PublicKey),
    MlKem1024(<MlKem1024 as Kem>::PublicKey),
    MlKem768P256(<MlKem768P256 as Kem>::PublicKey),
}

/// A recipient private key of one of the supported KEMs (zeroized on drop by
/// the `hpke` crate).
#[derive(Clone)]
pub(crate) enum KemPrivateKey {
    MlKem1024P384(<MlKem1024P384 as Kem>::PrivateKey),
    MlKem1024(<MlKem1024 as Kem>::PrivateKey),
    MlKem768P256(<MlKem768P256 as Kem>::PrivateKey),
}

/// HPKE `DeserializePublicKey`, which includes the ML-KEM modulus check and
/// the elliptic-curve point check (spec section 8.1).
pub(crate) fn parse_public_key(suite: WrapSuite, bytes: &[u8]) -> Option<KemPublicKey> {
    if bytes.len() != suite.public_key_length() {
        return None;
    }
    Some(match hpke_suite(suite) {
        P384_SHA384_AES256 => KemPublicKey::MlKem1024P384(Deserializable::from_bytes(bytes).ok()?),
        MLKEM1024_SHA384_AES256 => KemPublicKey::MlKem1024(Deserializable::from_bytes(bytes).ok()?),
        P256_SHA256_AES128 => KemPublicKey::MlKem768P256(Deserializable::from_bytes(bytes).ok()?),
        _ => return None,
    })
}

/// HPKE `DeserializePrivateKey` of a private key seed (spec section 8.1).
pub(crate) fn private_key_from_seed(suite: WrapSuite, seed: &[u8]) -> Option<KemPrivateKey> {
    if seed.len() != suite.private_key_length() {
        return None;
    }
    Some(match hpke_suite(suite) {
        P384_SHA384_AES256 => KemPrivateKey::MlKem1024P384(Deserializable::from_bytes(seed).ok()?),
        MLKEM1024_SHA384_AES256 => KemPrivateKey::MlKem1024(Deserializable::from_bytes(seed).ok()?),
        P256_SHA256_AES128 => KemPrivateKey::MlKem768P256(Deserializable::from_bytes(seed).ok()?),
        _ => return None,
    })
}

pub(crate) fn public_key_of(sk: &KemPrivateKey) -> KemPublicKey {
    match sk {
        KemPrivateKey::MlKem1024P384(k) => KemPublicKey::MlKem1024P384(MlKem1024P384::sk_to_pk(k)),
        KemPrivateKey::MlKem1024(k) => KemPublicKey::MlKem1024(MlKem1024::sk_to_pk(k)),
        KemPrivateKey::MlKem768P256(k) => KemPublicKey::MlKem768P256(MlKem768P256::sk_to_pk(k)),
    }
}

pub(crate) fn encode_public_key(pk: &KemPublicKey) -> Vec<u8> {
    match pk {
        KemPublicKey::MlKem1024P384(k) => k.to_bytes().to_vec(),
        KemPublicKey::MlKem1024(k) => k.to_bytes().to_vec(),
        KemPublicKey::MlKem768P256(k) => k.to_bytes().to_vec(),
    }
}

/// A sealed stanza: `enc` and `sealed_dek`.
pub(crate) struct Sealed {
    pub(crate) enc: Vec<u8>,
    pub(crate) sealed_dek: Vec<u8>,
}

fn seal_with<A: Aead, Kdf: KdfTrait, K: Kem>(
    pk: &K::PublicKey,
    info: &[u8],
    aad: &[u8],
    dek: &[u8],
    psk: Option<(&[u8], &[u8])>,
    rng: &mut DrawRng,
) -> Option<Sealed> {
    let mode = match psk {
        None => OpModeS::Base,
        Some((psk, psk_id)) => OpModeS::Psk(PskBundle::new(psk, psk_id).ok()?),
    };
    let (enc, mut ctx) = hpke::setup_sender_with_rng::<A, Kdf, K>(&mode, pk, info, rng).ok()?;
    let sealed_dek = ctx.seal(dek, aad).ok()?;
    Some(Sealed {
        enc: enc.to_bytes().to_vec(),
        sealed_dek,
    })
}

/// `SetupBaseS` or `SetupPSKS`, then `Seal(aad, DEK)` (spec section 6.4).
/// `psk` is `(psk, psk_id)` for PSK suites. `None` only if the suite and key
/// disagree or the provider fails, which validated inputs rule out.
pub(crate) fn seal(
    suite: WrapSuite,
    pk: &KemPublicKey,
    info: &[u8],
    aad: &[u8],
    dek: &[u8],
    psk: Option<(&[u8], &[u8])>,
    rng: &mut DrawRng,
) -> Option<Sealed> {
    if suite.uses_psk() != psk.is_some() {
        return None;
    }
    match (hpke_suite(suite), pk) {
        (P384_SHA384_AES256, KemPublicKey::MlKem1024P384(k)) => {
            seal_with::<AesGcm256, HkdfSha384, MlKem1024P384>(k, info, aad, dek, psk, rng)
        }
        (MLKEM1024_SHA384_AES256, KemPublicKey::MlKem1024(k)) => {
            seal_with::<AesGcm256, HkdfSha384, MlKem1024>(k, info, aad, dek, psk, rng)
        }
        (P256_SHA256_AES128, KemPublicKey::MlKem768P256(k)) => {
            seal_with::<AesGcm128, HkdfSha256, MlKem768P256>(k, info, aad, dek, psk, rng)
        }
        _ => None,
    }
}

fn open_with<A: Aead, Kdf: KdfTrait, K: Kem>(
    sk: &K::PrivateKey,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    sealed_dek: &[u8],
    psk: Option<(&[u8], &[u8])>,
) -> Option<Zeroizing<Vec<u8>>> {
    let enc = <K::EncappedKey as Deserializable>::from_bytes(enc).ok()?;
    let mode = match psk {
        None => OpModeR::Base,
        Some((psk, psk_id)) => OpModeR::Psk(PskBundle::new(psk, psk_id).ok()?),
    };
    let mut ctx = hpke::setup_receiver::<A, Kdf, K>(&mode, sk, &enc, info).ok()?;
    ctx.open(sealed_dek, aad).ok().map(Zeroizing::new)
}

/// `SetupBaseR` or `SetupPSKR`, then `Open(aad, sealed_dek)`. Any failure,
/// including a malformed `enc`, is `None`.
pub(crate) fn open(
    suite: WrapSuite,
    sk: &KemPrivateKey,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    sealed_dek: &[u8],
    psk: Option<(&[u8], &[u8])>,
) -> Option<Zeroizing<Vec<u8>>> {
    if suite.uses_psk() != psk.is_some() {
        return None;
    }
    match (hpke_suite(suite), sk) {
        (P384_SHA384_AES256, KemPrivateKey::MlKem1024P384(k)) => {
            open_with::<AesGcm256, HkdfSha384, MlKem1024P384>(k, enc, info, aad, sealed_dek, psk)
        }
        (MLKEM1024_SHA384_AES256, KemPrivateKey::MlKem1024(k)) => {
            open_with::<AesGcm256, HkdfSha384, MlKem1024>(k, enc, info, aad, sealed_dek, psk)
        }
        (P256_SHA256_AES128, KemPrivateKey::MlKem768P256(k)) => {
            open_with::<AesGcm128, HkdfSha256, MlKem768P256>(k, enc, info, aad, sealed_dek, psk)
        }
        _ => None,
    }
}
