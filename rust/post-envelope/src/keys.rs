// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Recipient and signer keys, PSKs and key IDs (spec section 8).

use crate::error::ConfigError;
use crate::hpke_ops::{self, KemPrivateKey, KemPublicKey};
use crate::keyschedule::{KIND_RECIPIENT, KIND_SIGNER, key_id};
use crate::rng::{DrawRng, Randomness};
use crate::util::hex;
use crate::wire::{MAX_KEY_ID_LENGTH, MAX_PSK_IDENTIFIER_LENGTH, MIN_PSK_LENGTH};
use crate::{SignatureSuite, WrapSuite};
use crate::{mldsa_ops, slhdsa_ops};
use ml_dsa::{ExpandedSigningKey, MlDsa87, VerifyingKey};
use slh_dsa::Shake256s;
use std::fmt;
use std::sync::Arc;
use zeroize::Zeroizing;

/// A key ID: 1 to 255 bytes; 32 bytes for keys made as in spec section 8.2.
///
/// Key IDs order as unsigned byte strings, lexicographically, with a proper
/// prefix first: the order of stanzas on the wire (spec section 5.5).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(Box<[u8]>);

impl KeyId {
    /// A key ID from its bytes (1 to 255).
    pub fn from_bytes(bytes: &[u8]) -> Result<KeyId, ConfigError> {
        if bytes.is_empty() || bytes.len() > MAX_KEY_ID_LENGTH {
            return Err(ConfigError::InvalidKeyId);
        }
        Ok(KeyId(bytes.into()))
    }

    /// The key ID's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Lower-case hex.
    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }

    pub(crate) fn from_parsed(bytes: Vec<u8>) -> KeyId {
        KeyId(bytes.into_boxed_slice())
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({})", self.to_hex())
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

fn check_psk_identifier(
    suite: WrapSuite,
    psk_identifier: Option<&[u8]>,
) -> Result<Vec<u8>, ConfigError> {
    match (suite.uses_psk(), psk_identifier) {
        (false, None) => Ok(Vec::new()),
        (true, Some(id)) if !id.is_empty() && id.len() <= MAX_PSK_IDENTIFIER_LENGTH => {
            Ok(id.to_vec())
        }
        _ => Err(ConfigError::InvalidPskIdentifier),
    }
}

/// A recipient public key: the raw encoded HPKE public key of its wrap suite
/// (spec section 8.1), validated with HPKE `DeserializePublicKey`, plus the
/// PSK identifier for PSK suites.
#[derive(Clone)]
pub struct RecipientPublicKey {
    suite: WrapSuite,
    encoded: Arc<[u8]>,
    psk_identifier: Vec<u8>,
    key_id: KeyId,
    kem: KemPublicKey,
}

impl RecipientPublicKey {
    /// A public key of a base-mode wrap suite.
    pub fn from_bytes(suite: WrapSuite, encoded: &[u8]) -> Result<RecipientPublicKey, ConfigError> {
        Self::build(suite, encoded, None)
    }

    /// A public key of a PSK wrap suite, with its PSK identifier (1 to 255
    /// bytes; spec section 8.3).
    pub fn from_bytes_with_psk_identifier(
        suite: WrapSuite,
        encoded: &[u8],
        psk_identifier: &[u8],
    ) -> Result<RecipientPublicKey, ConfigError> {
        Self::build(suite, encoded, Some(psk_identifier))
    }

    fn build(
        suite: WrapSuite,
        encoded: &[u8],
        psk_identifier: Option<&[u8]>,
    ) -> Result<RecipientPublicKey, ConfigError> {
        let psk_identifier = check_psk_identifier(suite, psk_identifier)?;
        let kem = hpke_ops::parse_public_key(suite, encoded).ok_or(ConfigError::InvalidKey)?;
        Ok(Self::from_kem(suite, kem, psk_identifier))
    }

    fn from_kem(
        suite: WrapSuite,
        kem: KemPublicKey,
        psk_identifier: Vec<u8>,
    ) -> RecipientPublicKey {
        let encoded: Arc<[u8]> = hpke_ops::encode_public_key(&kem).into();
        let key_id = KeyId(key_id(KIND_RECIPIENT, suite.id(), &encoded, &psk_identifier).into());
        RecipientPublicKey {
            suite,
            encoded,
            psk_identifier,
            key_id,
            kem,
        }
    }

    /// The wrap suite.
    pub fn suite(&self) -> WrapSuite {
        self.suite
    }

    /// The encoded public key.
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    /// The PSK identifier (PSK suites only).
    pub fn psk_identifier(&self) -> Option<&[u8]> {
        if self.suite.uses_psk() {
            Some(&self.psk_identifier)
        } else {
            None
        }
    }

    /// The key ID (spec section 8.2).
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    pub(crate) fn kem(&self) -> &KemPublicKey {
        &self.kem
    }
}

impl fmt::Debug for RecipientPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecipientPublicKey")
            .field("suite", &self.suite)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

struct RecipientPrivateInner {
    seed: Zeroizing<Vec<u8>>,
    kem: KemPrivateKey,
    public: RecipientPublicKey,
}

/// A recipient private key: the private key seed of its wrap suite (spec
/// section 8.1). Cloning shares the key; the seed is zeroized when the last
/// clone is dropped.
#[derive(Clone)]
pub struct RecipientPrivateKey(Arc<RecipientPrivateInner>);

impl RecipientPrivateKey {
    /// A private key of a base-mode wrap suite from its seed (32 bytes for
    /// MLKEM1024-P384 and MLKEM768-P256, the 64-byte `(d, z)` for
    /// ML-KEM-1024).
    pub fn from_seed(suite: WrapSuite, seed: &[u8]) -> Result<RecipientPrivateKey, ConfigError> {
        Self::build(suite, seed, None)
    }

    /// A private key of a PSK wrap suite from its seed, with its PSK
    /// identifier.
    pub fn from_seed_with_psk_identifier(
        suite: WrapSuite,
        seed: &[u8],
        psk_identifier: &[u8],
    ) -> Result<RecipientPrivateKey, ConfigError> {
        Self::build(suite, seed, Some(psk_identifier))
    }

    /// A new random private key of a base-mode wrap suite.
    pub fn generate(suite: WrapSuite) -> Result<RecipientPrivateKey, ConfigError> {
        let mut seed = Zeroizing::new(vec![0u8; suite.private_key_length()]);
        Randomness::os().fill(&mut seed);
        Self::from_seed(suite, &seed)
    }

    /// A new random private key of a PSK wrap suite.
    pub fn generate_with_psk_identifier(
        suite: WrapSuite,
        psk_identifier: &[u8],
    ) -> Result<RecipientPrivateKey, ConfigError> {
        let mut seed = Zeroizing::new(vec![0u8; suite.private_key_length()]);
        Randomness::os().fill(&mut seed);
        Self::from_seed_with_psk_identifier(suite, &seed, psk_identifier)
    }

    fn build(
        suite: WrapSuite,
        seed: &[u8],
        psk_identifier: Option<&[u8]>,
    ) -> Result<RecipientPrivateKey, ConfigError> {
        let psk_identifier = check_psk_identifier(suite, psk_identifier)?;
        let kem = hpke_ops::private_key_from_seed(suite, seed).ok_or(ConfigError::InvalidKey)?;
        let public =
            RecipientPublicKey::from_kem(suite, hpke_ops::public_key_of(&kem), psk_identifier);
        Ok(RecipientPrivateKey(Arc::new(RecipientPrivateInner {
            seed: Zeroizing::new(seed.to_vec()),
            kem,
            public,
        })))
    }

    /// The wrap suite.
    pub fn suite(&self) -> WrapSuite {
        self.0.public.suite
    }

    /// The matching public key.
    pub fn public_key(&self) -> &RecipientPublicKey {
        &self.0.public
    }

    /// The key ID.
    pub fn key_id(&self) -> &KeyId {
        &self.0.public.key_id
    }

    /// The private key seed. This is secret key material.
    pub fn seed(&self) -> &[u8] {
        &self.0.seed
    }

    pub(crate) fn kem(&self) -> &KemPrivateKey {
        &self.0.kem
    }
}

impl fmt::Debug for RecipientPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecipientPrivateKey")
            .field("suite", &self.suite())
            .field("key_id", self.key_id())
            .finish_non_exhaustive()
    }
}

/// A pre-shared key for a PSK wrap suite: at least 32 bytes (spec section
/// 8.3). Zeroized on drop.
#[derive(Clone)]
pub struct PreSharedKey(Zeroizing<Vec<u8>>);

impl PreSharedKey {
    /// A PSK from its bytes (at least 32; 48 or more recommended).
    pub fn new(bytes: &[u8]) -> Result<PreSharedKey, ConfigError> {
        if bytes.len() < MIN_PSK_LENGTH {
            return Err(ConfigError::InvalidPsk);
        }
        Ok(PreSharedKey(Zeroizing::new(bytes.to_vec())))
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for PreSharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreSharedKey(..)")
    }
}

/// The signing algorithm of a signature suite, or `None` if this library
/// does not implement it.
#[derive(Clone, Copy)]
enum SignatureAlgorithm {
    MlDsa87,
    SlhDsaShake256s,
}

impl SignatureAlgorithm {
    fn of(suite: SignatureSuite) -> Result<SignatureAlgorithm, ConfigError> {
        let alg = match suite {
            SignatureSuite::MlDsa87 => SignatureAlgorithm::MlDsa87,
            SignatureSuite::SlhDsaShake256s => SignatureAlgorithm::SlhDsaShake256s,
            #[allow(unreachable_patterns)] // the registry enum is non_exhaustive
            _ => return Err(ConfigError::InvalidKey),
        };
        let (public, seed) = match alg {
            SignatureAlgorithm::MlDsa87 => (mldsa_ops::PUBLIC_KEY_LENGTH, mldsa_ops::SEED_LENGTH),
            SignatureAlgorithm::SlhDsaShake256s => {
                (slhdsa_ops::PUBLIC_KEY_LENGTH, slhdsa_ops::SEED_LENGTH)
            }
        };
        // The registry and the provider must agree on the key sizes.
        if suite.public_key_length() == public && suite.private_key_length() == seed {
            Ok(alg)
        } else {
            Err(ConfigError::InvalidKey)
        }
    }
}

/// A decoded verification key.
enum Verifier {
    MlDsa87(Box<VerifyingKey<MlDsa87>>),
    SlhDsaShake256s(slh_dsa::VerifyingKey<Shake256s>),
}

/// An expanded signing key. Both providers erase their secret parts on drop.
enum Signer {
    MlDsa87(Box<ExpandedSigningKey<MlDsa87>>),
    SlhDsaShake256s(Box<slh_dsa::SigningKey<Shake256s>>),
}

struct SignerPublicInner {
    suite: SignatureSuite,
    encoded: Vec<u8>,
    key_id: KeyId,
    verifier: Verifier,
}

/// A signer's verification key: the raw encoded public key of its signature
/// suite (spec section 8.1).
#[derive(Clone)]
pub struct SignerPublicKey(Arc<SignerPublicInner>);

impl SignerPublicKey {
    /// A verification key from its encoding (2592 bytes for ML-DSA-87, 64
    /// for SLH-DSA-SHAKE-256s).
    pub fn from_bytes(
        suite: SignatureSuite,
        encoded: &[u8],
    ) -> Result<SignerPublicKey, ConfigError> {
        let alg = SignatureAlgorithm::of(suite)?;
        if encoded.len() != suite.public_key_length() {
            return Err(ConfigError::InvalidKey);
        }
        let verifier = match alg {
            SignatureAlgorithm::MlDsa87 => Verifier::MlDsa87(Box::new(
                mldsa_ops::verifying_key(encoded).ok_or(ConfigError::InvalidKey)?,
            )),
            SignatureAlgorithm::SlhDsaShake256s => Verifier::SlhDsaShake256s(
                slhdsa_ops::verifying_key(encoded).ok_or(ConfigError::InvalidKey)?,
            ),
        };
        Ok(Self::build(suite, encoded.to_vec(), verifier))
    }

    fn build(suite: SignatureSuite, encoded: Vec<u8>, verifier: Verifier) -> SignerPublicKey {
        let key_id = KeyId(key_id(KIND_SIGNER, suite.id(), &encoded, &[]).into());
        SignerPublicKey(Arc::new(SignerPublicInner {
            suite,
            encoded,
            key_id,
            verifier,
        }))
    }

    /// The signature suite.
    pub fn suite(&self) -> SignatureSuite {
        self.0.suite
    }

    /// The encoded public key.
    pub fn encoded(&self) -> &[u8] {
        &self.0.encoded
    }

    /// The key ID (spec section 8.2).
    pub fn key_id(&self) -> &KeyId {
        &self.0.key_id
    }

    /// Verifies `signature` over `message` with context `ctx` (spec section
    /// 6.7); any malformed signature is `false`.
    pub(crate) fn verify(&self, message: &[u8], ctx: &[u8], signature: &[u8]) -> bool {
        match &self.0.verifier {
            Verifier::MlDsa87(vk) => mldsa_ops::verify(vk, message, ctx, signature),
            Verifier::SlhDsaShake256s(vk) => slhdsa_ops::verify(vk, message, ctx, signature),
        }
    }
}

impl fmt::Debug for SignerPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignerPublicKey")
            .field("suite", &self.suite())
            .field("key_id", self.key_id())
            .finish_non_exhaustive()
    }
}

struct SignerPrivateInner {
    seed: Zeroizing<Vec<u8>>,
    signer: Signer,
    public: SignerPublicKey,
}

/// A signing key: the private key seed of its signature suite (spec section
/// 8.1): the 32-byte ML-DSA seed `xi` (FIPS 204), or the 96-byte
/// `SK.seed || SK.prf || PK.seed` of SLH-DSA (FIPS 205). Cloning shares the
/// key; it is zeroized when the last clone is dropped.
#[derive(Clone)]
pub struct SignerPrivateKey(Arc<SignerPrivateInner>);

impl SignerPrivateKey {
    /// A signing key from its seed; the public key is derived from it.
    pub fn from_seed(suite: SignatureSuite, seed: &[u8]) -> Result<SignerPrivateKey, ConfigError> {
        let alg = SignatureAlgorithm::of(suite)?;
        if seed.len() != suite.private_key_length() {
            return Err(ConfigError::InvalidKey);
        }
        let (signer, verifier, encoded) = match alg {
            SignatureAlgorithm::MlDsa87 => {
                let mut xi = Zeroizing::new([0u8; mldsa_ops::SEED_LENGTH]);
                xi.copy_from_slice(seed);
                let sk = mldsa_ops::signing_key(&xi);
                let encoded = mldsa_ops::public_key_bytes(&sk);
                let vk = Verifier::MlDsa87(Box::new(sk.verifying_key()));
                (Signer::MlDsa87(Box::new(sk)), vk, encoded)
            }
            SignatureAlgorithm::SlhDsaShake256s => {
                let mut s = Zeroizing::new([0u8; slhdsa_ops::SEED_LENGTH]);
                s.copy_from_slice(seed);
                let sk = slhdsa_ops::signing_key(&s);
                let encoded = slhdsa_ops::public_key_bytes(&sk);
                let vk = Verifier::SlhDsaShake256s(
                    slhdsa_ops::verifying_key(&encoded).ok_or(ConfigError::InvalidKey)?,
                );
                (Signer::SlhDsaShake256s(Box::new(sk)), vk, encoded)
            }
        };
        let public = SignerPublicKey::build(suite, encoded, verifier);
        Ok(SignerPrivateKey(Arc::new(SignerPrivateInner {
            seed: Zeroizing::new(seed.to_vec()),
            signer,
            public,
        })))
    }

    /// A new random signing key.
    pub fn generate(suite: SignatureSuite) -> Result<SignerPrivateKey, ConfigError> {
        SignatureAlgorithm::of(suite)?;
        let mut seed = Zeroizing::new(vec![0u8; suite.private_key_length()]);
        Randomness::os().fill(&mut seed);
        Self::from_seed(suite, &seed)
    }

    /// The signature suite.
    pub fn suite(&self) -> SignatureSuite {
        self.0.public.suite()
    }

    /// The matching verification key.
    pub fn public_key(&self) -> &SignerPublicKey {
        &self.0.public
    }

    /// The key ID.
    pub fn key_id(&self) -> &KeyId {
        self.0.public.key_id()
    }

    /// The private key seed. This is secret key material.
    pub fn seed(&self) -> &[u8] {
        &self.0.seed
    }

    /// Signs `message` with context `ctx` (spec section 6.7), drawing the
    /// 32-byte signing randomness (`rnd` of FIPS 204, `opt_rand` of FIPS
    /// 205) from `rng`.
    pub(crate) fn sign(&self, message: &[u8], ctx: &[u8], rng: &mut DrawRng) -> Option<Vec<u8>> {
        match &self.0.signer {
            Signer::MlDsa87(sk) => mldsa_ops::sign(sk, message, ctx, rng),
            Signer::SlhDsaShake256s(sk) => slhdsa_ops::sign(sk, message, ctx, rng),
        }
    }
}

impl fmt::Debug for SignerPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignerPrivateKey")
            .field("suite", &self.suite())
            .field("key_id", self.key_id())
            .finish_non_exhaustive()
    }
}
