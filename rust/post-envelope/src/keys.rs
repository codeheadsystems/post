// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Recipient and signer keys, PSKs and key IDs (spec section 8).

use crate::error::ConfigError;
use crate::hpke_ops::{self, KemPrivateKey, KemPublicKey};
use crate::keyschedule::{KIND_RECIPIENT, KIND_SIGNER, key_id};
use crate::mldsa_ops;
use crate::rng::Randomness;
use crate::util::hex;
use crate::wire::{MAX_KEY_ID_LENGTH, MAX_PSK_IDENTIFIER_LENGTH, MIN_PSK_LENGTH};
use crate::{SignatureSuite, WrapSuite};
use ml_dsa::{ExpandedSigningKey, MlDsa87, VerifyingKey};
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

fn check_signature_suite(suite: SignatureSuite) -> Result<(), ConfigError> {
    // Every signature suite in the v0.1 registry is ML-DSA-87.
    if suite.public_key_length() == mldsa_ops::PUBLIC_KEY_LENGTH
        && suite.private_key_length() == mldsa_ops::SEED_LENGTH
    {
        Ok(())
    } else {
        Err(ConfigError::InvalidKey)
    }
}

struct SignerPublicInner {
    suite: SignatureSuite,
    encoded: Vec<u8>,
    key_id: KeyId,
    vk: VerifyingKey<MlDsa87>,
}

/// A signer's verification key: the raw encoded ML-DSA-87 public key.
#[derive(Clone)]
pub struct SignerPublicKey(Arc<SignerPublicInner>);

impl SignerPublicKey {
    /// A verification key from its encoding (2592 bytes for ML-DSA-87).
    pub fn from_bytes(
        suite: SignatureSuite,
        encoded: &[u8],
    ) -> Result<SignerPublicKey, ConfigError> {
        check_signature_suite(suite)?;
        if encoded.len() != suite.public_key_length() {
            return Err(ConfigError::InvalidKey);
        }
        let vk = mldsa_ops::verifying_key(encoded).ok_or(ConfigError::InvalidKey)?;
        Ok(Self::build(suite, encoded.to_vec(), vk))
    }

    fn build(
        suite: SignatureSuite,
        encoded: Vec<u8>,
        vk: VerifyingKey<MlDsa87>,
    ) -> SignerPublicKey {
        let key_id = KeyId(key_id(KIND_SIGNER, suite.id(), &encoded, &[]).into());
        SignerPublicKey(Arc::new(SignerPublicInner {
            suite,
            encoded,
            key_id,
            vk,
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

    pub(crate) fn verifying_key(&self) -> &VerifyingKey<MlDsa87> {
        &self.0.vk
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
    seed: Zeroizing<[u8; mldsa_ops::SEED_LENGTH]>,
    sk: ExpandedSigningKey<MlDsa87>,
    public: SignerPublicKey,
}

/// A signing key: the 32-byte ML-DSA seed `xi` (FIPS 204). Cloning shares
/// the key; it is zeroized when the last clone is dropped.
#[derive(Clone)]
pub struct SignerPrivateKey(Arc<SignerPrivateInner>);

impl SignerPrivateKey {
    /// A signing key from its 32-byte seed.
    pub fn from_seed(suite: SignatureSuite, seed: &[u8]) -> Result<SignerPrivateKey, ConfigError> {
        check_signature_suite(suite)?;
        if seed.len() != mldsa_ops::SEED_LENGTH {
            return Err(ConfigError::InvalidKey);
        }
        let mut copy = Zeroizing::new([0u8; mldsa_ops::SEED_LENGTH]);
        copy.copy_from_slice(seed);
        let seed = copy;
        let sk = mldsa_ops::signing_key(&seed);
        let encoded = mldsa_ops::public_key_bytes(&sk);
        let public = SignerPublicKey::build(suite, encoded, sk.verifying_key());
        Ok(SignerPrivateKey(Arc::new(SignerPrivateInner {
            seed,
            sk,
            public,
        })))
    }

    /// A new random signing key.
    pub fn generate(suite: SignatureSuite) -> Result<SignerPrivateKey, ConfigError> {
        let mut seed = Zeroizing::new([0u8; mldsa_ops::SEED_LENGTH]);
        Randomness::os().fill(seed.as_mut());
        Self::from_seed(suite, seed.as_ref())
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

    /// The 32-byte seed. This is secret key material.
    pub fn seed(&self) -> &[u8] {
        self.0.seed.as_ref()
    }

    pub(crate) fn signing_key(&self) -> &ExpandedSigningKey<MlDsa87> {
        &self.0.sk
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
