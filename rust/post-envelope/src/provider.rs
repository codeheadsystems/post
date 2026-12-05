// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! The key provider interface (spec section 9) and an in-memory provider.

use crate::keys::{
    KeyId, PreSharedKey, RecipientPrivateKey, RecipientPublicKey, SignerPrivateKey, SignerPublicKey,
};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

/// A key provider could not answer (for example, a remote key service was
/// unreachable). Readers treat it as "not held" (spec section 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyProviderError;

impl fmt::Display for KeyProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("post: the key provider failed")
    }
}

impl std::error::Error for KeyProviderError {}

/// The result of one key provider lookup: `Ok(None)` is "not held".
pub type Lookup<T> = Result<Option<T>, KeyProviderError>;

/// Supplies keys by key ID. Readers call it with key IDs taken from a header
/// **before** the header MAC is verified (up to 64 recipient and PSK
/// lookups and one signer lookup per object, all attacker-chosen), so an
/// implementation must treat key IDs as untrusted input, should answer from
/// local or cached state, and should rate-limit remote lookups.
pub trait KeyProvider {
    /// The recipient public key for `id` (writers).
    fn recipient_public_key(&self, id: &KeyId) -> Lookup<RecipientPublicKey>;
    /// The recipient private key for `id` (readers).
    fn recipient_private_key(&self, id: &KeyId) -> Lookup<RecipientPrivateKey>;
    /// The PSK for a PSK-suite key ID (writers and readers).
    fn pre_shared_key(&self, id: &KeyId) -> Lookup<PreSharedKey>;
    /// The signing key for `id` (signing writers).
    fn signer_private_key(&self, id: &KeyId) -> Lookup<SignerPrivateKey>;
    /// The verification key for `id` (readers).
    fn signer_public_key(&self, id: &KeyId) -> Lookup<SignerPublicKey>;
}

impl<T: KeyProvider + ?Sized> KeyProvider for &T {
    fn recipient_public_key(&self, id: &KeyId) -> Lookup<RecipientPublicKey> {
        (**self).recipient_public_key(id)
    }
    fn recipient_private_key(&self, id: &KeyId) -> Lookup<RecipientPrivateKey> {
        (**self).recipient_private_key(id)
    }
    fn pre_shared_key(&self, id: &KeyId) -> Lookup<PreSharedKey> {
        (**self).pre_shared_key(id)
    }
    fn signer_private_key(&self, id: &KeyId) -> Lookup<SignerPrivateKey> {
        (**self).signer_private_key(id)
    }
    fn signer_public_key(&self, id: &KeyId) -> Lookup<SignerPublicKey> {
        (**self).signer_public_key(id)
    }
}

impl<T: KeyProvider + ?Sized> KeyProvider for Arc<T> {
    fn recipient_public_key(&self, id: &KeyId) -> Lookup<RecipientPublicKey> {
        (**self).recipient_public_key(id)
    }
    fn recipient_private_key(&self, id: &KeyId) -> Lookup<RecipientPrivateKey> {
        (**self).recipient_private_key(id)
    }
    fn pre_shared_key(&self, id: &KeyId) -> Lookup<PreSharedKey> {
        (**self).pre_shared_key(id)
    }
    fn signer_private_key(&self, id: &KeyId) -> Lookup<SignerPrivateKey> {
        (**self).signer_private_key(id)
    }
    fn signer_public_key(&self, id: &KeyId) -> Lookup<SignerPublicKey> {
        (**self).signer_public_key(id)
    }
}

impl<T: KeyProvider + ?Sized> KeyProvider for Box<T> {
    fn recipient_public_key(&self, id: &KeyId) -> Lookup<RecipientPublicKey> {
        (**self).recipient_public_key(id)
    }
    fn recipient_private_key(&self, id: &KeyId) -> Lookup<RecipientPrivateKey> {
        (**self).recipient_private_key(id)
    }
    fn pre_shared_key(&self, id: &KeyId) -> Lookup<PreSharedKey> {
        (**self).pre_shared_key(id)
    }
    fn signer_private_key(&self, id: &KeyId) -> Lookup<SignerPrivateKey> {
        (**self).signer_private_key(id)
    }
    fn signer_public_key(&self, id: &KeyId) -> Lookup<SignerPublicKey> {
        (**self).signer_public_key(id)
    }
}

/// An in-memory key provider. A private key also answers lookups for its
/// public key.
#[derive(Clone, Default)]
pub struct LocalKeyProvider {
    recipient_public: HashMap<KeyId, RecipientPublicKey>,
    recipient_private: HashMap<KeyId, RecipientPrivateKey>,
    psks: HashMap<KeyId, PreSharedKey>,
    signer_public: HashMap<KeyId, SignerPublicKey>,
    signer_private: HashMap<KeyId, SignerPrivateKey>,
}

impl LocalKeyProvider {
    /// An empty provider.
    pub fn new() -> LocalKeyProvider {
        LocalKeyProvider::default()
    }

    /// Adds a recipient public key (for writers).
    pub fn add_recipient_public_key(&mut self, key: RecipientPublicKey) -> &mut Self {
        self.recipient_public.insert(key.key_id().clone(), key);
        self
    }

    /// Adds a recipient private key (for readers; also answers for its
    /// public key).
    pub fn add_recipient_private_key(&mut self, key: RecipientPrivateKey) -> &mut Self {
        self.recipient_public
            .insert(key.key_id().clone(), key.public_key().clone());
        self.recipient_private.insert(key.key_id().clone(), key);
        self
    }

    /// Adds the PSK of a PSK-suite recipient.
    pub fn add_pre_shared_key(&mut self, key_id: KeyId, psk: PreSharedKey) -> &mut Self {
        self.psks.insert(key_id, psk);
        self
    }

    /// Adds a verification key (for readers).
    pub fn add_signer_public_key(&mut self, key: SignerPublicKey) -> &mut Self {
        self.signer_public.insert(key.key_id().clone(), key);
        self
    }

    /// Adds a signing key (for writers; also answers for its verification
    /// key).
    pub fn add_signer_private_key(&mut self, key: SignerPrivateKey) -> &mut Self {
        self.signer_public
            .insert(key.key_id().clone(), key.public_key().clone());
        self.signer_private.insert(key.key_id().clone(), key);
        self
    }
}

impl fmt::Debug for LocalKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalKeyProvider")
            .field("recipient_public_keys", &self.recipient_public.len())
            .field("recipient_private_keys", &self.recipient_private.len())
            .field("pre_shared_keys", &self.psks.len())
            .field("signer_public_keys", &self.signer_public.len())
            .field("signer_private_keys", &self.signer_private.len())
            .finish()
    }
}

impl KeyProvider for LocalKeyProvider {
    fn recipient_public_key(&self, id: &KeyId) -> Lookup<RecipientPublicKey> {
        Ok(self.recipient_public.get(id).cloned())
    }
    fn recipient_private_key(&self, id: &KeyId) -> Lookup<RecipientPrivateKey> {
        Ok(self.recipient_private.get(id).cloned())
    }
    fn pre_shared_key(&self, id: &KeyId) -> Lookup<PreSharedKey> {
        Ok(self.psks.get(id).cloned())
    }
    fn signer_private_key(&self, id: &KeyId) -> Lookup<SignerPrivateKey> {
        Ok(self.signer_private.get(id).cloned())
    }
    fn signer_public_key(&self, id: &KeyId) -> Lookup<SignerPublicKey> {
        Ok(self.signer_public.get(id).cloned())
    }
}
