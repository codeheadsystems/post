// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Upgrades (spec section 12). Phase 2 implements re-wrap (section 12.2);
//! header transform and re-encrypt follow in Phase 3.

use crate::ConfigError;
use crate::decrypt::ObjectReader;
use crate::encrypt::{
    Signing, resolve_recipients, resolve_signer, seal_stanzas, signature_declaration,
};
use crate::header;
use crate::keys::KeyId;
use crate::keyschedule::{header_key, header_mac, object_context, sha384, stanza_info};
use crate::policy::Policy;
use crate::provider::KeyProvider;
use crate::rng::Randomness;
use crate::wire::MAX_HEADER_LENGTH;
use std::io::{self, Read, Write};

/// Re-wraps objects to new recipients.
///
/// The source is read under the source policy (by default
/// [`Policy::upgrade_source`]) and fully authenticated while it is copied,
/// including its signature when the key provider holds the verification
/// key. The content header (including unknown non-critical extensions) and
/// every body chunk are copied byte for byte; the stanzas, the signature
/// declaration and the header MAC are new.
///
/// Re-signing attests to the body as read. If the source is signed but the
/// key provider does not hold its verification key, the old signature is not
/// checked; to require it, use a source policy that requires a signature.
///
/// The new header is written before the body has been authenticated: if
/// re-wrap fails, the output is incomplete and must be discarded.
#[derive(Debug, Clone)]
pub struct Upgrader<P> {
    provider: P,
    source_policy: Policy,
    allow_test_only: bool,
}

impl<P: KeyProvider> Upgrader<P> {
    /// An upgrader that reads sources under [`Policy::upgrade_source`].
    pub fn new(provider: P) -> Upgrader<P> {
        Upgrader {
            provider,
            source_policy: Policy::upgrade_source(),
            allow_test_only: false,
        }
    }

    /// Reads sources under `policy` instead.
    pub fn with_source_policy(mut self, policy: Policy) -> Upgrader<P> {
        self.source_policy = policy;
        self
    }

    /// Test hook (ADR 0027): allow test-only target suites.
    #[cfg(test)]
    pub(crate) fn allow_test_only_suites(mut self, allow: bool) -> Upgrader<P> {
        self.allow_test_only = allow;
        self
    }

    /// Re-wraps `source` to `recipients` and writes the result to `sink`,
    /// signed by `signer` if given (an existing signature is replaced or
    /// dropped: the header changes). Post errors of the source and
    /// configuration errors arrive inside `io::Error` (see
    /// [`crate::Error::from_io`] and [`ConfigError::from_io`]).
    pub fn rewrap<R: Read, W: Write>(
        &self,
        source: R,
        sink: W,
        recipients: &[KeyId],
        signer: Option<&KeyId>,
    ) -> io::Result<()> {
        self.rewrap_with(source, sink, recipients, signer, Randomness::os())
    }

    /// Re-wraps an object held in memory.
    pub fn rewrap_to_vec(
        &self,
        source: &[u8],
        recipients: &[KeyId],
        signer: Option<&KeyId>,
    ) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(source.len() + 8192);
        self.rewrap(source, &mut out, recipients, signer)?;
        Ok(out)
    }

    pub(crate) fn rewrap_with<R: Read, W: Write>(
        &self,
        source: R,
        mut sink: W,
        recipients: &[KeyId],
        signer: Option<&KeyId>,
        mut randomness: Randomness,
    ) -> io::Result<()> {
        let resolved = resolve_recipients(&self.provider, recipients, self.allow_test_only)?;
        let signer_key = match signer {
            Some(id) => Some(resolve_signer(&self.provider, id, self.allow_test_only)?),
            None => None,
        };

        let mut reader = ObjectReader::open(source, &self.provider, &self.source_policy, true)?;
        let dek = reader
            .take_dek()
            .ok_or_else(|| io::Error::other("post: the source DEK is unavailable"))?;
        let old = reader.header().clone();
        let cs = old.content_suite;
        let h_oc = sha384(&object_context(cs.id(), &old.object_id, old.chunk_size_exp));
        let stanzas = seal_stanzas(&resolved, &dek, &stanza_info(&h_oc), &mut randomness)?;
        let mut header = old.raw[..old.content_end].to_vec();
        header::append_recipients_and_signature(
            &mut header,
            &stanzas,
            signature_declaration(signer_key.as_ref()).as_ref(),
        );
        let k_hdr = header_key(
            &dek,
            &old.object_id,
            old.format_major,
            cs.header_mac_length(),
        );
        let mac = header_mac(&k_hdr, &header);
        drop(k_hdr);
        header.extend_from_slice(&mac);
        if header.len() > MAX_HEADER_LENGTH {
            return Err(ConfigError::HeaderTooLarge.into());
        }
        sink.write_all(&header)?;

        let mut signing = signer_key.map(|k| Signing::new(k, &header, old.format_major));
        while let Some(chunk) = reader.next_chunk()? {
            sink.write_all(&chunk.wire)?;
            if let Some(s) = &mut signing {
                sha2::Digest::update(&mut s.body_hash, &chunk.wire);
            }
        }
        if let Some(s) = signing {
            sink.write_all(&s.sign(&mut randomness)?)?;
        }
        sink.flush()
    }
}
