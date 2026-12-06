// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Upgrades (spec section 12): re-wrap (12.2), header transform (12.3) and
//! re-encrypt (12.4), as ADR 0040 defines them.

use crate::decrypt::ObjectReader;
use crate::encrypt::{
    Signing, WriterSwitches, check_format_writable, resolve_recipients, resolve_signer,
    seal_stanzas, signature_declaration,
};
use crate::header;
use crate::keys::KeyId;
use crate::keyschedule::{header_key, header_mac, object_context, sha384, stanza_info};
use crate::policy::Policy;
use crate::provider::KeyProvider;
use crate::rng::Randomness;
use crate::wire::{MAGIC, MAX_HEADER_LENGTH};
use crate::{ConfigError, Encryptor, FormatVersion};
use std::io::{self, Read, Write};

/// Upgrades objects: re-wrap, header transform and re-encrypt (spec
/// section 12).
///
/// Every operation reads its source under the source policy (by default
/// [`Policy::upgrade_source`]) and authenticates it completely, including
/// its signature when the key provider holds the verification key. Output
/// is written as the source is read, and the output's final chunk only after
/// the source's final chunk (and any verified signature) has verified: if an
/// operation fails, its output is incomplete, no reader accepts it, and it
/// must be discarded.
///
/// A new signature attests to the content. If the source declares a
/// signature that the key provider cannot verify (its verification key is
/// not held), an operation with a new signer fails with
/// [`ConfigError::UnverifiableSignature`] before writing anything, unless
/// [`Upgrader::allow_resigning_unverified`] is set (spec section 12.2,
/// ADR 0043). Dropping such a signature (no new signer) is allowed. To
/// require every source's signature to verify, use a source policy that
/// requires a signature.
#[derive(Debug, Clone)]
pub struct Upgrader<P> {
    provider: P,
    source_policy: Policy,
    switches: WriterSwitches,
    allow_resigning_unverified: bool,
}

impl<P: KeyProvider> Upgrader<P> {
    /// An upgrader that reads sources under [`Policy::upgrade_source`].
    pub fn new(provider: P) -> Upgrader<P> {
        Upgrader {
            provider,
            source_policy: Policy::upgrade_source(),
            switches: WriterSwitches::default(),
            allow_resigning_unverified: false,
        }
    }

    /// Allows a new signature over a source whose declared signature cannot
    /// be verified with the key provider's keys (spec section 12.2,
    /// ADR 0043). Off by default: the new signature would vouch for content
    /// nobody checked.
    pub fn allow_resigning_unverified(mut self, allow: bool) -> Upgrader<P> {
        self.allow_resigning_unverified = allow;
        self
    }

    /// Refuses a new signature over an unverifiable source signature, before
    /// anything is written.
    fn check_resigning<R: Read>(
        &self,
        reader: &ObjectReader<R>,
        resigning: bool,
    ) -> io::Result<()> {
        if resigning
            && reader.header().signature.is_some()
            && reader.verifying().is_none()
            && !self.allow_resigning_unverified
        {
            return Err(ConfigError::UnverifiableSignature.into());
        }
        Ok(())
    }

    /// Reads sources under `policy` instead.
    pub fn with_source_policy(mut self, policy: Policy) -> Upgrader<P> {
        self.source_policy = policy;
        self
    }

    /// The key provider.
    pub fn provider(&self) -> &P {
        &self.provider
    }

    /// Test hook (ADR 0027, ADR 0039): allow test-only target suites and
    /// format versions.
    #[cfg(test)]
    pub(crate) fn allow_test_only_suites(mut self, allow: bool) -> Upgrader<P> {
        self.switches.test_only = allow;
        self
    }

    /// Test hook (ADR 0041): allow targets in any lifecycle state.
    #[cfg(test)]
    pub(crate) fn allow_any_state(mut self, allow: bool) -> Upgrader<P> {
        self.switches.any_state = allow;
        self
    }

    /// Re-wraps `source` to `recipients` and writes the result to `sink`
    /// (spec section 12.2), signed by `signer` if given (an existing
    /// signature is replaced or dropped: the header changes). The content
    /// header (with unknown non-critical extensions), the format version and
    /// every body chunk are copied byte for byte. Post errors of the source
    /// and configuration errors arrive inside `io::Error` (see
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
        let resolved = resolve_recipients(&self.provider, recipients, self.switches)?;
        let signer_key = match signer {
            Some(id) => Some(resolve_signer(&self.provider, id, self.switches)?),
            None => None,
        };

        let mut reader = ObjectReader::open(source, &self.provider, &self.source_policy, true)?;
        self.check_resigning(&reader, signer_key.is_some())?;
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
            old.format.major(),
            cs.header_mac_length(),
        );
        drop(dek);
        let mac = header_mac(&k_hdr, &header);
        drop(k_hdr);
        header.extend_from_slice(&mac);
        if header.len() > MAX_HEADER_LENGTH {
            return Err(ConfigError::HeaderTooLarge.into());
        }
        sink.write_all(&header)?;

        let signing = signer_key.map(|k| Signing::new(k, &header, old.format.major()));
        copy_body(&mut reader, sink, signing, &mut randomness)
    }

    /// Moves `source` to the format version `target` and writes the result to
    /// `sink` (spec section 12.3), signed by `signer` if given (an existing
    /// signature is replaced or dropped). The content header (with every
    /// extension), the stanzas and every body chunk are copied byte for byte;
    /// the preamble, the signature declaration, the header MAC and any
    /// signature are new. `target` must differ from the source's version and
    /// meet the writer rules; the source's suites are kept whatever their
    /// state.
    pub fn transform<R: Read, W: Write>(
        &self,
        source: R,
        sink: W,
        target: FormatVersion,
        signer: Option<&KeyId>,
    ) -> io::Result<()> {
        self.transform_with(source, sink, target, signer, Randomness::os())
    }

    /// Transforms an object held in memory.
    pub fn transform_to_vec(
        &self,
        source: &[u8],
        target: FormatVersion,
        signer: Option<&KeyId>,
    ) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(source.len() + 8192);
        self.transform(source, &mut out, target, signer)?;
        Ok(out)
    }

    pub(crate) fn transform_with<R: Read, W: Write>(
        &self,
        source: R,
        mut sink: W,
        target: FormatVersion,
        signer: Option<&KeyId>,
        mut randomness: Randomness,
    ) -> io::Result<()> {
        check_format_writable(target, self.switches)?;
        let signer_key = match signer {
            Some(id) => Some(resolve_signer(&self.provider, id, self.switches)?),
            None => None,
        };

        let mut reader = ObjectReader::open(source, &self.provider, &self.source_policy, true)?;
        let old = reader.header().clone();
        if old.format == target {
            return Err(ConfigError::SameFormatVersion.into());
        }
        self.check_resigning(&reader, signer_key.is_some())?;
        let dek = reader
            .take_dek()
            .ok_or_else(|| io::Error::other("post: the source DEK is unavailable"))?;
        let cs = old.content_suite;

        // preamble' || content header || recipients || sig_decl', the content
        // header and the stanzas copied byte for byte (spec section 12.3).
        let preamble_length = MAGIC.len() + 2;
        let mut header = Vec::with_capacity(old.raw.len());
        header.extend_from_slice(&MAGIC);
        header.extend_from_slice(&target.major().to_be_bytes());
        header.extend_from_slice(&old.raw[preamble_length..old.recipients_end]);
        match signature_declaration(signer_key.as_ref()) {
            None => header.extend_from_slice(&0u16.to_be_bytes()),
            Some((suite, kid)) => {
                header.extend_from_slice(&suite.id().to_be_bytes());
                header.push(
                    u8::try_from(kid.as_bytes().len()).expect("key IDs are at most 255 bytes"),
                );
                header.extend_from_slice(kid.as_bytes());
            }
        }
        let k_hdr = header_key(&dek, &old.object_id, target.major(), cs.header_mac_length());
        drop(dek);
        let mac = header_mac(&k_hdr, &header);
        drop(k_hdr);
        header.extend_from_slice(&mac);
        if header.len() > MAX_HEADER_LENGTH {
            return Err(ConfigError::HeaderTooLarge.into());
        }
        sink.write_all(&header)?;

        let signing = signer_key.map(|k| Signing::new(k, &header, target.major()));
        copy_body(&mut reader, sink, signing, &mut randomness)
    }

    /// Re-encrypts `source` as a new object written by `target` (spec
    /// section 12.4): a fresh DEK and `object_id`, `target`'s recipients,
    /// signer, content suite, chunk size and format version, and the source's
    /// extensions copied as raw entries. `target` was built under the writer
    /// rules. The new object's final chunk is written only after the source's
    /// final chunk and any verified signature have verified.
    pub fn reencrypt<R: Read, W: Write>(
        &self,
        source: R,
        sink: W,
        target: &Encryptor,
    ) -> io::Result<()> {
        self.reencrypt_with(source, sink, target, Randomness::os())
    }

    /// Re-encrypts an object held in memory.
    pub fn reencrypt_to_vec(&self, source: &[u8], target: &Encryptor) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(source.len() + 8192);
        self.reencrypt(source, &mut out, target)?;
        Ok(out)
    }

    pub(crate) fn reencrypt_with<R: Read, W: Write>(
        &self,
        source: R,
        sink: W,
        target: &Encryptor,
        randomness: Randomness,
    ) -> io::Result<()> {
        let mut reader = ObjectReader::open(source, &self.provider, &self.source_policy, false)?;
        self.check_resigning(&reader, target.signer_key_id().is_some())?;
        let encryptor = target.with_extensions(reader.header().extensions.clone())?;
        let mut writer = encryptor.writer_with(sink, randomness)?;
        while let Some(chunk) = reader.next_chunk()? {
            writer.write_all(&chunk.plaintext)?;
        }
        // The source's final chunk and any verified signature have verified.
        writer.finish()?;
        Ok(())
    }
}

/// Copies every authenticated chunk of `reader` to `sink` byte for byte,
/// then the new signature if `signing` is set. The final chunk arrives only
/// after it (and the source's signature, if verified) has verified.
fn copy_body<R: Read, W: Write>(
    reader: &mut ObjectReader<R>,
    mut sink: W,
    mut signing: Option<Signing>,
    randomness: &mut Randomness,
) -> io::Result<()> {
    while let Some(chunk) = reader.next_chunk()? {
        sink.write_all(&chunk.wire)?;
        if let Some(s) = &mut signing {
            sha2::Digest::update(&mut s.body_hash, &chunk.wire);
        }
    }
    if let Some(s) = signing {
        sink.write_all(&s.sign(randomness)?)?;
    }
    sink.flush()
}
