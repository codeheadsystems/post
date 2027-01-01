// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Encryption (spec section 7.1) and the writer rules shared with the
//! upgrader.

use crate::chunk::ChunkCipher;
use crate::error::ConfigError;
use crate::header::{self, Extension, Stanza};
use crate::keys::{KeyId, PreSharedKey, RecipientPublicKey, SignerPrivateKey};
use crate::keyschedule::{
    body_key, header_key, header_mac, object_context, sha384, signature_context, stanza_aad,
    stanza_info,
};
use crate::policy::SuiteAttributes;
use crate::provider::KeyProvider;
use crate::rng::Randomness;
use crate::wire::{MAX_HEADER_LENGTH, MAX_RECIPIENTS, TAG_LENGTH, is_experimental_suite_id};
use crate::{ContentSuite, FormatVersion, SignatureSuite, SuiteRef, SuiteState, hpke_ops};
use sha2::{Digest, Sha384};
use std::collections::BTreeSet;
use std::io::{self, Write};
use zeroize::Zeroizing;

/// What a writer may produce beyond the writer rules of spec section 7.1.
/// Production code never sets these; only `#[cfg(test)]` hooks do (ADR 0023,
/// ADR 0027, ADR 0039, ADR 0041).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WriterSwitches {
    /// Test-only and experimental suites, and test-only format versions.
    pub(crate) test_only: bool,
    /// Suites and format versions in any lifecycle state, to write fixtures
    /// for withdrawn suites (ADR 0041).
    pub(crate) any_state: bool,
}

/// Writers produce only Active suites; test-only and experimental suites
/// need the test-only switch (ADR 0027, ADR 0036). A trial suite (ADR 0057,
/// ADR 0061) is written only with the test-only switch, and may be Proposed.
pub(crate) fn check_writable(
    suite: &SuiteAttributes,
    switches: WriterSwitches,
) -> Result<(), ConfigError> {
    let state = suite.state;
    let trial = suite.is_trial();
    let state_ok = state == SuiteState::Active || (trial && state == SuiteState::Proposed);
    if (!state_ok && !switches.any_state)
        || ((suite.test_only || trial || is_experimental_suite_id(suite.id)) && !switches.test_only)
    {
        return Err(ConfigError::SuiteNotWritable);
    }
    Ok(())
}

/// The writer rules for the format version (ADR 0039): Active, and a
/// test-only version only with the test-only switch, or format 1 with the
/// `unstable-format-1` feature (ADR 0042).
pub(crate) fn check_format_writable(
    format: FormatVersion,
    switches: WriterSwitches,
) -> Result<(), ConfigError> {
    let preview = cfg!(feature = "unstable-format-1") && format == FormatVersion::V1;
    if (format.state() != SuiteState::Active && !switches.any_state)
        || (format.is_test_only() && !(switches.test_only || preview))
    {
        return Err(ConfigError::FormatNotWritable);
    }
    Ok(())
}

/// A recipient resolved through the key provider.
#[derive(Clone)]
pub(crate) struct Recipient {
    pub(crate) key: RecipientPublicKey,
    pub(crate) psk: Option<PreSharedKey>,
}

/// Checks the recipient list and resolves it through the key provider, in
/// key ID order (spec sections 5.5 and 7.1).
pub(crate) fn resolve_recipients<P: KeyProvider + ?Sized>(
    provider: &P,
    ids: &[KeyId],
    switches: WriterSwitches,
) -> Result<Vec<Recipient>, ConfigError> {
    if ids.is_empty() {
        return Err(ConfigError::NoRecipients);
    }
    if ids.len() > MAX_RECIPIENTS {
        return Err(ConfigError::TooManyRecipients);
    }
    if ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
        return Err(ConfigError::DuplicateRecipient);
    }
    let mut out = Vec::with_capacity(ids.len());
    let mut class = None;
    for id in ids {
        let key = provider
            .recipient_public_key(id)
            .map_err(|_| ConfigError::KeyProviderFailed)?
            .ok_or(ConfigError::RecipientNotHeld)?;
        if key.key_id() != id {
            return Err(ConfigError::KeyIdMismatch);
        }
        let suite = key.suite();
        check_writable(&SuiteRef::from(suite).attributes(), switches)?;
        if !hpke_ops::supports(suite) {
            return Err(ConfigError::SuiteNotWritable);
        }
        if class.is_some_and(|c| c != suite.security_class()) {
            return Err(ConfigError::MixedSecurityClasses);
        }
        class = Some(suite.security_class());
        let psk = if suite.uses_psk() {
            Some(
                provider
                    .pre_shared_key(id)
                    .map_err(|_| ConfigError::KeyProviderFailed)?
                    .ok_or(ConfigError::PskNotHeld)?,
            )
        } else {
            None
        };
        out.push(Recipient { key, psk });
    }
    out.sort_by(|a, b| a.key.key_id().cmp(b.key.key_id()));
    Ok(out)
}

/// Resolves a signing key and checks that its suite may be written.
pub(crate) fn resolve_signer<P: KeyProvider + ?Sized>(
    provider: &P,
    id: &KeyId,
    switches: WriterSwitches,
) -> Result<SignerPrivateKey, ConfigError> {
    let key = provider
        .signer_private_key(id)
        .map_err(|_| ConfigError::KeyProviderFailed)?
        .ok_or(ConfigError::SignerNotHeld)?;
    if key.key_id() != id {
        return Err(ConfigError::KeyIdMismatch);
    }
    let s = key.suite();
    check_writable(&SuiteRef::from(s).attributes(), switches)?;
    Ok(key)
}

/// The length of a header with these parts (for the size check before any
/// work is done).
pub(crate) fn header_length(
    content_header_length: usize,
    recipients: &[Recipient],
    signer: Option<&SignerPrivateKey>,
    mac_length: usize,
) -> usize {
    let stanzas: usize = recipients
        .iter()
        .map(|r| {
            2 + 1
                + r.key.key_id().as_bytes().len()
                + 2
                + r.key.suite().enc_length()
                + 2
                + r.key.suite().sealed_dek_length()
        })
        .sum();
    let sig = signer.map_or(2, |s| 2 + 1 + s.key_id().as_bytes().len());
    content_header_length + 1 + stanzas + sig + mac_length
}

fn encapsulation_failed() -> io::Error {
    io::Error::other("post: HPKE encapsulation failed")
}

/// Seals the DEK to each recipient, in key ID order (spec section 6.4).
pub(crate) fn seal_stanzas(
    recipients: &[Recipient],
    dek: &[u8],
    info: &[u8],
    randomness: &mut Randomness,
) -> io::Result<Vec<Stanza>> {
    let mut stanzas = Vec::with_capacity(recipients.len());
    for r in recipients {
        let suite = r.key.suite();
        let kid = r.key.key_id();
        let aad = stanza_aad(suite.id(), kid.as_bytes());
        let psk = r.psk.as_ref().map(|p| (p.bytes(), kid.as_bytes()));
        let mut rng = randomness.encapsulation();
        let sealed = hpke_ops::seal(suite, r.key.kem(), info, &aad, dek, psk, &mut rng)
            .ok_or_else(encapsulation_failed)?;
        stanzas.push(Stanza {
            wrap_suite: suite,
            key_id: kid.clone(),
            enc: sealed.enc,
            sealed_dek: sealed.sealed_dek,
        });
    }
    Ok(stanzas)
}

/// The signature state of a signing writer.
pub(crate) struct Signing {
    pub(crate) key: SignerPrivateKey,
    pub(crate) header_hash: [u8; 48],
    pub(crate) body_hash: Sha384,
    pub(crate) format_major: u16,
}

impl Signing {
    pub(crate) fn new(key: SignerPrivateKey, header: &[u8], format_major: u16) -> Signing {
        Signing {
            key,
            header_hash: sha384(header),
            body_hash: Sha384::new(),
            format_major,
        }
    }

    /// `Sign(sk, SHA-384(header) || SHA-384(body), ctx)` (spec section 6.7).
    pub(crate) fn sign(self, randomness: &mut Randomness) -> io::Result<Vec<u8>> {
        let mut message = Vec::with_capacity(96);
        message.extend_from_slice(&self.header_hash);
        message.extend_from_slice(&self.body_hash.finalize());
        let mut rng = randomness.signing();
        self.key
            .sign(&message, &signature_context(self.format_major), &mut rng)
            .ok_or_else(|| io::Error::other("post: signing failed"))
    }
}

/// Encrypts objects to a fixed set of recipients (spec section 7.1).
///
/// Built with [`Encryptor::builder`]; the key provider is consulted once,
/// when the encryptor is built.
#[derive(Clone)]
pub struct Encryptor {
    recipients: Vec<Recipient>,
    signer: Option<SignerPrivateKey>,
    content_suite: ContentSuite,
    chunk_size_exp: u8,
    format: FormatVersion,
    extensions: Vec<Extension>,
}

impl std::fmt::Debug for Encryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Encryptor")
            .field(
                "recipients",
                &self
                    .recipients
                    .iter()
                    .map(|r| r.key.key_id())
                    .collect::<Vec<_>>(),
            )
            .field(
                "signer",
                &self.signer.as_ref().map(SignerPrivateKey::key_id),
            )
            .field("content_suite", &self.content_suite)
            .field("chunk_size_exp", &self.chunk_size_exp)
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

/// Configures an [`Encryptor`].
#[derive(Debug, Clone)]
pub struct EncryptorBuilder {
    recipients: Vec<KeyId>,
    signer: Option<KeyId>,
    content_suite: ContentSuite,
    chunk_size_exp: u8,
    format: FormatVersion,
    extensions: Vec<Extension>,
    switches: WriterSwitches,
}

impl Encryptor {
    /// A builder with the default content suite (C-0x0001), chunk size
    /// (2^16 bytes) and format version ([`FormatVersion::DEFAULT`]), no
    /// recipients and no signer.
    pub fn builder() -> EncryptorBuilder {
        let content_suite = ContentSuite::Aes256GcmStream;
        EncryptorBuilder {
            recipients: Vec::new(),
            signer: None,
            content_suite,
            chunk_size_exp: content_suite.chunk_size_exp_default(),
            format: FormatVersion::DEFAULT,
            extensions: Vec::new(),
            switches: WriterSwitches::default(),
        }
    }

    /// The format version this encryptor writes.
    pub fn format_version(&self) -> FormatVersion {
        self.format
    }

    /// The content suite this encryptor writes.
    pub fn content_suite(&self) -> ContentSuite {
        self.content_suite
    }

    /// The chunk size exponent this encryptor writes.
    pub fn chunk_size_exp(&self) -> u8 {
        self.chunk_size_exp
    }

    /// The recipients' key IDs, in key ID order.
    pub fn recipient_key_ids(&self) -> Vec<KeyId> {
        self.recipients
            .iter()
            .map(|r| r.key.key_id().clone())
            .collect()
    }

    /// The signer's key ID, if objects are signed.
    pub fn signer_key_id(&self) -> Option<&KeyId> {
        self.signer.as_ref().map(SignerPrivateKey::key_id)
    }

    /// This encryptor with raw extensions in place of its own: re-encrypt
    /// copies the source's (spec section 12.4). They are checked as a
    /// writer's are, and so is the header size.
    pub(crate) fn with_extensions(
        &self,
        extensions: Vec<Extension>,
    ) -> Result<Encryptor, ConfigError> {
        if !header::extensions_valid(&extensions) {
            return Err(ConfigError::InvalidExtension);
        }
        let mut e = self.clone();
        e.extensions = extensions;
        check_header_size(
            e.format,
            e.content_suite,
            e.chunk_size_exp,
            &e.extensions,
            &e.recipients,
            e.signer.as_ref(),
        )?;
        Ok(e)
    }

    /// Starts an object: writes its header to `sink` and returns a writer
    /// for the plaintext. Call [`EncryptingWriter::finish`] to write the
    /// final chunk (and signature); an unfinished object fails
    /// authentication when read.
    pub fn writer<W: Write>(&self, sink: W) -> io::Result<EncryptingWriter<W>> {
        self.writer_with(sink, Randomness::os())
    }

    /// Encrypts a plaintext held in memory.
    pub fn encrypt(&self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        self.encrypt_with(plaintext, Randomness::os())
    }

    pub(crate) fn encrypt_with(
        &self,
        plaintext: &[u8],
        randomness: Randomness,
    ) -> io::Result<Vec<u8>> {
        let mut w = self.writer_with(Vec::with_capacity(plaintext.len() + 8192), randomness)?;
        w.write_all(plaintext)?;
        w.finish()
    }

    pub(crate) fn writer_with<W: Write>(
        &self,
        mut sink: W,
        mut randomness: Randomness,
    ) -> io::Result<EncryptingWriter<W>> {
        let cs = self.content_suite;
        let mut object_id = [0u8; 32];
        randomness.fill(&mut object_id);
        let mut dek = Zeroizing::new(vec![0u8; cs.dek_length()]);
        randomness.fill(&mut dek);

        let oc = object_context(cs.id(), &object_id, self.chunk_size_exp);
        let h_oc = sha384(&oc);
        let stanzas = seal_stanzas(&self.recipients, &dek, &stanza_info(&h_oc), &mut randomness)?;
        let signature = signature_declaration(self.signer.as_ref());
        let mut header = header::content_header(
            self.format,
            cs,
            &object_id,
            self.chunk_size_exp,
            &self.extensions,
        );
        header::append_recipients_and_signature(&mut header, &stanzas, signature.as_ref());
        let k_hdr = header_key(
            &dek,
            &object_id,
            self.format.major(),
            cs.header_mac_length(),
        );
        let mac = header_mac(&k_hdr, &header);
        header.extend_from_slice(&mac);
        debug_assert!(header.len() <= MAX_HEADER_LENGTH);
        let k_body = body_key(&dek, &object_id, cs.id(), cs.body_key_length());
        drop(k_hdr);
        drop(dek);

        sink.write_all(&header)?;
        let signing = self
            .signer
            .clone()
            .map(|k| Signing::new(k, &header, self.format.major()));
        Ok(EncryptingWriter {
            sink: Some(sink),
            cipher: ChunkCipher::new(&k_body, h_oc),
            chunk_size: 1usize << self.chunk_size_exp,
            max_chunks: cs.max_chunks(),
            index: 0,
            pending: Zeroizing::new(Vec::with_capacity(1usize << self.chunk_size_exp)),
            signing,
            randomness,
            failed: false,
        })
    }
}

/// Fails if a header with these parts would exceed the limit of spec
/// section 5.10, before any work is done.
fn check_header_size(
    format: FormatVersion,
    content_suite: ContentSuite,
    chunk_size_exp: u8,
    extensions: &[Extension],
    recipients: &[Recipient],
    signer: Option<&SignerPrivateKey>,
) -> Result<(), ConfigError> {
    let content_header_length =
        header::content_header(format, content_suite, &[0; 32], chunk_size_exp, extensions).len();
    if header_length(
        content_header_length,
        recipients,
        signer,
        content_suite.header_mac_length(),
    ) > MAX_HEADER_LENGTH
    {
        return Err(ConfigError::HeaderTooLarge);
    }
    Ok(())
}

impl EncryptorBuilder {
    /// Adds a recipient by key ID.
    pub fn recipient(mut self, id: KeyId) -> Self {
        self.recipients.push(id);
        self
    }

    /// Adds recipients by key ID.
    pub fn recipients<I: IntoIterator<Item = KeyId>>(mut self, ids: I) -> Self {
        self.recipients.extend(ids);
        self
    }

    /// Signs objects with this key (spec section 6.7).
    pub fn signer(mut self, id: KeyId) -> Self {
        self.signer = Some(id);
        self
    }

    /// The content suite (default C-0x0001).
    pub fn content_suite(mut self, suite: ContentSuite) -> Self {
        self.content_suite = suite;
        self
    }

    /// The chunk size exponent: chunks of `2^exp` bytes of plaintext (12 to
    /// 20 for C-0x0001; default 16).
    pub fn chunk_size_exp(mut self, exp: u8) -> Self {
        self.chunk_size_exp = exp;
        self
    }

    /// The format version (default [`FormatVersion::DEFAULT`]). The writer
    /// rules apply (spec section 7.1): format 1 is test-only until 1.0
    /// (ADR 0039), so [`EncryptorBuilder::build`] refuses it unless the
    /// `unstable-format-1` feature is on (ADR 0042).
    pub fn format_version(mut self, format: FormatVersion) -> Self {
        self.format = format;
        self
    }

    /// Test hook: raw extensions.
    #[cfg(test)]
    pub(crate) fn extensions(mut self, extensions: Vec<Extension>) -> Self {
        self.extensions = extensions;
        self
    }

    /// Test hook (ADR 0027, ADR 0039): allow test-only and experimental
    /// suites and test-only format versions.
    #[cfg(test)]
    pub(crate) fn allow_test_only_suites(mut self, allow: bool) -> Self {
        self.switches.test_only = allow;
        self
    }

    /// Test hook (ADR 0041): allow suites and format versions in any
    /// lifecycle state, to write fixtures for withdrawn suites.
    #[cfg(test)]
    pub(crate) fn allow_any_state(mut self, allow: bool) -> Self {
        self.switches.any_state = allow;
        self
    }

    /// Resolves the keys through `provider` and checks the writer rules of
    /// spec section 7.1.
    pub fn build<P: KeyProvider + ?Sized>(self, provider: &P) -> Result<Encryptor, ConfigError> {
        let cs = self.content_suite;
        check_format_writable(self.format, self.switches)?;
        check_writable(&SuiteRef::from(cs).attributes(), self.switches)?;
        if self.chunk_size_exp < cs.chunk_size_exp_min()
            || self.chunk_size_exp > cs.chunk_size_exp_max()
        {
            return Err(ConfigError::ChunkSizeOutOfRange);
        }
        if !header::extensions_valid(&self.extensions) {
            return Err(ConfigError::InvalidExtension);
        }
        let recipients = resolve_recipients(provider, &self.recipients, self.switches)?;
        let signer = match &self.signer {
            Some(id) => Some(resolve_signer(provider, id, self.switches)?),
            None => None,
        };
        check_header_size(
            self.format,
            cs,
            self.chunk_size_exp,
            &self.extensions,
            &recipients,
            signer.as_ref(),
        )?;
        Ok(Encryptor {
            recipients,
            signer,
            content_suite: cs,
            chunk_size_exp: self.chunk_size_exp,
            format: self.format,
            extensions: self.extensions,
        })
    }
}

/// Writes the body of one object (spec section 7.1). A full chunk is
/// written as non-final only once more plaintext follows, so the object can
/// be streamed without knowing its length.
pub struct EncryptingWriter<W: Write> {
    sink: Option<W>,
    cipher: ChunkCipher,
    chunk_size: usize,
    max_chunks: u64,
    index: u64,
    /// The plaintext of the chunk being filled: allocated once at the chunk
    /// size and erased after each chunk is sealed and when dropped.
    pending: Zeroizing<Vec<u8>>,
    signing: Option<Signing>,
    randomness: Randomness,
    failed: bool,
}

impl<W: Write> EncryptingWriter<W> {
    /// Test hook: lowers the chunk limit (spec section 5.8) so that tests
    /// reach it with a few chunks instead of 2^32. It can only lower it,
    /// before the first chunk.
    #[cfg(test)]
    pub(crate) fn with_max_chunks(mut self, limit: u64) -> Self {
        assert!(
            (1..=self.max_chunks).contains(&limit) && self.index == 0,
            "the chunk limit can only be lowered, before the first chunk"
        );
        self.max_chunks = limit;
        self
    }

    fn emit(&mut self, is_final: bool) -> io::Result<()> {
        // A non-final chunk must leave room for the final one.
        let last_allowed = self.max_chunks - 1;
        if self.index > last_allowed || (!is_final && self.index == last_allowed) {
            self.failed = true;
            return Err(ConfigError::TooManyChunks.into());
        }
        let wire = self.cipher.seal(self.index, is_final, &self.pending);
        debug_assert_eq!(wire.len(), self.pending.len() + TAG_LENGTH);
        let sink = self.sink.as_mut().ok_or(ConfigError::WriterClosed)?;
        if let Err(e) = sink.write_all(&wire) {
            self.failed = true;
            return Err(e);
        }
        if let Some(s) = &mut self.signing {
            s.body_hash.update(&wire);
        }
        zeroize::Zeroize::zeroize(&mut *self.pending);
        self.index += 1;
        Ok(())
    }

    /// Writes the final chunk and, for a signed object, the signature;
    /// returns the sink. Without this the object is incomplete.
    pub fn finish(mut self) -> io::Result<W> {
        if self.failed || self.sink.is_none() {
            return Err(ConfigError::WriterClosed.into());
        }
        self.emit(true)?;
        if let Some(signing) = self.signing.take() {
            let signature = signing.sign(&mut self.randomness)?;
            self.sink
                .as_mut()
                .ok_or(ConfigError::WriterClosed)?
                .write_all(&signature)?;
        }
        let mut sink = self.sink.take().ok_or(ConfigError::WriterClosed)?;
        sink.flush()?;
        Ok(sink)
    }
}

impl<W: Write> Write for EncryptingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.failed || self.sink.is_none() {
            return Err(ConfigError::WriterClosed.into());
        }
        let mut data = buf;
        while !data.is_empty() {
            if self.pending.len() == self.chunk_size {
                // More plaintext follows a full chunk: it is not the final one.
                self.emit(false)?;
            }
            let take = (self.chunk_size - self.pending.len()).min(data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.sink.as_mut() {
            Some(s) => s.flush(),
            None => Err(ConfigError::WriterClosed.into()),
        }
    }
}

impl<W: Write> std::fmt::Debug for EncryptingWriter<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptingWriter")
            .field("chunks_written", &self.index)
            .finish_non_exhaustive()
    }
}

/// The signature declaration for a signer, or `None` for an unsigned object.
pub(crate) fn signature_declaration(
    signer: Option<&SignerPrivateKey>,
) -> Option<(SignatureSuite, KeyId)> {
    signer.map(|s| (s.suite(), s.key_id().clone()))
}
