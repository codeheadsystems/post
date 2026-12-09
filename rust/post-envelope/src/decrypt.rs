// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Decryption (spec section 7.2).

use crate::chunk::ChunkCipher;
use crate::error::{Error, Fail};
use crate::header::{self, Header};
use crate::keys::{KeyId, SignerPublicKey};
use crate::keyschedule::{
    body_key, header_key, header_mac_matches, object_context, sha384, signature_context,
    stanza_aad, stanza_info,
};
use crate::policy::Policy;
use crate::provider::KeyProvider;
use crate::wire::TAG_LENGTH;
use crate::{hpke_ops, mldsa_ops};
use sha2::{Digest, Sha384};
use std::io::{self, Read};
use zeroize::Zeroizing;

/// One authenticated chunk.
pub(crate) struct Chunk {
    /// The chunk as on the wire: ciphertext and tag.
    pub(crate) wire: Vec<u8>,
    /// The verified plaintext.
    pub(crate) plaintext: Zeroizing<Vec<u8>>,
    pub(crate) is_final: bool,
}

/// Reads one object: parses and checks the header, finds the DEK, then
/// yields authenticated chunks. Shared by [`DecryptingReader`] and the
/// upgrader.
pub(crate) struct ObjectReader<R: Read> {
    input: R,
    header: Header,
    /// Kept only for the upgrader; the decryptor erases it once `K_body` is derived.
    dek: Option<Zeroizing<Vec<u8>>>,
    cipher: ChunkCipher,
    chunk_size: usize,
    footer_length: usize,
    max_chunks: u64,
    verify: Option<SignerPublicKey>,
    body_hash: Sha384,
    index: u64,
    buf: Vec<u8>,
    eof: bool,
    done: bool,
    failed: Option<Error>,
    /// The kind of an error the input returned; once set, every read fails.
    input_failed: Option<io::ErrorKind>,
}

/// The DEK from the first stanza the key provider can open whose DEK
/// verifies the header MAC; `tried` reports whether any stanza was
/// addressed to a held key.
fn find_dek<P: KeyProvider>(
    header: &Header,
    provider: &P,
    info: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let cs = header.content_suite;
    let mut tried = false;
    for s in &header.stanzas {
        // A provider failure counts as "not held" (spec section 9).
        let key = match provider.recipient_private_key(&s.key_id) {
            Ok(Some(k)) if k.suite() == s.wrap_suite && *k.key_id() == s.key_id => k,
            _ => continue,
        };
        let psk = if s.wrap_suite.uses_psk() {
            match provider.pre_shared_key(&s.key_id) {
                Ok(Some(p)) => Some(p),
                _ => continue,
            }
        } else {
            None
        };
        tried = true;
        let aad = stanza_aad(s.wrap_suite.id(), s.key_id.as_bytes());
        let psk_pair = psk.as_ref().map(|p| (p.bytes(), s.key_id.as_bytes()));
        let Some(dek) = hpke_ops::open(
            s.wrap_suite,
            key.kem(),
            &s.enc,
            info,
            &aad,
            &s.sealed_dek,
            psk_pair,
        ) else {
            continue;
        };
        if dek.len() != cs.dek_length() {
            continue;
        }
        let k_hdr = header_key(
            &dek,
            &header.object_id,
            header.format.major(),
            cs.header_mac_length(),
        );
        if header_mac_matches(&k_hdr, header.mac_input(), header.mac()) {
            return Ok(dek);
        }
    }
    Err(if tried {
        Error::Authentication
    } else {
        Error::KeyUnavailable
    })
}

/// The size of the scratch buffer `fill` reads into.
const FILL_SCRATCH: usize = 16 * 1024;

impl<R: Read> ObjectReader<R> {
    /// Parses the header, applies the policy, and finds the DEK (spec
    /// section 7.2, up to the body).
    pub(crate) fn open<P: KeyProvider>(
        mut input: R,
        provider: &P,
        policy: &Policy,
        keep_dek: bool,
    ) -> Result<Self, Fail> {
        let header = header::parse(&mut input)?;
        policy.check(&header)?;

        let cs = header.content_suite;
        let oc = object_context(cs.id(), &header.object_id, header.chunk_size_exp);
        let h_oc = sha384(&oc);
        let dek = find_dek(&header, provider, &stanza_info(&h_oc))?;

        let verify = match &header.signature {
            None => None,
            Some((suite, kid)) => match provider.signer_public_key(kid) {
                Ok(Some(pk)) if pk.suite() == *suite && pk.key_id() == kid => Some(pk),
                _ if policy.requires_signature() => return Err(Error::KeyUnavailable.into()),
                _ => None,
            },
        };

        let k_body = body_key(&dek, &header.object_id, cs.id(), cs.body_key_length());
        let cipher = ChunkCipher::new(&k_body, h_oc);
        let body_hash = Sha384::new();
        Ok(ObjectReader {
            input,
            footer_length: header.footer_length(),
            chunk_size: 1usize << header.chunk_size_exp,
            max_chunks: cs.max_chunks(),
            header,
            dek: keep_dek.then_some(dek),
            cipher,
            verify,
            body_hash,
            index: 0,
            buf: Vec::new(),
            eof: false,
            done: false,
            failed: None,
            input_failed: None,
        })
    }

    pub(crate) fn header(&self) -> &Header {
        &self.header
    }

    /// The DEK, if the reader was opened to keep it (the upgrader).
    pub(crate) fn take_dek(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        self.dek.take()
    }

    /// The verification key, if the signature is being verified.
    pub(crate) fn verifying(&self) -> Option<&SignerPublicKey> {
        self.verify.as_ref()
    }

    /// Reads until `need` bytes are buffered or the input ends. The cost is
    /// proportional to the bytes read, however small the input's reads are:
    /// each read lands in a fixed scratch buffer and only what arrived is
    /// appended.
    fn fill(&mut self, need: usize) -> io::Result<()> {
        if self.buf.len() < need {
            self.buf.reserve(need - self.buf.len());
        }
        let mut scratch = [0u8; FILL_SCRATCH];
        while !self.eof && self.buf.len() < need {
            let want = (need - self.buf.len()).min(FILL_SCRATCH);
            match self.input.read(&mut scratch[..want]) {
                Ok(0) => self.eof = true,
                Ok(n) => self.buf.extend_from_slice(&scratch[..n.min(want)]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// The next authenticated chunk, or `None` after the final one. The
    /// final chunk is returned only after the signature, if verified, has
    /// verified. After any failure, including an error from the input
    /// (other than `Interrupted`, which is retried), every call fails (spec
    /// section 7.2).
    pub(crate) fn next_chunk(&mut self) -> Result<Option<Chunk>, Fail> {
        if let Some(e) = self.failed {
            return Err(e.into());
        }
        if let Some(kind) = self.input_failed {
            return Err(Fail::Io(io::Error::new(
                kind,
                "post: the input failed earlier",
            )));
        }
        if self.done {
            return Ok(None);
        }
        match self.read_chunk() {
            Err(Fail::Post(e)) => {
                self.failed = Some(e);
                Err(e.into())
            }
            Err(Fail::Io(e)) => {
                self.input_failed = Some(e.kind());
                Err(Fail::Io(e))
            }
            other => other,
        }
    }

    fn read_chunk(&mut self) -> Result<Option<Chunk>, Fail> {
        let full = self.chunk_size + TAG_LENGTH;
        let f = self.footer_length;
        self.fill(full + f + 1)?;

        let (chunk_len, is_final) = if self.buf.len() > full + f {
            (full, false)
        } else {
            // The input has ended: everything but the footer is the final chunk.
            if self.buf.len() < f + TAG_LENGTH {
                return Err(Error::Authentication.into()); // truncated
            }
            let len = self.buf.len() - f;
            if self.index > 0 && len == TAG_LENGTH {
                return Err(Error::Authentication.into()); // empty final chunk after others
            }
            (len, true)
        };
        if self.index >= self.max_chunks {
            return Err(Error::Authentication.into());
        }
        let wire = self.buf[..chunk_len].to_vec();
        let plaintext = self
            .cipher
            .open(self.index, is_final, &wire)
            .ok_or(Fail::Post(Error::Authentication))?;
        self.body_hash.update(&wire);

        if is_final {
            if let Some(pk) = &self.verify {
                let footer = &self.buf[chunk_len..];
                let mut message = Vec::with_capacity(96);
                message.extend_from_slice(&sha384(&self.header.raw));
                message.extend_from_slice(&self.body_hash.clone().finalize());
                let ctx = signature_context(self.header.format.major());
                if !mldsa_ops::verify(pk.verifying_key(), &message, &ctx, footer) {
                    return Err(Error::Authentication.into());
                }
            }
            self.buf.clear();
            self.done = true;
        } else {
            self.buf.drain(..chunk_len);
        }
        self.index += 1;
        Ok(Some(Chunk {
            wire,
            plaintext,
            is_final,
        }))
    }
}

/// Decrypts objects with a key provider and a reader policy.
#[derive(Debug, Clone)]
pub struct Decryptor<P> {
    provider: P,
    policy: Policy,
}

impl<P: KeyProvider> Decryptor<P> {
    /// A decryptor with the default policy.
    pub fn new(provider: P) -> Decryptor<P> {
        Decryptor {
            provider,
            policy: Policy::defaults(),
        }
    }

    /// A decryptor with the given policy.
    pub fn with_policy(provider: P, policy: Policy) -> Decryptor<P> {
        Decryptor { provider, policy }
    }

    /// The policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Reads and checks the header from `input`, finds the DEK, and returns
    /// a reader for the plaintext. Post errors arrive inside `io::Error`
    /// (see [`Error::from_io`]); I/O errors of `input` pass through.
    pub fn reader<R: Read>(&self, input: R) -> io::Result<DecryptingReader<R>> {
        let inner = ObjectReader::open(input, &self.provider, &self.policy, false)?;
        Ok(DecryptingReader {
            inner,
            out: Zeroizing::new(Vec::new()),
            pos: 0,
            complete: false,
        })
    }

    /// Decrypts an object held in memory. Returns the plaintext only if the
    /// whole object, including any verified signature, authenticates. A
    /// signature is verified only if the key provider holds its verification
    /// key; use a policy that requires signatures, or a reader and
    /// [`DecryptingReader::verified_signer`], to insist on it.
    pub fn decrypt(&self, object: &[u8]) -> Result<Vec<u8>, Error> {
        let mut reader = self
            .reader(object)
            .map_err(|e| Error::from_io(&e).unwrap_or(Error::Format))?;
        // Plaintext read before a failure is erased with the buffer.
        let mut out = Zeroizing::new(Vec::new());
        reader
            .read_to_end(&mut out)
            .map_err(|e| Error::from_io(&e).unwrap_or(Error::Format))?;
        Ok(std::mem::take(&mut *out))
    }
}

/// The plaintext of one object, as a [`Read`].
///
/// It never returns plaintext from a chunk whose tag has not verified, holds
/// back the final chunk until the signature (when verified) has verified,
/// and reports end of stream (`Ok(0)`) only after that. Plaintext returned
/// before the end may still be a truncated prefix: applications that must
/// act only on complete content wait for the end of stream (or check
/// [`DecryptingReader::is_complete`]). After any error, including
/// one from the input (other than `Interrupted`, which is retried), every read
/// fails; the input must be a blocking reader.
pub struct DecryptingReader<R: Read> {
    inner: ObjectReader<R>,
    out: Zeroizing<Vec<u8>>,
    pos: usize,
    complete: bool,
}

impl<R: Read> DecryptingReader<R> {
    /// Test hook: lowers the chunk limit (spec section 5.8) so that tests
    /// reach it with a few chunks instead of 2^32. It can only lower it,
    /// before the first chunk.
    #[cfg(test)]
    pub(crate) fn with_max_chunks(mut self, limit: u64) -> Self {
        assert!(
            (1..=self.inner.max_chunks).contains(&limit) && self.inner.index == 0,
            "the chunk limit can only be lowered, before the first chunk"
        );
        self.inner.max_chunks = limit;
        self
    }

    /// Whether the final chunk, and the signature if this reader verifies
    /// it, have verified. A signed object whose verification key the key
    /// provider does not hold completes without its signature checked,
    /// unless the policy requires a signature; [`Self::verified_signer`]
    /// tells the two cases apart.
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// The signer's key ID, once the signature has verified (only when the
    /// key provider held the verification key).
    pub fn verified_signer(&self) -> Option<&KeyId> {
        if self.complete {
            self.inner.verifying().map(SignerPublicKey::key_id)
        } else {
            None
        }
    }

    /// The signer key ID the header declares (not authenticated by a
    /// signature until [`DecryptingReader::verified_signer`] says so; it is
    /// authenticated by the header MAC).
    pub fn declared_signer(&self) -> Option<&KeyId> {
        self.inner.header().signature.as_ref().map(|(_, k)| k)
    }
}

impl<R: Read> Read for DecryptingReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pos < self.out.len() {
                let n = dst.len().min(self.out.len() - self.pos);
                dst[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.complete {
                return Ok(0);
            }
            match self.inner.next_chunk()? {
                Some(chunk) => {
                    self.out = chunk.plaintext;
                    self.pos = 0;
                    self.complete = chunk.is_final;
                }
                None => self.complete = true,
            }
        }
    }
}

impl<R: Read> std::fmt::Debug for DecryptingReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptingReader")
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}
