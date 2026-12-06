// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! The header: strict parsing (spec sections 5.3 to 5.11) and encoding.
//!
//! The parser reads field by field, checks every length against its limit
//! before reading or allocating, and keeps the raw bytes as read: the header
//! MAC and the signature cover those bytes, never a re-encoding.

use crate::error::{Error, Fail};
use crate::keys::KeyId;
use crate::registry::REGISTERED_EXTENSIONS;
use crate::wire::{
    MAGIC, MAX_EXTENSION_LENGTH, MAX_EXTENSIONS, MAX_HEADER_LENGTH, MAX_KEY_ID_LENGTH,
    MAX_RECIPIENTS,
};
use crate::{ContentSuite, FormatVersion, SignatureSuite, WrapSuite};
use std::io::{self, Read};

/// A content-header extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Extension {
    pub(crate) number: u16,
    pub(crate) critical: bool,
    pub(crate) value: Vec<u8>,
}

/// A recipient stanza.
#[derive(Debug, Clone)]
pub(crate) struct Stanza {
    pub(crate) wrap_suite: WrapSuite,
    pub(crate) key_id: KeyId,
    pub(crate) enc: Vec<u8>,
    pub(crate) sealed_dek: Vec<u8>,
}

/// A parsed header and its raw bytes.
#[derive(Debug, Clone)]
pub(crate) struct Header {
    /// Every header byte, magic through header MAC, exactly as read.
    pub(crate) raw: Vec<u8>,
    /// Where the content header ends (the preamble and content header are
    /// `raw[..content_end]`).
    pub(crate) content_end: usize,
    /// Where the recipients end and the signature declaration starts.
    pub(crate) recipients_end: usize,
    /// Where the header MAC starts.
    pub(crate) mac_offset: usize,
    pub(crate) format: FormatVersion,
    pub(crate) content_suite: ContentSuite,
    pub(crate) object_id: [u8; 32],
    pub(crate) chunk_size_exp: u8,
    pub(crate) extensions: Vec<Extension>,
    pub(crate) stanzas: Vec<Stanza>,
    pub(crate) signature: Option<(SignatureSuite, KeyId)>,
}

impl Header {
    /// The bytes the header MAC covers.
    pub(crate) fn mac_input(&self) -> &[u8] {
        &self.raw[..self.mac_offset]
    }

    /// The header MAC as read.
    pub(crate) fn mac(&self) -> &[u8] {
        &self.raw[self.mac_offset..]
    }

    /// The footer length: the signature length, or 0 if unsigned.
    pub(crate) fn footer_length(&self) -> usize {
        self.signature
            .as_ref()
            .map_or(0, |(s, _)| s.signature_length())
    }

    /// The header re-encoded from its parsed fields. For a header the parser
    /// accepted this equals `raw` (one valid encoding per header, spec
    /// section 5.11); the fuzz target checks that.
    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn reencode(&self) -> Vec<u8> {
        let mut out = content_header(
            self.format,
            self.content_suite,
            &self.object_id,
            self.chunk_size_exp,
            &self.extensions,
        );
        append_recipients_and_signature(&mut out, &self.stanzas, self.signature.as_ref());
        out.extend_from_slice(self.mac());
        out
    }
}

/// The preamble and content header.
pub(crate) fn content_header(
    format: FormatVersion,
    content_suite: ContentSuite,
    object_id: &[u8; 32],
    chunk_size_exp: u8,
    extensions: &[Extension],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&format.major().to_be_bytes());
    out.extend_from_slice(&content_suite.id().to_be_bytes());
    out.extend_from_slice(object_id);
    out.push(chunk_size_exp);
    out.push(u8::try_from(extensions.len()).expect("checked: at most 32 extensions"));
    for e in extensions {
        let ext_type = e.number | if e.critical { 0x8000 } else { 0 };
        out.extend_from_slice(&ext_type.to_be_bytes());
        let len = u16::try_from(e.value.len()).expect("checked: at most 4096 bytes");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&e.value);
    }
    out
}

/// Appends the recipients and the signature declaration. Stanzas must
/// already be in key ID order.
pub(crate) fn append_recipients_and_signature(
    out: &mut Vec<u8>,
    stanzas: &[Stanza],
    signature: Option<&(SignatureSuite, KeyId)>,
) {
    out.push(u8::try_from(stanzas.len()).expect("checked: at most 64 recipients"));
    for s in stanzas {
        out.extend_from_slice(&s.wrap_suite.id().to_be_bytes());
        let kid = s.key_id.as_bytes();
        out.push(u8::try_from(kid.len()).expect("key IDs are at most 255 bytes"));
        out.extend_from_slice(kid);
        out.extend_from_slice(
            &u16::try_from(s.enc.len())
                .expect("enc fits u16")
                .to_be_bytes(),
        );
        out.extend_from_slice(&s.enc);
        out.extend_from_slice(
            &u16::try_from(s.sealed_dek.len())
                .expect("sealed DEK fits u16")
                .to_be_bytes(),
        );
        out.extend_from_slice(&s.sealed_dek);
    }
    match signature {
        None => out.extend_from_slice(&0u16.to_be_bytes()),
        Some((suite, kid)) => {
            out.extend_from_slice(&suite.id().to_be_bytes());
            out.push(u8::try_from(kid.as_bytes().len()).expect("key IDs are at most 255 bytes"));
            out.extend_from_slice(kid.as_bytes());
        }
    }
}

/// Checks extensions as a reader would: count, numbers, order, lengths and
/// criticality against the registry. Used by writers on their own input.
pub(crate) fn extensions_valid(extensions: &[Extension]) -> bool {
    if extensions.len() > MAX_EXTENSIONS {
        return false;
    }
    let mut last = 0u16;
    for e in extensions {
        if e.number == 0
            || e.number > 0x7fff
            || e.number <= last
            || e.value.len() > MAX_EXTENSION_LENGTH
        {
            return false;
        }
        last = e.number;
        match REGISTERED_EXTENSIONS.iter().find(|r| r.number == e.number) {
            Some(r) if r.critical != e.critical => return false,
            None if e.critical => return false,
            _ => {}
        }
    }
    true
}

/// Reads header fields from a stream, recording the raw bytes.
struct Fields<'a, R: Read> {
    input: &'a mut R,
    raw: Vec<u8>,
}

impl<R: Read> Fields<'_, R> {
    /// The next `n` bytes. A header longer than the limit, or one that ends
    /// early, is malformed; other I/O errors pass through.
    fn take(&mut self, n: usize) -> Result<&[u8], Fail> {
        let start = self.raw.len();
        if start + n > MAX_HEADER_LENGTH {
            return Err(Error::Format.into());
        }
        self.raw.resize(start + n, 0);
        match self.input.read_exact(&mut self.raw[start..]) {
            Ok(()) => Ok(&self.raw[start..]),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(Error::Format.into()),
            Err(e) => Err(Fail::Io(e)),
        }
    }

    fn u8(&mut self) -> Result<u8, Fail> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Fail> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn bytes(&mut self, n: usize) -> Result<Vec<u8>, Fail> {
        Ok(self.take(n)?.to_vec())
    }
}

/// Parses one header from `input`, consuming exactly its bytes (spec
/// sections 5.3 to 5.11). Every violation is [`Error::Format`].
pub(crate) fn parse<R: Read>(input: &mut R) -> Result<Header, Fail> {
    let format = || Fail::Post(Error::Format);
    let mut f = Fields {
        input,
        raw: Vec::new(),
    };

    // 5.3 Preamble.
    if f.take(4)? != MAGIC {
        return Err(format());
    }
    // Any format version of the registry (5.12); the policy checks its state.
    let format_version = FormatVersion::from_major(f.u16()?).ok_or_else(format)?;

    // 5.4 Content header.
    let content_suite = ContentSuite::from_id(f.u16()?).ok_or_else(format)?;
    let object_id: [u8; 32] = f.take(32)?.try_into().expect("took 32 bytes");
    let chunk_size_exp = f.u8()?;
    if chunk_size_exp < content_suite.chunk_size_exp_min()
        || chunk_size_exp > content_suite.chunk_size_exp_max()
    {
        return Err(format());
    }
    let extension_count = usize::from(f.u8()?);
    if extension_count > MAX_EXTENSIONS {
        return Err(format());
    }
    let mut extensions = Vec::with_capacity(extension_count);
    let mut last_number = 0u16;
    for _ in 0..extension_count {
        let ext_type = f.u16()?;
        let number = ext_type & 0x7fff;
        let critical = ext_type & 0x8000 != 0;
        if number == 0 || number <= last_number {
            return Err(format());
        }
        last_number = number;
        let length = usize::from(f.u16()?);
        if length > MAX_EXTENSION_LENGTH {
            return Err(format());
        }
        match REGISTERED_EXTENSIONS.iter().find(|r| r.number == number) {
            Some(r) if r.critical != critical => return Err(format()),
            None if critical => return Err(format()),
            _ => {}
        }
        let value = f.bytes(length)?;
        extensions.push(Extension {
            number,
            critical,
            value,
        });
    }
    let content_end = f.raw.len();

    // 5.5 Recipients.
    let recipient_count = usize::from(f.u8()?);
    if recipient_count == 0 || recipient_count > MAX_RECIPIENTS {
        return Err(format());
    }
    let mut stanzas: Vec<Stanza> = Vec::with_capacity(recipient_count);
    for _ in 0..recipient_count {
        let wrap_suite = WrapSuite::from_id(f.u16()?).ok_or_else(format)?;
        let key_id_length = usize::from(f.u8()?);
        if key_id_length == 0 || key_id_length > MAX_KEY_ID_LENGTH {
            return Err(format());
        }
        let key_id = KeyId::from_parsed(f.bytes(key_id_length)?);
        if stanzas.last().is_some_and(|prev| prev.key_id >= key_id) {
            return Err(format());
        }
        if usize::from(f.u16()?) != wrap_suite.enc_length() {
            return Err(format());
        }
        let enc = f.bytes(wrap_suite.enc_length())?;
        if usize::from(f.u16()?) != wrap_suite.sealed_dek_length() {
            return Err(format());
        }
        let sealed_dek = f.bytes(wrap_suite.sealed_dek_length())?;
        stanzas.push(Stanza {
            wrap_suite,
            key_id,
            enc,
            sealed_dek,
        });
    }

    let recipients_end = f.raw.len();

    // 5.6 Signature declaration.
    let sig_suite_id = f.u16()?;
    let signature = if sig_suite_id == 0 {
        None
    } else {
        let suite = SignatureSuite::from_id(sig_suite_id).ok_or_else(format)?;
        let length = usize::from(f.u8()?);
        if length == 0 || length > MAX_KEY_ID_LENGTH {
            return Err(format());
        }
        Some((suite, KeyId::from_parsed(f.bytes(length)?)))
    };

    // 5.7 Header MAC.
    let mac_offset = f.raw.len();
    f.take(content_suite.header_mac_length())?;

    Ok(Header {
        raw: f.raw,
        content_end,
        recipients_end,
        mac_offset,
        format: format_version,
        content_suite,
        object_id,
        chunk_size_exp,
        extensions,
        stanzas,
        signature,
    })
}
