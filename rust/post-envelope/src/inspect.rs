// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Inspection (spec section 7.3): reads a header without keys or policy.

use crate::error::{Error, post_error};
use crate::header;
use crate::keys::KeyId;
use crate::{ContentSuite, SignatureSuite, WrapSuite};
use std::io::{self, Read};

/// A content-header extension as read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtensionInfo {
    /// The extension number.
    pub number: u16,
    /// The critical bit.
    pub critical: bool,
    /// The value.
    pub value: Vec<u8>,
}

/// One stanza as read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecipientInfo {
    /// The wrap suite.
    pub wrap_suite: WrapSuite,
    /// The recipient key ID.
    pub key_id: KeyId,
}

/// The signature declaration as read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignatureInfo {
    /// The signature suite.
    pub suite: SignatureSuite,
    /// The signer key ID.
    pub key_id: KeyId,
}

/// What a header says. Nothing here is authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HeaderInfo {
    /// The format version.
    pub format_major: u16,
    /// The content suite.
    pub content_suite: ContentSuite,
    /// The object ID.
    pub object_id: [u8; 32],
    /// The chunk size exponent.
    pub chunk_size_exp: u8,
    /// The extensions, in wire order.
    pub extensions: Vec<ExtensionInfo>,
    /// The stanzas, in wire order.
    pub recipients: Vec<RecipientInfo>,
    /// The signature declaration, if the object is signed.
    pub signature: Option<SignatureInfo>,
    /// The header length, magic through header MAC.
    pub header_length: usize,
}

/// Reads headers without keys (spec section 7.3). It rejects whatever the
/// parser rejects, including unknown suites.
#[derive(Debug, Clone, Copy, Default)]
pub struct Inspector;

impl Inspector {
    /// Inspects the header at the start of `object`.
    pub fn inspect(object: &[u8]) -> Result<HeaderInfo, Error> {
        let mut input = object;
        header::parse(&mut input).map(info).map_err(post_error)
    }

    /// Inspects the header at the start of `input`, consuming only the
    /// header's bytes.
    pub fn inspect_reader<R: Read>(mut input: R) -> io::Result<HeaderInfo> {
        Ok(info(header::parse(&mut input)?))
    }
}

fn info(h: header::Header) -> HeaderInfo {
    HeaderInfo {
        format_major: h.format.major(),
        content_suite: h.content_suite,
        object_id: h.object_id,
        chunk_size_exp: h.chunk_size_exp,
        extensions: h
            .extensions
            .into_iter()
            .map(|e| ExtensionInfo {
                number: e.number,
                critical: e.critical,
                value: e.value,
            })
            .collect(),
        recipients: h
            .stanzas
            .into_iter()
            .map(|s| RecipientInfo {
                wrap_suite: s.wrap_suite,
                key_id: s.key_id,
            })
            .collect(),
        signature: h
            .signature
            .map(|(suite, key_id)| SignatureInfo { suite, key_id }),
        header_length: h.raw.len(),
    }
}
