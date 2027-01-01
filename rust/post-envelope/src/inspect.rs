// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Inspection (spec section 7.3): reads a header without keys or policy.

use crate::error::{Error, post_error};
use crate::header;
use crate::keys::KeyId;
use crate::policy::SuiteAttributes;
use crate::{ContentSuite, SignatureSuite, SuiteRef, SuiteState, SuiteTier, WrapSuite};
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

/// A trial suite a header uses (ADR 0057, ADR 0061), with the registry
/// metadata an operator needs (spec section 7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TrialSuiteInfo {
    /// The suite; it displays as its reference, in the form `S-0x0002`.
    pub suite: SuiteRef,
    /// The registry name.
    pub name: &'static str,
    /// The tier.
    pub tier: SuiteTier,
    /// The lifecycle state.
    pub state: SuiteState,
    /// The pinned upstream revision.
    pub upstream_revision: &'static str,
    /// When the registry entry was last reviewed against upstream.
    pub review_date: &'static str,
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

impl HeaderInfo {
    /// The trial suites this header uses, in the order content suite, wrap
    /// suites (each once, in wire order), signature suite. Empty for objects
    /// that use no trial suite: a core suite that has left state Proposed is
    /// not one (ADR 0061).
    pub fn trial_suites(&self) -> Vec<TrialSuiteInfo> {
        let mut suites = vec![SuiteRef::Content(self.content_suite)];
        for r in &self.recipients {
            let w = SuiteRef::Wrap(r.wrap_suite);
            if !suites.contains(&w) {
                suites.push(w);
            }
        }
        suites.extend(
            self.signature
                .as_ref()
                .map(|s| SuiteRef::Signature(s.suite)),
        );
        suites
            .into_iter()
            .filter_map(|suite| trial_suite(suite, &suite.attributes()))
            .collect()
    }
}

/// What the inspector reports about `suite`, if its attributes make it a
/// trial suite.
pub(crate) fn trial_suite(suite: SuiteRef, a: &SuiteAttributes) -> Option<TrialSuiteInfo> {
    a.is_trial().then(|| TrialSuiteInfo {
        suite,
        name: a.name,
        tier: a.tier,
        state: a.state,
        upstream_revision: a.upstream_revision.unwrap_or(""),
        review_date: a.review_date.unwrap_or(""),
    })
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
