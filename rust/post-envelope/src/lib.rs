// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! # post: post-quantum envelope encryption
//!
//! The Rust library for the post format, specification v0.3 (format versions
//! 0 and 1; format 1 is a test-only preview of 1.0, ADR 0039). **Pre-1.0: do
//! not protect real data with it.**
//!
//! A fresh data encryption key (DEK) encrypts the content in authenticated
//! chunks; the DEK is sealed to each recipient with HPKE and a post-quantum
//! or hybrid KEM; a MAC keyed from the DEK authenticates the header; an
//! optional signature (ML-DSA-87, or SLH-DSA-SHAKE-256s for long-lived
//! archives) authenticates the sender over the header and the body. The `slh-dsa`
//! crate behind SLH-DSA-SHAKE-256s has not been audited and makes no
//! constant-time claim (ADR 0061). The specification, registry and test vectors live in the
//! [post repository](https://github.com/codeheadsystems/post).
//!
//! The five concepts, as in every post library:
//!
//! - [`Encryptor`] and [`Decryptor`]: streaming; the decryptor never returns
//!   unverified plaintext and reports end of stream only after the final
//!   chunk and any signature verify.
//! - [`KeyProvider`]: supplies keys by key ID ([`LocalKeyProvider`] holds
//!   them in memory).
//! - [`Policy`]: which suites, states and security classes a reader accepts.
//! - [`Inspector`]: reads a header without keys.
//! - [`Upgrader`]: re-wrap, header transform and re-encrypt (spec section 12).
//!
//! Every read failure is one of four [`Error`] values. Writer
//! misconfiguration is a [`ConfigError`].
//!
//! ```
//! use post_envelope::*;
//!
//! let alice = RecipientPrivateKey::generate(WrapSuite::Mlkem1024P384Base).unwrap();
//! let mut keys = LocalKeyProvider::new();
//! keys.add_recipient_private_key(alice.clone());
//!
//! let encryptor = Encryptor::builder().recipient(alice.key_id().clone()).build(&keys).unwrap();
//! let object = encryptor.encrypt(b"hello").unwrap();
//!
//! let plaintext = Decryptor::new(&keys).decrypt(&object).unwrap();
//! assert_eq!(plaintext, b"hello");
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod chunk;
mod decrypt;
mod encrypt;
mod error;
mod header;
mod hpke_ops;
mod inspect;
mod keys;
mod keyschedule;
mod mldsa_ops;
mod policy;
mod provider;
#[rustfmt::skip]
pub mod registry;
mod rng;
mod slhdsa_ops;
mod upgrade;
mod util;
pub mod wire;

pub use decrypt::{DecryptingReader, Decryptor};
pub use encrypt::{EncryptingWriter, Encryptor, EncryptorBuilder};
pub use error::{ConfigError, Error};
pub use inspect::{
    ExtensionInfo, HeaderInfo, Inspector, RecipientInfo, SignatureInfo, TrialSuiteInfo,
};
pub use keys::{
    KeyId, PreSharedKey, RecipientPrivateKey, RecipientPublicKey, SignerPrivateKey, SignerPublicKey,
};
pub use policy::{Policy, PolicyBuilder, SuiteRef, SuiteState, SuiteTier};
pub use provider::{KeyProvider, KeyProviderError, LocalKeyProvider, Lookup};
pub use registry::{
    ContentSuite, FormatVersion, REGISTRY_VERSION, SPEC_VERSION, SignatureSuite, WrapSuite,
};
pub use upgrade::Upgrader;

/// Entry points for the cargo-fuzz targets in `rust/fuzz`. Not part of the
/// API; it exposes no test randomness and no test-only switch.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    /// Parses `data` as a header. If the parser accepts it, the parsed
    /// fields must re-encode to exactly the bytes it consumed (one valid
    /// encoding per header, spec section 5.11), and only a format error may
    /// be reported otherwise. Panics if either property fails.
    pub fn header_roundtrip(data: &[u8]) {
        let mut input = data;
        match crate::header::parse(&mut input) {
            Ok(h) => {
                assert_eq!(
                    h.reencode(),
                    h.raw,
                    "accepted header does not re-encode to its input"
                );
                assert_eq!(
                    &data[..h.raw.len()],
                    &h.raw[..],
                    "raw bytes differ from the input"
                );
                assert_eq!(
                    input.len(),
                    data.len() - h.raw.len(),
                    "parser consumed more than the header"
                );
            }
            Err(crate::error::Fail::Post(e)) => assert_eq!(e, crate::Error::Format),
            Err(crate::error::Fail::Io(e)) => panic!("byte-slice input produced an I/O error: {e}"),
        }
    }
}

#[cfg(test)]
mod tests;

// Compiles and runs the README's examples as doctests, so the crates.io page
// cannot drift from the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
