// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! The four uniform error types (spec section 7.4, ADR 0031), writer
//! configuration errors, and how both travel inside `std::io::Error`.

use std::fmt;
use std::io;

/// Why an object could not be read. Every read failure is exactly one of
/// these four; the error carries no detail about which check failed, and no
/// source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Error {
    /// The object is malformed (spec section 5): bad magic, unknown version
    /// or suite, unknown critical extension, ordering, duplicates, lengths,
    /// limits, or a truncated header.
    Format,
    /// The object is well formed but the reader's policy refuses it (spec
    /// section 11.3).
    Policy,
    /// No stanza names a key the key provider holds, or a required
    /// verification key is missing.
    KeyUnavailable,
    /// A stanza, the header MAC, a chunk, the chunk sequence or the
    /// signature failed to authenticate.
    Authentication,
}

impl Error {
    /// The error name used by the shared vectors (`format`, `policy`,
    /// `key-unavailable`, `authentication`).
    pub const fn vector_name(self) -> &'static str {
        match self {
            Error::Format => "format",
            Error::Policy => "policy",
            Error::KeyUnavailable => "key-unavailable",
            Error::Authentication => "authentication",
        }
    }

    /// The post error inside an `io::Error` returned by this crate, if any.
    pub fn from_io(e: &io::Error) -> Option<Error> {
        e.get_ref()?.downcast_ref::<Error>().copied()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Format => "post: malformed object",
            Error::Policy => "post: object refused by policy",
            Error::KeyUnavailable => "post: no usable key",
            Error::Authentication => "post: authentication failed",
        })
    }
}

impl std::error::Error for Error {}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, e)
    }
}

/// A writer was configured in a way spec section 7.1 forbids, or a key could
/// not be constructed. These describe the caller's own input, never an
/// object read from elsewhere, so they name the problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConfigError {
    /// An object needs at least one recipient.
    NoRecipients,
    /// An object has at most 64 recipients.
    TooManyRecipients,
    /// The same recipient key ID was given twice.
    DuplicateRecipient,
    /// The key provider holds no public key for a recipient.
    RecipientNotHeld,
    /// The key provider holds no PSK for a PSK-suite recipient.
    PskNotHeld,
    /// The key provider holds no signing key for the signer.
    SignerNotHeld,
    /// The key provider failed to answer.
    KeyProviderFailed,
    /// The key provider returned a key whose key ID differs from the one
    /// asked for.
    KeyIdMismatch,
    /// A suite is not Active, or is test-only or experimental: writers
    /// produce only Active, standard suites.
    SuiteNotWritable,
    /// Every recipient of an object must have the same security class.
    MixedSecurityClasses,
    /// `chunk_size_exp` is outside the content suite's range.
    ChunkSizeOutOfRange,
    /// The header would exceed 262,144 bytes.
    HeaderTooLarge,
    /// The object would have more than 2^32 chunks.
    TooManyChunks,
    /// A key seed or encoded key has the wrong length or does not decode.
    InvalidKey,
    /// A PSK must be at least 32 bytes.
    InvalidPsk,
    /// A PSK identifier must be 1 to 255 bytes; only PSK suites take one.
    InvalidPskIdentifier,
    /// A key ID must be 1 to 255 bytes.
    InvalidKeyId,
    /// An extension is malformed, duplicated or out of the allowed ranges.
    InvalidExtension,
    /// A format version is not Active, or is test-only: writers produce
    /// only Active, non-test format versions (ADR 0039).
    FormatNotWritable,
    /// A header transform needs a format version other than the source's.
    SameFormatVersion,
    /// An upgrade would put a new signature on a source whose declared
    /// signature cannot be verified with the key provider's keys (ADR 0043).
    UnverifiableSignature,
    /// The writer was used after it failed or finished.
    WriterClosed,
    /// A policy setting would widen a limit or names an impossible class.
    InvalidPolicy,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ConfigError::NoRecipients => "post: an object needs at least one recipient",
            ConfigError::TooManyRecipients => "post: an object has at most 64 recipients",
            ConfigError::DuplicateRecipient => "post: duplicate recipient key ID",
            ConfigError::RecipientNotHeld => {
                "post: the key provider has no public key for a recipient"
            }
            ConfigError::PskNotHeld => "post: the key provider has no PSK for a PSK recipient",
            ConfigError::SignerNotHeld => {
                "post: the key provider has no signing key for the signer"
            }
            ConfigError::KeyProviderFailed => "post: the key provider failed",
            ConfigError::KeyIdMismatch => {
                "post: the key provider returned a key with a different key ID"
            }
            ConfigError::SuiteNotWritable => "post: writers produce only Active, non-test suites",
            ConfigError::MixedSecurityClasses => {
                "post: every recipient of an object must have the same security class"
            }
            ConfigError::ChunkSizeOutOfRange => {
                "post: chunk_size_exp is outside the content suite's range"
            }
            ConfigError::HeaderTooLarge => "post: the header would exceed 262144 bytes",
            ConfigError::TooManyChunks => "post: an object has at most 2^32 chunks",
            ConfigError::InvalidKey => "post: invalid key encoding or seed",
            ConfigError::InvalidPsk => "post: a PSK must be at least 32 bytes",
            ConfigError::InvalidPskIdentifier => {
                "post: a PSK identifier is 1 to 255 bytes, and only PSK suites take one"
            }
            ConfigError::InvalidKeyId => "post: a key ID is 1 to 255 bytes",
            ConfigError::InvalidExtension => "post: invalid extension",
            ConfigError::FormatNotWritable => {
                "post: writers produce only Active, non-test format versions"
            }
            ConfigError::SameFormatVersion => {
                "post: a header transform needs a different format version"
            }
            ConfigError::UnverifiableSignature => {
                "post: the source is signed and its signature cannot be verified with the key provider's keys; re-signing it needs allow_resigning_unverified"
            }
            ConfigError::WriterClosed => "post: the writer has failed or finished",
            ConfigError::InvalidPolicy => "post: invalid policy setting",
        })
    }
}

impl std::error::Error for ConfigError {}

impl ConfigError {
    /// The configuration error inside an `io::Error` returned by this crate,
    /// if any.
    pub fn from_io(e: &io::Error) -> Option<ConfigError> {
        e.get_ref()?.downcast_ref::<ConfigError>().copied()
    }
}

impl From<ConfigError> for io::Error {
    fn from(e: ConfigError) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, e)
    }
}

/// Internal failure signal: a post error, or an I/O error from the caller's
/// stream (passed through unchanged).
#[derive(Debug)]
pub(crate) enum Fail {
    Post(Error),
    Io(io::Error),
}

impl From<Error> for Fail {
    fn from(e: Error) -> Fail {
        Fail::Post(e)
    }
}

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Fail {
        Fail::Io(e)
    }
}

impl From<Fail> for io::Error {
    fn from(f: Fail) -> io::Error {
        match f {
            Fail::Post(e) => e.into(),
            Fail::Io(e) => e,
        }
    }
}

/// A post error from an internal failure, for byte-slice APIs whose input
/// cannot produce I/O errors.
pub(crate) fn post_error(f: Fail) -> Error {
    match f {
        Fail::Post(e) => e,
        // Reading from a byte slice never fails; anything else would be a bug.
        Fail::Io(_) => Error::Format,
    }
}
