// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Wire constants and limits (spec sections 5 and 5.10).

/// The magic bytes every object starts with (ADR 0018).
pub const MAGIC: [u8; 4] = [0xc0, 0x70, 0x6f, 0x0a];
/// The format version this library reads and writes.
pub const FORMAT_MAJOR: u16 = 0;

/// Recipients per object.
pub const MAX_RECIPIENTS: usize = 64;
/// Key ID and signer key ID length.
pub const MAX_KEY_ID_LENGTH: usize = 255;
/// Extensions per object.
pub const MAX_EXTENSIONS: usize = 32;
/// Extension value length.
pub const MAX_EXTENSION_LENGTH: usize = 4096;
/// Header length, magic through header MAC.
pub const MAX_HEADER_LENGTH: usize = 262_144;
/// Chunks per object.
pub const MAX_CHUNKS: u64 = 1 << 32;
/// Shortest PSK.
pub const MIN_PSK_LENGTH: usize = 32;
/// PSK identifier length.
pub const MAX_PSK_IDENTIFIER_LENGTH: usize = 255;
/// Chunk tag length (C-0x0001).
pub(crate) const TAG_LENGTH: usize = 16;

/// Extension numbers 0x4000 to 0x7eff are experimental, 0x7f00 to 0x7fff
/// private use (ADR 0030); suite IDs 0x8000 to 0xfeff are experimental (spec
/// section 11.1).
pub(crate) const fn is_experimental_suite_id(id: u16) -> bool {
    id >= 0x8000 && id <= 0xfeff
}
