// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Fuzzes the strict header parser (spec sections 5.3 to 5.11), the
//! pre-authentication attack surface (threat model T7).
//!
//! Findings: a panic, an error other than `format`, or an accepted header
//! whose parsed fields do not re-encode to exactly the bytes it consumed
//! (one valid encoding per header, spec section 5.11).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    post_envelope::fuzzing::header_roundtrip(data);
});
