// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

// Package post reads and writes post objects: post-quantum envelope
// encryption as specified in spec/post.md (specification 0.2). It reads
// format_major 0 and 1 and writes 0; format 1 is a test-only preview of 1.0
// (ADR 0039) that only this module's tests and tools can write. Do not
// protect real data with a pre-1.0 version.
//
// An object encrypts one plaintext for one or more recipients. A fresh data
// encryption key (DEK) encrypts the content in authenticated AES-256-GCM
// chunks; the DEK is sealed to each recipient with HPKE and a post-quantum or
// hybrid KEM; a MAC keyed from the DEK authenticates the header; an optional
// ML-DSA-87 signature authenticates the sender over the header and the body.
//
// The library has the same five concepts as the other post libraries:
//
//   - Encryptor and Decryptor stream objects. A Reader never returns
//     plaintext from a chunk whose tag has not verified, and returns io.EOF
//     only after the final chunk (and any signature it verifies) has
//     verified.
//   - KeyProvider supplies keys by key ID; LocalKeyProvider keeps them in
//     memory.
//   - Policy decides which well-formed objects a reader accepts.
//   - Inspect reads a header without keys.
//   - Upgrader re-wraps objects to new recipients and transforms them to
//     another format version, both without touching the body, and
//     re-encrypts them as new objects (spec section 12).
//
// Every failure to read an object is one of four errors (ErrFormat,
// ErrPolicy, ErrKeyUnavailable, ErrAuthentication) with a fixed message and
// no cause, except that an I/O error from the caller's own reader is returned
// unchanged.
//
// The library uses the Go standard library only (ADR 0033): crypto/hpke for
// wrap suites W-0x0001, W-0x0003 and W-0x8001 (withdrawn in 0.2, so readable
// only under UpgradeSourcePolicy), and its own implementation of
// HPKE PSK mode with MLKEM1024-P384 for W-0x0002 (ADR 0026), because
// crypto/hpke has no PSK mode. Suite constants are generated from
// registry/post-registry.json.
package post
