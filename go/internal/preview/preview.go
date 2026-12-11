// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

// Package preview lets tools inside this module write test-only format
// versions: format 1 until 1.0 (ADR 0039, tools/interop/README.md). It is an
// internal package, so nothing outside the module github.com/codeheadsystems/post/go
// can import it; the published API cannot write format 1.
//
// Package post fills these in when it is initialized, and only in builds
// with the post_unstable_format_1 build tag (ADR 0045), the counterpart of
// the Rust crate's unstable-format-1 feature; without the tag they stay nil
// and Enabled reports false. They allow test-only format versions only,
// never test-only suites or deterministic randomness.
package preview

// Tag is the build tag that enables the switch.
const Tag = "post_unstable_format_1"

// Enabled reports whether this build can write test-only format versions.
func Enabled() bool { return EncryptOption != nil && Upgrader != nil }

// EncryptOption is a post.EncryptOption that lets an Encryptor (or an
// Upgrader's Reencrypt) write test-only format versions.
var EncryptOption any

// Upgrader takes a *post.Upgrader and returns a copy that may write test-only
// format versions (Transform and Reencrypt targets).
var Upgrader func(upgrader any) any
