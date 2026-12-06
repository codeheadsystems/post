// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

// Package preview lets tools inside this module write test-only format
// versions: format 1 until 1.0 (ADR 0039, tools/interop/README.md). It is an
// internal package, so nothing outside the module github.com/wolpert/post/go
// can import it; the published API cannot write format 1.
//
// Package post fills these in when it is initialized. They allow test-only
// format versions only, never test-only suites or deterministic randomness.
package preview

// EncryptOption is a post.EncryptOption that lets an Encryptor (or an
// Upgrader's Reencrypt) write test-only format versions.
var EncryptOption any

// Upgrader takes a *post.Upgrader and returns a copy that may write test-only
// format versions (Transform and Reencrypt targets).
var Upgrader func(upgrader any) any
