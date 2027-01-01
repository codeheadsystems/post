<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Architecture decision records

One file per decision, numbered in order. ADRs 0001 to 0017 record the
decisions settled before implementation began, numbered as in the original
project plan (kept, as history, in `/docs`). Later ADRs record decisions
made while building post. Number 0047 was never used.

An accepted ADR is never edited to change its decision; a new ADR supersedes
it. To add one, copy [`template.md`](template.md), take the next number, and
add a line below. Every registry change needs an ADR.

| # | Decision | Status |
| --- | --- | --- |
| [0001](0001-header-encoding-custom-binary.md) | Encode headers as custom length-prefixed binary | Accepted |
| [0002](0002-native-library-per-language.md) | Build a native library per language | Accepted |
| [0003](0003-tier-1-and-tier-2-languages.md) | Ship Java, Go and Rust first; Python, TypeScript and .NET after 1.0 | Accepted |
| [0004](0004-name-post.md) | Name the project and the format post | Accepted |
| [0005](0005-license-mit-with-spdx-headers.md) | License everything under MIT, with SPDX headers in every file | Accepted |
| [0006](0006-default-wrap-suite-mlkem1024-p384.md) | Use hybrid MLKEM1024-P384 through HPKE as the default wrap suite | Accepted |
| [0007](0007-no-x-wing-suite.md) | Do not define an X-Wing suite | Accepted |
| [0008](0008-cnsa-profile-pure-mlkem1024.md) | Ship a CNSA 2.0 profile with pure ML-KEM-1024 | Accepted |
| [0009](0009-psk-wrap-suite.md) | Ship a PSK wrap suite using HPKE PSK mode | Accepted |
| [0010](0010-optional-mldsa87-signatures.md) | Offer optional ML-DSA-87 sender signatures | Accepted |
| [0011](0011-chunk-size-per-object.md) | Choose the chunk size per object from a fixed set | Accepted |
| [0012](0012-deprecation-window.md) | Keep suites Deprecated for at least 2 minor releases and 12 months | Accepted |
| [0013](0013-recipient-keys-and-key-ids.md) | Identify recipients by raw public key and a thumbprint-style key ID | Accepted |
| [0014](0014-fips-mode-via-bc-fips.md) | Offer a FIPS-only mode in Java once bc-fips covers ML-KEM | Accepted |
| [0015](0015-cms-jwe-export-later.md) | Defer CMS and JWE export; never import | Accepted |
| [0016](0016-spec-license-mit.md) | License the specification under MIT | Accepted |
| [0017](0017-build-post-rather-than-adopt-tink.md) | Build post rather than adopt Tink, and borrow from it | Accepted |
| [0018](0018-magic-bytes.md) | Start every object with the magic bytes C0 70 6F 0A | Accepted |
| [0019](0019-registry-file-format.md) | Keep the registry as one JSON file with a JSON Schema | Accepted |
| [0020](0020-size-limits.md) | Set hard size limits for every variable-length field | Accepted |
| [0021](0021-java-build-setup.md) | Build the Java library with Gradle for a Java 21 baseline | Accepted |
| [0022](0022-pin-bouncy-castle-and-check-providers.md) | Pin Bouncy Castle 1.87 and check it against upstream vectors | Accepted |
| [0023](0023-test-only-deterministic-randomness.md) | Inject deterministic randomness only in test builds | Accepted |
| [0024](0024-bind-body-and-stanzas-to-the-object.md) | Bind the body and the stanzas to the object, not to the header version | Accepted |
| [0025](0025-signature-declaration-and-coverage.md) | Declare signatures inside the MAC and sign the body in a footer | Accepted |
| [0026](0026-go-psk-suite-on-stdlib-primitives.md) | Build W-0x0002 in Go on standard-library primitives | Accepted |
| [0027](0027-test-only-wrap-suite-w8001.md) | Use MLKEM768-P256 for the test-only wrap suite W-0x8001 | Accepted |
| [0028](0028-stanza-aad-and-psk-identifier.md) | Bind the wrap suite in the stanza AAD and derive the PSK identifier from the key ID | Accepted |
| [0029](0029-canonical-order-and-unknown-suites.md) | Require canonical order and reject any unknown suite in an object | Accepted |
| [0030](0030-extension-type-encoding.md) | Encode extension types as a critical bit and a 15-bit number | Accepted |
| [0031](0031-uniform-error-model.md) | Report every failure as one of four uniform error types | Accepted |
| [0032](0032-reader-policy-defaults.md) | Default reader policy: Active and Deprecated, class 5, no experimental suites | Accepted |
| [0033](0033-go-library-setup.md) | Build the Go library on the standard library alone | Accepted |
| [0034](0034-rust-library-setup.md) | Build the Rust library on the hpke crate and RustCrypto | Accepted (license clause superseded by 0037) |
| [0035](0035-interop-matrix-and-ci.md) | Run a cross-language interop matrix from one corpus, in CI | Accepted |
| [0036](0036-writers-produce-only-active-suites.md) | Writers produce only Active suites; candidates are tested as test-only entries | Accepted (Proposed rule superseded by 0057 for tiered suites) |
| [0037](0037-permissive-dependency-licenses.md) | Accept permissive licenses in dependency trees, never copyleft | Accepted |
| [0038](0038-signature-verification-and-dependabot.md) | Verify Java dependency signatures, and let Dependabot propose updates | Accepted |
| [0039](0039-format-versions-and-format-1-preview.md) | Register format versions, and define format 1 as a test-only preview of 1.0 | Accepted |
| [0040](0040-header-transform-and-re-encrypt.md) | Define the header transform and re-encrypt precisely | Accepted |
| [0041](0041-withdraw-w8001-emergency-path.md) | Withdraw W-0x8001 in v0.2 to rehearse the emergency path | Accepted |
| [0042](0042-upgrade-runner-in-rust.md) | Build the upgrade runner as the `post` command in Rust | Accepted |
| [0043](0043-refuse-re-signing-unverified-sources.md) | Refuse to re-sign a source whose signature was not verified, unless asked | Accepted |
| [0044](0044-stay-0x-while-defaults-rest-on-drafts.md) | Stay at 0.x while an Active suite rests on an Internet-Draft | Accepted |
| [0045](0045-go-format-1-preview-behind-a-build-tag.md) | Put Go's format 1 preview switch behind a build tag | Accepted |
| [0046](0046-rustsec-advisories-with-cargo-audit.md) | Check Rust lockfiles against RustSec with cargo-audit in CI | Accepted |
| [0048](0048-read-jwks-strictly.md) | Read JWKs and JWK Sets strictly, with one error type | Accepted (set rule superseded by 0053 for unknown wrap suites) |
| [0049](0049-strict-json-reader-for-jwks.md) | Parse JWK JSON with a small strict reader in each library | Accepted |
| [0050](0050-post-command-line-contract.md) | Define the `post` command-line contract for keygen, encrypt and decrypt | Accepted |
| [0051](0051-release-process-and-artifacts.md) | Release 0.x from a tag, attest every artifact, and publish only after approval | Accepted (Maven Central secrets and signing superseded by 0054; crates.io token by 0060) |
| [0052](0052-cyclonedx-sboms-from-ci-only-tools.md) | Write CycloneDX SBOMs with each ecosystem's CycloneDX tool, run only in the release workflow | Accepted |
| [0053](0053-skip-unknown-wrap-suites-in-jwk-sets.md) | Skip JWKs of unknown wrap suites in JWK Sets | Accepted |
| [0054](0054-maven-central-with-organization-secrets.md) | Publish to Maven Central with the codeheadsystems organization's secrets | Accepted |
| [0055](0055-hybrid-kem-combiner-for-non-lattice-wrap-suites.md) | Combine HQC and FrodoKEM with P-384 by the UG framework of draft-irtf-cfrg-hybrid-kems-12 | Proposed (on hold until vectors exist) |
| [0056](0056-size-limits-for-large-kem-ciphertexts.md) | Keep the format 0 limits for the trials; raise the header limit in format 1 | Proposed |
| [0057](0057-optional-and-experimental-suite-policy.md) | Admit Optional and Experimental suites only by name or by tier switch | Accepted (supersedes 0036's Proposed rule for tiered suites; Go policy settings superseded by 0061) |
| [0058](0058-one-signature-or-two.md) | Two signatures: a signature list in format 1, not a composite suite | Accepted in part (list, refusal, one per suite, reader report, upgrades); not implemented |
| [0059](0059-slh-dsa-shake-256s-as-s-0x0002.md) | SLH-DSA-SHAKE-256s as S-0x0002: a Proposed core suite admitted only by name | Accepted (admission, Inspector rule and vector location superseded by 0061) |
| [0060](0060-crates-io-token-as-an-organization-secret.md) | Publish to crates.io with an organization secret | Accepted |
| [0061](0061-slh-dsa-shake-256s-active.md) | Move SLH-DSA-SHAKE-256s (S-0x0002) to Active, and let a library leave it out | Accepted |
| [0062](0062-suite-sunset-dates.md) | Record planned write-stop and read-stop dates for suites | Accepted; not implemented |
| [0063](0063-kem-0x0051-and-nist-approval.md) | Make no FIPS claim for KEM 0x0051 until NIST settles its key generation | Accepted |
| [0064](0064-abort-an-encrypting-stream-in-java.md) | Let Java callers abort an encrypting stream | Accepted |
