// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! The header transform (spec 12.3) and re-encrypt (spec 12.4) through the
//! API: what they copy, what they change, the writer rules, and that a
//! failing source never yields a readable object.

use super::{Keys, hex_field, load_json, repo};
use crate::keyschedule::{header_key, header_mac};
use crate::{
    ConfigError, ContentSuite, Decryptor, Encryptor, Error, FormatVersion, Inspector, Policy,
    Upgrader,
};

fn plaintext(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

fn footer(info: &crate::HeaderInfo) -> usize {
    info.signature
        .as_ref()
        .map_or(0, |s| s.suite.signature_length())
}

/// A format 0 object for alice, signed by sam when `signed`.
fn source(keys: &Keys, signed: bool, n: usize) -> Vec<u8> {
    let mut b = Encryptor::builder()
        .recipient(keys.key_id("alice-w0001"))
        .recipient(keys.key_id("dave-w0003"))
        .chunk_size_exp(12);
    if signed {
        b = b.signer(keys.key_id("sam-s0001"));
    }
    b.build(&keys.provider(&["alice-w0001", "dave-w0003", "sam-s0001"]))
        .expect("encryptor")
        .encrypt(&plaintext(n))
        .expect("encrypts")
}

#[test]
fn transform_copies_content_header_stanzas_and_body() {
    let keys = Keys::load();
    for signed in [false, true] {
        for n in [0, 1, 4096, 4097, 3 * 4096 + 5] {
            let src = source(&keys, signed, n);
            let provider = keys.provider(&["alice-w0001", "sam-s0001"]);
            let upgrader = Upgrader::new(&provider).allow_test_only_suites(true);
            let signer = keys.key_id("sam-s0001");
            let out = upgrader
                .transform_to_vec(&src, FormatVersion::V1, signed.then_some(&signer))
                .expect("transforms");

            let before = Inspector::inspect(&src).expect("source");
            let after = Inspector::inspect(&out).expect("output");
            assert_eq!((before.format_major, after.format_major), (0, 1));
            assert_eq!(&out[..4], &src[..4], "magic");
            assert_eq!(&out[4..6], &[0, 1], "format_major");
            // Content header and stanzas byte for byte (both objects carry the
            // same signature declaration: sam's, or none).
            let sig_decl = if signed { 2 + 1 + 32 } else { 2 };
            assert_eq!(
                &out[6..after.header_length - 48 - sig_decl],
                &src[6..before.header_length - 48 - sig_decl],
                "content header and stanzas copied"
            );
            // Body byte for byte.
            assert_eq!(
                &out[after.header_length..out.len() - footer(&after)],
                &src[before.header_length..src.len() - footer(&before)],
                "body copied"
            );
            // The default policy reads format 1 (ADR 0039).
            let d = Decryptor::new(keys.provider(&["dave-w0003", "sam-s0001"]));
            assert_eq!(d.decrypt(&out).expect("decrypts"), plaintext(n));
            let mut reader = d.reader(&out[..]).expect("reader");
            std::io::copy(&mut reader, &mut std::io::sink()).expect("reads");
            assert_eq!(reader.verified_signer().is_some(), signed);

            // A new header MAC (the label checks are in the next test).
            assert_ne!(
                out[after.header_length - 48..after.header_length],
                src[before.header_length - 48..before.header_length],
                "a new header MAC"
            );

            // And back to format 0, which is writable everywhere.
            let back = Upgrader::new(&provider)
                .transform_to_vec(&out, FormatVersion::V0, signed.then_some(&signer))
                .expect("transforms back");
            if !signed {
                assert_eq!(back, src, "an unsigned round trip is the identity");
            } else {
                assert_eq!(d.decrypt(&back).expect("decrypts"), plaintext(n));
            }
        }
    }
}

#[test]
fn transform_header_mac_uses_the_target_label() {
    // Rebuild the MAC of a transformed object from the known DEK of a
    // known-answer vector.
    let keys = Keys::load();
    let kat = load_json(repo().join("vectors/kat.json"));
    let v = &kat["vectors"][1]; // kat-w0001-single-chunk, unsigned
    let src = hex_field(v, "object");
    let dek = hex_field(&v["inputs"], "dek");
    let object_id: [u8; 32] = hex_field(&v["inputs"], "object_id")
        .try_into()
        .expect("32 bytes");
    let out = Upgrader::new(keys.provider(&["alice-w0001"]))
        .allow_test_only_suites(true)
        .transform_to_vec(&src, FormatVersion::V1, None)
        .expect("transforms");
    let info = Inspector::inspect(&out).expect("output");
    let k_hdr = header_key(&dek, &object_id, 1, 48);
    assert_eq!(
        header_mac(&k_hdr, &out[..info.header_length - 48]).to_vec(),
        out[info.header_length - 48..info.header_length].to_vec()
    );
}

#[test]
fn transform_rules() {
    let keys = Keys::load();
    let src = source(&keys, false, 100);
    let provider = keys.provider(&["alice-w0001"]);

    // Format 1 is test-only: refused without the test switch, unless the
    // unstable-format-1 feature is on (ADR 0042).
    let r = Upgrader::new(&provider).transform_to_vec(&src, FormatVersion::V1, None);
    if cfg!(feature = "unstable-format-1") {
        assert!(r.is_ok());
    } else {
        assert_eq!(
            ConfigError::from_io(&r.expect_err("test-only format")),
            Some(ConfigError::FormatNotWritable)
        );
    }
    // The target must differ from the source's version.
    let e = Upgrader::new(&provider)
        .transform_to_vec(&src, FormatVersion::V0, None)
        .expect_err("same version");
    assert_eq!(
        ConfigError::from_io(&e),
        Some(ConfigError::SameFormatVersion)
    );
    // A source the upgrader cannot open.
    let e = Upgrader::new(keys.provider(&["bob-w0001"]))
        .allow_test_only_suites(true)
        .transform_to_vec(&src, FormatVersion::V1, None)
        .expect_err("no key");
    assert_eq!(Error::from_io(&e), Some(Error::KeyUnavailable));
}

#[test]
fn failing_sources_never_yield_readable_objects() {
    let keys = Keys::load();
    let src = source(&keys, true, 3 * 4096 + 5);
    let info = Inspector::inspect(&src).expect("source");
    let provider = keys.provider(&["alice-w0001", "dave-w0003", "bob-w0001", "sam-s0001"]);
    let upgrader = Upgrader::new(&provider).allow_test_only_suites(true);
    let target = Encryptor::builder()
        .recipient(keys.key_id("bob-w0001"))
        .chunk_size_exp(12)
        .build(&provider)
        .expect("target");
    let reader = Decryptor::with_policy(
        keys.provider(&["alice-w0001", "bob-w0001", "sam-s0001"]),
        Policy::upgrade_source(),
    );
    let mut cuts: Vec<usize> = (info.header_length..src.len()).step_by(977).collect();
    cuts.push(src.len() - 1);
    let mut flipped = src.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1; // a bad signature
    let mut bad_sources: Vec<Vec<u8>> = cuts.into_iter().map(|c| src[..c].to_vec()).collect();
    bad_sources.push(flipped);
    for bad in bad_sources {
        let mut out = Vec::new();
        assert!(
            upgrader
                .transform(&bad[..], &mut out, FormatVersion::V1, None)
                .is_err()
        );
        assert!(
            reader.decrypt(&out).is_err(),
            "partial transform output read"
        );
        let mut out = Vec::new();
        assert!(upgrader.reencrypt(&bad[..], &mut out, &target).is_err());
        assert!(
            reader.decrypt(&out).is_err(),
            "partial re-encrypt output read"
        );
        let mut out = Vec::new();
        assert!(
            upgrader
                .rewrap(&bad[..], &mut out, &[keys.key_id("bob-w0001")], None)
                .is_err()
        );
        assert!(reader.decrypt(&out).is_err(), "partial re-wrap output read");
    }
}

#[test]
fn reencrypt_writes_a_new_object_and_keeps_extensions() {
    let keys = Keys::load();
    let kat = load_json(repo().join("vectors/kat.json"));
    let v = &kat["vectors"][13]; // three recipients and an unknown non-critical extension
    let src = hex_field(v, "object");
    let before = Inspector::inspect(&src).expect("source");
    assert_eq!(before.extensions.len(), 1);
    let provider = keys.provider(&["dave-w0003", "carol-w0002", "sam-s0001"]);
    for format in [FormatVersion::V0, FormatVersion::V1] {
        for signed in [false, true] {
            let mut b = Encryptor::builder()
                .recipient(keys.key_id("carol-w0002"))
                .chunk_size_exp(14)
                .format_version(format)
                .allow_test_only_suites(true);
            if signed {
                b = b.signer(keys.key_id("sam-s0001"));
            }
            let target = b.build(&provider).expect("target");
            let out = Upgrader::new(&provider)
                .reencrypt_to_vec(&src, &target)
                .expect("re-encrypts");
            let after = Inspector::inspect(&out).expect("output");
            assert_eq!(after.format_major, format.major());
            assert_ne!(after.object_id, before.object_id, "a new object_id");
            assert_eq!(after.extensions, before.extensions, "extensions copied");
            assert_eq!(after.chunk_size_exp, 14);
            assert_eq!(after.content_suite, ContentSuite::Aes256GcmStream);
            assert_eq!(after.recipients.len(), 1);
            assert_eq!(after.signature.is_some(), signed);
            let d = Decryptor::new(keys.provider(&["carol-w0002", "sam-s0001"]));
            assert_eq!(
                d.decrypt(&out).expect("decrypts"),
                hex_field(v, "plaintext")
            );
        }
    }
}

#[test]
fn unknown_format_versions_are_format_errors() {
    let keys = Keys::load();
    let mut src = source(&keys, false, 10);
    src[5] = 2;
    let d = Decryptor::new(keys.provider(&["alice-w0001"]));
    assert_eq!(d.decrypt(&src), Err(Error::Format));
    assert_eq!(Inspector::inspect(&src), Err(Error::Format));
}

/// Spec 12.2 and ADR 0043: a new signature over a source whose signature
/// cannot be verified needs `allow_resigning_unverified`; dropping it does not.
#[test]
fn upgrades_refuse_to_re_sign_an_unverifiable_signature() {
    let keys = Keys::load();
    let src = source(&keys, true, 5000);
    let other = crate::SignerPrivateKey::from_seed(crate::SignatureSuite::MlDsa87, &[7u8; 32])
        .expect("signer");
    // Holds the recipient keys and another signer, but not sam.
    let mut provider = keys.provider(&["alice-w0001", "bob-w0001"]);
    provider.add_signer_private_key(other.clone());
    let bob = [keys.key_id("bob-w0001")];
    let strict = Upgrader::new(&provider).allow_test_only_suites(true);
    let refused = |r: std::io::Result<()>| {
        assert_eq!(
            ConfigError::from_io(&r.expect_err("re-signing an unverifiable signature")),
            Some(ConfigError::UnverifiableSignature)
        );
    };
    let mut sink = Vec::new();
    refused(strict.rewrap(&src[..], &mut sink, &bob, Some(other.key_id())));
    refused(strict.transform(&src[..], &mut sink, FormatVersion::V1, Some(other.key_id())));
    let resigned = Encryptor::builder()
        .recipient(keys.key_id("bob-w0001"))
        .signer(other.key_id().clone())
        .build(&provider)
        .expect("target");
    refused(strict.reencrypt(&src[..], &mut sink, &resigned));
    assert!(
        sink.is_empty(),
        "nothing may be written when re-signing is refused"
    );

    // Dropping the unverifiable signature is allowed.
    let dropped = strict.rewrap_to_vec(&src, &bob, None).expect("drop");
    assert_eq!(
        Decryptor::new(&provider).decrypt(&dropped),
        Ok(plaintext(5000))
    );

    // The explicit opt-in allows re-signing.
    let opted_in = Upgrader::new(&provider)
        .allow_resigning_unverified(true)
        .rewrap_to_vec(&src, &bob, Some(other.key_id()))
        .expect("opted in");
    let policy = Policy::named("require-signature").expect("policy");
    assert_eq!(
        Decryptor::with_policy(&provider, policy).decrypt(&opted_in),
        Ok(plaintext(5000))
    );

    // A provider that can verify sam's signature may re-sign without it.
    let mut with_sam = keys.provider(&["alice-w0001", "bob-w0001", "sam-s0001"]);
    with_sam.add_signer_private_key(other.clone());
    Upgrader::new(&with_sam)
        .rewrap_to_vec(&src, &bob, Some(other.key_id()))
        .expect("verifiable source");
}
