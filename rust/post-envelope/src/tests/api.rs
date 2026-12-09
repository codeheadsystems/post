// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! API behaviour beyond the shared vectors: streaming boundaries, writer
//! rules, failure handling, key-provider failures, policy and inspection.

use super::{Keys, hex_field, load_json, repo};
use crate::header;
use crate::{
    ConfigError, Decryptor, Encryptor, Error, Inspector, KeyId, KeyProvider, KeyProviderError,
    LocalKeyProvider, Lookup, Policy, PreSharedKey, RecipientPrivateKey, RecipientPublicKey,
    SignerPrivateKey, SignerPublicKey, SuiteState, Upgrader, WrapSuite,
};
use std::io::{Read, Write};

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn read_all<R: Read>(mut r: R) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    r.read_to_end(&mut out)?;
    Ok(out)
}

#[test]
fn accepted_headers_reencode_to_their_bytes() {
    for file in ["kat.json", "upgrade.json"] {
        for v in load_json(repo().join("vectors").join(file))["vectors"]
            .as_array()
            .expect("vectors")
        {
            for field in ["object", "source", "expected"] {
                if v.get(field).is_none() {
                    continue;
                }
                let object = hex_field(v, field);
                let mut input = &object[..];
                let h = header::parse(&mut input).expect("parses");
                assert_eq!(h.reencode(), h.raw);
            }
        }
    }
}

#[test]
fn streaming_round_trips_at_chunk_boundaries() {
    let keys = Keys::load();
    let provider = keys.provider(&["alice-w0001"]);
    let enc = Encryptor::builder()
        .recipient(keys.key_id("alice-w0001"))
        .chunk_size_exp(12)
        .build(&provider)
        .expect("builds");
    let cs = 4096;
    for len in [0, 1, cs - 1, cs, cs + 1, 2 * cs, 2 * cs + 1, 3 * cs + 17] {
        let pt = pattern(len);
        let mut w = enc.writer(Vec::new()).expect("writer");
        for piece in pt.chunks(1000) {
            w.write_all(piece).expect("writes");
        }
        let object = w.finish().expect("finishes");
        let chunks = if len == 0 { 1 } else { len.div_ceil(cs) };
        let header_len = Inspector::inspect(&object).expect("inspects").header_length;
        assert_eq!(object.len(), header_len + len + 16 * chunks, "len {len}");
        assert_eq!(
            Decryptor::new(&provider)
                .decrypt(&object)
                .expect("decrypts"),
            pt,
            "len {len}"
        );
    }
}

#[test]
fn signed_objects_and_signature_policy() {
    let keys = Keys::load();
    let writer = keys.provider(&["alice-w0001", "sam-s0001"]);
    let object = Encryptor::builder()
        .recipient(keys.key_id("alice-w0001"))
        .signer(keys.key_id("sam-s0001"))
        .chunk_size_exp(12)
        .build(&writer)
        .expect("builds")
        .encrypt(&pattern(10_000))
        .expect("encrypts");

    let with_signer = keys.provider(&["alice-w0001", "sam-s0001"]);
    let d = Decryptor::with_policy(
        &with_signer,
        Policy::named("require-signature").expect("policy"),
    );
    let mut r = d.reader(&object[..]).expect("opens");
    assert_eq!(r.verified_signer(), None, "not verified before the end");
    assert_eq!(read_all(&mut r).expect("reads"), pattern(10_000));
    assert_eq!(r.verified_signer(), Some(&keys.key_id("sam-s0001")));

    // Without the verification key: fine under the default policy, unverified.
    let without = keys.provider(&["alice-w0001"]);
    let mut r = Decryptor::new(&without).reader(&object[..]).expect("opens");
    assert_eq!(read_all(&mut r).expect("reads"), pattern(10_000));
    assert_eq!(r.verified_signer(), None);
    assert_eq!(r.declared_signer(), Some(&keys.key_id("sam-s0001")));
    // ... and key-unavailable when a signature is required.
    let d = Decryptor::with_policy(
        &without,
        Policy::named("require-signature").expect("policy"),
    );
    assert_eq!(d.decrypt(&object), Err(Error::KeyUnavailable));
}

#[test]
fn writer_rules() {
    let keys = Keys::load();
    let all = keys.provider(&[
        "alice-w0001",
        "bob-w0001",
        "carol-w0002",
        "dave-w0003",
        "erin-w8001",
        "sam-s0001",
    ]);
    let alice = keys.key_id("alice-w0001");
    let build = |b: crate::EncryptorBuilder| b.build(&all).map(|_| ());

    assert_eq!(build(Encryptor::builder()), Err(ConfigError::NoRecipients));
    assert_eq!(
        build(
            Encryptor::builder()
                .recipient(alice.clone())
                .recipient(alice.clone())
        ),
        Err(ConfigError::DuplicateRecipient)
    );
    let many: Vec<KeyId> = (0..65u8)
        .map(|i| KeyId::from_bytes(&[i + 1]).expect("id"))
        .collect();
    assert_eq!(
        build(Encryptor::builder().recipients(many)),
        Err(ConfigError::TooManyRecipients)
    );
    assert_eq!(
        build(Encryptor::builder().recipient(KeyId::from_bytes(&[7; 32]).expect("id"))),
        Err(ConfigError::RecipientNotHeld)
    );
    assert_eq!(
        build(Encryptor::builder().recipient(keys.key_id("erin-w8001"))),
        Err(ConfigError::SuiteNotWritable),
        "the withdrawn test-only suite needs both test switches"
    );
    assert_eq!(
        build(
            Encryptor::builder()
                .recipient(keys.key_id("erin-w8001"))
                .allow_test_only_suites(true)
        ),
        Err(ConfigError::SuiteNotWritable),
        "W-0x8001 is Withdrawn (ADR 0041): the test-only switch alone is not enough"
    );
    assert_eq!(
        build(
            Encryptor::builder()
                .recipient(alice.clone())
                .recipient(keys.key_id("erin-w8001"))
                .allow_test_only_suites(true)
                .allow_any_state(true)
        ),
        Err(ConfigError::MixedSecurityClasses)
    );
    // Format 1 is test-only (ADR 0039): writable with the test switch, or with
    // the unstable-format-1 feature (ADR 0042).
    assert_eq!(
        build(
            Encryptor::builder()
                .recipient(alice.clone())
                .format_version(crate::FormatVersion::V1)
        ),
        if cfg!(feature = "unstable-format-1") {
            Ok(())
        } else {
            Err(ConfigError::FormatNotWritable)
        }
    );
    assert_eq!(
        build(
            Encryptor::builder()
                .recipient(alice.clone())
                .format_version(crate::FormatVersion::V1)
                .allow_test_only_suites(true)
        ),
        Ok(())
    );
    for exp in [11, 21] {
        assert_eq!(
            build(
                Encryptor::builder()
                    .recipient(alice.clone())
                    .chunk_size_exp(exp)
            ),
            Err(ConfigError::ChunkSizeOutOfRange)
        );
    }
    assert_eq!(
        build(
            Encryptor::builder()
                .recipient(alice.clone())
                .signer(alice.clone())
        ),
        Err(ConfigError::SignerNotHeld)
    );
    // A PSK recipient without its PSK.
    let mut no_psk = LocalKeyProvider::new();
    if let super::TestKey::Recipient(k, _) = &keys.keys["carol-w0002"] {
        no_psk.add_recipient_private_key(k.clone());
    }
    assert_eq!(
        Encryptor::builder()
            .recipient(keys.key_id("carol-w0002"))
            .build(&no_psk)
            .map(|_| ()),
        Err(ConfigError::PskNotHeld)
    );
    // Every v0.1 standard suite together is fine.
    build(
        Encryptor::builder()
            .recipient(alice)
            .recipient(keys.key_id("carol-w0002"))
            .recipient(keys.key_id("dave-w0003"))
            .signer(keys.key_id("sam-s0001")),
    )
    .expect("builds");
}

#[test]
fn truncation_and_trailing_bytes_never_succeed() {
    let keys = Keys::load();
    let provider = keys.provider(&["alice-w0001", "sam-s0001"]);
    let object = Encryptor::builder()
        .recipient(keys.key_id("alice-w0001"))
        .signer(keys.key_id("sam-s0001"))
        .chunk_size_exp(12)
        .build(&provider)
        .expect("builds")
        .encrypt(&pattern(4096 + 10))
        .expect("encrypts");
    let header_len = Inspector::inspect(&object).expect("inspects").header_length;
    let d = Decryptor::with_policy(
        &provider,
        Policy::named("require-signature").expect("policy"),
    );
    // Every cut near a chunk or footer boundary, and a sample of the rest.
    let boundaries = [
        header_len,
        header_len + 4096 + 16,
        object.len() - 4627,
        object.len(),
    ];
    let near = |c: usize| boundaries.iter().any(|b| c + 24 >= *b && c <= b + 24);
    let cuts = (0..object.len()).filter(|c| near(*c) || c % 61 == 0);
    for cut in cuts {
        let expected = if cut < header_len {
            Error::Format
        } else {
            Error::Authentication
        };
        assert_eq!(d.decrypt(&object[..cut]), Err(expected), "cut at {cut}");
    }
    let mut longer = object.clone();
    longer.push(0);
    assert_eq!(d.decrypt(&longer), Err(Error::Authentication));
}

#[test]
fn no_plaintext_after_a_failure() {
    let keys = Keys::load();
    let provider = keys.provider(&["alice-w0001"]);
    let enc = Encryptor::builder()
        .recipient(keys.key_id("alice-w0001"))
        .chunk_size_exp(12)
        .build(&provider)
        .expect("builds");
    let mut object = enc.encrypt(&pattern(3 * 4096 + 5)).expect("encrypts");
    let header_len = Inspector::inspect(&object).expect("inspects").header_length;
    object[header_len + 4096 + 16 + 3] ^= 1; // corrupt chunk 1

    let mut r = Decryptor::new(&provider)
        .reader(&object[..])
        .expect("opens");
    let mut first = vec![0u8; 4096];
    r.read_exact(&mut first).expect("chunk 0 verified");
    assert_eq!(first, pattern(4096));
    let mut buf = [0u8; 16];
    for _ in 0..3 {
        let e = r.read(&mut buf).expect_err("chunk 1 fails");
        assert_eq!(Error::from_io(&e), Some(Error::Authentication));
    }
    assert!(!r.is_complete());
}

/// The chunk-index overflow branches (spec sections 5.8, 7.1 and 7.2), with
/// the limit lowered from 2^32 to three chunks by a `#[cfg(test)]` hook.
#[test]
fn the_chunk_limit_stops_writers_and_readers() {
    const CS: usize = 4096;
    const LIMIT: u64 = 3;
    let keys = Keys::load();
    let provider = keys.provider(&["dave-w0003"]);
    let enc = Encryptor::builder()
        .recipient(keys.key_id("dave-w0003"))
        .chunk_size_exp(12)
        .build(&provider)
        .expect("builds");
    let d = Decryptor::new(&provider);

    // Writer: three chunks (the last one full and final) fit.
    let full = pattern(3 * CS);
    let mut w = enc
        .writer(Vec::new())
        .expect("writer")
        .with_max_chunks(LIMIT);
    w.write_all(&full).expect("writes");
    let object = w.finish().expect("three chunks");
    assert_eq!(d.decrypt(&object).expect("decrypts"), full);

    // A fourth chunk does not: the writer fails as soon as it knows one follows.
    let over = pattern(3 * CS + 1);
    let mut w = enc
        .writer(Vec::new())
        .expect("writer")
        .with_max_chunks(LIMIT);
    let e = w.write_all(&over).expect_err("a fourth chunk");
    assert_eq!(ConfigError::from_io(&e), Some(ConfigError::TooManyChunks));
    let e = w.finish().expect_err("stays failed");
    assert_eq!(ConfigError::from_io(&e), Some(ConfigError::WriterClosed));

    // Reader: three chunks read to the end.
    let mut r = d.reader(&object[..]).expect("opens").with_max_chunks(LIMIT);
    assert_eq!(read_all(&mut r).expect("reads"), full);
    assert!(r.is_complete());

    // At chunk index 3 the reader fails authentication, after releasing the
    // three verified chunks.
    let object = enc.encrypt(&over).expect("encrypts");
    let mut r = d.reader(&object[..]).expect("opens").with_max_chunks(LIMIT);
    let mut first = vec![0u8; 3 * CS];
    r.read_exact(&mut first).expect("chunks 0 to 2 verified");
    assert_eq!(first, over[..3 * CS]);
    let mut buf = [0u8; 16];
    for _ in 0..2 {
        let e = r.read(&mut buf).expect_err("chunk index 3 fails");
        assert_eq!(Error::from_io(&e), Some(Error::Authentication));
    }
    assert!(!r.is_complete());
}

#[test]
fn the_final_chunk_is_held_until_it_verifies() {
    let keys = Keys::load();
    let provider = keys.provider(&["alice-w0001"]);
    let enc = Encryptor::builder()
        .recipient(keys.key_id("alice-w0001"))
        .build(&provider)
        .expect("builds");
    let mut object = enc.encrypt(b"single chunk").expect("encrypts");
    let n = object.len();
    object[n - 1] ^= 1;
    let mut r = Decryptor::new(&provider)
        .reader(&object[..])
        .expect("opens");
    let mut buf = [0u8; 64];
    let e = r.read(&mut buf).expect_err("no unverified plaintext");
    assert_eq!(Error::from_io(&e), Some(Error::Authentication));
}

struct FailingProvider;

impl KeyProvider for FailingProvider {
    fn recipient_public_key(&self, _: &KeyId) -> Lookup<RecipientPublicKey> {
        Err(KeyProviderError)
    }
    fn recipient_private_key(&self, _: &KeyId) -> Lookup<RecipientPrivateKey> {
        Err(KeyProviderError)
    }
    fn pre_shared_key(&self, _: &KeyId) -> Lookup<PreSharedKey> {
        Err(KeyProviderError)
    }
    fn signer_private_key(&self, _: &KeyId) -> Lookup<SignerPrivateKey> {
        Err(KeyProviderError)
    }
    fn signer_public_key(&self, _: &KeyId) -> Lookup<SignerPublicKey> {
        Err(KeyProviderError)
    }
}

#[test]
fn key_provider_failures_are_not_held() {
    let keys = Keys::load();
    let object = hex_field(
        &load_json(repo().join("vectors/kat.json"))["vectors"][1],
        "object",
    );
    assert_eq!(
        Decryptor::new(FailingProvider).decrypt(&object),
        Err(Error::KeyUnavailable)
    );
    assert_eq!(
        Encryptor::builder()
            .recipient(keys.key_id("alice-w0001"))
            .build(&FailingProvider)
            .map(|_| ()),
        Err(ConfigError::KeyProviderFailed)
    );
}

#[test]
fn policies() {
    let keys = Keys::load();
    let kat = load_json(repo().join("vectors/kat.json"));
    let w0001 = hex_field(&kat["vectors"][1], "object");
    let w0003 = hex_field(&kat["vectors"][7], "object");
    let provider = keys.provider(&["alice-w0001", "dave-w0003"]);
    assert_eq!(
        Decryptor::with_policy(&provider, Policy::cnsa()).decrypt(&w0001),
        Err(Error::Policy)
    );
    assert!(
        Decryptor::with_policy(&provider, Policy::cnsa())
            .decrypt(&w0003)
            .is_ok()
    );
    assert!(
        Decryptor::with_policy(&provider, Policy::strict())
            .decrypt(&w0001)
            .is_ok()
    );
    let only_deprecated = Policy::builder()
        .allowed_states(&[SuiteState::Deprecated])
        .build()
        .expect("policy");
    assert_eq!(
        Decryptor::with_policy(&provider, only_deprecated).decrypt(&w0001),
        Err(Error::Policy)
    );
    assert_eq!(
        Policy::builder().minimum_security_class(6).build(),
        Err(ConfigError::InvalidPolicy)
    );
    assert_eq!(
        Policy::builder().max_chunk_size_exp(21).build(),
        Err(ConfigError::InvalidPolicy)
    );
    assert_eq!(
        Policy::builder().max_recipients(65).build(),
        Err(ConfigError::InvalidPolicy)
    );
    let small = Policy::builder()
        .max_chunk_size_exp(12)
        .build()
        .expect("policy");
    assert!(
        Decryptor::with_policy(&provider, small)
            .decrypt(&w0001)
            .is_ok()
    );
}

#[test]
fn rewrap_rules() {
    let keys = Keys::load();
    let kat = load_json(repo().join("vectors/kat.json"));
    let source = hex_field(&kat["vectors"][1], "object"); // alice, W-0x0001
    let provider = keys.provider(&["alice-w0001", "erin-w8001", "bob-w0001"]);
    let erin = keys.key_id("erin-w8001");

    let e = Upgrader::new(&provider)
        .rewrap_to_vec(&source, std::slice::from_ref(&erin), None)
        .expect_err("test-only target");
    assert_eq!(
        ConfigError::from_io(&e),
        Some(ConfigError::SuiteNotWritable)
    );
    let e = Upgrader::new(&provider)
        .allow_test_only_suites(true)
        .rewrap_to_vec(&source, std::slice::from_ref(&erin), None)
        .expect_err("withdrawn target");
    assert_eq!(
        ConfigError::from_io(&e),
        Some(ConfigError::SuiteNotWritable)
    );
    let out = Upgrader::new(&provider)
        .allow_test_only_suites(true)
        .allow_any_state(true)
        .rewrap_to_vec(&source, std::slice::from_ref(&erin), None)
        .expect("rewraps with both test switches");
    // From 0.2 only the upgrade source policy reads W-0x8001 (ADR 0041).
    let allow_experimental = Decryptor::with_policy(
        keys.provider(&["erin-w8001"]),
        Policy::named("allow-experimental").expect("p"),
    );
    assert_eq!(allow_experimental.decrypt(&out), Err(Error::Policy));
    let d = Decryptor::with_policy(keys.provider(&["erin-w8001"]), Policy::upgrade_source());
    assert_eq!(
        d.decrypt(&out).expect("decrypts"),
        hex_field(&kat["vectors"][1], "plaintext")
    );

    // A source the upgrader cannot open.
    let e = Upgrader::new(keys.provider(&["bob-w0001"]))
        .rewrap_to_vec(&source, &[keys.key_id("bob-w0001")], None)
        .expect_err("no key for the source");
    assert_eq!(Error::from_io(&e), Some(Error::KeyUnavailable));
}

#[test]
fn inspection_and_error_messages() {
    let keys = Keys::load();
    let kat = load_json(repo().join("vectors/kat.json"));
    let v = &kat["vectors"][13]; // three recipients and an extension
    let info = Inspector::inspect(&hex_field(v, "object")).expect("inspects");
    assert_eq!(info.format_major, 0);
    assert_eq!(info.recipients.len(), 3);
    assert_eq!(info.extensions.len(), 1);
    assert_eq!(
        (info.extensions[0].number, info.extensions[0].critical),
        (0x7f01, false)
    );
    assert!(
        info.recipients
            .windows(2)
            .all(|w| w[0].key_id < w[1].key_id)
    );
    assert!(
        info.recipients
            .iter()
            .any(|r| r.key_id == keys.key_id("dave-w0003"))
    );
    assert_eq!(Inspector::inspect(b"not an object"), Err(Error::Format));

    for e in [
        Error::Format,
        Error::Policy,
        Error::KeyUnavailable,
        Error::Authentication,
    ] {
        assert!(e.to_string().starts_with("post: "));
        assert!(std::error::Error::source(&e).is_none());
    }
    assert_eq!(
        WrapSuite::from_id(0x0002),
        Some(WrapSuite::Mlkem1024P384Psk)
    );
    assert!(PreSharedKey::new(&[0; 31]).is_err());
    assert!(KeyId::from_bytes(&[]).is_err());
    assert!(KeyId::from_bytes(&[0; 256]).is_err());
}
