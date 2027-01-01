// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! The shared vectors in `/vectors` (spec section 15): every known-answer
//! and upgrade vector is decrypted and rebuilt byte for byte from its
//! recorded inputs; every negative vector fails with exactly its error type.
//! The same holds for the suite file `s-0x0002.json` (spec section 15.3).

use super::{Keys, TestKey, Trickle, hex_field, hex_of, load_json, names, repo, str_field};
use crate::header::Extension;
use crate::keyschedule::{body_key, header_key, object_context, sha384, stanza_info};
use crate::rng::Randomness;
use crate::util::hex;
use crate::{
    ContentSuite, Decryptor, Encryptor, Error, FormatVersion, Inspector, Policy, SignatureSuite,
    Upgrader, WrapSuite,
};
use serde_json::Value;
use std::io::Read;

fn vectors(file: &str) -> Vec<Value> {
    load_json(repo().join("vectors").join(file))["vectors"]
        .as_array()
        .expect("vectors")
        .clone()
}

fn policy(name: &str) -> Policy {
    Policy::named(name).unwrap_or_else(|| panic!("unknown policy {name}"))
}

fn signer_name(v: &Value) -> Option<String> {
    v["signer"].as_str().map(str::to_string)
}

/// A known-answer vector's `format_major` (spec 15.1).
fn format_of(v: &Value) -> FormatVersion {
    let major = v["format_major"].as_u64().expect("format_major");
    FormatVersion::from_major(u16::try_from(major).expect("u16")).expect("a registry format")
}

#[test]
fn keys_file_is_consistent() {
    let keys = Keys::load();
    assert_eq!(keys.keys.len(), 10);
    for (name, key) in &keys.keys {
        let e = &keys.entries[name];
        let (public, id) = match key {
            TestKey::Recipient(k, _) => (k.public_key().encoded().to_vec(), k.key_id().to_hex()),
            TestKey::Signer(k) => (k.public_key().encoded().to_vec(), k.key_id().to_hex()),
        };
        assert_eq!(
            hex(&public),
            str_field(e, "public_key"),
            "{name}: public key"
        );
        assert_eq!(id, str_field(e, "key_id"), "{name}: key ID");
    }
}

fn check_kat(keys: &Keys, v: &Value) {
    let id = str_field(v, "id");
    let object = hex_field(v, "object");
    let plaintext = hex_field(v, "plaintext");
    let decryptor = Decryptor::with_policy(
        keys.provider(&names(v, "decrypt_with")),
        policy(str_field(v, "policy")),
    );
    let signer = signer_name(v);

    // Decrypt in memory.
    assert_eq!(
        decryptor
            .decrypt(&object)
            .unwrap_or_else(|e| panic!("{id}: {e}")),
        plaintext,
        "{id}"
    );

    // Decrypt from a source that returns 1 to 7 bytes per read, into small buffers.
    let mut reader = decryptor
        .reader(Trickle::new(&object))
        .unwrap_or_else(|e| panic!("{id}: {e}"));
    let mut out = Vec::new();
    let mut buf = [0u8; 5];
    loop {
        let n = reader
            .read(&mut buf)
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    assert_eq!(out, plaintext, "{id}: streamed plaintext");
    assert!(reader.is_complete(), "{id}: complete");
    assert_eq!(
        reader.verified_signer().cloned(),
        signer.as_deref().map(|s| keys.key_id(s)),
        "{id}: signer"
    );

    // Rebuild from the recorded inputs: byte for byte.
    let inputs = &v["inputs"];
    let mut bytes = vec![hex_field(inputs, "object_id"), hex_field(inputs, "dek")];
    if !inputs["signature_rnd"].is_null() {
        bytes.push(hex_field(inputs, "signature_rnd"));
    }
    let ikme: Vec<Vec<u8>> = inputs["stanza_ikme"]
        .as_array()
        .expect("ikme")
        .iter()
        .map(hex_of)
        .collect();
    let mut writer_keys = names(v, "recipients");
    writer_keys.extend(signer.clone());
    let extensions: Vec<Extension> = v["extensions"]
        .as_array()
        .expect("extensions")
        .iter()
        .map(|e| Extension {
            number: u16::try_from(e["number"].as_u64().expect("number")).expect("u16"),
            critical: e["critical"].as_bool().expect("critical"),
            value: hex_field(e, "value"),
        })
        .collect();
    let format = format_of(v);
    let mut builder = Encryptor::builder()
        .recipients(names(v, "recipients").iter().map(|n| keys.key_id(n)))
        .chunk_size_exp(u8::try_from(v["chunk_size_exp"].as_u64().expect("exp")).expect("u8"))
        .format_version(format)
        .extensions(extensions)
        .allow_test_only_suites(true)
        .allow_any_state(true);
    if let Some(s) = &signer {
        builder = builder.signer(keys.key_id(s));
    }
    let encryptor = builder
        .build(&keys.provider(&writer_keys))
        .unwrap_or_else(|e| panic!("{id}: {e}"));
    let rebuilt = encryptor
        .encrypt_with(&plaintext, Randomness::scripted(bytes, ikme))
        .unwrap_or_else(|e| panic!("{id}: {e}"));
    assert!(rebuilt == object, "{id}: rebuilt object differs");

    // The intermediate values of spec section 6.
    let im = &v["intermediates"];
    let object_id: [u8; 32] = hex_field(inputs, "object_id").try_into().expect("32 bytes");
    let dek = hex_field(inputs, "dek");
    let info = Inspector::inspect(&object).unwrap_or_else(|e| panic!("{id}: {e}"));
    let oc = object_context(info.content_suite.id(), &object_id, info.chunk_size_exp);
    let h_oc = sha384(&oc);
    assert_eq!(hex(&oc), str_field(im, "object_context"), "{id}: OC");
    assert_eq!(
        hex(&h_oc),
        str_field(im, "object_context_hash"),
        "{id}: H_OC"
    );
    assert_eq!(
        hex(&stanza_info(&h_oc)),
        str_field(im, "stanza_info"),
        "{id}: stanza info"
    );
    assert_eq!(info.format_major, format.major(), "{id}: format");
    assert_eq!(
        hex(&header_key(&dek, &object_id, format.major(), 48)),
        str_field(im, "k_hdr"),
        "{id}: K_hdr"
    );
    assert_eq!(
        hex(&body_key(&dek, &object_id, info.content_suite.id(), 32)),
        str_field(im, "k_body"),
        "{id}: K_body"
    );
    assert_eq!(
        Some(info.header_length as u64),
        im["header_length"].as_u64(),
        "{id}: header length"
    );
    assert_eq!(
        hex(&object[info.header_length - 48..info.header_length]),
        str_field(im, "header_mac"),
        "{id}: header MAC"
    );
    assert_eq!(
        u64::from(info.chunk_size_exp),
        v["chunk_size_exp"].as_u64().expect("exp")
    );
    if let Some(sig) = &info.signature {
        let n_sig = sig.suite.signature_length();
        let mut m = sha384(&object[..info.header_length]).to_vec();
        m.extend_from_slice(&sha384(&object[info.header_length..object.len() - n_sig]));
        assert_eq!(
            hex(&m),
            str_field(im, "signature_message"),
            "{id}: signature message"
        );
    } else {
        assert!(
            im["signature_message"].is_null(),
            "{id}: no signature message"
        );
    }
}

#[test]
fn known_answer_vectors() {
    let keys = Keys::load();
    let all = vectors("kat.json");
    assert_eq!(all.len(), 17);
    for v in &all {
        check_kat(&keys, v);
    }
}

/// A negative vector fails with exactly its error type, in memory and
/// streamed.
fn check_negative(keys: &Keys, v: &Value) {
    let id = str_field(v, "id");
    let expected = str_field(v, "expected_error");
    let object = hex_field(v, "object");
    let decryptor = Decryptor::with_policy(
        keys.provider(&names(v, "decrypt_with")),
        policy(str_field(v, "policy")),
    );

    let e = decryptor.decrypt(&object).expect_err(id);
    assert_eq!(e.vector_name(), expected, "{id}: in memory");

    // The same through a source that returns 1 to 7 bytes per read.
    let streamed: Result<Vec<u8>, std::io::Error> =
        decryptor.reader(Trickle::new(&object)).and_then(|mut r| {
            let mut out = Vec::new();
            r.read_to_end(&mut out).map(|_| out)
        });
    let e = streamed.expect_err(id);
    assert_eq!(
        Error::from_io(&e).map(Error::vector_name),
        Some(expected),
        "{id}: streamed"
    );
    // The error carries no detail.
    assert!(std::error::Error::source(&Error::from_io(&e).expect("post error")).is_none());
}

#[test]
fn negative_vectors() {
    let keys = Keys::load();
    let all = vectors("negative.json");
    assert_eq!(all.len(), 47);
    let mut by_type = std::collections::BTreeMap::new();
    for v in &all {
        let expected = str_field(v, "expected_error");
        *by_type.entry(expected.to_string()).or_insert(0) += 1;
        check_negative(&keys, v);
    }
    let counts: Vec<(String, i32)> = by_type.into_iter().collect();
    assert_eq!(
        counts,
        vec![
            ("authentication".to_string(), 17),
            ("format".to_string(), 24),
            ("key-unavailable".to_string(), 2),
            ("policy".to_string(), 4)
        ]
    );
}

/// The format version a vector field names.
fn format_field(v: &Value, key: &str) -> FormatVersion {
    let major = v[key].as_u64().unwrap_or_else(|| panic!("{key}"));
    FormatVersion::from_major(u16::try_from(major).expect("u16")).expect("a registry format")
}

#[test]
fn upgrade_vectors() {
    let keys = Keys::load();
    let all = vectors("upgrade.json");
    let mut by_operation = std::collections::BTreeMap::new();
    for v in &all {
        *by_operation
            .entry(str_field(v, "operation").to_string())
            .or_insert(0) += 1;
    }
    assert_eq!(
        by_operation.into_iter().collect::<Vec<_>>(),
        vec![
            ("reencrypt".to_string(), 3),
            ("rewrap".to_string(), 5),
            ("transform".to_string(), 6)
        ]
    );
    for v in &all {
        check_upgrade(&keys, v);
    }
}

/// An upgrade vector: both objects decrypt, the operation rebuilds
/// `expected` byte for byte, and keeps what spec sections 12.2 to 12.4 say.
fn check_upgrade(keys: &Keys, v: &Value) {
    let id = str_field(v, "id");
    let operation = str_field(v, "operation");
    let plaintext = hex_field(v, "plaintext");
    let source = hex_field(v, "source");
    let expected = hex_field(v, "expected");
    let decrypt_with = names(v, "decrypt_with");
    let signer = signer_name(v);

    // Both objects decrypt to the plaintext (spec 15.1).
    let source_policy = policy(str_field(v, "source_policy"));
    let got = Decryptor::with_policy(keys.provider(&decrypt_with), source_policy.clone())
        .decrypt(&source);
    assert_eq!(
        got.unwrap_or_else(|e| panic!("{id}: source: {e}")),
        plaintext,
        "{id}: source"
    );
    let got = Decryptor::with_policy(
        keys.provider(&names(v, "expected_with")),
        policy(str_field(v, "expected_policy")),
    )
    .decrypt(&expected);
    assert_eq!(
        got.unwrap_or_else(|e| panic!("{id}: expected: {e}")),
        plaintext,
        "{id}: expected"
    );

    // Rebuild from the recorded inputs.
    let inputs = &v["inputs"];
    let ikme: Vec<Vec<u8>> = inputs["stanza_ikme"]
        .as_array()
        .map(|a| a.iter().map(hex_of).collect())
        .unwrap_or_default();
    let mut bytes = Vec::new();
    if operation == "reencrypt" {
        bytes.push(hex_field(inputs, "object_id"));
        bytes.push(hex_field(inputs, "dek"));
    }
    if !inputs["signature_rnd"].is_null() {
        bytes.push(hex_field(inputs, "signature_rnd"));
    }
    let randomness = Randomness::scripted(bytes, ikme);
    let new_recipients = if v["new_recipients"].is_null() {
        Vec::new()
    } else {
        names(v, "new_recipients")
    };
    let mut all_keys = decrypt_with.clone();
    all_keys.extend(new_recipients.clone());
    all_keys.extend(signer.clone());
    let provider = keys.provider(&all_keys);
    let upgrader = Upgrader::new(&provider)
        .with_source_policy(source_policy)
        .allow_test_only_suites(true);
    let ids: Vec<_> = new_recipients.iter().map(|n| keys.key_id(n)).collect();
    let signer_id = signer.as_deref().map(|s| keys.key_id(s));
    let mut rebuilt = Vec::new();
    match operation {
        "rewrap" => upgrader.rewrap_with(
            &source[..],
            &mut rebuilt,
            &ids,
            signer_id.as_ref(),
            randomness,
        ),
        "transform" => upgrader.transform_with(
            &source[..],
            &mut rebuilt,
            format_field(v, "target_format_major"),
            signer_id.as_ref(),
            randomness,
        ),
        "reencrypt" => {
            let content_suite = ContentSuite::from_id(
                u16::from_str_radix(str_field(v, "content_suite").trim_start_matches("0x"), 16)
                    .expect("content suite ID"),
            )
            .expect("a registry content suite");
            let mut b = Encryptor::builder()
                .recipients(ids.clone())
                .content_suite(content_suite)
                .chunk_size_exp(
                    u8::try_from(v["chunk_size_exp"].as_u64().expect("exp")).expect("u8"),
                )
                .format_version(format_field(v, "target_format_major"))
                .allow_test_only_suites(true);
            if let Some(s) = &signer_id {
                b = b.signer(s.clone());
            }
            let target = b.build(&provider).unwrap_or_else(|e| panic!("{id}: {e}"));
            upgrader.reencrypt_with(&source[..], &mut rebuilt, &target, randomness)
        }
        other => panic!("{id}: unknown operation {other}"),
    }
    .unwrap_or_else(|e| panic!("{id}: {e}"));
    assert!(rebuilt == expected, "{id}: rebuilt object differs");

    // What the operation keeps (spec 12.2 to 12.4).
    let before = Inspector::inspect(&source).expect("source header");
    let after = Inspector::inspect(&expected).expect("expected header");
    assert_eq!(before.extensions, after.extensions, "{id}: extensions");
    let footer = |i: &crate::HeaderInfo| {
        i.signature
            .as_ref()
            .map_or(0, |s| s.suite.signature_length())
    };
    let body_before = &source[before.header_length..source.len() - footer(&before)];
    let body_after = &expected[after.header_length..expected.len() - footer(&after)];
    match operation {
        "rewrap" | "transform" => {
            assert_eq!(before.object_id, after.object_id, "{id}");
            assert_eq!(body_before, body_after, "{id}: body copied byte for byte");
        }
        _ => assert_ne!(before.object_id, after.object_id, "{id}: a new object_id"),
    }
    if operation == "rewrap" {
        assert_eq!(before.format_major, after.format_major, "{id}");
    }
    if operation == "transform" {
        assert_eq!(before.recipients, after.recipients, "{id}: stanzas kept");
    }
}

/// `s-0x0002.json` (format `post-suite`, spec section 15.3), the vectors of
/// a suite that a library may leave out; this library implements it. Its
/// lists are those of `kat.json`, `negative.json` and `upgrade.json`.
#[test]
fn slh_dsa_vectors() {
    let keys = Keys::load();
    let f = load_json(repo().join("vectors/s-0x0002.json"));
    assert_eq!(str_field(&f, "format"), "post-suite");
    assert_eq!(str_field(&f, "suite"), "S-0x0002");
    let list = |key: &str| f[key].as_array().expect(key).clone();
    let (kat, negative, upgrade) = (list("kat"), list("negative"), list("upgrade"));
    assert_eq!((kat.len(), negative.len(), upgrade.len()), (3, 6, 1));
    for v in &kat {
        check_kat(&keys, v);
    }
    for v in &negative {
        check_negative(&keys, v);
    }
    for v in &upgrade {
        check_upgrade(&keys, v);
    }

    // The object of the cnsa vector is intact, and only its signature suite
    // makes the cnsa policy refuse it.
    let v = negative
        .iter()
        .find(|v| v["id"] == "s0002-neg-cnsa-policy")
        .expect("cnsa vector");
    let cnsa_but_for_the_signature = Policy::builder()
        .wrap_suites(&[WrapSuite::Mlkem1024Base])
        .content_suites(&[ContentSuite::Aes256GcmStream])
        .signature_suites(&[SignatureSuite::SlhDsaShake256s])
        .build()
        .expect("policy");
    let plaintext = Decryptor::with_policy(
        keys.provider(&names(v, "decrypt_with")),
        cnsa_but_for_the_signature,
    )
    .decrypt(&hex_field(v, "object"));
    assert_eq!(plaintext.expect("decrypts").len(), 100);
}
