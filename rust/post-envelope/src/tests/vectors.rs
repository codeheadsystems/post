// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! The shared vectors in `/vectors` (spec section 15): every known-answer
//! and upgrade vector is decrypted and rebuilt byte for byte from its
//! recorded inputs; every negative vector fails with exactly its error type.

use super::{Keys, TestKey, Trickle, hex_field, hex_of, load_json, names, repo, str_field};
use crate::header::Extension;
use crate::keyschedule::{body_key, header_key, object_context, sha384, stanza_info};
use crate::rng::Randomness;
use crate::util::hex;
use crate::{Decryptor, Encryptor, Error, Inspector, Policy, Upgrader};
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

#[test]
fn keys_file_is_consistent() {
    let keys = Keys::load();
    assert_eq!(keys.keys.len(), 8);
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
    let mut builder = Encryptor::builder()
        .recipients(names(v, "recipients").iter().map(|n| keys.key_id(n)))
        .chunk_size_exp(u8::try_from(v["chunk_size_exp"].as_u64().expect("exp")).expect("u8"))
        .extensions(extensions)
        .allow_test_only_suites(true);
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
    assert_eq!(
        hex(&header_key(&dek, &object_id, 0, 48)),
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
    assert_eq!(all.len(), 15);
    for v in &all {
        check_kat(&keys, v);
    }
}

#[test]
fn negative_vectors() {
    let keys = Keys::load();
    let all = vectors("negative.json");
    assert_eq!(all.len(), 44);
    let mut by_type = std::collections::BTreeMap::new();
    for v in &all {
        let id = str_field(v, "id");
        let expected = str_field(v, "expected_error");
        *by_type.entry(expected.to_string()).or_insert(0) += 1;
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
    let counts: Vec<(String, i32)> = by_type.into_iter().collect();
    assert_eq!(
        counts,
        vec![
            ("authentication".to_string(), 15),
            ("format".to_string(), 24),
            ("key-unavailable".to_string(), 2),
            ("policy".to_string(), 3)
        ]
    );
}

#[test]
fn upgrade_vectors() {
    let keys = Keys::load();
    let all = vectors("upgrade.json");
    assert_eq!(all.len(), 3);
    for v in &all {
        let id = str_field(v, "id");
        assert_eq!(str_field(v, "operation"), "rewrap", "{id}");
        let plaintext = hex_field(v, "plaintext");
        let source = hex_field(v, "source");
        let expected = hex_field(v, "expected");
        let decrypt_with = names(v, "decrypt_with");
        let new_recipients = names(v, "new_recipients");
        let signer = signer_name(v);

        let source_policy = policy(str_field(v, "source_policy"));
        let got = Decryptor::with_policy(keys.provider(&decrypt_with), source_policy.clone())
            .decrypt(&source);
        assert_eq!(
            got.unwrap_or_else(|e| panic!("{id}: source: {e}")),
            plaintext,
            "{id}: source"
        );
        let mut readers = vec![new_recipients[0].clone()];
        readers.extend(signer.clone());
        let got = Decryptor::with_policy(
            keys.provider(&readers),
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
            .expect("ikme")
            .iter()
            .map(hex_of)
            .collect();
        let bytes = if inputs["signature_rnd"].is_null() {
            Vec::new()
        } else {
            vec![hex_field(inputs, "signature_rnd")]
        };
        let mut all_keys = decrypt_with.clone();
        all_keys.extend(new_recipients.clone());
        all_keys.extend(signer.clone());
        let upgrader = Upgrader::new(keys.provider(&all_keys)).with_source_policy(source_policy);
        let ids: Vec<_> = new_recipients.iter().map(|n| keys.key_id(n)).collect();
        let signer_id = signer.as_deref().map(|s| keys.key_id(s));
        let mut rebuilt = Vec::new();
        upgrader
            .rewrap_with(
                &source[..],
                &mut rebuilt,
                &ids,
                signer_id.as_ref(),
                Randomness::scripted(bytes, ikme),
            )
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        assert!(rebuilt == expected, "{id}: rebuilt object differs");

        // The content header and the body are unchanged.
        let before = Inspector::inspect(&source).expect("source header");
        let after = Inspector::inspect(&expected).expect("expected header");
        assert_eq!(before.object_id, after.object_id, "{id}");
        assert_eq!(before.extensions, after.extensions, "{id}");
        let footer = |i: &crate::HeaderInfo| {
            i.signature
                .as_ref()
                .map_or(0, |s| s.suite.signature_length())
        };
        assert_eq!(
            &source[before.header_length..source.len() - footer(&before)],
            &expected[after.header_length..expected.len() - footer(&after)],
            "{id}: body copied byte for byte"
        );
    }
}
