// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Fuzzes the body reader (spec section 7.2) through the public API: a
//! valid header from the shared vectors (unsigned or signed), followed by
//! fuzzer-controlled body bytes that either replace the body or mutate the
//! real one.
//!
//! Findings: a panic; any error other than `authentication` (the header is
//! valid, so nothing else may fail); an accepted body that differs from the
//! real one (a forgery); or plaintext released before a failure that is not
//! a prefix of the real plaintext (unverified plaintext).

#![no_main]

use libfuzzer_sys::fuzz_target;
use post_envelope::{
    Decryptor, Error, Inspector, LocalKeyProvider, Policy, RecipientPrivateKey, SignatureSuite,
    SignerPrivateKey, WrapSuite,
};
use serde_json::Value;
use std::io::Read;
use std::sync::OnceLock;

const KAT: &str = include_str!("../../../vectors/kat.json");
const KEYS: &str = include_str!("../../../vectors/keys.json");

struct Fixture {
    keys: LocalKeyProvider,
    /// (header, body, plaintext) for an unsigned and a signed object.
    objects: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let keys_json: Value = serde_json::from_str(KEYS).expect("keys.json");
        let kat: Value = serde_json::from_str(KAT).expect("kat.json");
        let mut keys = LocalKeyProvider::new();
        for e in keys_json["recipients"].as_array().expect("recipients") {
            if e["name"] == "alice-w0001" {
                let k = RecipientPrivateKey::from_seed(
                    WrapSuite::Mlkem1024P384Base,
                    &unhex(e["private_seed"].as_str().expect("seed")),
                )
                .expect("alice");
                keys.add_recipient_private_key(k);
            }
        }
        for e in keys_json["signers"].as_array().expect("signers") {
            let id = e["signature_suite"].as_str().expect("suite").trim_start_matches("0x");
            let suite = SignatureSuite::from_id(u16::from_str_radix(id, 16).expect("suite ID")).expect("signature suite");
            let k = SignerPrivateKey::from_seed(suite, &unhex(e["private_seed"].as_str().expect("seed")))
                .expect("signer");
            keys.add_signer_private_key(k);
        }
        let mut objects = Vec::new();
        for id in ["kat-w0001-multi-chunk", "kat-s0001-signed-multi-chunk"] {
            let v = kat["vectors"]
                .as_array()
                .expect("vectors")
                .iter()
                .find(|v| v["id"] == id)
                .expect("vector");
            let object = unhex(v["object"].as_str().expect("object"));
            let header_length = Inspector::inspect(&object).expect("header").header_length;
            objects.push((
                object[..header_length].to_vec(),
                object[header_length..].to_vec(),
                unhex(v["plaintext"].as_str().expect("plaintext")),
            ));
        }
        Fixture { keys, objects }
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let f = fixture();
    let (header, real_body, plaintext) = &f.objects[usize::from(data[0] & 1)];
    let body: Vec<u8> = if data[0] & 2 == 0 {
        data[1..].to_vec()
    } else {
        // Mutate the real body: resize by a signed delta, then XOR the rest in.
        let delta = i64::from(data[1] as i8) * 37;
        let len = usize::try_from((real_body.len() as i64 + delta).max(0)).expect("length");
        let mut b: Vec<u8> = real_body.iter().copied().chain(std::iter::repeat(0)).take(len).collect();
        for (i, x) in data[2..].iter().enumerate().take(b.len()) {
            b[i] ^= x;
        }
        b
    };
    let mut object = header.clone();
    object.extend_from_slice(&body);

    // Require the signature when the object is signed, so it is always checked.
    let policy = Policy::builder().require_signature(data[0] & 1 == 1).build().expect("policy");
    let decryptor = Decryptor::with_policy(&f.keys, policy);
    let mut reader = decryptor.reader(&object[..]).expect("the header is valid and the key is held");
    let mut released = Vec::new();
    let mut buf = [0u8; 1500];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => {
                assert!(reader.is_complete());
                assert!(body == *real_body, "accepted a body that differs from the real one");
                assert!(released == *plaintext);
                break;
            }
            Ok(n) => released.extend_from_slice(&buf[..n]),
            Err(e) => {
                assert_eq!(Error::from_io(&e), Some(Error::Authentication), "unexpected error {e}");
                assert!(plaintext.starts_with(&released), "released plaintext that is not a verified prefix");
                assert!(!reader.is_complete());
                break;
            }
        }
    }
});
