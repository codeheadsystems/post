// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Unit tests that need crate-private access: the shared vectors (rebuilt
//! byte for byte through the test-only randomness), provider conformance,
//! the registry drift check, the admission rules, and API behaviour.

mod admission;
mod api;
mod provider_conformance;
mod registry_drift;
mod trial;
mod upgrade_ops;
mod vectors;

use crate::util::unhex;
use crate::{
    KeyId, LocalKeyProvider, PreSharedKey, RecipientPrivateKey, SignatureSuite, SignerPrivateKey,
    WrapSuite,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::PathBuf;

/// The repository root.
pub(crate) fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub(crate) fn load_json(path: PathBuf) -> Value {
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("cannot parse {}: {e}", path.display()))
}

pub(crate) fn hex_of(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap_or("")).expect("hex string")
}

pub(crate) fn hex_field(v: &Value, key: &str) -> Vec<u8> {
    hex_of(&v[key])
}

pub(crate) fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("`{key}` is not a string"))
}

pub(crate) fn names(v: &Value, key: &str) -> Vec<String> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("`{key}` is not an array"))
        .iter()
        .map(|n| n.as_str().expect("name").to_string())
        .collect()
}

fn suite_id(v: &Value, key: &str) -> u16 {
    u16::from_str_radix(str_field(v, key).trim_start_matches("0x"), 16).expect("suite ID")
}

/// One named key of `vectors/keys.json`.
#[derive(Clone)]
pub(crate) enum TestKey {
    Recipient(RecipientPrivateKey, Option<PreSharedKey>),
    Signer(SignerPrivateKey),
}

/// The named test keys of `vectors/keys.json`, rebuilt from their seeds.
pub(crate) struct Keys {
    pub(crate) keys: BTreeMap<String, TestKey>,
    pub(crate) entries: BTreeMap<String, Value>,
}

impl Keys {
    /// `vectors/keys.json` and the trial keys of `vectors/trial/keys.json`
    /// (spec section 15.3; their names do not repeat).
    pub(crate) fn load() -> Keys {
        let mut keys = BTreeMap::new();
        let mut entries = BTreeMap::new();
        for file in ["vectors/keys.json", "vectors/trial/keys.json"] {
            Self::load_file(&load_json(repo().join(file)), &mut keys, &mut entries);
        }
        Keys { keys, entries }
    }

    fn load_file(
        f: &Value,
        keys: &mut BTreeMap<String, TestKey>,
        entries: &mut BTreeMap<String, Value>,
    ) {
        let mut insert = |name: String, key: TestKey, e: &Value| {
            assert!(
                entries.insert(name.clone(), e.clone()).is_none(),
                "key {name} defined twice"
            );
            keys.insert(name, key);
        };
        for e in f["recipients"].as_array().expect("recipients") {
            let name = str_field(e, "name").to_string();
            let suite = WrapSuite::from_id(suite_id(e, "wrap_suite")).expect("known wrap suite");
            let seed = hex_field(e, "private_seed");
            let key = if suite.uses_psk() {
                RecipientPrivateKey::from_seed_with_psk_identifier(
                    suite,
                    &seed,
                    &hex_field(e, "psk_identifier"),
                )
            } else {
                RecipientPrivateKey::from_seed(suite, &seed)
            }
            .expect("valid test key");
            let psk = e
                .get("psk")
                .filter(|p| !p.is_null())
                .map(|p| PreSharedKey::new(&hex_of(p)).expect("valid PSK"));
            insert(name, TestKey::Recipient(key, psk), e);
        }
        for e in f["signers"].as_array().expect("signers") {
            let name = str_field(e, "name").to_string();
            let suite = SignatureSuite::from_id(suite_id(e, "signature_suite"))
                .expect("known signature suite");
            let key = SignerPrivateKey::from_seed(suite, &hex_field(e, "private_seed"))
                .expect("valid signer key");
            insert(name, TestKey::Signer(key), e);
        }
    }

    pub(crate) fn key_id(&self, name: &str) -> KeyId {
        match self
            .keys
            .get(name)
            .unwrap_or_else(|| panic!("no key {name}"))
        {
            TestKey::Recipient(k, _) => k.key_id().clone(),
            TestKey::Signer(k) => k.key_id().clone(),
        }
    }

    pub(crate) fn provider<S: AsRef<str>>(&self, names: &[S]) -> LocalKeyProvider {
        let mut p = LocalKeyProvider::new();
        for n in names {
            match self
                .keys
                .get(n.as_ref())
                .unwrap_or_else(|| panic!("no key {}", n.as_ref()))
            {
                TestKey::Recipient(k, psk) => {
                    p.add_recipient_private_key(k.clone());
                    if let Some(psk) = psk {
                        p.add_pre_shared_key(k.key_id().clone(), psk.clone());
                    }
                }
                TestKey::Signer(k) => {
                    p.add_signer_private_key(k.clone());
                }
            }
        }
        p
    }
}

/// A reader that returns 1 to 7 bytes per read.
pub(crate) struct Trickle<'a> {
    data: &'a [u8],
    step: usize,
}

impl<'a> Trickle<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Trickle<'a> {
        Trickle { data, step: 0 }
    }
}

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.step += 1;
        let n = (1 + self.step % 7).min(buf.len()).min(self.data.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}
