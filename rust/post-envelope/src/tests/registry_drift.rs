// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! `src/registry.rs` must equal a fresh generation from the registry
//! (spec section 11.1): regenerate with `cargo run -p post-registry-gen`.

use super::repo;
use crate::rng::Randomness;
use crate::{ContentSuite, SignatureSuite, SignerPrivateKey, WrapSuite, hpke_ops};

#[test]
fn generated_registry_is_up_to_date() {
    let json =
        std::fs::read_to_string(repo().join("registry/post-registry.json")).expect("registry");
    let fresh = post_registry_gen::generate(&json).expect("registry generates");
    let committed = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/registry.rs"),
    )
    .expect("committed registry.rs");
    assert!(
        fresh == committed,
        "src/registry.rs is stale: run `cargo run -p post-registry-gen` in rust/"
    );
}

#[test]
fn every_registered_suite_is_implemented() {
    for w in WrapSuite::ALL {
        assert!(hpke_ops::supports(*w), "{w:?}");
        assert_eq!(WrapSuite::from_id(w.id()), Some(*w));
    }
    for c in ContentSuite::ALL {
        // C-0x0001 is the only content suite: AES-256-GCM with a 48-byte HMAC.
        assert_eq!(
            (
                c.dek_length(),
                c.body_key_length(),
                c.header_mac_length(),
                c.tag_length()
            ),
            (32, 32, 48, 16)
        );
        assert_eq!((c.nonce_length(), c.max_chunks()), (12, 1 << 32));
    }
    // Every signature suite has a provider: a key from a seed of the
    // registered length has a public key and a signature of the registered
    // lengths, and the signature verifies.
    for s in SignatureSuite::ALL {
        let key = SignerPrivateKey::from_seed(*s, &vec![7; s.private_key_length()])
            .unwrap_or_else(|e| panic!("{s:?}: {e}"));
        assert_eq!(
            key.public_key().encoded().len(),
            s.public_key_length(),
            "{s:?}"
        );
        let sig = key
            .sign(b"m", b"ctx", &mut Randomness::os().signing())
            .expect("signs");
        assert_eq!(sig.len(), s.signature_length(), "{s:?}");
        assert!(key.public_key().verify(b"m", b"ctx", &sig), "{s:?}");
    }
}
