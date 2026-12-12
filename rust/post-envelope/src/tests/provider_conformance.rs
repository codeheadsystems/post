// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Checks the pinned provider crates against upstream vectors in
//! `tools/provider-vectors/data` (ADR 0034, as ADR 0022 does for Java):
//! HPKE with post-quantum KEMs (draft-ietf-hpke-pq-05), the HPKE PSK key
//! schedule (RFC 9180), PSK mode for post's KEMs (the three-implementation
//! cross-check), ML-DSA-87 and SLH-DSA-SHAKE-256s (NIST ACVP), and
//! HKDF-SHA-384, HMAC-SHA-384 and AES-256-GCM (Wycheproof). A dependency upgrade lands only if this passes.

use super::{hex_field, load_json, repo};
use crate::rng::{DrawRng, Randomness};
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead as _, Payload};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use hpke::aead::{Aead, AesGcm128, AesGcm256};
use hpke::kdf::{HkdfSha256, HkdfSha384, HkdfSha512, Kdf as KdfTrait};
use hpke::kem::{DhP256HkdfSha256, DhP521HkdfSha512, MlKem768P256, MlKem1024, MlKem1024P384};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, PskBundle, Serializable};
use ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa87, Signature,
    VerifyingKey,
};
use serde_json::Value;
use sha2::Sha384;

fn data(name: &str) -> Value {
    load_json(repo().join("tools/provider-vectors/data").join(name))
}

fn list<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("`{key}` is not an array"))
}

fn replay(bytes: Vec<u8>) -> DrawRng {
    Randomness::scripted(Vec::new(), vec![bytes]).encapsulation()
}

fn int(v: &Value, key: &str) -> u64 {
    v[key]
        .as_u64()
        .unwrap_or_else(|| panic!("`{key}` is not an integer"))
}

fn psk_of(v: &Value) -> Option<(Vec<u8>, Vec<u8>)> {
    (int(v, "mode") == 1).then(|| (hex_field(v, "psk"), hex_field(v, "psk_id")))
}

/// Receiver side: open every encryption in order and check the exports.
fn check_receiver<A: Aead, Kdf: KdfTrait, K: Kem>(
    v: &Value,
    sk: &K::PrivateKey,
    encryptions: &[Value],
) {
    let psk = psk_of(v);
    let mode = match &psk {
        None => OpModeR::Base,
        Some((p, id)) => OpModeR::Psk(PskBundle::new(p, id).expect("PSK bundle")),
    };
    let enc = K::EncappedKey::from_bytes(&hex_field(v, "enc")).expect("enc decodes");
    let mut ctx = hpke::setup_receiver::<A, Kdf, K>(&mode, sk, &enc, &hex_field(v, "info"))
        .expect("receiver");
    for e in encryptions {
        let pt = ctx
            .open(&hex_field(e, "ct"), &hex_field(e, "aad"))
            .expect("opens");
        assert_eq!(pt, hex_field(e, "pt"));
    }
    for x in list(v, "exports") {
        let mut out = vec![0u8; usize::try_from(int(x, "L")).expect("L")];
        ctx.export(&hex_field(x, "exporter_context"), &mut out)
            .expect("export");
        assert_eq!(out, hex_field(x, "exported_value"));
    }
}

/// Sender side from `ikmE`: `enc`, every ciphertext in order, the exports.
fn check_sender<A: Aead, Kdf: KdfTrait, K: Kem>(
    v: &Value,
    pk: &K::PublicKey,
    encryptions: &[Value],
) {
    let psk = psk_of(v);
    let mode = match &psk {
        None => OpModeS::Base,
        Some((p, id)) => OpModeS::Psk(PskBundle::new(p, id).expect("PSK bundle")),
    };
    let mut rng = replay(hex_field(v, "ikmE"));
    let (enc, mut ctx) =
        hpke::setup_sender_with_rng::<A, Kdf, K>(&mode, pk, &hex_field(v, "info"), &mut rng)
            .expect("sender");
    assert_eq!(enc.to_bytes().to_vec(), hex_field(v, "enc"), "enc");
    for e in encryptions {
        let ct = ctx
            .seal(&hex_field(e, "pt"), &hex_field(e, "aad"))
            .expect("seals");
        assert_eq!(ct, hex_field(e, "ct"));
    }
    for x in list(v, "exports") {
        let mut out = vec![0u8; usize::try_from(int(x, "L")).expect("L")];
        ctx.export(&hex_field(x, "exporter_context"), &mut out)
            .expect("export");
        assert_eq!(out, hex_field(x, "exported_value"));
    }
}

/// draft-05 vector: key derivation, the sender from `ikmE`, the receiver.
fn draft05<A: Aead, Kdf: KdfTrait, K: Kem>(v: &Value) {
    let (sk, pk) = K::derive_keypair(&hex_field(v, "ikmR"));
    assert_eq!(sk.to_bytes().to_vec(), hex_field(v, "skRm"), "skRm");
    assert_eq!(pk.to_bytes().to_vec(), hex_field(v, "pkRm"), "pkRm");
    let sk2 = K::PrivateKey::from_bytes(&hex_field(v, "skRm")).expect("skRm decodes");
    assert_eq!(K::sk_to_pk(&sk2).to_bytes().to_vec(), hex_field(v, "pkRm"));
    let encryptions = list(v, "encryptions");
    check_sender::<A, Kdf, K>(v, &pk, encryptions);
    check_receiver::<A, Kdf, K>(v, &sk, encryptions);
}

#[test]
fn hpke_draft05_vectors() {
    let f = data("hpke-pq-05.json");
    let mut seen = Vec::new();
    for v in list(&f, "vectors") {
        let suite = (
            int(v, "kem_id"),
            int(v, "kdf_id"),
            int(v, "aead_id"),
            int(v, "mode"),
        );
        match suite {
            (0x42, 2, 2, 0) => draft05::<AesGcm256, HkdfSha384, MlKem1024>(v),
            (0x50, 1, 1, 0) => draft05::<AesGcm128, HkdfSha256, MlKem768P256>(v),
            (0x51, 2, 2, 0) => draft05::<AesGcm256, HkdfSha384, MlKem1024P384>(v),
            other => panic!("unexpected suite {other:?}"),
        }
        seen.push(suite.0);
    }
    seen.sort_unstable();
    assert_eq!(seen, vec![0x42, 0x50, 0x51]);
}

fn rfc9180<A: Aead, Kdf: KdfTrait, K: Kem>(v: &Value) {
    let (sk, pk) = K::derive_keypair(&hex_field(v, "ikmR"));
    assert_eq!(pk.to_bytes().to_vec(), hex_field(v, "pkRm"), "pkRm");
    check_receiver::<A, Kdf, K>(v, &sk, list(v, "encryptions"));
}

/// The RFC 9180 PSK vectors whose KEM, KDF and AEAD the pinned `hpke`
/// features include (DHKEM P-256 and P-521; X25519, X448 and
/// ChaCha20-Poly1305 are not compiled in). They check the PSK key schedule
/// that W-0x0002 uses.
#[test]
fn hpke_rfc9180_psk_vectors() {
    let f = data("rfc9180-psk.json");
    let mut run = 0;
    for v in list(&f, "vectors") {
        assert_eq!(int(v, "mode"), 1);
        match (int(v, "kem_id"), int(v, "kdf_id"), int(v, "aead_id")) {
            (0x10, 1, 1) => rfc9180::<AesGcm128, HkdfSha256, DhP256HkdfSha256>(v),
            (0x10, 1, 2) => rfc9180::<AesGcm256, HkdfSha256, DhP256HkdfSha256>(v),
            (0x10, 3, 1) => rfc9180::<AesGcm128, HkdfSha512, DhP256HkdfSha256>(v),
            (0x10, 3, 2) => rfc9180::<AesGcm256, HkdfSha512, DhP256HkdfSha256>(v),
            (0x12, 1, 1) => rfc9180::<AesGcm128, HkdfSha256, DhP521HkdfSha512>(v),
            (0x12, 1, 2) => rfc9180::<AesGcm256, HkdfSha256, DhP521HkdfSha512>(v),
            (0x12, 3, 1) => rfc9180::<AesGcm128, HkdfSha512, DhP521HkdfSha512>(v),
            (0x12, 3, 2) => rfc9180::<AesGcm256, HkdfSha512, DhP521HkdfSha512>(v),
            _ => continue,
        }
        run += 1;
    }
    assert_eq!(run, 8);
}

fn cross_check<K: Kem>(v: &Value) {
    let sk = K::PrivateKey::from_bytes(&hex_field(v, "skRm")).expect("skRm decodes");
    let pk = K::sk_to_pk(&sk);
    assert_eq!(pk.to_bytes().to_vec(), hex_field(v, "pkRm"), "pkRm");
    let enc_one = serde_json::json!([{"pt": v["pt"], "aad": v["aad"], "ct": v["ct"]}]);
    let mut v = v.clone();
    v["exports"] = serde_json::json!([{
        "exporter_context": v["exporter_context"], "L": v["L"], "exported_value": v["exported_value"]
    }]);
    let encryptions = enc_one.as_array().expect("array");
    check_sender::<AesGcm256, HkdfSha384, K>(&v, &pk, encryptions);
    check_receiver::<AesGcm256, HkdfSha384, K>(&v, &sk, encryptions);
}

/// PSK mode for KEMs 0x0042 and 0x0051, on which Bouncy Castle 1.87, `hpke`
/// 0.15.2 and `hpke-rs` 0.8.1 agreed in Phase 0.
#[test]
fn hpke_psk_cross_check() {
    let f = data("hpke-psk-cross-check.json");
    let mut seen = Vec::new();
    for v in list(&f, "vectors") {
        assert_eq!(
            (int(v, "kdf_id"), int(v, "aead_id"), int(v, "mode")),
            (2, 2, 1)
        );
        match int(v, "kem_id") {
            0x42 => cross_check::<MlKem1024>(v),
            0x51 => cross_check::<MlKem1024P384>(v),
            other => panic!("unexpected KEM {other}"),
        }
        seen.push(int(v, "kem_id"));
    }
    assert_eq!(seen, vec![0x42, 0x51]);
}

/// NIST ACVP ML-DSA-87 (pure, external interface): key generation from
/// seeds, deterministic and hedged signing with contexts, verification.
#[test]
#[allow(deprecated)] // ACVP gives expanded private keys; post itself uses seeds.
fn mldsa87_acvp_vectors() {
    let f = data("mldsa87-acvp.json");
    let key_gen = list(&f, "keyGen");
    for v in key_gen {
        let seed: [u8; 32] = hex_field(v, "seed").try_into().expect("32-byte seed");
        let sk = ExpandedSigningKey::<MlDsa87>::from_seed(&seed.into());
        assert_eq!(sk.verifying_key().encode().to_vec(), hex_field(v, "pk"));
        assert_eq!(sk.to_expanded().to_vec(), hex_field(v, "sk"));
    }
    let sig_gen = list(&f, "sigGen");
    for v in sig_gen {
        let enc = ExpandedSigningKeyBytes::<MlDsa87>::try_from(&hex_field(v, "sk")[..])
            .expect("sk length");
        let sk = ExpandedSigningKey::<MlDsa87>::from_expanded(&enc);
        let (m, ctx) = (hex_field(v, "message"), hex_field(v, "context"));
        let sig = if v["deterministic"].as_bool().expect("deterministic") {
            sk.sign_deterministic(&m, &ctx).expect("signs")
        } else {
            let mut rng = Randomness::scripted(vec![hex_field(v, "rnd")], Vec::new()).signing();
            sk.sign_randomized(&m, &ctx, &mut rng).expect("signs")
        };
        assert_eq!(sig.encode().to_vec(), hex_field(v, "signature"));
    }
    let sig_ver = list(&f, "sigVer");
    for v in sig_ver {
        let pk = VerifyingKey::<MlDsa87>::decode(
            &EncodedVerifyingKey::<MlDsa87>::try_from(&hex_field(v, "pk")[..]).expect("pk length"),
        );
        let ok = Signature::<MlDsa87>::try_from(&hex_field(v, "signature")[..]).is_ok_and(|s| {
            pk.verify_with_context(&hex_field(v, "message"), &hex_field(v, "context"), &s)
        });
        assert_eq!(ok, v["testPassed"].as_bool().expect("testPassed"));
    }
    assert_eq!((key_gen.len(), sig_gen.len(), sig_ver.len()), (3, 6, 6));
}

/// NIST ACVP SLH-DSA-SHAKE-256s (pure, external interface, with contexts),
/// through the library's own key derivation, signing and verification:
/// key generation from (SK.seed, SK.prf, PK.seed), deterministic and hedged
/// signing, and verification with valid and invalid cases (ADR 0059).
#[test]
fn slhdsa_shake256s_acvp_vectors() {
    use crate::{SignatureSuite, SignerPrivateKey, SignerPublicKey};
    let suite = SignatureSuite::SlhDsaShake256s;
    let f = data("slhdsa-shake-256s-acvp.json");
    let key_gen = list(&f, "keyGen");
    for v in key_gen {
        let seed = [
            hex_field(v, "skSeed"),
            hex_field(v, "skPrf"),
            hex_field(v, "pkSeed"),
        ]
        .concat();
        let key = SignerPrivateKey::from_seed(suite, &seed).expect("96-byte seed");
        assert_eq!(key.public_key().encoded(), hex_field(v, "pk"));
        assert_eq!(seed, hex_field(v, "sk")[..96]);
    }
    let sig_gen = list(&f, "sigGen");
    for v in sig_gen {
        let sk = hex_field(v, "sk");
        let key = SignerPrivateKey::from_seed(suite, &sk[..96]).expect("96-byte seed");
        // FIPS 205: the deterministic variant's opt_rand is PK.seed.
        let opt_rand = if v["deterministic"].as_bool().expect("deterministic") {
            sk[64..96].to_vec()
        } else {
            hex_field(v, "additionalRandomness")
        };
        let mut rng = Randomness::scripted(vec![opt_rand], Vec::new()).signing();
        let sig = key
            .sign(&hex_field(v, "message"), &hex_field(v, "context"), &mut rng)
            .expect("signs");
        assert_eq!(sig, hex_field(v, "signature"));
    }
    let sig_ver = list(&f, "sigVer");
    let (mut accepted, mut rejected) = (0, 0);
    for v in sig_ver {
        let pk = SignerPublicKey::from_bytes(suite, &hex_field(v, "pk")).expect("64-byte key");
        let ok = pk.verify(
            &hex_field(v, "message"),
            &hex_field(v, "context"),
            &hex_field(v, "signature"),
        );
        assert_eq!(
            ok,
            v["testPassed"].as_bool().expect("testPassed"),
            "{}",
            v["reason"]
        );
        if ok {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }
    assert!(accepted > 0 && rejected > 0, "acceptances and rejections");
    assert_eq!((key_gen.len(), sig_gen.len(), sig_ver.len()), (3, 6, 9));
}

#[test]
fn wycheproof_aes_256_gcm() {
    let f = data("wycheproof-aes-256-gcm.json");
    let tests = list(&f, "tests");
    for t in tests {
        let id = int(t, "tcId");
        assert_eq!((int(t, "tagSize"), hex_field(t, "iv").len()), (128, 12));
        let aead = Aes256Gcm::new_from_slice(&hex_field(t, "key")).expect("32-byte key");
        let iv: [u8; 12] = hex_field(t, "iv").try_into().expect("iv");
        let (aad, msg) = (hex_field(t, "aad"), hex_field(t, "msg"));
        let mut ct = hex_field(t, "ct");
        ct.extend_from_slice(&hex_field(t, "tag"));
        let opened = aead.decrypt(
            (&iv).into(),
            Payload {
                msg: &ct,
                aad: &aad,
            },
        );
        match t["result"].as_str().expect("result") {
            "valid" => {
                assert_eq!(opened.expect("valid opens"), msg, "tcId {id}");
                let sealed = aead
                    .encrypt(
                        (&iv).into(),
                        Payload {
                            msg: &msg,
                            aad: &aad,
                        },
                    )
                    .expect("seals");
                assert_eq!(sealed, ct, "tcId {id}");
            }
            "invalid" => assert!(opened.is_err(), "tcId {id}"),
            other => panic!("tcId {id}: result {other}"),
        }
    }
    assert!(tests.len() >= 60);
}

#[test]
fn wycheproof_hkdf_sha384() {
    let f = data("wycheproof-hkdf-sha384.json");
    let tests = list(&f, "tests");
    for t in tests {
        let id = int(t, "tcId");
        let mut okm = vec![0u8; usize::try_from(int(t, "size")).expect("size")];
        let r = Hkdf::<Sha384>::new(Some(&hex_field(t, "salt")), &hex_field(t, "ikm"))
            .expand(&hex_field(t, "info"), &mut okm);
        match t["result"].as_str().expect("result") {
            "valid" => {
                r.expect("expands");
                assert_eq!(okm, hex_field(t, "okm"), "tcId {id}");
            }
            "invalid" => assert!(r.is_err(), "tcId {id}"),
            other => panic!("tcId {id}: result {other}"),
        }
    }
    assert!(tests.len() >= 80);
}

#[test]
fn wycheproof_hmac_sha384() {
    let f = data("wycheproof-hmac-sha384.json");
    let tests = list(&f, "tests");
    for t in tests {
        let id = int(t, "tcId");
        let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(&hex_field(t, "key"))
            .expect("any key length");
        mac.update(&hex_field(t, "msg"));
        let full = mac.finalize().into_bytes();
        let n = usize::try_from(int(t, "tagSize") / 8).expect("tag size");
        let matches = full[..n] == hex_field(t, "tag")[..];
        match t["result"].as_str().expect("result") {
            "valid" => assert!(matches, "tcId {id}"),
            "invalid" => assert!(!matches, "tcId {id}"),
            other => panic!("tcId {id}: result {other}"),
        }
    }
    assert!(tests.len() >= 170);
}
