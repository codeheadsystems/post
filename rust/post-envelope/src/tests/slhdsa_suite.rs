// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! S-0x0002 (SLH-DSA-SHAKE-256s) as an Active suite (ADR 0059, ADR 0061)
//! beyond the shared vectors: who writes it, which policies admit it, the
//! Inspector's report and its keys; and the composed named policies and suite
//! references of ADR 0057. The trial-suite rule, which no longer applies to
//! it, is tested in `admission.rs`.

use super::{Keys, hex_field, load_json, repo};
use crate::{
    ConfigError, ContentSuite, Decryptor, Encryptor, Error, Inspector, Policy, SignatureSuite,
    SignerPrivateKey, SignerPublicKey, SuiteRef, SuiteState, SuiteTier, Upgrader, WrapSuite,
};

const SLH: SignatureSuite = SignatureSuite::SlhDsaShake256s;

/// The `s0002-single-chunk` object: alice-w0001, signed by tess-s0002.
fn signed_object() -> (Vec<u8>, Vec<u8>) {
    let f = load_json(repo().join("vectors/s-0x0002.json"));
    let v = f["kat"]
        .as_array()
        .expect("kat")
        .iter()
        .find(|v| v["id"] == "s0002-single-chunk")
        .expect("single-chunk vector")
        .clone();
    (hex_field(&v, "object"), hex_field(&v, "plaintext"))
}

#[test]
fn registry_entry() {
    assert_eq!(SLH.id(), 0x0002);
    assert_eq!(SLH.name(), "SLH-DSA-SHAKE-256s");
    assert_eq!(SLH.state(), SuiteState::Active);
    assert_eq!(SLH.tier(), SuiteTier::Core);
    assert!(!SLH.is_default() && SignatureSuite::MlDsa87.is_default());
    // Its provenance stays available now that it is no trial suite.
    assert_eq!(
        SLH.upstream_revision(),
        Some("FIPS 205 (2024-08-13), SLH-DSA-SHAKE-256s, pure, with context")
    );
    assert_eq!(SLH.review_date(), Some("2026-12-12"));
}

/// Production writers and upgraders sign with it, and the result verifies
/// under the default policy.
#[test]
fn production_writers_sign_with_it() {
    let keys = Keys::load();
    let provider = keys.provider(&["alice-w0001", "bob-w0001", "tess-s0002", "sam-s0001"]);
    let (tess, sam) = (keys.key_id("tess-s0002"), keys.key_id("sam-s0001"));
    let bob = [keys.key_id("bob-w0001")];
    let encryptor = || Encryptor::builder().recipient(keys.key_id("alice-w0001"));
    let signed = encryptor()
        .signer(tess.clone())
        .build(&provider)
        .expect("production writer")
        .encrypt(b"archive")
        .expect("encrypts");
    let unsigned = encryptor()
        .build(&provider)
        .expect("encryptor")
        .encrypt(b"archive")
        .expect("encrypts");
    let upgrader = Upgrader::new(&provider);
    let rewrapped = upgrader
        .rewrap_to_vec(&unsigned, &bob, Some(&tess))
        .expect("signs with S-0x0002");
    let resigned = upgrader
        .rewrap_to_vec(&signed, &bob, Some(&sam))
        .expect("reads S-0x0002 as a source");
    for (object, signer) in [(signed, &tess), (rewrapped, &tess), (resigned, &sam)] {
        let mut reader = Decryptor::new(&provider)
            .reader(&object[..])
            .expect("header");
        let mut plaintext = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut plaintext).expect("decrypts");
        assert_eq!(plaintext, b"archive");
        assert_eq!(reader.verified_signer(), Some(signer));
    }
}

/// Every policy but cnsa admits it, and `allow:S-0x0002` changes nothing.
#[test]
fn every_policy_but_cnsa_admits_and_verifies_it() {
    let keys = Keys::load();
    let provider = keys.provider(&["alice-w0001", "tess-s0002"]);
    let (object, plaintext) = signed_object();
    let mut tampered = object.clone();
    *tampered.last_mut().expect("a signature") ^= 1;
    let read = |policy: &Policy, object: &[u8]| {
        Decryptor::with_policy(&provider, policy.clone()).decrypt(object)
    };
    let named = |name: &str| Policy::named(name).unwrap_or_else(|| panic!("{name}"));

    let mut admitting: Vec<Policy> = Vec::new();
    for name in [
        "default",
        "strict",
        "allow-experimental",
        "require-signature",
        "upgrade-source",
        "default+optional-tier",
        "upgrade-source+optional-tier",
    ] {
        admitting.push(named(name));
        admitting.push(named(&format!("{name}+allow:S-0x0002")));
    }
    // Naming another suite does not exclude it.
    admitting.push(named("allow:S-0x0001"));
    for p in &admitting {
        assert_eq!(read(p, &object).as_deref(), Ok(&plaintext[..]), "{p:?}");
        assert_eq!(read(p, &tampered), Err(Error::Authentication), "{p:?}");
    }

    // These list or accept other suites only, and allow_suite does not lift
    // that.
    let restricted = |b: crate::PolicyBuilder| b.build().expect("policy");
    for p in [
        named("cnsa"),
        named("cnsa+allow:S-0x0002"),
        restricted(Policy::builder().signature_suites(&[SignatureSuite::MlDsa87])),
        restricted(
            Policy::builder()
                .signature_suites(&[SignatureSuite::MlDsa87])
                .allow_suite(SLH),
        ),
        restricted(Policy::builder().allowed_states(&[SuiteState::Deprecated])),
        restricted(
            Policy::builder()
                .allowed_states(&[SuiteState::Deprecated])
                .allow_suite(SLH),
        ),
    ] {
        assert_eq!(read(&p, &object), Err(Error::Policy), "{p:?}");
    }
}

#[test]
fn named_policies_compose() {
    let allow = Policy::builder().allow_suite(SLH).build().expect("policy");
    assert_eq!(Policy::named("allow:S-0x0002"), Some(allow.clone()));
    assert_eq!(Policy::named("default+allow:S-0x0002"), Some(allow));
    assert_eq!(Policy::named("strict"), Some(Policy::strict()));
    assert_eq!(Policy::named("cnsa"), Some(Policy::cnsa()));
    assert_eq!(
        Policy::named("optional-tier"),
        Policy::builder().optional_tier(true).build().ok()
    );
    let upgrade_trial = Policy::named("upgrade-source+optional-tier+allow:S-0x0002");
    assert_ne!(upgrade_trial, Some(Policy::upgrade_source()));
    assert_eq!(
        upgrade_trial,
        Policy::builder()
            .allowed_states(&[
                SuiteState::Active,
                SuiteState::Deprecated,
                SuiteState::Retired,
                SuiteState::Withdrawn,
            ])
            .allow_experimental(true)
            .minimum_security_class(1)
            .optional_tier(true)
            .allow_suite(SLH)
            .build()
            .ok()
    );
    let p = Policy::named("require-signature+allow:S-0x0002").expect("named");
    assert!(p.requires_signature());
    for bad in [
        "",
        "+",
        "default+",
        "nonsense",
        "allow:",
        "allow:S-0x0003",
        "allow:S-0x02",
        "allow:S-0x00002",
        "allow:S-0x+002",
        "allow:s-0x0002",
        "allow:X-0x0001",
        "allow:S-0x0002+default",
        "optional-tier+upgrade-source",
        "default+require-signature",
        "default+optional",
    ] {
        assert_eq!(Policy::named(bad), None, "{bad:?}");
    }
}

#[test]
fn suite_references() {
    let all = WrapSuite::ALL
        .iter()
        .map(|&s| SuiteRef::from(s))
        .chain(ContentSuite::ALL.iter().map(|&s| SuiteRef::from(s)))
        .chain(SignatureSuite::ALL.iter().map(|&s| SuiteRef::from(s)));
    for s in all {
        assert_eq!(SuiteRef::parse(&s.to_string()), Some(s));
        // No registered suite is a trial suite since 0.3 (ADR 0061).
        assert!(!s.is_trial(), "{s}");
    }
    // W-0x8001 has an experimental ID but is a core suite.
    assert_eq!(
        SuiteRef::Wrap(WrapSuite::TestMlkem768P256Base).tier(),
        SuiteTier::Core
    );
    assert_eq!(SuiteRef::parse("S-0x0002"), Some(SuiteRef::Signature(SLH)));
    assert_eq!(
        SuiteRef::parse("W-0x0002")
            .map(|s| s.to_string())
            .as_deref(),
        Some("W-0x0002")
    );
}

#[test]
fn the_inspector_does_not_list_it_as_a_trial_suite() {
    let keys = Keys::load();
    let info = Inspector::inspect(&signed_object().0).expect("inspects");
    assert!(info.trial_suites().is_empty());
    let signature = info.signature.expect("signed");
    assert_eq!(signature.key_id, keys.key_id("tess-s0002"));
    assert_eq!(signature.suite, SLH);
    assert!(signature.suite.upstream_revision().is_some());
    let kat = load_json(repo().join("vectors/kat.json"));
    for v in kat["vectors"].as_array().expect("vectors") {
        let info = Inspector::inspect(&hex_field(v, "object")).expect("inspects");
        assert!(info.trial_suites().is_empty(), "{}", v["id"]);
    }
}

#[test]
fn slh_dsa_keys() {
    let key = SignerPrivateKey::generate(SLH).expect("generates");
    assert_eq!(key.seed().len(), 96);
    assert_eq!(key.public_key().encoded().len(), 64);
    // The public key is PK.seed || PK.root: it starts with the seed's PK.seed.
    assert_eq!(key.public_key().encoded()[..32], key.seed()[64..]);
    let again = SignerPrivateKey::from_seed(SLH, key.seed()).expect("from seed");
    assert_eq!(again.key_id(), key.key_id());
    let public = SignerPublicKey::from_bytes(SLH, key.public_key().encoded()).expect("public");
    assert_eq!(public.key_id(), key.key_id());
    for len in [0, 32, 95, 97] {
        assert_eq!(
            SignerPrivateKey::from_seed(SLH, &vec![1; len]).err(),
            Some(ConfigError::InvalidKey),
            "{len}"
        );
    }
    for len in [0, 63, 65, 2592] {
        assert_eq!(
            SignerPublicKey::from_bytes(SLH, &vec![1; len]).err(),
            Some(ConfigError::InvalidKey),
            "{len}"
        );
    }
    // Seeds are not interchangeable between the signature suites.
    assert!(SignerPrivateKey::from_seed(SignatureSuite::MlDsa87, key.seed()).is_err());
}
