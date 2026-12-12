// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Trial suites (ADR 0057, ADR 0059) beyond the shared vectors: the writer
//! gate, the reader's admission rules, the composed named policies, suite
//! references, the Inspector's report and SLH-DSA-SHAKE-256s keys.

use super::{Keys, hex_field, load_json, repo};
use crate::{
    ConfigError, ContentSuite, Decryptor, Encryptor, Error, Inspector, Policy, SignatureSuite,
    SignerPrivateKey, SignerPublicKey, SuiteRef, SuiteState, SuiteTier, TrialSuiteInfo, Upgrader,
    WrapSuite,
};

const SLH: SignatureSuite = SignatureSuite::SlhDsaShake256s;

/// The `trial-s0002-single-chunk` object: alice-w0001, signed by tess-s0002.
fn trial_object() -> (Vec<u8>, Vec<u8>) {
    let f = load_json(repo().join("vectors/trial/s-0x0002.json"));
    let v = f["kat"]
        .as_array()
        .expect("kat")
        .iter()
        .find(|v| v["id"] == "trial-s0002-single-chunk")
        .expect("single-chunk vector")
        .clone();
    (hex_field(&v, "object"), hex_field(&v, "plaintext"))
}

#[test]
fn only_test_builds_write_a_trial_suite() {
    let keys = Keys::load();
    let provider = keys.provider(&["alice-w0001", "bob-w0001", "tess-s0002", "sam-s0001"]);
    let tess = keys.key_id("tess-s0002");
    let builder = || {
        Encryptor::builder()
            .recipient(keys.key_id("alice-w0001"))
            .signer(tess.clone())
    };
    assert_eq!(
        builder().build(&provider).expect_err("production writer"),
        ConfigError::SuiteNotWritable
    );
    // The test-only switch alone admits it: Proposed is writable for a trial
    // suite (no any-state fixture switch needed).
    let object = builder()
        .allow_test_only_suites(true)
        .build(&provider)
        .expect("test writer")
        .encrypt(b"trial")
        .expect("encrypts");
    let policy = Policy::builder()
        .allow_suite(SLH)
        .require_signature(true)
        .build()
        .expect("policy");
    let mut reader = Decryptor::with_policy(&provider, policy.clone())
        .reader(&object[..])
        .expect("header");
    let mut plaintext = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut plaintext).expect("decrypts");
    assert_eq!(plaintext, b"trial");
    assert_eq!(reader.verified_signer(), Some(&tess));

    // The upgrader refuses it as a new signer outside test builds, before
    // writing anything.
    let source = Encryptor::builder()
        .recipient(keys.key_id("alice-w0001"))
        .build(&provider)
        .expect("encryptor")
        .encrypt(b"x")
        .expect("encrypts");
    let bob = [keys.key_id("bob-w0001")];
    let mut sink = Vec::new();
    let e = Upgrader::new(&provider)
        .rewrap(&source[..], &mut sink, &bob, Some(&tess))
        .expect_err("production upgrader");
    assert_eq!(
        ConfigError::from_io(&e),
        Some(ConfigError::SuiteNotWritable)
    );
    assert!(sink.is_empty());
    // A trial object is a valid upgrade source once the policy names the suite.
    let upgraded = Upgrader::new(&provider)
        .with_source_policy(Policy::upgrade_source())
        .rewrap_to_vec(&object, &bob, Some(&keys.key_id("sam-s0001")));
    assert_eq!(
        Error::from_io(&upgraded.expect_err("not admitted")),
        Some(Error::Policy)
    );
    let upgraded = Upgrader::new(&provider)
        .with_source_policy(Policy::named("upgrade-source+allow:S-0x0002").expect("named"))
        .rewrap_to_vec(&object, &bob, Some(&keys.key_id("sam-s0001")))
        .expect("re-wraps");
    assert_eq!(
        Decryptor::with_policy(
            &provider,
            Policy::named("require-signature").expect("named")
        )
        .decrypt(&upgraded)
        .expect("decrypts"),
        b"trial"
    );
}

#[test]
fn a_trial_suite_is_read_only_when_the_policy_names_it() {
    let keys = Keys::load();
    let provider = keys.provider(&["alice-w0001", "tess-s0002"]);
    let (object, plaintext) = trial_object();
    let read = |policy: Policy| Decryptor::with_policy(&provider, policy).decrypt(&object);
    let named = |name: &str| Policy::named(name).unwrap_or_else(|| panic!("{name}"));

    for name in [
        "default",
        "strict",
        "cnsa",
        "allow-experimental",
        "require-signature",
        "upgrade-source",
        "optional-tier",
        "upgrade-source+optional-tier",
    ] {
        assert_eq!(read(named(name)), Err(Error::Policy), "{name}");
    }
    let refused = [
        // The tier switch and the experimental range never admit it.
        Policy::builder()
            .optional_tier(true)
            .allow_experimental(true)
            .build(),
        // Naming another suite has no effect on it.
        Policy::builder()
            .allow_suite(WrapSuite::Mlkem1024P384Base)
            .allow_suite(ContentSuite::Aes256GcmStream)
            .allow_suite(SignatureSuite::MlDsa87)
            .build(),
        // Once named, it must still be in the allowed set.
        Policy::builder()
            .allow_suite(SLH)
            .signature_suites(&[SignatureSuite::MlDsa87])
            .build(),
    ];
    for p in refused {
        assert_eq!(read(p.expect("policy")), Err(Error::Policy));
    }

    let admitted = [
        Policy::builder().allow_suite(SLH).build(),
        Policy::builder()
            .allow_suite(SuiteRef::Signature(SLH))
            .signature_suites(&[SLH])
            .build(),
        // Proposed passes for a named suite whatever states are allowed.
        Policy::builder()
            .allow_suite(SLH)
            .allowed_states(&[SuiteState::Active])
            .build(),
        Ok(named("allow:S-0x0002")),
        Ok(named("upgrade-source+allow:S-0x0002")),
        Ok(named("require-signature+allow:S-0x0002+optional-tier")),
    ];
    for p in admitted {
        let p = p.expect("policy");
        assert_eq!(read(p.clone()).as_deref(), Ok(&plaintext[..]), "{p:?}");
    }
    // cnsa lists only S-0x0001 (and W-0x0003): naming S-0x0002 does not
    // lift its allowed sets.
    assert_eq!(read(named("cnsa+allow:S-0x0002")), Err(Error::Policy));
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
    let mut trial = Vec::new();
    for s in all {
        assert_eq!(SuiteRef::parse(&s.to_string()), Some(s));
        if s.is_trial() {
            trial.push(s.to_string());
        }
    }
    // W-0x8001 has an experimental ID but is a core suite.
    assert_eq!(
        SuiteRef::Wrap(WrapSuite::TestMlkem768P256Base).tier(),
        SuiteTier::Core
    );
    assert_eq!(trial, ["S-0x0002"]);
    assert_eq!(SuiteRef::parse("S-0x0002"), Some(SuiteRef::Signature(SLH)));
    assert_eq!(
        SuiteRef::parse("W-0x0002")
            .map(|s| s.to_string())
            .as_deref(),
        Some("W-0x0002")
    );
}

#[test]
fn the_inspector_reports_trial_suites() {
    let (object, _) = trial_object();
    let info = Inspector::inspect(&object).expect("inspects");
    assert_eq!(
        info.trial_suites(),
        vec![TrialSuiteInfo {
            suite: SuiteRef::Signature(SLH),
            name: "SLH-DSA-SHAKE-256s",
            tier: SuiteTier::Core,
            state: SuiteState::Proposed,
            upstream_revision: "FIPS 205 (2024-08-13), SLH-DSA-SHAKE-256s, pure, with context",
            review_date: "2026-12-12",
        }]
    );
    assert_eq!(info.trial_suites()[0].suite.to_string(), "S-0x0002");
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
