// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! `post keygen` (ADR 0050): a new key of an Active wrap or signature suite,
//! written as a private and a public JWK Set of one JWK each (spec section
//! 8.4). Seeds come from the operating system's CSPRNG through
//! `post-envelope`'s key generation.

use crate::output::{self, PendingFile};
use crate::{Args, b64, parse_options};
use post_envelope::{RecipientPrivateKey, SignatureSuite, SignerPrivateKey, SuiteState, WrapSuite};
use serde_json::json;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use zeroize::Zeroizing;

const VALUES: [&str; 4] = ["suite", "private", "public", "psk-id"];

/// A suite keygen may make keys for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Suite {
    Wrap(WrapSuite),
    Signature(SignatureSuite),
}

/// `--suite`: `W-0x` or `S-0x` and four lower-case hex digits, naming an
/// Active, standard (not test-only, not experimental) suite (ADR 0036).
fn parse_suite(s: &str) -> Result<Suite, String> {
    let bad = || {
        format!(
            "--suite {s}: not an Active wrap suite (W-0x0001, W-0x0002, W-0x0003) or \
             signature suite (S-0x0001, S-0x0002)"
        )
    };
    let (letter, hex) = s.split_once("-0x").ok_or_else(bad)?;
    if hex.len() != 4
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(bad());
    }
    let id = u16::from_str_radix(hex, 16).map_err(|_| bad())?;
    let writable = |state: SuiteState, test_only: bool| {
        state == SuiteState::Active && !test_only && id < 0x8000
    };
    match letter {
        "W" => WrapSuite::from_id(id)
            .filter(|w| writable(w.state(), w.is_test_only()))
            .map(Suite::Wrap),
        "S" => SignatureSuite::from_id(id)
            .filter(|g| writable(g.state(), g.is_test_only()))
            .map(Suite::Signature),
        _ => None,
    }
    .ok_or_else(bad)
}

/// One JWK as a JWK Set, `{"keys": [{...}]}`, with the members in the order
/// given. Built in one zeroizing buffer of the final size, so that the text
/// of a private JWK leaves no copy behind. Every value is base64url or a
/// fixed name, so nothing needs escaping.
fn jwk_set(members: &[(&str, &str)]) -> Zeroizing<String> {
    let size = 24
        + members
            .iter()
            .map(|(k, v)| k.len() + v.len() + 12)
            .sum::<usize>();
    let mut out = Zeroizing::new(String::with_capacity(size));
    out.push_str("{\"keys\": [\n  {");
    for (i, (k, v)) in members.iter().enumerate() {
        assert!(
            v.bytes()
                .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\'),
            "JWK values need no escaping"
        );
        if i > 0 {
            out.push(',');
        }
        out.push_str("\n    \"");
        out.push_str(k);
        out.push_str("\": \"");
        out.push_str(v);
        out.push('"');
    }
    out.push_str("\n  }\n]}\n");
    debug_assert!(out.len() <= size, "no reallocation");
    out
}

/// The new key: `alg`, `use`, `kid`, `pub`, `post_psk_id` (PSK suites) and
/// the seed.
struct NewKey {
    alg: String,
    use_: &'static str,
    kid: String,
    public: String,
    psk_id: Option<String>,
    seed: Zeroizing<String>,
}

/// The public and the private JWK Set of a new key (spec section 8.4).
fn jwk_texts(key: &NewKey) -> (Zeroizing<String>, Zeroizing<String>) {
    let mut members: Vec<(&str, &str)> = vec![
        ("kty", "AKP"),
        ("alg", &key.alg),
        ("use", key.use_),
        ("kid", &key.kid),
        ("pub", &key.public),
    ];
    if let Some(id) = &key.psk_id {
        members.push(("post_psk_id", id));
    }
    let public_text = jwk_set(&members);
    members.push(("priv", &key.seed));
    (public_text, jwk_set(&members))
}

fn generate(suite: Suite, psk_id: Option<&str>) -> Result<NewKey, String> {
    match suite {
        Suite::Wrap(w) => {
            let key = match (w.uses_psk(), psk_id) {
                (true, Some(id)) => {
                    RecipientPrivateKey::generate_with_psk_identifier(w, id.as_bytes())
                }
                (true, None) => {
                    return Err(format!(
                        "W-0x{:04x} needs --psk-id, the PSK identifier (spec 8.3)",
                        w.id()
                    ));
                }
                (false, None) => RecipientPrivateKey::generate(w),
                (false, Some(_)) => return Err("--psk-id is only for PSK suites (W-0x0002)".into()),
            }
            .map_err(|e| format!("cannot generate the key: {e}"))?;
            Ok(NewKey {
                alg: format!("post-W-0x{:04x}", w.id()),
                use_: "enc",
                kid: b64::encode(key.key_id().as_bytes()),
                public: b64::encode(key.public_key().encoded()),
                psk_id: key.public_key().psk_identifier().map(b64::encode),
                seed: Zeroizing::new(b64::encode(key.seed())),
            })
        }
        Suite::Signature(s) => {
            if psk_id.is_some() {
                return Err("--psk-id is only for PSK suites (W-0x0002)".into());
            }
            let key = SignerPrivateKey::generate(s)
                .map_err(|e| format!("cannot generate the key: {e}"))?;
            Ok(NewKey {
                alg: s.name().into(),
                use_: "sig",
                kid: b64::encode(key.key_id().as_bytes()),
                public: b64::encode(key.public_key().encoded()),
                psk_id: None,
                seed: Zeroizing::new(b64::encode(key.seed())),
            })
        }
    }
}

fn write(dest: &Path, text: &str, private: bool) -> Result<PendingFile, String> {
    let mut pending = PendingFile::create(dest, private)?;
    pending
        .file()
        .write_all(text.as_bytes())
        .map_err(|e| format!("cannot write {}: {}", dest.display(), e.kind()))?;
    Ok(pending)
}

pub fn run(args: &[String]) -> Result<ExitCode, String> {
    let args: Args = parse_options(args, &VALUES, &[], &[])?;
    let suite = parse_suite(args.get("suite").unwrap_or("W-0x0001"))?;
    let private = Path::new(args.require("private")?);
    let public = Path::new(args.require("public")?);
    if private == public {
        return Err("--private and --public must be different files".into());
    }
    let psk_id = args.get("psk-id");
    if let Some(id) = psk_id
        && (id.is_empty() || id.len() > post_envelope::wire::MAX_PSK_IDENTIFIER_LENGTH)
    {
        return Err("--psk-id must be 1 to 255 bytes".into());
    }
    // keygen never overwrites (the final hard link re-checks atomically).
    for path in [private, public] {
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(format!(
                "{} exists; keygen never replaces a file",
                path.display()
            ));
        }
    }

    let key = generate(suite, psk_id)?;
    let (public_text, private_text) = jwk_texts(&key);

    let private_file = write(private, &private_text, true)?;
    let public_file = write(public, &public_text, false)?;
    drop(private_text);
    // The public file first: if the private one then cannot be named, the
    // public file just created is removed, so no half of a pair remains.
    public_file.commit_new()?;
    if let Err(e) = private_file.commit_new() {
        let _ = std::fs::remove_file(public);
        return Err(e);
    }
    let suite_name = match suite {
        Suite::Wrap(w) => format!("W-0x{:04x}", w.id()),
        Suite::Signature(s) => format!("S-0x{:04x}", s.id()),
    };
    output::say(json!({
        "suite": suite_name,
        "alg": key.alg,
        "kid": key.kid,
        "private": private.display().to_string(),
        "public": public.display().to_string(),
    }));
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suites() {
        assert_eq!(
            parse_suite("W-0x0001"),
            Ok(Suite::Wrap(WrapSuite::Mlkem1024P384Base))
        );
        assert_eq!(
            parse_suite("W-0x0002"),
            Ok(Suite::Wrap(WrapSuite::Mlkem1024P384Psk))
        );
        assert_eq!(
            parse_suite("W-0x0003"),
            Ok(Suite::Wrap(WrapSuite::Mlkem1024Base))
        );
        assert_eq!(
            parse_suite("S-0x0001"),
            Ok(Suite::Signature(SignatureSuite::MlDsa87))
        );
        assert_eq!(
            parse_suite("S-0x0002"),
            Ok(Suite::Signature(SignatureSuite::SlhDsaShake256s))
        );
        for bad in [
            "W-0x8001", // withdrawn, test-only
            "W-0x0004", // unknown
            "S-0x0003", // unknown
            "C-0x0001", // a content suite
            "W-0X0001",
            "W-0x001",
            "W-0x0001 ",
            "w-0x0001",
            "post-W-0x0001",
            "",
        ] {
            assert!(parse_suite(bad).is_err(), "{bad}");
        }
    }

    /// What keygen writes is read back by the strict reader (spec section
    /// 8.5): the public file as public keys only, the private file with its
    /// seed, both with the same key ID.
    #[test]
    fn keygen_output_round_trips_through_the_reader() {
        use crate::keys::KeyRing;
        for (suite, psk_id) in [
            (Suite::Wrap(WrapSuite::Mlkem1024P384Base), None),
            (Suite::Wrap(WrapSuite::Mlkem1024P384Psk), Some("kms/carol")),
            (Suite::Wrap(WrapSuite::Mlkem1024Base), None),
            (Suite::Signature(SignatureSuite::MlDsa87), None),
            (Suite::Signature(SignatureSuite::SlhDsaShake256s), None),
        ] {
            let key = generate(suite, psk_id).expect("generates");
            let (public_text, private_text) = jwk_texts(&key);
            let public = KeyRing::from_jwk_set(public_text.as_bytes(), true).expect("public");
            let private = KeyRing::from_jwk_set(private_text.as_bytes(), false).expect("private");
            assert!(KeyRing::from_jwk_set(private_text.as_bytes(), true).is_err());
            let kid = KeyRing::parse_key_id(&key.kid).expect("kid");
            match suite {
                Suite::Wrap(_) => {
                    assert!(public.recipients[&kid].private.is_none());
                    assert!(private.recipients[&kid].private.is_some());
                    assert_eq!(
                        private.recipients[&kid].public.psk_identifier(),
                        psk_id.map(str::as_bytes)
                    );
                }
                Suite::Signature(s) => {
                    assert_eq!(key.alg, s.name());
                    assert!(public.signers[&kid].private.is_none());
                    assert!(private.signers[&kid].private.is_some());
                }
            }
        }
    }

    #[test]
    fn jwk_sets_are_json() {
        let text = jwk_set(&[("kty", "AKP"), ("pub", "AQAB-_")]);
        let v: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(v, json!({ "keys": [{ "kty": "AKP", "pub": "AQAB-_" }] }));
    }
}
