// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Keys for the `post` tool: a JWK Set as spec section 8.4 maps keys to
//! JWKs, and a PSK file. Both are local key formats (ADR 0042).

use crate::b64;
use post_envelope::{
    KeyId, LocalKeyProvider, PreSharedKey, RecipientPrivateKey, RecipientPublicKey, SignatureSuite,
    SignerPrivateKey, SignerPublicKey, WrapSuite,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use zeroize::Zeroizing;

/// A recipient key from the JWK Set.
#[derive(Clone)]
pub struct Recipient {
    pub public: RecipientPublicKey,
    pub private: Option<RecipientPrivateKey>,
    pub psk: Option<PreSharedKey>,
}

/// A signer key from the JWK Set.
#[derive(Clone)]
pub struct Signer {
    pub public: SignerPublicKey,
    pub private: Option<SignerPrivateKey>,
}

/// Every key the tool holds.
#[derive(Default)]
pub struct KeyRing {
    pub recipients: BTreeMap<KeyId, Recipient>,
    pub signers: BTreeMap<KeyId, Signer>,
}

fn text<'a>(jwk: &'a Value, member: &str, which: usize) -> Result<&'a str, String> {
    jwk[member]
        .as_str()
        .ok_or_else(|| format!("JWK {which}: `{member}` is missing or not a string"))
}

fn bytes(jwk: &Value, member: &str, which: usize) -> Result<Vec<u8>, String> {
    b64::decode(text(jwk, member, which)?)
        .ok_or_else(|| format!("JWK {which}: `{member}` is not base64url without padding"))
}

fn optional_bytes(jwk: &Value, member: &str, which: usize) -> Result<Option<Vec<u8>>, String> {
    if jwk[member].is_null() {
        Ok(None)
    } else {
        bytes(jwk, member, which).map(Some)
    }
}

/// Parses the PSK file: one JSON object whose members are strings. Unlike a
/// general JSON parser, it rejects a member name that appears twice (a
/// duplicate `kid` must not silently replace another's PSK). Escapes are not
/// needed for `kid`s or base64url and are rejected.
fn parse_psk_file(text: &str) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    let mut chars = text.char_indices().peekable();
    let skip_ws = |c: &mut std::iter::Peekable<std::str::CharIndices>| {
        while c.peek().is_some_and(|&(_, ch)| ch.is_ascii_whitespace()) {
            c.next();
        }
    };
    let string = |c: &mut std::iter::Peekable<std::str::CharIndices>| -> Result<String, String> {
        match c.next() {
            Some((_, '"')) => {}
            _ => return Err("expected a string".into()),
        }
        let mut s = String::new();
        loop {
            match c.next() {
                Some((_, '"')) => return Ok(s),
                Some((_, '\\')) => return Err("escapes are not supported".into()),
                Some((_, ch)) if !ch.is_control() => s.push(ch),
                _ => return Err("unterminated string".into()),
            }
        }
    };
    let bad = |what: String| format!("PSK file: {what}");
    skip_ws(&mut chars);
    if chars.next().map(|(_, c)| c) != Some('{') {
        return Err(bad("expected an object of kid to PSK".into()));
    }
    let mut out: Vec<(String, Zeroizing<String>)> = Vec::new();
    skip_ws(&mut chars);
    if chars.peek().map(|&(_, c)| c) == Some('}') {
        chars.next();
    } else {
        loop {
            skip_ws(&mut chars);
            let key = string(&mut chars).map_err(bad)?;
            skip_ws(&mut chars);
            if chars.next().map(|(_, c)| c) != Some(':') {
                return Err(bad("expected `:`".into()));
            }
            skip_ws(&mut chars);
            let value = Zeroizing::new(string(&mut chars).map_err(bad)?);
            if out.iter().any(|(k, _)| *k == key) {
                return Err(bad(format!("the kid {key} appears twice")));
            }
            out.push((key, value));
            skip_ws(&mut chars);
            match chars.next().map(|(_, c)| c) {
                Some(',') => continue,
                Some('}') => break,
                _ => return Err(bad("expected `,` or `}`".into())),
            }
        }
    }
    skip_ws(&mut chars);
    if chars.next().is_some() {
        return Err(bad("trailing data after the object".into()));
    }
    Ok(out)
}

/// `alg` of a recipient JWK: `post-W-0x` and the wrap suite ID in lower-case
/// hex (spec section 8.4).
fn wrap_suite_of(alg: &str) -> Option<WrapSuite> {
    let hex = alg.strip_prefix("post-W-0x")?;
    if hex.len() != 4
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    WrapSuite::from_id(u16::from_str_radix(hex, 16).ok()?)
}

impl KeyRing {
    /// Loads a JWK Set, and optionally a PSK file, checking every key the way
    /// spec section 8.4 requires: the `kid` must equal the key ID recomputed
    /// from `alg`, `pub` and `post_psk_id`, and a private key must match its
    /// public key.
    pub fn load(jwks: &Path, psks: Option<&Path>) -> Result<KeyRing, String> {
        let text_of = |p: &Path| {
            std::fs::read_to_string(p).map_err(|e| format!("cannot read {}: {e}", p.display()))
        };
        let set_text = Zeroizing::new(text_of(jwks)?);
        let set: Value = serde_json::from_str(&set_text)
            .map_err(|e| format!("{}: not JSON: {e}", jwks.display()))?;
        let keys = set["keys"]
            .as_array()
            .ok_or_else(|| format!("{}: not a JWK Set (no `keys` array)", jwks.display()))?;
        let mut ring = KeyRing::default();
        for (i, jwk) in keys.iter().enumerate() {
            ring.add_jwk(jwk, i)?;
        }
        if let Some(p) = psks {
            ring.add_psk_file(&Zeroizing::new(text_of(p)?))?;
        }
        Ok(ring)
    }

    /// Gives each PSK-suite recipient named in a PSK file its PSK.
    fn add_psk_file(&mut self, text: &str) -> Result<(), String> {
        for (kid, psk) in parse_psk_file(text)? {
            let id = b64::decode(&kid)
                .and_then(|b| KeyId::from_bytes(&b).ok())
                .ok_or_else(|| format!("PSK file: `{kid}` is not a kid"))?;
            let psk = Zeroizing::new(
                b64::decode(&psk)
                    .ok_or_else(|| format!("PSK file: the PSK for {kid} is not base64url"))?,
            );
            let psk = PreSharedKey::new(&psk).map_err(|e| format!("PSK file: {kid}: {e}"))?;
            let r = self
                .recipients
                .get_mut(&id)
                .ok_or_else(|| format!("PSK file: no recipient key with kid {kid}"))?;
            if !r.public.suite().uses_psk() {
                return Err(format!("PSK file: {kid} is not a PSK-suite recipient"));
            }
            r.psk = Some(psk);
        }
        Ok(())
    }

    fn add_jwk(&mut self, jwk: &Value, i: usize) -> Result<(), String> {
        if text(jwk, "kty", i)? != "AKP" {
            return Err(format!("JWK {i}: `kty` must be \"AKP\""));
        }
        let alg = text(jwk, "alg", i)?;
        let public = bytes(jwk, "pub", i)?;
        let private = optional_bytes(jwk, "priv", i)?.map(Zeroizing::new);
        let kid = KeyId::from_bytes(&bytes(jwk, "kid", i)?)
            .map_err(|e| format!("JWK {i}: `kid`: {e}"))?;
        let mismatch = || format!("JWK {i}: `kid` does not match the key ID of the key");
        if let Some(suite) = wrap_suite_of(alg) {
            if !matches!(jwk["use"].as_str(), None | Some("enc")) {
                return Err(format!("JWK {i}: a recipient key has `use` \"enc\""));
            }
            let psk_id = optional_bytes(jwk, "post_psk_id", i)?;
            if suite.uses_psk() != psk_id.is_some() {
                return Err(format!(
                    "JWK {i}: `post_psk_id` is required for PSK suites and only for them"
                ));
            }
            let public_key = match &psk_id {
                Some(id) => RecipientPublicKey::from_bytes_with_psk_identifier(suite, &public, id),
                None => RecipientPublicKey::from_bytes(suite, &public),
            }
            .map_err(|e| format!("JWK {i}: `pub`: {e}"))?;
            if *public_key.key_id() != kid {
                return Err(mismatch());
            }
            let private_key = match private {
                None => None,
                Some(seed) => {
                    let k = match &psk_id {
                        Some(id) => {
                            RecipientPrivateKey::from_seed_with_psk_identifier(suite, &seed, id)
                        }
                        None => RecipientPrivateKey::from_seed(suite, &seed),
                    }
                    .map_err(|e| format!("JWK {i}: `priv`: {e}"))?;
                    if k.public_key().encoded() != public.as_slice() || *k.key_id() != kid {
                        return Err(format!("JWK {i}: `priv` does not match `pub`"));
                    }
                    Some(k)
                }
            };
            if self.recipients.contains_key(&kid) {
                return Err(format!("JWK {i}: duplicate kid"));
            }
            self.recipients.insert(
                kid,
                Recipient {
                    public: public_key,
                    private: private_key,
                    psk: None,
                },
            );
            return Ok(());
        }
        if alg == "ML-DSA-87" {
            if !matches!(jwk["use"].as_str(), None | Some("sig")) {
                return Err(format!("JWK {i}: a signer key has `use` \"sig\""));
            }
            if !jwk["post_psk_id"].is_null() {
                return Err(format!("JWK {i}: signer keys have no `post_psk_id`"));
            }
            let suite = SignatureSuite::MlDsa87;
            let public_key = SignerPublicKey::from_bytes(suite, &public)
                .map_err(|e| format!("JWK {i}: `pub`: {e}"))?;
            if *public_key.key_id() != kid {
                return Err(mismatch());
            }
            let private_key = match private {
                None => None,
                Some(seed) => {
                    let k = SignerPrivateKey::from_seed(suite, &seed)
                        .map_err(|e| format!("JWK {i}: `priv`: {e}"))?;
                    if k.public_key().encoded() != public.as_slice() {
                        return Err(format!("JWK {i}: `priv` does not match `pub`"));
                    }
                    Some(k)
                }
            };
            if self.signers.contains_key(&kid) {
                return Err(format!("JWK {i}: duplicate kid"));
            }
            self.signers.insert(
                kid,
                Signer {
                    public: public_key,
                    private: private_key,
                },
            );
            return Ok(());
        }
        Err(format!("JWK {i}: unknown `alg` {alg}"))
    }

    /// A key provider holding every key and PSK.
    pub fn provider(&self) -> LocalKeyProvider {
        let mut p = LocalKeyProvider::new();
        for (id, r) in &self.recipients {
            match &r.private {
                Some(k) => p.add_recipient_private_key(k.clone()),
                None => p.add_recipient_public_key(r.public.clone()),
            };
            if let Some(psk) = &r.psk {
                p.add_pre_shared_key(id.clone(), psk.clone());
            }
        }
        for s in self.signers.values() {
            match &s.private {
                Some(k) => p.add_signer_private_key(k.clone()),
                None => p.add_signer_public_key(s.public.clone()),
            };
        }
        p
    }

    /// A key provider holding only the private keys (and PSKs) of `recipients`
    /// and the verification keys of every signer: what reading an upgraded
    /// object back needs (spec section 12.6).
    pub fn verification_provider(&self, recipients: &[KeyId]) -> LocalKeyProvider {
        let mut p = LocalKeyProvider::new();
        for id in recipients {
            if let Some(r) = self.recipients.get(id)
                && let Some(k) = &r.private
            {
                p.add_recipient_private_key(k.clone());
                if let Some(psk) = &r.psk {
                    p.add_pre_shared_key(id.clone(), psk.clone());
                }
            }
        }
        for s in self.signers.values() {
            p.add_signer_public_key(s.public.clone());
        }
        p
    }

    /// Resolves a key ID given as a `kid` (base64url) or as hex.
    pub fn parse_key_id(text: &str) -> Result<KeyId, String> {
        let hex = text.len().is_multiple_of(2)
            && text.len() >= 2
            && text.bytes().all(|b| b.is_ascii_hexdigit());
        let raw = if hex && text.len() == 64 {
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
                .collect::<Option<Vec<u8>>>()
        } else {
            b64::decode(text)
        };
        raw.and_then(|b| KeyId::from_bytes(&b).ok())
            .ok_or_else(|| format!("`{text}` is not a kid or a hex key ID"))
    }
}

// Key files of `post encrypt` and `post decrypt` (ADR 0050): several JWK
// Sets merged into one ring, sharing one PSK file.
impl KeyRing {
    /// Loads every JWK Set in `sets` into one ring (a `kid` may appear in
    /// only one of them), then the PSK file, if any, for all of them.
    pub fn load_sets(sets: &[String], psks: Option<&Path>) -> Result<KeyRing, String> {
        let mut ring = KeyRing::default();
        for path in sets {
            let path = Path::new(path);
            let one = KeyRing::load(path, None).map_err(|e| {
                if e.starts_with("JWK ") {
                    format!("{}: {e}", path.display())
                } else {
                    e
                }
            })?;
            let twice = || {
                format!(
                    "{}: a kid of this file is also in another key file",
                    path.display()
                )
            };
            for (id, r) in one.recipients {
                if ring.recipients.contains_key(&id) || ring.signers.contains_key(&id) {
                    return Err(twice());
                }
                ring.recipients.insert(id, r);
            }
            for (id, s) in one.signers {
                if ring.recipients.contains_key(&id) || ring.signers.contains_key(&id) {
                    return Err(twice());
                }
                ring.signers.insert(id, s);
            }
        }
        if let Some(p) = psks {
            let text = Zeroizing::new(
                std::fs::read_to_string(p)
                    .map_err(|e| format!("cannot read {}: {e}", p.display()))?,
            );
            ring.add_psk_file(&text)?;
        }
        Ok(ring)
    }
}

/// The JWK of a recipient private key (spec section 8.4), for tests and the
/// drill.
#[cfg(test)]
pub fn recipient_jwk(key: &RecipientPrivateKey, with_private: bool) -> Value {
    let mut jwk = serde_json::json!({
        "kty": "AKP",
        "alg": format!("post-W-0x{:04x}", key.suite().id()),
        "use": "enc",
        "pub": b64::encode(key.public_key().encoded()),
        "kid": b64::encode(key.key_id().as_bytes()),
    });
    if with_private {
        jwk["priv"] = Value::from(b64::encode(key.seed()));
    }
    if let Some(id) = key.public_key().psk_identifier() {
        jwk["post_psk_id"] = Value::from(b64::encode(id));
    }
    jwk
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, v: &Value) -> std::path::PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, v.to_string()).expect("write");
        p
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("post-cli-keys-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    #[test]
    fn loads_and_checks_kids() {
        let d = temp_dir("kids");
        let alice = RecipientPrivateKey::generate(WrapSuite::Mlkem1024P384Base).expect("key");
        let carol = RecipientPrivateKey::generate_with_psk_identifier(
            WrapSuite::Mlkem1024P384Psk,
            b"kms/carol",
        )
        .expect("key");
        let set = serde_json::json!({ "keys": [recipient_jwk(&alice, true), recipient_jwk(&carol, false)] });
        let jwks = write(&d, "keys.jwks", &set);
        let psks = write(
            &d,
            "psks.json",
            &serde_json::json!({ b64::encode(carol.key_id().as_bytes()): b64::encode(&[7u8; 48]) }),
        );
        let ring = KeyRing::load(&jwks, Some(&psks)).expect("loads");
        assert!(ring.recipients[alice.key_id()].private.is_some());
        assert!(ring.recipients[carol.key_id()].private.is_none());
        assert!(ring.recipients[carol.key_id()].psk.is_some());

        // A kid that does not match is rejected.
        let mut bad = recipient_jwk(&alice, true);
        bad["kid"] = Value::from(b64::encode(carol.key_id().as_bytes()));
        let p = write(&d, "bad.jwks", &serde_json::json!({ "keys": [bad] }));
        assert!(
            KeyRing::load(&p, None)
                .err()
                .expect("rejected")
                .contains("kid")
        );
        // A private key that does not match its public key is rejected.
        let mut bad = recipient_jwk(&alice, true);
        bad["priv"] = Value::from(b64::encode(&[9u8; 32]));
        let p = write(&d, "bad2.jwks", &serde_json::json!({ "keys": [bad] }));
        assert!(
            KeyRing::load(&p, None)
                .err()
                .expect("rejected")
                .contains("priv")
        );
        // A PSK suite without post_psk_id is rejected.
        let mut bad = recipient_jwk(&carol, false);
        bad.as_object_mut().expect("object").remove("post_psk_id");
        let p = write(&d, "bad3.jwks", &serde_json::json!({ "keys": [bad] }));
        assert!(KeyRing::load(&p, None).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn parses_kids_and_hex_key_ids() {
        let id = KeyId::from_bytes(&[0xab; 32]).expect("id");
        assert_eq!(KeyRing::parse_key_id(&id.to_hex()), Ok(id.clone()));
        assert_eq!(
            KeyRing::parse_key_id(&b64::encode(id.as_bytes())),
            Ok(id.clone())
        );
        assert!(KeyRing::parse_key_id("not a key id!").is_err());
    }

    #[test]
    fn the_psk_file_rejects_duplicate_kids() {
        let parsed = parse_psk_file(" {\n \"a\": \"QUFB\" , \"b\":\"QkJC\" }\n").expect("parses");
        assert_eq!(
            parsed
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect::<Vec<_>>(),
            vec![("a", "QUFB"), ("b", "QkJC")]
        );
        assert!(parse_psk_file("{}").expect("empty").is_empty());
        let e = parse_psk_file("{\"a\": \"QUFB\", \"a\": \"QkJC\"}").expect_err("duplicate");
        assert!(e.contains("twice"), "{e}");
        for bad in [
            "",
            "[]",
            "{\"a\": 1}",
            "{\"a\": \"x\",}",
            "{\"a\": \"x\"} trailing",
            "{\"a\\u0041\": \"x\"}",
            "{\"a\": \"x\"",
        ] {
            assert!(parse_psk_file(bad).is_err(), "{bad}");
        }
    }
}
