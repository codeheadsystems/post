// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Keys for the `post` tool: a JWK Set as spec section 8.4 maps keys to
//! JWKs, and a PSK file. Both are local key formats (ADR 0042).

use crate::b64;
use crate::json::{self, Json};
use post_envelope::{
    KeyId, LocalKeyProvider, PreSharedKey, RecipientPrivateKey, RecipientPublicKey, SignatureSuite,
    SignerPrivateKey, SignerPublicKey, WrapSuite,
};
#[cfg(test)]
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Read;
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

/// A member that must be a string when present (spec section 8.5): `null`
/// or any other type is an error, not an absent member.
fn optional_text<'a>(jwk: &'a Json, member: &str, which: usize) -> Result<Option<&'a str>, String> {
    match jwk.member(member) {
        None => Ok(None),
        // The parser checked that the input is UTF-8.
        Some(Json::String(s)) => std::str::from_utf8(s)
            .map(Some)
            .map_err(|_| format!("JWK {which}: `{member}` is not UTF-8")),
        Some(_) => Err(format!("JWK {which}: `{member}` is not a string")),
    }
}

fn text<'a>(jwk: &'a Json, member: &str, which: usize) -> Result<&'a str, String> {
    optional_text(jwk, member, which)?.ok_or_else(|| format!("JWK {which}: `{member}` is missing"))
}

fn decode(text: &str, member: &str, which: usize) -> Result<Vec<u8>, String> {
    b64::decode(text)
        .ok_or_else(|| format!("JWK {which}: `{member}` is not base64url without padding"))
}

fn bytes(jwk: &Json, member: &str, which: usize) -> Result<Vec<u8>, String> {
    decode(text(jwk, member, which)?, member, which)
}

fn optional_bytes(jwk: &Json, member: &str, which: usize) -> Result<Option<Vec<u8>>, String> {
    optional_text(jwk, member, which)?
        .map(|t| decode(t, member, which))
        .transpose()
}

/// Parses the PSK file: one JSON object whose members are strings. Unlike a
/// general JSON parser, it rejects a member name that appears twice (a
/// duplicate `kid` must not silently replace another's PSK). Escapes are not
/// needed for `kid`s or base64url and are rejected. Each PSK is a slice of
/// `text` (the caller's zeroizing buffer), never a copy.
fn parse_psk_file(text: &str) -> Result<Vec<(String, &str)>, String> {
    let mut chars = text.char_indices().peekable();
    let skip_ws = |c: &mut std::iter::Peekable<std::str::CharIndices>| {
        while c.peek().is_some_and(|&(_, ch)| ch.is_ascii_whitespace()) {
            c.next();
        }
    };
    let string = |c: &mut std::iter::Peekable<std::str::CharIndices>| -> Result<&str, String> {
        let start = match c.next() {
            Some((i, '"')) => i + 1,
            _ => return Err("expected a string".into()),
        };
        loop {
            match c.next() {
                Some((end, '"')) => return Ok(&text[start..end]),
                Some((_, '\\')) => return Err("escapes are not supported".into()),
                Some((_, ch)) if !ch.is_control() => {}
                _ => return Err("unterminated string".into()),
            }
        }
    };
    let bad = |what: String| format!("PSK file: {what}");
    skip_ws(&mut chars);
    if chars.next().map(|(_, c)| c) != Some('{') {
        return Err(bad("expected an object of kid to PSK".into()));
    }
    let mut out: Vec<(String, &str)> = Vec::new();
    // kids are not secret, so the set may hold plain copies; the PSKs stay
    // in their zeroizing buffers.
    let mut kids: HashSet<String> = HashSet::new();
    skip_ws(&mut chars);
    if chars.peek().map(|&(_, c)| c) == Some('}') {
        chars.next();
    } else {
        loop {
            skip_ws(&mut chars);
            let key = string(&mut chars).map_err(bad)?.to_owned();
            skip_ws(&mut chars);
            if chars.next().map(|(_, c)| c) != Some(':') {
                return Err(bad("expected `:`".into()));
            }
            skip_ws(&mut chars);
            let value = string(&mut chars).map_err(bad)?;
            if !kids.insert(key.clone()) {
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
    WrapSuite::from_id(wrap_suite_id_of(alg)?)
}

/// The suite ID of an `alg` of the post wrap suite shape, known or not.
fn wrap_suite_id_of(alg: &str) -> Option<u16> {
    let hex = alg.strip_prefix("post-W-0x")?;
    if hex.len() != 4
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u16::from_str_radix(hex, 16).ok()
}

/// A member of a JWK Set that is skipped (ADR 0053): an object with `kty`
/// "AKP" and an `alg` of the post wrap suite shape naming a suite ID that is
/// not reserved and not known to this tool. For such a JWK, checks the rules
/// of spec section 8.5 that do not depend on the suite and gives its `kid`;
/// for any other JWK gives `None`, and `add_jwk` reads or rejects it.
fn unknown_suite_kid(jwk: &Json, i: usize, public_only: bool) -> Result<Option<KeyId>, String> {
    if !matches!(jwk, Json::Object(_)) {
        return Ok(None);
    }
    let (Ok(Some("AKP")), Ok(Some(alg))) =
        (optional_text(jwk, "kty", i), optional_text(jwk, "alg", i))
    else {
        return Ok(None);
    };
    match wrap_suite_id_of(alg) {
        Some(id) if id != 0 && WrapSuite::from_id(id).is_none() => {}
        _ => return Ok(None),
    }
    if !matches!(optional_text(jwk, "use", i)?, None | Some("enc")) {
        return Err(format!("JWK {i}: a recipient key has `use` \"enc\""));
    }
    bytes(jwk, "pub", i)?;
    let kid =
        KeyId::from_bytes(&bytes(jwk, "kid", i)?).map_err(|e| format!("JWK {i}: `kid`: {e}"))?;
    if let Some(id) = optional_bytes(jwk, "post_psk_id", i)?
        && !(1..=255).contains(&id.len())
    {
        return Err(format!(
            "JWK {i}: `post_psk_id` has {} bytes; PSK identifiers have 1 to 255",
            id.len()
        ));
    }
    let private = optional_bytes(jwk, "priv", i)?.map(Zeroizing::new);
    if public_only && private.is_some() {
        return Err(format!(
            "JWK {i}: a private key where public keys are expected"
        ));
    }
    Ok(Some(kid))
}

/// `alg` of a signer JWK: the signature suite's registry name (`ML-DSA-87`,
/// RFC 9964, or `SLH-DSA-SHAKE-256s`; spec section 8.4).
fn signature_suite_of(alg: &str) -> Option<SignatureSuite> {
    SignatureSuite::ALL
        .iter()
        .copied()
        .find(|s| s.name() == alg)
}

/// Reads a JWK Set file, but never more than one byte past the parser's
/// size limit: the parser then rejects an over-limit file as it would any
/// over-limit input, without the whole file in memory. The buffer is
/// allocated once at its final size and never grows (`read_to_end` would
/// reallocate, leaving un-erased copies of private keys and PSKs behind).
fn read_limited(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let cannot = |e: std::io::Error| format!("cannot read {}: {e}", path.display());
    let mut file = std::fs::File::open(path).map_err(cannot)?;
    let mut out = Zeroizing::new(vec![0u8; json::MAX_INPUT_LENGTH + 1]);
    let mut n = 0;
    while n < out.len() {
        match file.read(&mut out[n..]) {
            Ok(0) => break,
            Ok(read) => n += read,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(cannot(e)),
        }
    }
    out.truncate(n);
    Ok(out)
}

/// Reads a PSK file with the same bound as a JWK Set file: over 1 MiB is an
/// error, and the text stays in a zeroizing buffer.
fn read_psk_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let mut bytes = read_limited(path)?;
    if bytes.len() > json::MAX_INPUT_LENGTH {
        return Err(format!("{}: over the 1 MiB limit", path.display()));
    }
    if std::str::from_utf8(&bytes).is_err() {
        return Err(format!("cannot read {}: not UTF-8", path.display()));
    }
    Ok(Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *bytes)).expect("checked UTF-8"),
    ))
}

impl KeyRing {
    /// Loads a JWK Set, and optionally a PSK file, checking every key the way
    /// spec sections 8.4 and 8.5 require. JWKs may be public or private.
    pub fn load(jwks: &Path, psks: Option<&Path>) -> Result<KeyRing, String> {
        let set = read_limited(jwks)?;
        let mut ring =
            KeyRing::from_jwk_set(&set, false).map_err(|e| format!("{}: {e}", jwks.display()))?;
        if let Some(p) = psks {
            let text = read_psk_file(p)?;
            ring.add_psk_file(&text)?;
        }
        Ok(ring)
    }

    /// Gives each PSK-suite recipient named in a PSK file its PSK.
    fn add_psk_file(&mut self, text: &str) -> Result<(), String> {
        for (kid, psk) in parse_psk_file(text)? {
            let id = b64::decode(&kid)
                .and_then(|b| KeyId::from_bytes(&b).ok())
                .ok_or_else(|| format!("PSK file: `{kid}` is not a kid"))?;
            // b64::decode allocates its output once, at its final capacity,
            // and erases it on failure; it is wrapped before anything else.
            let psk = Zeroizing::new(
                b64::decode(psk)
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

    /// Reads a JWK Set (spec section 8.5). One bad JWK, or a `kid` that
    /// appears twice, rejects the whole set; with `public_only`, so does a
    /// JWK with `priv`.
    pub fn from_jwk_set(data: &[u8], public_only: bool) -> Result<KeyRing, String> {
        let set = json::parse(data).map_err(|e| format!("not a strict JSON JWK Set: {e}"))?;
        let Some(Json::Array(keys)) = set.member("keys") else {
            return Err("not a JWK Set (no `keys` array)".into());
        };
        let mut ring = KeyRing::default();
        // JWKs of wrap suites this tool does not know are skipped, but their
        // kids still take part in the duplicate check (ADR 0053).
        let mut skipped = BTreeSet::new();
        for (i, jwk) in keys.iter().enumerate() {
            match unknown_suite_kid(jwk, i, public_only)? {
                Some(kid) => {
                    if !skipped.insert(kid) {
                        return Err(format!("JWK {i}: duplicate kid"));
                    }
                }
                None => ring.add_jwk(jwk, i, public_only)?,
            }
        }
        if skipped
            .iter()
            .any(|kid| ring.recipients.contains_key(kid) || ring.signers.contains_key(kid))
        {
            return Err("a JWK of an unknown suite has the kid of another JWK".into());
        }
        Ok(ring)
    }

    fn add_jwk(&mut self, jwk: &Json, i: usize, public_only: bool) -> Result<(), String> {
        if !matches!(jwk, Json::Object(_)) {
            return Err(format!("JWK {i}: not a JSON object"));
        }
        if text(jwk, "kty", i)? != "AKP" {
            return Err(format!("JWK {i}: `kty` must be \"AKP\""));
        }
        let alg = text(jwk, "alg", i)?;
        let public = bytes(jwk, "pub", i)?;
        let private = optional_bytes(jwk, "priv", i)?.map(Zeroizing::new);
        if public_only && private.is_some() {
            return Err(format!(
                "JWK {i}: a private key where public keys are expected"
            ));
        }
        let kid = KeyId::from_bytes(&bytes(jwk, "kid", i)?)
            .map_err(|e| format!("JWK {i}: `kid`: {e}"))?;
        let mismatch = || format!("JWK {i}: `kid` does not match the key ID of the key");
        let check_length = |want: usize| {
            if public.len() == want {
                Ok(())
            } else {
                Err(format!(
                    "JWK {i}: `pub` has {} bytes; {alg} public keys have {want}",
                    public.len()
                ))
            }
        };
        if let Some(suite) = wrap_suite_of(alg) {
            if !matches!(optional_text(jwk, "use", i)?, None | Some("enc")) {
                return Err(format!("JWK {i}: a recipient key has `use` \"enc\""));
            }
            let psk_id = optional_bytes(jwk, "post_psk_id", i)?;
            if suite.uses_psk() != psk_id.is_some() {
                return Err(format!(
                    "JWK {i}: `post_psk_id` is required for PSK suites and only for them"
                ));
            }
            if let Some(id) = &psk_id
                && !(1..=255).contains(&id.len())
            {
                return Err(format!(
                    "JWK {i}: `post_psk_id` has {} bytes; PSK identifiers have 1 to 255",
                    id.len()
                ));
            }
            check_length(suite.public_key_length())?;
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
        if let Some(suite) = signature_suite_of(alg) {
            if !matches!(optional_text(jwk, "use", i)?, None | Some("sig")) {
                return Err(format!("JWK {i}: a signer key has `use` \"sig\""));
            }
            if jwk.member("post_psk_id").is_some() {
                return Err(format!("JWK {i}: signer keys have no `post_psk_id`"));
            }
            check_length(suite.public_key_length())?;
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
            let one = KeyRing::load(path, None)?;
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
            let text = read_psk_file(p)?;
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

    /// A wrong-length `pub` or `post_psk_id` is reported as such, not as a
    /// bad encoding or a `kid` mismatch.
    #[test]
    fn names_wrong_lengths() {
        let alice = RecipientPrivateKey::generate(WrapSuite::Mlkem1024P384Base).expect("key");
        let carol = RecipientPrivateKey::generate_with_psk_identifier(
            WrapSuite::Mlkem1024P384Psk,
            b"kms/carol",
        )
        .expect("key");
        let sam = SignerPrivateKey::generate(SignatureSuite::MlDsa87).expect("key");
        let read = |jwk: Value| {
            let jwk = json::parse(jwk.to_string().as_bytes()).expect("JSON");
            KeyRing::default()
                .add_jwk(&jwk, 0, true)
                .expect_err("rejected")
        };
        let mut short = recipient_jwk(&alice, false);
        short["pub"] = Value::from(b64::encode(&alice.public_key().encoded()[1..]));
        assert_eq!(
            read(short),
            "JWK 0: `pub` has 1664 bytes; post-W-0x0001 public keys have 1665"
        );
        let mut long = serde_json::json!({
            "kty": "AKP",
            "alg": "ML-DSA-87",
            "kid": b64::encode(sam.key_id().as_bytes()),
            "pub": b64::encode(&[sam.public_key().encoded(), &[0]].concat()),
        });
        assert_eq!(
            read(long.take()),
            "JWK 0: `pub` has 2593 bytes; ML-DSA-87 public keys have 2592"
        );
        for (id, len) in [(vec![], 0), (vec![0xa5; 256], 256)] {
            let mut jwk = recipient_jwk(&carol, false);
            jwk["post_psk_id"] = Value::from(b64::encode(&id));
            assert_eq!(
                read(jwk),
                format!("JWK 0: `post_psk_id` has {len} bytes; PSK identifiers have 1 to 255")
            );
        }
    }

    /// Many distinct kids must not make the duplicate check quadratic.
    #[test]
    fn many_psk_file_kids() {
        let mut text = String::from("{\"x\":\"y\"");
        let mut i = 0u32;
        loop {
            let entry = format!(",\"{i}\":\"y\"");
            if text.len() + entry.len() + 1 > json::MAX_INPUT_LENGTH {
                break;
            }
            text.push_str(&entry);
            i += 1;
        }
        text.push('}');
        assert!(i > 80_000);
        let start = std::time::Instant::now();
        assert_eq!(parse_psk_file(&text).expect("parses").len(), i as usize + 1);
        let elapsed = start.elapsed();
        assert!(elapsed.as_secs() < 5, "took {elapsed:?}");
    }

    /// The file buffer never grows: its capacity is the one allocation made.
    #[test]
    fn key_files_are_read_into_one_allocation() {
        let d = temp_dir("one-allocation");
        let p = d.join("psks.json");
        std::fs::write(&p, "{\"a\":\"QUFB\"}").expect("write");
        let text = read_limited(&p).expect("reads");
        assert_eq!(text.as_slice(), b"{\"a\":\"QUFB\"}");
        assert_eq!(text.capacity(), json::MAX_INPUT_LENGTH + 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rejects_an_over_limit_psk_file() {
        let d = temp_dir("psk-limit");
        let jwks = write(&d, "keys.jwks", &serde_json::json!({ "keys": [] }));
        let p = d.join("psks.json");
        let mut big = b"{}".to_vec();
        big.resize(json::MAX_INPUT_LENGTH + 1, b' ');
        std::fs::write(&p, &big).expect("write");
        let e = KeyRing::load(&jwks, Some(&p)).err().expect("rejected");
        assert!(e.contains("over the 1 MiB limit"), "{e}");
        let e = KeyRing::load_sets(&[jwks.display().to_string()], Some(&p))
            .err()
            .expect("rejected");
        assert!(e.contains("over the 1 MiB limit"), "{e}");
        big.pop();
        std::fs::write(&p, &big).expect("write");
        assert!(KeyRing::load(&jwks, Some(&p)).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An endless PSK file is rejected after the limit, not read until
    /// memory runs out.
    #[cfg(target_os = "linux")]
    #[test]
    fn stops_reading_an_endless_psk_file() {
        let d = temp_dir("psk-endless");
        let jwks = write(&d, "keys.jwks", &serde_json::json!({ "keys": [] }));
        let e = KeyRing::load(&jwks, Some(Path::new("/dev/zero")))
            .err()
            .expect("rejected");
        assert!(e.contains("over the 1 MiB limit"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rejects_an_over_limit_key_file() {
        let d = temp_dir("limit");
        let p = d.join("big.jwks");
        let mut big = b"{\"keys\":[]}".to_vec();
        big.resize(json::MAX_INPUT_LENGTH + 1, b' ');
        std::fs::write(&p, &big).expect("write");
        let e = KeyRing::load(&p, None).err().expect("rejected");
        assert!(e.contains("over the 1 MiB limit"), "{e}");
        big.pop();
        std::fs::write(&p, &big).expect("write");
        assert!(KeyRing::load(&p, None).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An endless key file (here /dev/zero) is rejected after the limit, not
    /// read until memory runs out.
    #[cfg(target_os = "linux")]
    #[test]
    fn stops_reading_an_endless_key_file() {
        let e = KeyRing::load(Path::new("/dev/zero"), None)
            .err()
            .expect("rejected");
        assert!(e.contains("over the 1 MiB limit"), "{e}");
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
        let text = " {\n \"a\": \"QUFB\" , \"b\":\"QkJC\" }\n";
        let parsed = parse_psk_file(text).expect("parses");
        assert_eq!(
            parsed
                .iter()
                .map(|(k, v)| (k.as_str(), *v))
                .collect::<Vec<_>>(),
            vec![("a", "QUFB"), ("b", "QkJC")]
        );
        // The PSKs are slices of the caller's buffer, not copies.
        let range = text.as_bytes().as_ptr_range();
        assert!(parsed.iter().all(|(_, v)| range.contains(&v.as_ptr())));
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

/// The shared JWK vectors (`vectors/jwk.json`, spec section 15.1).
#[cfg(test)]
mod jwk_vectors {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// Reads `input` as `read_as` says. The tool reads JWK Sets; a single JWK
    /// goes through the same per-JWK reader, and the test then checks that it
    /// gave the kind of key asked for, with or without its private key.
    fn read_as(read_as: &str, input: &[u8]) -> Result<KeyRing, String> {
        let (signer, private) = match read_as {
            "set" => return KeyRing::from_jwk_set(input, false),
            "set-public" => return KeyRing::from_jwk_set(input, true),
            "recipient-public" => (false, false),
            "recipient-private" => (false, true),
            "signer-public" => (true, false),
            "signer-private" => (true, true),
            other => panic!("unknown read_as {other}"),
        };
        let jwk = json::parse(input).map_err(String::from)?;
        let mut ring = KeyRing::default();
        ring.add_jwk(&jwk, 0, !private)?;
        let right_kind = if signer {
            ring.recipients.is_empty()
                && ring
                    .signers
                    .values()
                    .all(|s| s.private.is_some() == private)
        } else {
            ring.signers.is_empty()
                && ring
                    .recipients
                    .values()
                    .all(|r| r.private.is_some() == private)
        };
        if right_kind {
            Ok(ring)
        } else {
            Err("not the kind of key asked for".into())
        }
    }

    /// Every key of a ring in the vectors' terms (without `name`), by key ID.
    fn describe(ring: &KeyRing) -> BTreeMap<String, Value> {
        let mut out = BTreeMap::new();
        for (id, r) in &ring.recipients {
            out.insert(
                id.to_hex(),
                serde_json::json!({
                    "kind": "recipient",
                    "suite": format!("0x{:04x}", r.public.suite().id()),
                    "key_id": id.to_hex(),
                    "public_key": hex(r.public.encoded()),
                    "private_seed": r.private.as_ref().map(|k| hex(k.seed())),
                    "psk_identifier": r.public.psk_identifier().map(hex),
                }),
            );
        }
        for (id, s) in &ring.signers {
            out.insert(
                id.to_hex(),
                serde_json::json!({
                    "kind": "signer",
                    "suite": format!("0x{:04x}", s.public.suite().id()),
                    "key_id": id.to_hex(),
                    "public_key": hex(s.public.encoded()),
                    "private_seed": s.private.as_ref().map(|k| hex(k.seed())),
                    "psk_identifier": null,
                }),
            );
        }
        out
    }

    #[test]
    fn shared_jwk_vectors() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/jwk.json");
        let file: Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("jwk.json")).expect("JSON");
        assert_eq!(file["format"], "post-jwk");
        assert_eq!(file["spec_version"], post_envelope::SPEC_VERSION);
        let vectors = file["vectors"].as_array().expect("vectors");
        assert!(!vectors.is_empty());
        for v in vectors {
            let id = v["id"].as_str().expect("id");
            let mut input = unhex(v["input"].as_str().expect("input"));
            if let Some(n) = v["input_padded_to"].as_u64() {
                input.resize(usize::try_from(n).expect("length"), b' ');
            }
            let got = read_as(v["read_as"].as_str().expect("read_as"), &input);
            if let Some(error) = v["expected_error"].as_str() {
                assert_eq!(error, "format", "{id}");
                assert!(got.is_err(), "{id}: accepted, want {error}");
                continue;
            }
            let ring = got.unwrap_or_else(|e| panic!("{id}: rejected: {e}"));
            let want: BTreeMap<String, Value> = v["keys"]
                .as_array()
                .expect("keys")
                .iter()
                .map(|k| {
                    let mut k = k.clone();
                    k.as_object_mut().expect("key").remove("name");
                    (k["key_id"].as_str().expect("key_id").to_owned(), k)
                })
                .collect();
            assert_eq!(describe(&ring), want, "{id}");
        }
    }
}
