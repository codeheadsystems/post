// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! The Rust side of the cross-language interop matrix (`tools/interop`,
//! ADR 0035). It uses only the public API of `post-envelope`, with
//! production randomness, and the test keys of `vectors/keys.json`. It
//! writes format 1 through the `unstable-format-1` feature (ADR 0042).
//!
//! ```text
//! post-interop encrypt   --keys K --cases C --out DIR
//! post-interop rewrap    --keys K --cases C --in DIR --out DIR
//! post-interop transform --keys K --cases C --in DIR --out DIR
//! post-interop reencrypt --keys K --cases C --in DIR --out DIR
//! post-interop decrypt   --keys K --cases C --set encrypt|rewrap|transform|reencrypt --in DIR
//! post-interop digest    --keys K --decrypt-with NAME,... --policy POLICY --in DIR
//! ```
//!
//! Every command prints one JSON line per case (or file, for `digest`),
//! `{"name":...,"result":...}`, in order, and exits with status 0 if every
//! result is `ok`, 1 otherwise, 2 on a usage error. See
//! `tools/interop/README.md` for the contract.

use post_envelope::{
    ConfigError, Decryptor, Encryptor, Error, FormatVersion, KeyId, LocalKeyProvider, Policy,
    PreSharedKey, RecipientPrivateKey, SignatureSuite, SignerPrivateKey, Upgrader, WrapSuite,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: post-interop encrypt|rewrap|transform|reencrypt|decrypt \
                     --keys FILE --cases FILE [--in DIR] [--out DIR] \
                     [--set encrypt|rewrap|transform|reencrypt]\n       \
                     post-interop digest --keys FILE --decrypt-with NAME,... --policy NAME \
                     --in DIR";

const UPGRADES: [&str; 3] = ["rewrap", "transform", "reencrypt"];

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

/// Fatal setup problems (unreadable files, bad JSON): exit status 2.
struct Setup(String);

fn hex(s: &str) -> Result<Vec<u8>, Setup> {
    if !s.len().is_multiple_of(2) {
        return Err(Setup(format!("odd-length hex: {s}")));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| Setup(format!("bad hex: {e}"))))
        .collect()
}

fn read_json(path: &Path) -> Result<Value, Setup> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| Setup(format!("cannot read {}: {e}", path.display())))?;
    serde_json::from_str(&text).map_err(|e| Setup(format!("cannot parse {}: {e}", path.display())))
}

fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str, Setup> {
    v[key]
        .as_str()
        .ok_or_else(|| Setup(format!("`{key}` is not a string")))
}

fn names(v: &Value, key: &str) -> Result<Vec<String>, Setup> {
    v[key]
        .as_array()
        .ok_or_else(|| Setup(format!("`{key}` is not an array")))?
        .iter()
        .map(|n| {
            n.as_str()
                .map(str::to_string)
                .ok_or_else(|| Setup(format!("`{key}`: not a name")))
        })
        .collect()
}

fn small(v: &Value, key: &str) -> Result<u8, Setup> {
    v[key]
        .as_u64()
        .and_then(|e| u8::try_from(e).ok())
        .ok_or_else(|| Setup(format!("`{key}` is not a small integer")))
}

fn format_version(v: &Value, key: &str) -> Result<FormatVersion, Setup> {
    v[key]
        .as_u64()
        .and_then(|m| u16::try_from(m).ok())
        .and_then(FormatVersion::from_major)
        .ok_or_else(|| Setup(format!("`{key}` is not a registry format version")))
}

fn suite_id(v: &Value, key: &str) -> Result<u16, Setup> {
    u16::from_str_radix(string(v, key)?.trim_start_matches("0x"), 16)
        .map_err(|e| Setup(format!("`{key}`: {e}")))
}

enum TestKey {
    Recipient(RecipientPrivateKey, Option<PreSharedKey>),
    Signer(SignerPrivateKey),
}

/// The named keys of `vectors/keys.json`, rebuilt from their seeds.
struct Keys(HashMap<String, TestKey>);

impl Keys {
    fn load(path: &Path) -> Result<Keys, Setup> {
        let f = read_json(path)?;
        let bad = |what: &str, e: ConfigError| Setup(format!("{what}: {e}"));
        let mut keys = HashMap::new();
        for e in f["recipients"]
            .as_array()
            .ok_or_else(|| Setup("no recipients".into()))?
        {
            let name = string(e, "name")?;
            let suite = WrapSuite::from_id(suite_id(e, "wrap_suite")?)
                .ok_or_else(|| Setup(format!("{name}: suite")))?;
            let seed = hex(string(e, "private_seed")?)?;
            let key = if suite.uses_psk() {
                RecipientPrivateKey::from_seed_with_psk_identifier(
                    suite,
                    &seed,
                    &hex(string(e, "psk_identifier")?)?,
                )
            } else {
                RecipientPrivateKey::from_seed(suite, &seed)
            }
            .map_err(|err| bad(name, err))?;
            let psk = match e["psk"].as_str() {
                Some(p) => Some(PreSharedKey::new(&hex(p)?).map_err(|err| bad(name, err))?),
                None => None,
            };
            keys.insert(name.to_string(), TestKey::Recipient(key, psk));
        }
        for e in f["signers"]
            .as_array()
            .ok_or_else(|| Setup("no signers".into()))?
        {
            let name = string(e, "name")?;
            let suite = SignatureSuite::from_id(suite_id(e, "signature_suite")?)
                .ok_or_else(|| Setup(format!("{name}: suite")))?;
            let key = SignerPrivateKey::from_seed(suite, &hex(string(e, "private_seed")?)?)
                .map_err(|err| bad(name, err))?;
            keys.insert(name.to_string(), TestKey::Signer(key));
        }
        Ok(Keys(keys))
    }

    fn get(&self, name: &str) -> Result<&TestKey, Setup> {
        self.0
            .get(name)
            .ok_or_else(|| Setup(format!("no key named {name} in keys.json")))
    }

    fn key_id(&self, name: &str) -> Result<KeyId, Setup> {
        Ok(match self.get(name)? {
            TestKey::Recipient(k, _) => k.key_id().clone(),
            TestKey::Signer(k) => k.key_id().clone(),
        })
    }

    fn key_ids(&self, names: &[String]) -> Result<Vec<KeyId>, Setup> {
        names.iter().map(|n| self.key_id(n)).collect()
    }

    /// A key provider holding the named keys (and each PSK recipient's PSK).
    fn provider(&self, names: &[String]) -> Result<LocalKeyProvider, Setup> {
        let mut p = LocalKeyProvider::new();
        for n in names {
            match self.get(n)? {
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
        Ok(p)
    }
}

/// Byte `i` of a case's plaintext is `i mod 251`.
fn plaintext(len: u64) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn policy(name: &str) -> Result<Policy, Setup> {
    Policy::named(name).ok_or_else(|| Setup(format!("unknown policy {name}")))
}

/// The result name for an error of this crate's API.
fn result_of_io(e: &std::io::Error) -> &'static str {
    Error::from_io(e).map_or("error", Error::vector_name)
}

fn optional_signer(case: &Value) -> Option<String> {
    case["signer"].as_str().map(str::to_string)
}

fn cases<'a>(all: &'a Value, set: &str) -> Result<&'a Vec<Value>, Setup> {
    all[set]
        .as_array()
        .ok_or_else(|| Setup(format!("cases: `{set}` is not an array")))
}

fn emit(results: &mut Vec<bool>, name: &str, result: &str) {
    println!("{}", serde_json::json!({ "name": name, "result": result }));
    results.push(result == "ok");
}

fn write_result(path: &Path, object: std::io::Result<Vec<u8>>) -> &'static str {
    match object {
        Err(e) => result_of_io(&e),
        Ok(object) => match std::fs::write(path, object) {
            Ok(()) => "ok",
            Err(_) => "error",
        },
    }
}

fn encrypt(keys: &Keys, all: &Value, out: &Path, results: &mut Vec<bool>) -> Result<(), Setup> {
    std::fs::create_dir_all(out)
        .map_err(|e| Setup(format!("cannot create {}: {e}", out.display())))?;
    for c in cases(all, "encrypt")? {
        let name = string(c, "name")?;
        let recipients = names(c, "recipients")?;
        let signer = optional_signer(c);
        let mut held = recipients.clone();
        held.extend(signer.clone());
        let provider = keys.provider(&held)?;
        let len = c["plaintext_length"]
            .as_u64()
            .ok_or_else(|| Setup("plaintext_length".into()))?;
        let mut builder = Encryptor::builder()
            .recipients(keys.key_ids(&recipients)?)
            .chunk_size_exp(small(c, "chunk_size_exp")?);
        if let Some(s) = &signer {
            builder = builder.signer(keys.key_id(s)?);
        }
        let result = match builder.build(&provider) {
            Err(_) => "error",
            Ok(enc) => write_result(
                &out.join(format!("{name}.post")),
                enc.encrypt(&plaintext(len)),
            ),
        };
        emit(results, name, result);
    }
    Ok(())
}

/// Re-wrap, header transform or re-encrypt every case of the set.
fn upgrade(
    keys: &Keys,
    all: &Value,
    operation: &str,
    input: &Path,
    out: &Path,
    results: &mut Vec<bool>,
) -> Result<(), Setup> {
    std::fs::create_dir_all(out)
        .map_err(|e| Setup(format!("cannot create {}: {e}", out.display())))?;
    for c in cases(all, operation)? {
        let name = string(c, "name")?;
        let Ok(source) = std::fs::read(input.join(format!("{}.post", string(c, "source")?))) else {
            emit(results, name, "missing");
            continue;
        };
        let new_recipients = if c["new_recipients"].is_null() {
            Vec::new()
        } else {
            names(c, "new_recipients")?
        };
        let signer = optional_signer(c);
        let mut held = names(c, "source_decrypt_with")?;
        held.extend(new_recipients.clone());
        held.extend(signer.clone());
        let provider = keys.provider(&held)?;
        let upgrader =
            Upgrader::new(&provider).with_source_policy(policy(string(c, "source_policy")?)?);
        let signer_id = signer.as_deref().map(|s| keys.key_id(s)).transpose()?;
        let path = out.join(format!("{name}.post"));
        let result = match operation {
            "rewrap" => write_result(
                &path,
                upgrader.rewrap_to_vec(
                    &source,
                    &keys.key_ids(&new_recipients)?,
                    signer_id.as_ref(),
                ),
            ),
            "transform" => write_result(
                &path,
                upgrader.transform_to_vec(
                    &source,
                    format_version(c, "target_format_major")?,
                    signer_id.as_ref(),
                ),
            ),
            _ => {
                let mut builder = Encryptor::builder()
                    .recipients(keys.key_ids(&new_recipients)?)
                    .chunk_size_exp(small(c, "chunk_size_exp")?)
                    .format_version(format_version(c, "target_format_major")?);
                if let Some(s) = signer_id {
                    builder = builder.signer(s);
                }
                match builder.build(&provider) {
                    Err(_) => "error",
                    Ok(target) => write_result(&path, upgrader.reencrypt_to_vec(&source, &target)),
                }
            }
        };
        emit(results, name, result);
    }
    Ok(())
}

fn decrypt(
    keys: &Keys,
    all: &Value,
    set: &str,
    input: &Path,
    results: &mut Vec<bool>,
) -> Result<(), Setup> {
    let lengths: BTreeMap<&str, u64> = cases(all, "encrypt")?
        .iter()
        .filter_map(|c| Some((c["name"].as_str()?, c["plaintext_length"].as_u64()?)))
        .collect();
    for c in cases(all, set)? {
        let name = string(c, "name")?;
        let plain_from = if set == "encrypt" {
            name
        } else {
            string(c, "source")?
        };
        let expected = plaintext(
            *lengths
                .get(plain_from)
                .ok_or_else(|| Setup(format!("no case {plain_from}")))?,
        );
        let Ok(object) = std::fs::read(input.join(format!("{name}.post"))) else {
            emit(results, name, "missing");
            continue;
        };
        let decryptor = Decryptor::with_policy(
            keys.provider(&names(c, "decrypt_with")?)?,
            policy(string(c, "policy")?)?,
        );
        let signer = optional_signer(c).map(|s| keys.key_id(&s)).transpose()?;
        let result = match decryptor.reader(&object[..]) {
            Err(e) => result_of_io(&e),
            Ok(mut reader) => {
                let mut pt = Vec::new();
                match reader.read_to_end(&mut pt) {
                    Err(e) => result_of_io(&e),
                    Ok(_) if pt != expected || !reader.is_complete() => "mismatch",
                    Ok(_) if signer.is_some() && reader.verified_signer() != signer.as_ref() => {
                        "signer-mismatch"
                    }
                    Ok(_) => "ok",
                }
            }
        };
        emit(results, name, result);
    }
    Ok(())
}

/// Decrypts every regular file in `input`, in name order, and prints the
/// SHA-256 of each plaintext (used by the upgrade drill).
fn digest(
    keys: &Keys,
    held: &[String],
    policy_name: &str,
    input: &Path,
    results: &mut Vec<bool>,
) -> Result<(), Setup> {
    let decryptor = Decryptor::with_policy(keys.provider(held)?, policy(policy_name)?);
    let mut files: Vec<PathBuf> = std::fs::read_dir(input)
        .map_err(|e| Setup(format!("cannot read {}: {e}", input.display())))?
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .collect();
    files.sort();
    for path in files {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let line = match std::fs::read(&path) {
            Err(_) => serde_json::json!({ "name": name, "result": "error" }),
            Ok(object) => match decryptor.decrypt(&object) {
                Err(e) => serde_json::json!({ "name": name, "result": e.vector_name() }),
                Ok(pt) => {
                    let sum: String = Sha256::digest(&pt)
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    serde_json::json!({ "name": name, "result": "ok", "sha256": sum })
                }
            },
        };
        results.push(line["result"] == "ok");
        println!("{line}");
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first() else {
        return usage();
    };
    if !matches!(
        command.as_str(),
        "encrypt" | "rewrap" | "transform" | "reencrypt" | "decrypt" | "digest"
    ) || !(args.len() - 1).is_multiple_of(2)
    {
        return usage();
    }
    let mut opts: HashMap<&str, &str> = HashMap::new();
    for pair in args[1..].chunks(2) {
        let Some(key) = pair[0].strip_prefix("--") else {
            return usage();
        };
        opts.insert(key, &pair[1]);
    }
    let path = |k: &str| opts.get(k).map(PathBuf::from);
    let Some(keys_path) = path("keys") else {
        return usage();
    };
    let cases_path = path("cases");
    if command != "digest" && cases_path.is_none() {
        return usage();
    }
    let mut results = Vec::new();
    let mut run = || -> Result<(), Setup> {
        let keys = Keys::load(&keys_path)?;
        let input = path("in");
        if command == "digest" {
            let (Some(input), Some(held), Some(policy_name)) =
                (input, opts.get("decrypt-with"), opts.get("policy"))
            else {
                return Err(Setup(USAGE.into()));
            };
            let held: Vec<String> = held
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            return digest(&keys, &held, policy_name, &input, &mut results);
        }
        let all = read_json(cases_path.as_ref().ok_or_else(|| Setup(USAGE.into()))?)?;
        match command.as_str() {
            "encrypt" => {
                let out = path("out").ok_or_else(|| Setup(USAGE.into()))?;
                encrypt(&keys, &all, &out, &mut results)
            }
            "decrypt" => {
                let set = opts.get("set").copied().unwrap_or("");
                let input = input.ok_or_else(|| Setup(USAGE.into()))?;
                if set != "encrypt" && !UPGRADES.contains(&set) {
                    return Err(Setup(USAGE.into()));
                }
                decrypt(&keys, &all, set, &input, &mut results)
            }
            operation => {
                let (Some(input), Some(out)) = (input, path("out")) else {
                    return Err(Setup(USAGE.into()));
                };
                upgrade(&keys, &all, operation, &input, &out, &mut results)
            }
        }
    };
    match run() {
        Err(Setup(msg)) => {
            eprintln!("post-interop: {msg}");
            ExitCode::from(2)
        }
        Ok(()) if results.iter().all(|ok| *ok) => ExitCode::SUCCESS,
        Ok(()) => ExitCode::FAILURE,
    }
}
