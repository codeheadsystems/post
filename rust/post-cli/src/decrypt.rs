// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! `post decrypt` (ADR 0050, spec section 7.2).
//!
//! The library opens the object first, so the header MAC has verified
//! before any plaintext exists, and it returns plaintext only from chunks
//! whose tags verified, holding back the final chunk until the signature
//! (when verified) has verified.
//!
//! - To a file: the plaintext goes to a private temporary file next to the
//!   destination, which gets its name only after the final chunk has
//!   verified; on any failure it is removed.
//! - To standard output: each verified chunk is written as it arrives. A
//!   failure after that leaves a verified prefix in the output, so only exit
//!   status 0 means the object was complete and authentic.

use crate::keys::KeyRing;
use crate::output::{self, PendingFile, check_free, file_arg};
use crate::{parse_options, plan};
use post_envelope::{
    ContentSuite, Decryptor, Error, LocalKeyProvider, Policy, SignatureSuite, SuiteState, WrapSuite,
};
use serde_json::json;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use zeroize::Zeroizing;

const VALUES: [&str; 4] = ["psks", "policy", "in", "out"];
const LISTS: [&str; 2] = ["keys", "verify"];
const FLAGS: [&str; 1] = ["force"];

/// The size of the buffer plaintext passes through.
const BUFFER: usize = 1 << 16;

/// The exit status of an object that failed to read.
const OBJECT_FAILED: u8 = 1;

/// Printed after a failure once plaintext has gone to standard output.
const DISCARD: &str = "post: the plaintext already written to standard output is not a \
                       complete, authentic object; discard it";

/// `--policy`: a named reader policy (ADR 0032), with a required signature
/// when `--verify` is given.
fn policy(name: &str, require_signature: bool) -> Result<Policy, String> {
    let b = Policy::builder();
    let b = match name {
        "default" => b,
        "strict" => b.allowed_states(&[SuiteState::Active]),
        "cnsa" => b
            .wrap_suites(&[WrapSuite::Mlkem1024Base])
            .content_suites(&[ContentSuite::Aes256GcmStream])
            .signature_suites(&[SignatureSuite::MlDsa87]),
        _ => {
            return Err(format!(
                "--policy {name}: not a policy (default, strict or cnsa)"
            ));
        }
    };
    b.require_signature(require_signature)
        .build()
        .map_err(|e| format!("--policy {name}: {e}"))
}

/// The key provider: the recipient private keys (with their PSKs) of
/// `--keys`, and the verification keys of `--verify` if given, else those of
/// `--keys`.
fn provider(
    keys: &[String],
    psks: Option<&Path>,
    verify: &[String],
) -> Result<LocalKeyProvider, String> {
    if keys.is_empty() {
        return Err("--keys is required".into());
    }
    let ring = KeyRing::load_sets(keys, psks)?;
    let mut provider = LocalKeyProvider::new();
    let mut held = false;
    for (id, r) in &ring.recipients {
        if let Some(k) = &r.private {
            held = true;
            provider.add_recipient_private_key(k.clone());
            if let Some(psk) = &r.psk {
                provider.add_pre_shared_key(id.clone(), psk.clone());
            }
        }
    }
    if !held {
        return Err("the --keys files hold no recipient private key".into());
    }
    let signers = if verify.is_empty() {
        ring.signers
    } else {
        let v = KeyRing::load_sets(verify, None)?;
        if v.signers.is_empty() {
            return Err("the --verify files hold no ML-DSA-87 key".into());
        }
        v.signers
    };
    for s in signers.values() {
        provider.add_signer_public_key(s.public.clone());
    }
    Ok(provider)
}

/// Reports a failure to read the object: one fixed message per error type
/// (ADR 0031) and exit status 1, or, for an I/O error of the input, a setup
/// error.
fn object_failed(e: &io::Error, wrote_to_stdout: bool) -> Result<ExitCode, String> {
    let Some(error) = Error::from_io(e) else {
        let mut message = format!("cannot read the input: {}", e.kind());
        if wrote_to_stdout {
            message = format!("{message}\n{DISCARD}");
        }
        return Err(message);
    };
    output::say_err(error);
    if wrote_to_stdout {
        output::say_err(DISCARD);
    }
    Ok(ExitCode::from(OBJECT_FAILED))
}

/// Reports a failure to write the plaintext: a setup error (exit status 2).
/// When the output is standard output and plaintext may already have gone
/// to it, the reminder to discard it follows (ADR 0050). Printed here rather
/// than returned, so that a standard error that cannot be written to does
/// not change the exit status.
fn output_failed(out: Option<&Path>, e: &io::Error, wrote: bool) -> Result<ExitCode, String> {
    match out {
        Some(p) => Err(format!("cannot write {}: {}", p.display(), e.kind())),
        None => {
            output::say_err(format!(
                "post: cannot write to standard output: {}",
                e.kind()
            ));
            if wrote {
                output::say_err(DISCARD);
            }
            Ok(ExitCode::from(2))
        }
    }
}

pub fn run(args: &[String]) -> Result<ExitCode, String> {
    let args = parse_options(args, &VALUES, &LISTS, &FLAGS)?;
    let out = file_arg(args.get("out"));
    let force = args.flag("force");
    if force && out.is_none() {
        return Err("--force needs --out FILE".into());
    }
    let verify = args.list("verify");
    let policy = policy(args.get("policy").unwrap_or("default"), !verify.is_empty())?;
    let provider = provider(args.list("keys"), args.get("psks").map(Path::new), verify)?;
    if let Some(dest) = out {
        check_free(dest, force)?;
    }
    let input: Box<dyn Read> = match file_arg(args.get("in")) {
        Some(p) => Box::new(
            File::open(p).map_err(|e| format!("cannot open {}: {}", p.display(), e.kind()))?,
        ),
        None => output::stdin(),
    };

    // Parses the header, applies the policy, opens a stanza and verifies the
    // header MAC; no plaintext exists before this succeeds.
    let decryptor = Decryptor::with_policy(&provider, policy);
    let mut reader = match decryptor.reader(BufReader::new(input)) {
        Ok(r) => r,
        Err(e) => return object_failed(&e, false),
    };

    let mut pending = out
        .map(|dest| PendingFile::create(dest, true))
        .transpose()?;
    let mut sink: Box<dyn Write + '_> = match &mut pending {
        Some(p) => Box::new(p.file()),
        None => output::stdout(),
    };
    let mut buf = Zeroizing::new(vec![0u8; BUFFER]);
    // Whether plaintext may have reached the output: set before each write,
    // since a write that fails may have written part of its buffer.
    let mut wrote = false;
    loop {
        // Only plaintext of a chunk whose tag verified (spec section 7.2).
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => return object_failed(&e, out.is_none() && wrote),
        };
        wrote = true;
        if let Err(e) = sink.write_all(&buf[..n]) {
            return output_failed(out, &e, wrote);
        }
    }
    if !reader.is_complete() {
        // End of stream is reported only after the final chunk verifies.
        return object_failed(&Error::Authentication.into(), out.is_none() && wrote);
    }
    if let Err(e) = sink.flush() {
        return output_failed(out, &e, wrote);
    }
    drop(sink);

    let signature = match (reader.declared_signer(), reader.verified_signer()) {
        (None, _) => "none",
        (Some(_), Some(_)) => "verified",
        (Some(_), None) => "not verified",
    };
    let report = json!({
        "result": "ok",
        "signature": signature,
        "signer": reader.declared_signer().map(plan::kid),
    });
    match pending {
        Some(p) => {
            // Named only now: the final chunk (and signature) verified.
            p.commit(force)?;
            output::say(report);
        }
        None => output::say_err(report),
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policies_match_the_library_presets() {
        assert_eq!(policy("default", false), Ok(Policy::defaults()));
        assert_eq!(policy("strict", false), Ok(Policy::strict()));
        assert_eq!(policy("cnsa", false), Ok(Policy::cnsa()));
        assert_eq!(
            policy("default", true),
            Ok(Policy::named("require-signature").expect("named"))
        );
        assert!(policy("cnsa", true).expect("cnsa").requires_signature());
        for bad in ["upgrade-source", "allow-experimental", "", "Default"] {
            assert!(policy(bad, false).is_err(), "{bad}");
        }
    }
}
