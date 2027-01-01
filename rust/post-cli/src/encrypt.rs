// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! `post encrypt` (ADR 0050): encrypts a file or standard input to the
//! recipient keys of one or more JWK Sets, optionally signed. Writers
//! produce only Active suites (ADR 0036) and format 0 unless this build has
//! the `unstable-format-1` feature (ADR 0039, ADR 0042).

use crate::keys::KeyRing;
use crate::output::{self, PendingFile, check_free, file_arg};
use crate::{Args, parse_format, parse_options, plan};
use post_envelope::{Encryptor, LocalKeyProvider, SignatureSuite};
use serde_json::json;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;
use zeroize::Zeroizing;

const VALUES: [&str; 6] = ["psks", "sign", "chunk-size-exp", "format", "in", "out"];
const LISTS: [&str; 1] = ["recipients"];
const FLAGS: [&str; 1] = ["force"];

/// The size of the buffer plaintext passes through.
const BUFFER: usize = 1 << 16;

/// The encryptor for the options: every recipient key of the `--recipients`
/// sets, with its PSK, and the signer of `--sign`; and that signer's suite.
fn encryptor(args: &Args) -> Result<(Encryptor, Option<SignatureSuite>), String> {
    let sets = args.list("recipients");
    if sets.is_empty() {
        return Err("--recipients is required".into());
    }
    let ring = KeyRing::load_sets(sets, args.get("psks").map(Path::new))?;
    if ring.recipients.is_empty() {
        return Err("the --recipients files hold no recipient key".into());
    }
    let mut provider = LocalKeyProvider::new();
    for (id, r) in &ring.recipients {
        provider.add_recipient_public_key(r.public.clone());
        match &r.psk {
            Some(psk) => {
                provider.add_pre_shared_key(id.clone(), psk.clone());
            }
            None if r.public.suite().uses_psk() => {
                return Err(format!(
                    "recipient {} uses a PSK suite; give its PSK in --psks",
                    plan::kid(id)
                ));
            }
            None => {}
        }
    }
    let mut builder = Encryptor::builder()
        .recipients(ring.recipients.keys().cloned())
        .format_version(parse_format(args)?);
    if let Some(s) = args.get("chunk-size-exp") {
        let exp = s
            .parse::<u8>()
            .map_err(|_| format!("--chunk-size-exp {s}: not a number"))?;
        builder = builder.chunk_size_exp(exp);
    }
    let mut signature_suite = None;
    if let Some(path) = args.get("sign") {
        let signers = KeyRing::load(Path::new(path), None)?;
        let mut private = signers.signers.values().filter_map(|s| s.private.clone());
        let key = match (private.next(), private.next()) {
            (Some(k), None) => k,
            _ => {
                return Err(format!(
                    "--sign {path}: the file must hold exactly one signer private key \
                     (ML-DSA-87 or SLH-DSA-SHAKE-256s)"
                ));
            }
        };
        signature_suite = Some(key.suite());
        builder = builder.signer(key.key_id().clone());
        provider.add_signer_private_key(key);
    }
    let encryptor = builder
        .build(&provider)
        .map_err(|e| format!("cannot encrypt to these keys: {e}"))?;
    Ok((encryptor, signature_suite))
}

pub fn run(args: &[String]) -> Result<ExitCode, String> {
    let args = parse_options(args, &VALUES, &LISTS, &FLAGS)?;
    let out = file_arg(args.get("out"));
    let force = args.flag("force");
    if force && out.is_none() {
        return Err("--force needs --out FILE".into());
    }
    let (encryptor, signature_suite) = encryptor(&args)?;
    if let Some(dest) = out {
        check_free(dest, force)?;
    }
    let mut input: Box<dyn Read> = match file_arg(args.get("in")) {
        Some(p) => Box::new(
            File::open(p).map_err(|e| format!("cannot open {}: {}", p.display(), e.kind()))?,
        ),
        None => output::stdin(),
    };
    let mut pending = out
        .map(|dest| PendingFile::create(dest, false))
        .transpose()?;
    let sink: Box<dyn Write + '_> = match &mut pending {
        Some(p) => Box::new(p.file()),
        None => output::stdout(),
    };

    let write_failed = |e: std::io::Error| match out {
        Some(p) => format!("cannot write {}: {}", p.display(), e.kind()),
        None => format!("cannot write to standard output: {}", e.kind()),
    };
    let mut writer = encryptor.writer(sink).map_err(write_failed)?;
    let mut buf = Zeroizing::new(vec![0u8; BUFFER]);
    loop {
        let n = match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("cannot read the input: {}", e.kind())),
        };
        writer.write_all(&buf[..n]).map_err(write_failed)?;
    }
    // The signature is made last, so the wait starts here.
    if let Some(note) = signature_suite.and_then(output::slow_signing) {
        output::say_err(format_args!("{note} per object"));
    }
    let mut sink = writer.finish().map_err(write_failed)?;
    sink.flush().map_err(write_failed)?;
    drop(sink);

    let report = json!({
        "result": "ok",
        "format_major": encryptor.format_version().major(),
        "content_suite": format!("0x{:04x}", encryptor.content_suite().id()),
        "chunk_size_exp": encryptor.chunk_size_exp(),
        "recipients": encryptor.recipient_key_ids().iter().map(plan::kid).collect::<Vec<_>>(),
        "signer": encryptor.signer_key_id().map(plan::kid),
    });
    match pending {
        Some(p) => {
            p.commit(force)?;
            output::say(report);
        }
        None => output::say_err(report),
    }
    Ok(ExitCode::SUCCESS)
}
