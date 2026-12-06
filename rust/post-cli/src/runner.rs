// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! `post upgrade run`: applies the plan object by object (spec section 12.6,
//! ADR 0042).
//!
//! For each object that needs an upgrade:
//!
//! 1. the journal records the start and the plan;
//! 2. the source is read once to compute the SHA-384 of its plaintext;
//! 3. the operations run in turn, each from the previous file into a new
//!    temporary file next to the object;
//! 4. the result is read back with a target recipient's key, its header is
//!    checked against the target, and its plaintext digest must equal the
//!    source's;
//! 5. the result is synced and renamed over the object (atomic on one file
//!    system), and the directory is synced;
//! 6. the audit log and the journal record the outcome.
//!
//! A failure at any step removes the temporary files and leaves the object
//! untouched. After an interruption, a new run removes stray temporary files
//! and plans again: every object is either the original or the verified new
//! version, so finished objects are skipped and the rest redone.

use crate::keys::KeyRing;
use crate::plan::{Entry, Op, STATE_DIR, TEMP_MARKER, Target, assess, describe};
use post_envelope::{
    ConfigError, Decryptor, Encryptor, Error, FormatVersion, HeaderInfo, Inspector, KeyId,
    LocalKeyProvider, Policy, Upgrader,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

/// Where a test run stops, simulating a crash (`--test-stop`, hidden).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// After this many objects have been fully upgraded.
    Objects(usize),
    /// In the first upgraded object, after its journal start entry.
    Started,
    /// In the first upgraded object, after its temporary files are written.
    Written,
    /// In the first upgraded object, after verification.
    Verified,
    /// In the first upgraded object, after the rename, before the audit log.
    Renamed,
}

impl Stop {
    pub fn parse(s: &str) -> Option<Stop> {
        Some(match s {
            "after-start" => Stop::Started,
            "after-write" => Stop::Written,
            "after-verify" => Stop::Verified,
            "after-rename" => Stop::Renamed,
            _ => Stop::Objects(s.strip_prefix("after-objects:")?.parse().ok()?),
        })
    }
}

/// The exit status of a run stopped by `--test-stop`.
pub const STOPPED: u8 = 3;

pub struct Options<'a> {
    pub store: &'a Path,
    pub audit_log: PathBuf,
    pub operator: String,
    pub stop: Option<Stop>,
    /// Corrupt each result before verification (`--test-corrupt`, hidden).
    pub corrupt: bool,
}

/// The current UTC time as RFC 3339, to the second.
pub fn now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// An append-only JSON-lines file, synced after every line.
struct Log(File);

impl Log {
    fn open(path: &Path) -> Result<Log, String> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map(Log)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))
    }

    fn append(&mut self, line: &Value) -> Result<(), String> {
        let mut text = line.to_string();
        text.push('\n');
        self.0
            .write_all(text.as_bytes())
            .and_then(|()| self.0.sync_data())
            .map_err(|e| format!("cannot write a log: {e}"))
    }
}

fn journal_path(store: &Path) -> PathBuf {
    store.join(STATE_DIR).join("journal.jsonl")
}

/// The journal's start entries without a matching end: objects a previous
/// run was interrupted in.
fn interrupted(store: &Path) -> BTreeMap<String, Value> {
    let mut open = BTreeMap::new();
    let Ok(text) = std::fs::read_to_string(journal_path(store)) else {
        return open;
    };
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue; // a torn last line after a crash
        };
        let Some(path) = v["path"].as_str() else {
            continue;
        };
        if v["event"] == "start" {
            open.insert(path.to_string(), v);
        } else {
            open.remove(path);
        }
    }
    open
}

/// Removes the runner's temporary files left in the store.
fn remove_stray_temporaries(dir: &Path) -> io::Result<usize> {
    let mut removed = 0;
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let ty = e.file_type()?;
        if ty.is_dir() {
            removed += remove_stray_temporaries(&e.path())?;
        } else if ty.is_file() && e.file_name().to_string_lossy().contains(TEMP_MARKER) {
            std::fs::remove_file(e.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn temporary(path: &Path, step: usize) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(format!(".{name}{TEMP_MARKER}{}-{step}", std::process::id()))
}

/// A short, fixed description of a failure (never key material or content).
fn describe_io(e: &io::Error) -> String {
    if let Some(p) = Error::from_io(e) {
        format!("source {}", p.vector_name())
    } else if let Some(c) = ConfigError::from_io(e) {
        c.to_string()
    } else {
        format!("I/O: {}", e.kind())
    }
}

/// SHA-384 of the plaintext of the object in `path`, read under `policy`.
fn plaintext_digest(
    provider: &LocalKeyProvider,
    policy: Policy,
    path: &Path,
) -> Result<([u8; 48], Option<KeyId>), String> {
    let file = File::open(path).map_err(|e| format!("cannot open: {}", e.kind()))?;
    let mut reader = Decryptor::with_policy(provider, policy)
        .reader(BufReader::new(file))
        .map_err(|e| describe_io(&e))?;
    let mut hash = Sha384::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = reader.read(&mut buf).map_err(|e| describe_io(&e))?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    if !reader.is_complete() {
        return Err("the object did not complete".into());
    }
    Ok((hash.finalize().into(), reader.verified_signer().cloned()))
}

/// Runs one operation from `source` into a new file `out`.
fn apply(
    upgrader: &Upgrader<&LocalKeyProvider>,
    op: Op,
    source: &Path,
    out: &Path,
    target: &Target,
    info: &HeaderInfo,
    sign: Option<&KeyId>,
) -> Result<(), String> {
    let input =
        BufReader::new(File::open(source).map_err(|e| format!("cannot open: {}", e.kind()))?);
    let file =
        File::create(out).map_err(|e| format!("cannot create a temporary file: {}", e.kind()))?;
    let mut sink = BufWriter::new(file);
    let recipients: Vec<KeyId> = target.recipients.iter().cloned().collect();
    let result = match op {
        Op::Rewrap => upgrader.rewrap(input, &mut sink, &recipients, sign),
        Op::Transform => upgrader.transform(input, &mut sink, target.format, sign),
        Op::Reencrypt => {
            let mut b = Encryptor::builder()
                .recipients(recipients)
                .content_suite(target.content_suite)
                .chunk_size_exp(target.chunk_size_exp.unwrap_or(info.chunk_size_exp))
                .format_version(target.format);
            if let Some(s) = sign {
                b = b.signer(s.clone());
            }
            let encryptor = b.build(upgrader.provider()).map_err(|e| e.to_string())?;
            upgrader.reencrypt(input, &mut sink, &encryptor)
        }
    };
    result.map_err(|e| describe_io(&e))?;
    let file = sink
        .into_inner()
        .map_err(|e| format!("cannot write a temporary file: {}", e.error().kind()))?;
    file.sync_all()
        .map_err(|e| format!("cannot sync a temporary file: {}", e.kind()))
}

/// Checks the result's header against the target and reads it back with a
/// target recipient's key; its plaintext digest must equal the source's.
fn verify(
    ring: &KeyRing,
    target: &Target,
    result: &Path,
    source_digest: &[u8; 48],
) -> Result<HeaderInfo, String> {
    let file = File::open(result).map_err(|e| format!("cannot open: {}", e.kind()))?;
    let info = Inspector::inspect_reader(BufReader::new(file))
        .map_err(|_| "verification: the result's header does not parse".to_string())?;
    let recipients: Vec<KeyId> = info.recipients.iter().map(|r| r.key_id.clone()).collect();
    if FormatVersion::from_major(info.format_major) != Some(target.format)
        || info.content_suite != target.content_suite
        || recipients
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            != target.recipients
        || info.signature.as_ref().map(|s| &s.key_id) != target.signer.as_ref()
    {
        return Err("verification: the result does not match the target".into());
    }
    let provider = ring.verification_provider(&recipients);
    let (digest, signer) = plaintext_digest(&provider, Policy::upgrade_source(), result)
        .map_err(|e| format!("verification: {e}"))?;
    if &digest != source_digest {
        return Err("verification: the plaintext differs".into());
    }
    if signer.as_ref() != target.signer.as_ref() {
        return Err("verification: the signature did not verify".into());
    }
    Ok(info)
}

fn sync_dir(path: &Path) {
    if let Some(dir) = path.parent()
        && let Ok(d) = File::open(dir)
    {
        let _ = d.sync_all();
    }
}

/// Upgrades one object; returns the new header.
#[allow(clippy::too_many_arguments)]
fn upgrade_one(
    ring: &KeyRing,
    provider: &LocalKeyProvider,
    target: &Target,
    entry: &Entry,
    info: &HeaderInfo,
    ops: &[Op],
    opts: &Options,
    first: bool,
) -> Result<HeaderInfo, String> {
    let stop_here = |s: Stop| first && opts.stop == Some(s);
    if stop_here(Stop::Started) {
        std::process::exit(i32::from(STOPPED));
    }
    let (source_digest, _) = plaintext_digest(provider, Policy::upgrade_source(), &entry.path)?;
    let upgrader = Upgrader::new(provider);
    let mut temporaries = Vec::new();
    let result = (|| {
        let mut current = entry.path.clone();
        for (i, op) in ops.iter().enumerate() {
            let out = temporary(&entry.path, i);
            temporaries.push(out.clone());
            // Only the last operation signs; the earlier ones are unsigned.
            let sign = if i + 1 == ops.len() {
                target.signer.as_ref()
            } else {
                None
            };
            apply(&upgrader, *op, &current, &out, target, info, sign)?;
            current = out;
        }
        if stop_here(Stop::Written) {
            std::process::exit(i32::from(STOPPED));
        }
        if opts.corrupt {
            let mut bytes = std::fs::read(&current).map_err(|e| e.kind().to_string())?;
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            std::fs::write(&current, bytes).map_err(|e| e.kind().to_string())?;
        }
        let new_info = verify(ring, target, &current, &source_digest)?;
        if stop_here(Stop::Verified) {
            std::process::exit(i32::from(STOPPED));
        }
        std::fs::rename(&current, &entry.path)
            .map_err(|e| format!("cannot replace the object: {}", e.kind()))?;
        sync_dir(&entry.path);
        Ok(new_info)
    })();
    for t in &temporaries {
        let _ = std::fs::remove_file(t);
    }
    if result.is_ok() && stop_here(Stop::Renamed) {
        std::process::exit(i32::from(STOPPED));
    }
    result
}

/// Runs the upgrade; returns the process exit status.
pub fn run(ring: &KeyRing, target: &Target, opts: &Options) -> Result<u8, String> {
    let open_before = interrupted(opts.store);
    remove_stray_temporaries(opts.store)
        .map_err(|e| format!("cannot clean temporary files: {e}"))?;
    let mut journal = Log::open(&journal_path(opts.store))?;
    let mut audit = Log::open(&opts.audit_log)?;
    let provider = ring.provider();

    let mut entries = crate::plan::walk(opts.store)?;
    // Withdrawn or retired suites first (spec section 12.6).
    entries.sort_by_key(|e| !e.info.as_ref().is_some_and(|i| assess(i, target).priority));
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut upgraded = 0usize;
    let mut failed = false;
    for entry in &entries {
        let Some(info) = &entry.info else {
            *counts.entry("not_post").or_default() += 1;
            println!("{}", json!({ "path": entry.name, "result": "not-post" }));
            continue;
        };
        let a = assess(info, target);
        let base = json!({
            "time": now(),
            "operator": opts.operator,
            "path": entry.name,
            "source": describe(info),
        });
        if a.ops.is_empty() {
            let result = if let Some(start) = open_before.get(&entry.name) {
                // Renamed before the interruption; finish its records.
                let mut line = base.clone();
                line["result"] = Value::from("upgraded (finished after an interruption)");
                line["source"] = start["source"].clone();
                line["operations"] = start["operations"].clone();
                line["new"] = describe(info);
                audit.append(&line)?;
                journal.append(&json!({ "time": now(), "path": entry.name, "event": "end", "result": "recovered" }))?;
                "recovered"
            } else {
                "unchanged"
            };
            *counts.entry(result).or_default() += 1;
            println!("{}", json!({ "path": entry.name, "result": result }));
            continue;
        }
        let ops: Vec<&str> = a.ops.iter().map(|o| o.name()).collect();
        if let Some(why) = a.blocked {
            *counts.entry("blocked").or_default() += 1;
            failed = true;
            let mut line = base.clone();
            line["operations"] = json!(ops);
            line["result"] = Value::from(format!("blocked: {why}"));
            audit.append(&line)?;
            println!(
                "{}",
                json!({ "path": entry.name, "result": "blocked", "reason": why })
            );
            continue;
        }
        let mut start = base.clone();
        start["event"] = Value::from("start");
        start["operations"] = json!(ops);
        start["priority"] = Value::from(a.priority);
        journal.append(&start)?;
        let outcome = upgrade_one(
            ring,
            &provider,
            target,
            entry,
            info,
            &a.ops,
            opts,
            upgraded == 0,
        );
        let mut line = base.clone();
        line["operations"] = json!(ops);
        line["target"] = json!({
            "format_major": target.format.major(),
            "content_suite": format!("0x{:04x}", target.content_suite.id()),
            "recipients": target.recipients.iter().map(crate::plan::kid).collect::<Vec<_>>(),
            "signer": target.signer.as_ref().map(crate::plan::kid),
        });
        match outcome {
            Ok(new_info) => {
                line["result"] = Value::from("upgraded");
                line["new"] = describe(&new_info);
                audit.append(&line)?;
                journal.append(&json!({ "time": now(), "path": entry.name, "event": "end", "result": "upgraded" }))?;
                *counts.entry("upgraded").or_default() += 1;
                upgraded += 1;
                println!(
                    "{}",
                    json!({ "path": entry.name, "result": "upgraded", "operations": ops, "priority": a.priority })
                );
                if opts.stop == Some(Stop::Objects(upgraded)) {
                    return Ok(STOPPED);
                }
            }
            Err(why) => {
                failed = true;
                line["result"] = Value::from(format!("failed: {why}"));
                audit.append(&line)?;
                journal.append(&json!({ "time": now(), "path": entry.name, "event": "end", "result": "failed" }))?;
                *counts.entry("failed").or_default() += 1;
                println!(
                    "{}",
                    json!({ "path": entry.name, "result": "failed", "operations": ops, "reason": why })
                );
            }
        }
    }
    println!("{}", json!({ "summary": counts }));
    Ok(u8::from(failed))
}
