// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! `post upgrade run`: applies the plan object by object (spec section 12.6,
//! ADR 0042).
//!
//! A run holds an exclusive lock on the store for its whole duration. For
//! each object that needs an upgrade:
//!
//! 1. the journal records the start and the plan;
//! 2. the object's identity (device, inode, size, modification time) is
//!    recorded, and the source is read once to compute the SHA-384 of its
//!    plaintext; a signed source that will be re-signed must verify;
//! 3. the operations run in turn, each from the previous file into a new
//!    temporary file next to the object (created exclusively, mode 0600);
//! 4. the result is read back with a target recipient's key, its header is
//!    checked against the target, and its plaintext digest must equal the
//!    source's;
//! 5. the result takes the object's owner and permissions, the object's
//!    identity and the temporary file's are checked again, the result is
//!    renamed over the object (atomic on one file system), and the directory
//!    is synced;
//! 6. the audit log and the journal record the outcome.
//!
//! A failure at any step removes the temporary files and leaves the object
//! untouched. After an interruption, a new run removes stray temporary files
//! (only names of the exact pattern the runner creates) and plans again:
//! every object is either the original or the verified new version, so
//! finished objects are skipped and the rest redone.

use crate::keys::KeyRing;
use crate::output::{say, say_err, slow_signing};
use crate::plan::{
    Entry, Kind, Op, STATE_DIR, Target, assess, describe, is_temporary, kid, refusal,
    temporary_name,
};
use crate::state;
use post_envelope::{
    ConfigError, Decryptor, Encryptor, Error, FormatVersion, HeaderInfo, Inspector, KeyId,
    LocalKeyProvider, Policy, SuiteState, Upgrader,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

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

/// Test-only failure hooks (hidden options). Each can only make the run stop
/// early or make an object fail; none changes what a successful run writes.
#[derive(Debug, Clone, Copy, Default)]
pub struct TestHooks {
    /// `--test-stop`: exit (status 3) at this point, leaving the lock behind
    /// as a crash would.
    pub stop: Option<Stop>,
    /// `--test-corrupt`: flip the last bit of each result before verification.
    pub corrupt: bool,
    /// `--test-substitute`: replace each result by a valid object with other
    /// plaintext before verification.
    pub substitute: bool,
    /// `--test-touch-source`: change the source's modification time after
    /// verification, as a concurrent writer would.
    pub touch_source: bool,
}

pub struct Options<'a> {
    pub store: &'a Path,
    pub audit_log: PathBuf,
    pub operator: String,
    pub hooks: TestHooks,
}

/// The current UTC time as RFC 3339, to the second.
pub fn now() -> String {
    let secs = SystemTime::now()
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

/// The store's lock file.
pub fn lock_path(store: &Path) -> PathBuf {
    store.join(STATE_DIR).join("lock")
}

/// The most of a lock file that is read; `post` writes far less.
const MAX_LOCK_LENGTH: u64 = 4096;

/// The exclusive lock of a run, released when dropped. A run that crashes
/// (or stops through `--test-stop`) leaves the file behind.
struct Lock {
    path: PathBuf,
    file: File,
}

impl Drop for Lock {
    fn drop(&mut self) {
        // Only this run's own lock, never a file put in its place.
        if state::names(&self.path, &self.file) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The text of the lock file, or `None` if there is none (any more).
fn read_lock(path: &Path) -> Result<Option<String>, String> {
    let Some(file) = state::open_existing(path)? else {
        return Ok(None);
    };
    let mut text = Vec::new();
    file.take(MAX_LOCK_LENGTH)
        .read_to_end(&mut text)
        .map_err(|e| format!("cannot read the lock {}: {e}", path.display()))?;
    Ok(Some(String::from_utf8_lossy(&text).into_owned()))
}

fn hostname() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
}

/// Whether a process is running, where the platform can tell (Linux `/proc`).
fn process_running(pid: u64) -> Option<bool> {
    Path::new("/proc/self")
        .exists()
        .then(|| Path::new(&format!("/proc/{pid}")).exists())
}

/// Takes the store's lock: `.post-upgrade/lock`, created exclusively and
/// holding the process ID, the host and the start time. A lock left by a run
/// that crashed on this host (its process no longer runs) is taken over; any
/// other lock refuses the run. Returns the lock and a note if a stale lock
/// was taken over.
fn acquire_lock(store: &Path) -> Result<(Lock, Option<String>), String> {
    let path = lock_path(store);
    state::create_directory(store)?;
    let mut note = None;
    for _ in 0..2 {
        if let Some(mut file) = state::create_new(&path)? {
            let me = json!({
                "pid": std::process::id(),
                "host": hostname(),
                "started": now(),
            });
            file.write_all(format!("{me}\n").as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|e| format!("cannot write the lock {}: {e}", path.display()))?;
            return Ok((Lock { path, file }, note));
        }
        let Some(text) = read_lock(&path)? else {
            continue; // released since
        };
        let held: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let stale = match (held["pid"].as_u64(), held["host"].as_str(), hostname()) {
            (Some(pid), Some(host), Some(me)) if host == me => process_running(pid) == Some(false),
            _ => false,
        };
        // Take over only the lock that was judged stale.
        if stale && read_lock(&path)?.as_ref() == Some(&text) {
            std::fs::remove_file(&path)
                .map_err(|e| format!("cannot remove the stale lock {}: {e}", path.display()))?;
            note = Some(format!(
                "took over the lock of process {} on this host, which no longer runs",
                held["pid"]
            ));
            continue;
        }
        return Err(format!(
            "another run holds the store's lock {} ({}); if no run is active, remove that \
             file and run again",
            path.display(),
            text.trim()
        ));
    }
    Err(format!("cannot take the lock {}", path.display()))
}

/// The journal's start entries without a matching end: objects a previous
/// run was interrupted in. Reads the journal as opened for this run.
fn interrupted(mut journal: &File) -> BTreeMap<String, Value> {
    let mut open = BTreeMap::new();
    let mut text = String::new();
    if journal.read_to_string(&mut text).is_err() {
        return open;
    }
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

/// Removes the runner's temporary files (names of the exact pattern only)
/// left in the store; returns their paths relative to the store.
fn remove_stray_temporaries(dir: &Path, prefix: &str) -> io::Result<Vec<String>> {
    let mut removed = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let ty = e.file_type()?;
        let file_name = e.file_name().to_string_lossy().into_owned();
        let name = if prefix.is_empty() {
            file_name.clone()
        } else {
            format!("{prefix}/{file_name}")
        };
        if ty.is_dir() {
            removed.extend(remove_stray_temporaries(&e.path(), &name)?);
        } else if ty.is_file() && is_temporary(&file_name) {
            std::fs::remove_file(e.path())?;
            removed.push(name);
        }
    }
    Ok(removed)
}

fn temporary(path: &Path, step: usize) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(temporary_name(&name, std::process::id(), step))
}

/// Creates a temporary file exclusively (never following or reusing an
/// existing name, including a symbolic link), readable by its owner only.
/// The handle is what the runner reads the result back from and changes the
/// owner and mode of, whatever its name leads to by then.
fn create_temporary(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// What identifies the object's content on disk: if any of these changes
/// between reading the source and replacing it, someone else wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Identity {
    device: u64,
    inode: u64,
    size: u64,
    modified: Option<SystemTime>,
    /// The hard link count: a link made during the upgrade would be split.
    links: u64,
}

fn identity(meta: &Metadata) -> Identity {
    #[cfg(unix)]
    let (device, inode, links) = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino(), meta.nlink())
    };
    #[cfg(not(unix))]
    let (device, inode, links) = (0, 0, 1);
    Identity {
        device,
        inode,
        size: meta.len(),
        modified: meta.modified().ok(),
        links,
    }
}

/// Opens the object and records what identifies it. What is then read is this
/// file, even if its name comes to lead elsewhere.
fn open_source(path: &Path) -> Result<(File, Metadata), String> {
    let original = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat the object: {}", e.kind()))?;
    if !original.is_file() {
        return Err("the object is no longer a regular file".into());
    }
    let links = identity(&original).links;
    if links > 1 {
        return Err(format!(
            "the object has {links} hard links; replacing it would split them"
        ));
    }
    let source = File::open(path).map_err(|e| format!("cannot open: {}", e.kind()))?;
    let opened = source
        .metadata()
        .map_err(|e| format!("cannot stat the object: {}", e.kind()))?;
    if !opened.is_file() || identity(&opened) != identity(&original) {
        return Err("the object changed while it was being opened".into());
    }
    Ok((source, original))
}

/// Gives the result the original's owner and permissions. Fails rather than
/// leave the object with another owner. Works on the open file, never on its
/// name: a link put there would pass them on to its target.
fn keep_owner_and_mode(original: &Metadata, result: &File) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let now = result
            .metadata()
            .map_err(|e| format!("cannot stat the result: {}", e.kind()))?;
        if (now.uid(), now.gid()) != (original.uid(), original.gid()) {
            std::os::unix::fs::fchown(result, Some(original.uid()), Some(original.gid())).map_err(
                |e| {
                    format!(
                        "cannot give the result the object's owner {}:{} ({})",
                        original.uid(),
                        original.gid(),
                        e.kind()
                    )
                },
            )?;
        }
    }
    result.set_permissions(original.permissions()).map_err(|e| {
        format!(
            "cannot give the result the object's permissions: {}",
            e.kind()
        )
    })
}

/// Renames the result over the object, if the object is still the one that
/// was read and the temporary name is still the file the runner wrote.
fn replace(
    original: &Metadata,
    object: &Path,
    result: &File,
    temporary: &Path,
) -> Result<(), String> {
    let now = std::fs::symlink_metadata(object)
        .map_err(|e| format!("cannot stat the object: {}", e.kind()))?;
    if identity(&now) != identity(original) {
        return Err("the object changed while it was being upgraded; it was not replaced".into());
    }
    if !state::names(temporary, result) {
        return Err(
            "the temporary file was replaced by another writer; the object was not replaced".into(),
        );
    }
    std::fs::rename(temporary, object)
        .map_err(|e| format!("cannot replace the object: {}", e.kind()))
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

/// The upgrade source policy, also requiring a verified signature (spec
/// section 12.2: an upgrader that must not re-sign unchecked content).
fn checked_source_policy() -> Policy {
    Policy::builder()
        .allowed_states(&[
            SuiteState::Active,
            SuiteState::Deprecated,
            SuiteState::Retired,
            SuiteState::Withdrawn,
        ])
        .allow_experimental(true)
        .minimum_security_class(1)
        .require_signature(true)
        .build()
        .expect("a valid policy")
}

/// SHA-384 of the plaintext of the object in `file`, read under `policy`,
/// and the signer whose signature verified, if any.
fn plaintext_digest(
    provider: &LocalKeyProvider,
    policy: Policy,
    mut file: &File,
) -> Result<([u8; 48], Option<KeyId>), Error> {
    let fail = |e: &io::Error| Error::from_io(e).unwrap_or(Error::Format);
    file.rewind().map_err(|e| fail(&e))?;
    let mut reader = Decryptor::with_policy(provider, policy)
        .reader(BufReader::new(file))
        .map_err(|e| fail(&e))?;
    let mut hash = Sha384::new();
    // Plaintext passes through this buffer; it is erased when dropped.
    let mut buf = zeroize::Zeroizing::new(vec![0u8; 1 << 16]);
    loop {
        let n = reader.read(&mut buf).map_err(|e| fail(&e))?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    if !reader.is_complete() {
        return Err(Error::Authentication);
    }
    Ok((hash.finalize().into(), reader.verified_signer().cloned()))
}

/// The encryptor for re-encrypted objects (and the test substitute).
fn target_encryptor(
    provider: &LocalKeyProvider,
    target: &Target,
    chunk_size_exp: u8,
    sign: Option<&KeyId>,
) -> Result<Encryptor, String> {
    let mut b = Encryptor::builder()
        .recipients(target.recipients.iter().cloned())
        .content_suite(target.content_suite)
        .chunk_size_exp(chunk_size_exp)
        .format_version(target.format);
    if let Some(s) = sign {
        b = b.signer(s.clone());
    }
    b.build(provider).map_err(|e| e.to_string())
}

/// Runs one operation from `source` into the new file `out`, and returns that
/// file.
#[allow(clippy::too_many_arguments)]
fn apply(
    provider: &LocalKeyProvider,
    source_policy: Policy,
    op: Op,
    mut source: &File,
    out: &Path,
    target: &Target,
    info: &HeaderInfo,
    sign: Option<&KeyId>,
) -> Result<File, String> {
    let upgrader = Upgrader::new(provider).with_source_policy(source_policy);
    source
        .rewind()
        .map_err(|e| format!("cannot read: {}", e.kind()))?;
    let input = BufReader::new(source);
    let file = create_temporary(out)
        .map_err(|e| format!("cannot create a temporary file: {}", e.kind()))?;
    let mut sink = BufWriter::new(file);
    let recipients: Vec<KeyId> = target.recipients.iter().cloned().collect();
    let result = match op {
        Op::Rewrap => upgrader.rewrap(input, &mut sink, &recipients, sign),
        Op::Transform => upgrader.transform(input, &mut sink, target.format, sign),
        Op::Reencrypt => {
            let exp = target.chunk_size_exp.unwrap_or(info.chunk_size_exp);
            let encryptor = target_encryptor(provider, target, exp, sign)?;
            upgrader.reencrypt(input, &mut sink, &encryptor)
        }
    };
    result.map_err(|e| describe_io(&e))?;
    let file = sink
        .into_inner()
        .map_err(|e| format!("cannot write a temporary file: {}", e.error().kind()))?;
    file.sync_all()
        .map_err(|e| format!("cannot sync a temporary file: {}", e.kind()))?;
    Ok(file)
}

/// Checks the result's header against the target and reads it back with a
/// target recipient's key; its plaintext digest must equal the source's.
fn verify(
    ring: &KeyRing,
    target: &Target,
    mut result: &File,
    source_digest: &[u8; 48],
) -> Result<HeaderInfo, String> {
    result
        .rewind()
        .map_err(|e| format!("cannot read: {}", e.kind()))?;
    let info = Inspector::inspect_reader(BufReader::new(result))
        .map_err(|_| "verification: the result's header does not parse".to_string())?;
    let recipients: Vec<KeyId> = info.recipients.iter().map(|r| r.key_id.clone()).collect();
    if FormatVersion::from_major(info.format_major) != Some(target.format)
        || info.content_suite != target.content_suite
        || recipients.iter().cloned().collect::<BTreeSet<_>>() != target.recipients
        || info.signature.as_ref().map(|s| &s.key_id) != target.signer.as_ref()
    {
        return Err("verification: the result does not match the target".into());
    }
    let provider = ring.verification_provider(&recipients);
    let (digest, signer) = plaintext_digest(&provider, Policy::upgrade_source(), result)
        .map_err(|e| format!("verification: the result does not read back ({e})"))?;
    if &digest != source_digest {
        return Err("verification: the plaintext differs".into());
    }
    if signer.as_ref() != target.signer.as_ref() {
        return Err("verification: the signature did not verify".into());
    }
    Ok(info)
}

/// Syncs the directory that holds `path`, so the rename is durable.
fn sync_dir(path: &Path) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| "the object has no directory".to_string())?;
    File::open(dir).and_then(|d| d.sync_all()).map_err(|e| {
        format!(
            "the directory could not be synced after the rename ({})",
            e.kind()
        )
    })
}

/// What happened to one upgraded object.
struct Upgraded {
    info: HeaderInfo,
    /// For a signature dropped with `--drop-signatures`: whether it verified.
    dropped_signature: Option<&'static str>,
    /// A problem after the replace that did not undo it.
    warning: Option<String>,
}

/// The reason given when a signed source cannot be re-signed.
const UNVERIFIABLE: &str =
    "the object is signed, and its signature cannot be verified with the keys given";

/// Upgrades one object.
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
) -> Result<Upgraded, String> {
    let hooks = opts.hooks;
    let stop_here = |s: Stop| first && hooks.stop == Some(s);
    if stop_here(Stop::Started) {
        std::process::exit(i32::from(STOPPED));
    }
    let (source, original) = open_source(&entry.path)?;

    // A signed source is re-signed only if its signature verifies (spec 12.2).
    let signed = info.signature.is_some();
    let resign = signed && target.signer.is_some();
    let source_policy = if resign {
        checked_source_policy()
    } else {
        Policy::upgrade_source()
    };
    let (source_digest, verified) = plaintext_digest(provider, source_policy.clone(), &source)
        .map_err(|e| {
            if resign && matches!(e, Error::KeyUnavailable | Error::Authentication) {
                format!("{UNVERIFIABLE} (source {})", e.vector_name())
            } else {
                format!("source {}", e.vector_name())
            }
        })?;
    if resign && verified.is_none() {
        return Err(UNVERIFIABLE.into());
    }
    let dropped_signature = (signed && target.signer.is_none()).then(|| {
        if verified.is_some() {
            "verified"
        } else {
            "not verified"
        }
    });

    let mut temporaries = Vec::new();
    let result = (|| {
        let mut current = entry.path.clone();
        let mut file = source;
        for (i, op) in ops.iter().enumerate() {
            let out = temporary(&entry.path, i);
            temporaries.push(out.clone());
            // Only the last operation signs; the earlier ones are unsigned.
            let sign = if i + 1 == ops.len() {
                target.signer.as_ref()
            } else {
                None
            };
            // Only the first operation reads the source; later ones read
            // this run's own unsigned temporaries.
            let policy = if i == 0 {
                source_policy.clone()
            } else {
                Policy::upgrade_source()
            };
            file = apply(provider, policy, *op, &file, &out, target, info, sign)?;
            current = out;
        }
        if stop_here(Stop::Written) {
            std::process::exit(i32::from(STOPPED));
        }
        if hooks.corrupt {
            let mut bytes = std::fs::read(&current).map_err(|e| e.kind().to_string())?;
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            std::fs::write(&current, bytes).map_err(|e| e.kind().to_string())?;
        }
        if hooks.substitute {
            let encryptor = target_encryptor(
                provider,
                target,
                info.chunk_size_exp,
                target.signer.as_ref(),
            )?;
            let other = encryptor
                .encrypt(b"a substituted plaintext")
                .map_err(|e| describe_io(&e))?;
            std::fs::write(&current, other).map_err(|e| e.kind().to_string())?;
        }
        let new_info = verify(ring, target, &file, &source_digest)?;
        if stop_here(Stop::Verified) {
            std::process::exit(i32::from(STOPPED));
        }
        if hooks.touch_source {
            let later = SystemTime::now() + std::time::Duration::from_secs(3600);
            OpenOptions::new()
                .write(true)
                .open(&entry.path)
                .and_then(|f| f.set_modified(later))
                .map_err(|e| e.kind().to_string())?;
        }
        keep_owner_and_mode(&original, &file)?;
        // The content is synced already; this keeps its owner and mode too.
        file.sync_all()
            .map_err(|e| format!("cannot sync a temporary file: {}", e.kind()))?;
        replace(&original, &entry.path, &file, &current)?;
        let warning = sync_dir(&entry.path).err();
        Ok(Upgraded {
            info: new_info,
            dropped_signature,
            warning,
        })
    })();
    for t in &temporaries {
        let _ = std::fs::remove_file(t);
    }
    if result.is_ok() && stop_here(Stop::Renamed) {
        std::process::exit(i32::from(STOPPED));
    }
    result
}

/// Whether a run will try to upgrade this file: an object that needs an
/// operation and is not blocked.
fn will_upgrade(entry: &Entry, target: &Target) -> bool {
    entry.kind() == Kind::Object
        && entry.info.as_ref().is_some_and(|info| {
            let a = assess(info, target);
            !a.ops.is_empty() && a.blocked.is_none()
        })
        && refusal(entry).is_none()
}

/// Runs the upgrade; returns the process exit status.
pub fn run(ring: &KeyRing, target: &Target, opts: &Options) -> Result<u8, String> {
    let journal_path = journal_path(opts.store);
    let files = [lock_path(opts.store), journal_path.clone()];
    state::check(opts.store, &files, &opts.audit_log)?;
    let (lock, note) = acquire_lock(opts.store)?;
    if let Some(note) = note {
        say(json!({ "note": note }));
    }
    let mut journal = Log(state::open_log(&journal_path)?);
    let mut audit = Log(state::open_audit_log(opts.store, &opts.audit_log)?);
    let open_before = interrupted(&journal.0);
    let removed = remove_stray_temporaries(opts.store, "")
        .map_err(|e| format!("cannot clean temporary files: {e}"))?;
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for path in &removed {
        *counts.entry("removed-temporary").or_default() += 1;
        say(json!({ "path": path, "result": "removed-temporary" }));
    }
    let provider = ring.provider();

    let mut entries = crate::plan::walk(opts.store)?;
    // Withdrawn or retired suites first (spec section 12.6).
    entries.sort_by_key(|e| !e.info.as_ref().is_some_and(|i| assess(i, target).priority));
    let signer = target.signer.as_ref().and_then(|id| ring.signers.get(id));
    if let Some(note) = signer.and_then(|s| slow_signing(s.public.suite())) {
        // Each upgraded object is signed once, by its last operation.
        let to_sign = entries.iter().filter(|e| will_upgrade(e, target)).count();
        if to_sign > 0 {
            say_err(format_args!(
                "{note} for each object; objects to sign: {to_sign}"
            ));
        }
    }
    let mut upgraded = 0usize;
    let mut failed = false;
    for entry in &entries {
        let info = match (entry.kind(), &entry.info) {
            (Kind::Object, Some(info)) => info,
            (Kind::Unreadable, _) => {
                failed = true;
                *counts.entry("unreadable").or_default() += 1;
                let reason = "starts like a post object but its header does not parse (damaged, \
                              an unknown suite or a newer format)";
                audit.append(&json!({
                    "time": now(), "operator": opts.operator, "path": entry.name,
                    "result": format!("unreadable: {reason}"),
                }))?;
                say(json!({ "path": entry.name, "result": "unreadable", "reason": reason }));
                continue;
            }
            (Kind::CliTemporary, _) => {
                // Possibly still being written by `post encrypt` or `decrypt`,
                // which take no lock: never read or removed here.
                *counts.entry("skipped-temporary").or_default() += 1;
                say(json!({ "path": entry.name, "result": "skipped-temporary" }));
                continue;
            }
            _ => {
                *counts.entry("not_post").or_default() += 1;
                say(json!({ "path": entry.name, "result": "not-post" }));
                continue;
            }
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
            say(json!({ "path": entry.name, "result": result }));
            continue;
        }
        let ops: Vec<&str> = a.ops.iter().map(|o| o.name()).collect();
        let blocked = a.blocked.map(str::to_string).or_else(|| refusal(entry));
        if let Some(why) = blocked {
            *counts.entry("blocked").or_default() += 1;
            failed = true;
            let mut line = base.clone();
            line["operations"] = json!(ops);
            line["result"] = Value::from(format!("blocked: {why}"));
            audit.append(&line)?;
            say(json!({ "path": entry.name, "result": "blocked", "reason": why }));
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
            "recipients": target.recipients.iter().map(kid).collect::<Vec<_>>(),
            "signer": target.signer.as_ref().map(kid),
        });
        match outcome {
            Ok(done) => {
                line["result"] = Value::from("upgraded");
                line["new"] = describe(&done.info);
                let mut out = json!({ "path": entry.name, "result": "upgraded", "operations": ops, "priority": a.priority });
                if let Some(d) = done.dropped_signature {
                    line["dropped_signature"] = Value::from(d);
                    out["dropped_signature"] = Value::from(d);
                }
                if let Some(w) = &done.warning {
                    line["warning"] = Value::from(w.as_str());
                    out["warning"] = Value::from(w.as_str());
                }
                audit.append(&line)?;
                journal.append(&json!({ "time": now(), "path": entry.name, "event": "end", "result": "upgraded" }))?;
                *counts.entry("upgraded").or_default() += 1;
                upgraded += 1;
                say(&out);
                if hooks_stop_after(opts, upgraded) {
                    // A crash after N objects: leave the lock behind.
                    std::mem::forget(lock);
                    return Ok(STOPPED);
                }
            }
            Err(why) => {
                failed = true;
                line["result"] = Value::from(format!("failed: {why}"));
                audit.append(&line)?;
                journal.append(&json!({ "time": now(), "path": entry.name, "event": "end", "result": "failed" }))?;
                *counts.entry("failed").or_default() += 1;
                say(
                    json!({ "path": entry.name, "result": "failed", "operations": ops, "reason": why }),
                );
            }
        }
    }
    say(json!({ "summary": counts }));
    drop(lock);
    Ok(u8::from(failed))
}

fn hooks_stop_after(opts: &Options, upgraded: usize) -> bool {
    opts.hooks.stop == Some(Stop::Objects(upgraded))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("post-cli-runner-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    #[test]
    fn temporaries_are_created_exclusively_and_privately() {
        let d = temp_dir("tmp");
        let p = d.join(".a.post.post-upgrade-tmp-1-0");
        let f = create_temporary(&p).expect("creates");
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(
            create_temporary(&p).is_err(),
            "an existing file is not reused"
        );
        #[cfg(unix)]
        {
            let target = d.join("elsewhere");
            let link = d.join(".b.post.post-upgrade-tmp-1-0");
            std::os::unix::fs::symlink(&target, &link).expect("symlink");
            assert!(
                create_temporary(&link).is_err(),
                "a symbolic link is not followed"
            );
            assert!(!target.exists());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_lock_is_exclusive_and_stale_locks_are_taken_over() {
        let d = temp_dir("lock");
        let (lock, note) = acquire_lock(&d).expect("first");
        assert!(note.is_none());
        assert!(acquire_lock(&d).is_err(), "a second run is refused");
        drop(lock);
        assert!(!lock_path(&d).exists(), "released");
        if hostname().is_some() && process_running(1).is_some() {
            // A lock of a process that no longer runs, on this host.
            std::fs::write(
                lock_path(&d),
                json!({ "pid": 999_999_999u64, "host": hostname(), "started": now() }).to_string(),
            )
            .expect("write");
            let (_lock, note) = acquire_lock(&d).expect("stale lock taken over");
            assert!(note.is_some());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn owner_and_mode_are_never_set_through_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let d = temp_dir("owner");
        let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        let (object, outside) = (d.join("a.post"), d.join("outside"));
        for (p, m) in [(&object, 0o644), (&outside, 0o600)] {
            std::fs::write(p, b"x").expect("write");
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).expect("chmod");
        }
        let (_source, original) = open_source(&object).expect("opens");
        let result = temporary(&object, 0);
        let file = create_temporary(&result).expect("creates");
        let aside = d.join("aside");
        std::fs::rename(&result, &aside).expect("rename");
        std::os::unix::fs::symlink(&outside, &result).expect("symlink");
        keep_owner_and_mode(&original, &file).expect("sets");
        assert_eq!(mode(&outside), 0o600, "the link's target was changed");
        assert_eq!(mode(&aside), 0o644, "the runner's own file was not");

        // Neither the link nor another file is renamed over the object.
        for other in ["a link", "a file"] {
            let e = replace(&original, &object, &file, &result).expect_err(other);
            assert!(e.contains("temporary file was replaced"), "{e}");
            assert_eq!(std::fs::read(&object).expect("read"), b"x");
            let _ = std::fs::remove_file(&result);
            std::fs::write(&result, b"y").expect("write");
        }
        std::fs::rename(&aside, &result).expect("rename");
        replace(&original, &object, &file, &result).expect("replaces");
        assert!(state::names(&object, &file));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_the_place_of_an_object_is_not_read() {
        let d = temp_dir("source");
        let (object, outside) = (d.join("a.post"), d.join("outside"));
        std::fs::write(&outside, b"x").expect("write");
        std::os::unix::fs::symlink(&outside, &object).expect("symlink");
        assert!(open_source(&object).is_err());
        std::fs::remove_file(&object).expect("remove");
        std::fs::write(&object, b"x").expect("write");
        assert!(open_source(&object).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_lock_put_in_the_place_of_ours_is_kept() {
        let d = temp_dir("lock-swap");
        let (lock, _) = acquire_lock(&d).expect("lock");
        std::fs::rename(lock_path(&d), d.join("aside")).expect("rename");
        std::fs::write(lock_path(&d), b"other").expect("write");
        drop(lock);
        #[cfg(unix)]
        assert!(lock_path(&d).exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}
