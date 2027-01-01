// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! The upgrade target, and what each stored object needs to reach it (spec
//! section 12.6, ADR 0042).

use post_envelope::wire::MAGIC;
use post_envelope::{ContentSuite, FormatVersion, HeaderInfo, Inspector, KeyId, SuiteState};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

/// The directory, at the store's root, that holds the runner's journal, its
/// lock and, by default, its audit log. The runner never treats it as objects.
pub const STATE_DIR: &str = ".post-upgrade";

/// The marker in the names of the runner's temporary files.
pub const TEMP_MARKER: &str = ".post-upgrade-tmp-";

/// The name of a temporary file for `object_name`: `.`, the object's name,
/// the marker, the runner's process ID, `-` and the step.
pub fn temporary_name(object_name: &str, pid: u32, step: usize) -> String {
    format!(".{object_name}{TEMP_MARKER}{pid}-{step}")
}

/// Whether a file name is exactly `.`, a name, `marker`, digits, `-` and
/// digits.
fn matches_temporary(file_name: &str, marker: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    file_name
        .strip_prefix('.')
        .and_then(|rest| rest.rsplit_once(marker))
        .and_then(|(object, tail)| Some((object, tail.split_once('-')?)))
        .is_some_and(|(object, (pid, step))| !object.is_empty() && digits(pid) && digits(step))
}

/// Whether a file name is exactly the runner's temporary pattern (see
/// [`temporary_name`]). Only these are removed as stray temporaries. Any
/// other file is a candidate object, even if its name contains the marker.
pub fn is_temporary(file_name: &str) -> bool {
    matches_temporary(file_name, TEMP_MARKER)
}

/// Whether a file name is exactly the temporary pattern of `post keygen`,
/// `encrypt` and `decrypt` (`.NAME.post-tmp-PID-N`, ADR 0050). Such a file is
/// skipped: it is not an object, and it may belong to a command that is still
/// running (those commands take no store lock), so it is never removed.
pub fn is_cli_temporary(file_name: &str) -> bool {
    matches_temporary(file_name, crate::output::TEMP_MARKER)
}

/// What every object should look like after the upgrade.
#[derive(Debug, Clone)]
pub struct Target {
    pub recipients: BTreeSet<KeyId>,
    pub format: FormatVersion,
    pub content_suite: ContentSuite,
    /// The chunk size for re-encrypted objects; when set, an object with
    /// another chunk size is re-encrypted.
    pub chunk_size_exp: Option<u8>,
    pub signer: Option<KeyId>,
    /// Allow an upgrade to drop an existing signature when no signer is given.
    pub drop_signatures: bool,
    /// Re-encrypt every object (a suspected DEK exposure).
    pub force_reencrypt: bool,
}

/// The upgrade operations, in the order spec section 12.6 applies them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Reencrypt,
    Rewrap,
    Transform,
}

impl Op {
    pub fn name(self) -> &'static str {
        match self {
            Op::Reencrypt => "reencrypt",
            Op::Rewrap => "rewrap",
            Op::Transform => "transform",
        }
    }
}

/// What one object needs.
#[derive(Debug, Clone)]
pub struct Assessment {
    pub ops: Vec<Op>,
    /// A suite or format version of the object is Withdrawn or Retired.
    pub priority: bool,
    /// Why the object cannot be upgraded to the target as asked, if it cannot.
    pub blocked: Option<&'static str>,
}

fn flagged(state: SuiteState) -> bool {
    matches!(state, SuiteState::Withdrawn | SuiteState::Retired)
}

/// Decides the operations for an object from its header (spec section 12.6).
pub fn assess(info: &HeaderInfo, target: &Target) -> Assessment {
    let format = FormatVersion::from_major(info.format_major);
    let priority = format.is_none_or(|f| flagged(f.state()))
        || flagged(info.content_suite.state())
        || info
            .recipients
            .iter()
            .any(|r| flagged(r.wrap_suite.state()))
        || info
            .signature
            .as_ref()
            .is_some_and(|s| flagged(s.suite.state()));
    let recipients: BTreeSet<KeyId> = info.recipients.iter().map(|r| r.key_id.clone()).collect();
    let signed_as_asked = match &target.signer {
        Some(s) => info.signature.as_ref().is_some_and(|sig| &sig.key_id == s),
        None => true,
    };
    let mut ops = Vec::new();
    if target.force_reencrypt
        || info.content_suite != target.content_suite
        || target
            .chunk_size_exp
            .is_some_and(|e| e != info.chunk_size_exp)
    {
        ops.push(Op::Reencrypt);
    } else {
        if recipients != target.recipients || !signed_as_asked {
            ops.push(Op::Rewrap);
        }
        if format != Some(target.format) {
            ops.push(Op::Transform);
        }
    }
    let blocked = if !ops.is_empty()
        && info.signature.is_some()
        && target.signer.is_none()
        && !target.drop_signatures
    {
        Some("the object is signed: give --signer, or --drop-signatures to drop its signature")
    } else {
        None
    };
    Assessment {
        ops,
        priority,
        blocked,
    }
}

/// One file of the store.
pub struct Entry {
    /// The path relative to the store root, with `/` separators.
    pub name: String,
    pub path: PathBuf,
    /// The header, or `None` if the file is not a readable post object.
    pub info: Option<HeaderInfo>,
    /// Whether the file starts with the post magic. A file that does but has
    /// no readable header is a damaged or newer object: "unreadable".
    pub has_magic: bool,
    /// The number of hard links to the file (1 where the platform cannot tell).
    pub links: u64,
    /// A temporary file of `post keygen`, `encrypt` or `decrypt`.
    pub cli_temporary: bool,
}

/// How the runner sees a file of the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A temporary file of `post keygen`, `encrypt` or `decrypt`
    /// ([`is_cli_temporary`]): reported and counted, but never read,
    /// upgraded or removed.
    CliTemporary,
    Object,
    /// Starts with the post magic but does not parse (damaged, an unknown
    /// suite, a newer format): a failure, never skipped silently.
    Unreadable,
    NotPost,
}

impl Entry {
    pub fn kind(&self) -> Kind {
        if self.cli_temporary {
            return Kind::CliTemporary;
        }
        match (&self.info, self.has_magic) {
            (Some(_), _) => Kind::Object,
            (None, true) => Kind::Unreadable,
            (None, false) => Kind::NotPost,
        }
    }
}

/// The number of hard links to a file (1 where the platform cannot tell).
#[cfg(unix)]
pub fn link_count(meta: &std::fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::nlink(meta)
}

#[cfg(not(unix))]
pub fn link_count(_meta: &std::fs::Metadata) -> u64 {
    1
}

/// Why an object is refused before any work, whatever the target: more than
/// one hard link (the atomic replace would split them).
pub fn refusal(entry: &Entry) -> Option<String> {
    (entry.links > 1).then(|| {
        format!(
            "the object has {} hard links; replacing it would split them",
            entry.links
        )
    })
}

/// Every regular file of the store, in name order, except runner state
/// directories (at any depth, so a run over a sub-store leaves nothing the
/// outer store would report) and the runner's temporary files. Symbolic links
/// are skipped. Temporary files of the other commands are listed as
/// [`Kind::CliTemporary`] without being read.
pub fn walk(store: &Path) -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    let mut stack = vec![(store.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let entries =
            std::fs::read_dir(&dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        for e in entries {
            let e = e.map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
            let file_name = e.file_name().to_string_lossy().into_owned();
            let name = if prefix.is_empty() {
                file_name.clone()
            } else {
                format!("{prefix}/{file_name}")
            };
            let ty = e
                .file_type()
                .map_err(|err| format!("cannot stat {name}: {err}"))?;
            if ty.is_dir() {
                if file_name == STATE_DIR {
                    continue;
                }
                stack.push((e.path(), name));
            } else if ty.is_file() && !is_temporary(&file_name) {
                out.push(Entry {
                    name,
                    path: e.path(),
                    info: None,
                    has_magic: false,
                    links: 1,
                    cli_temporary: is_cli_temporary(&file_name),
                });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    for e in out.iter_mut().filter(|e| !e.cli_temporary) {
        e.links = std::fs::metadata(&e.path).map_or(1, |m| link_count(&m));
        let Ok(mut f) = File::open(&e.path) else {
            continue;
        };
        let mut magic = [0u8; 4];
        e.has_magic = f.read_exact(&mut magic).is_ok() && magic == MAGIC;
        if e.has_magic {
            e.info = File::open(&e.path)
                .ok()
                .and_then(|f| Inspector::inspect_reader(BufReader::new(f)).ok());
        }
    }
    Ok(out)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A key ID as a JWK `kid` (base64url), the form `--to` and `--signer` take.
pub fn kid(id: &KeyId) -> String {
    crate::b64::encode(id.as_bytes())
}

/// The suites and format of a header, as JSON.
pub fn describe(info: &HeaderInfo) -> Value {
    json!({
        "object_id": hex(&info.object_id),
        "format_major": info.format_major,
        "content_suite": format!("0x{:04x}", info.content_suite.id()),
        "chunk_size_exp": info.chunk_size_exp,
        "wrap_suites": info.recipients.iter().map(|r| format!("0x{:04x}", r.wrap_suite.id())).collect::<Vec<_>>(),
        "recipients": info.recipients.iter().map(|r| kid(&r.key_id)).collect::<Vec<_>>(),
        "signer": info.signature.as_ref().map(|s| kid(&s.key_id)),
        "signature_suite": info.signature.as_ref().map(|s| format!("0x{:04x}", s.suite.id())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_temporary_pattern_is_a_temporary() {
        assert!(is_temporary(&temporary_name("a.post", 123, 0)));
        assert!(is_temporary(".x.post-upgrade-tmp-1-2"));
        for name in [
            "innocent.post-upgrade-tmp-1",
            "innocent.post-upgrade-tmp-1-2",
            ".x.post-upgrade-tmp-1",
            ".x.post-upgrade-tmp-1-",
            ".x.post-upgrade-tmp--2",
            ".x.post-upgrade-tmp-1-2a",
            "..post-upgrade-tmp-1-2",
            ".x.post-upgrade-tmp-1-2.bak",
            "a.post",
        ] {
            assert!(!is_temporary(name), "{name}");
        }
    }

    #[test]
    fn the_command_line_temporary_pattern_is_separate() {
        assert!(is_cli_temporary(".big.post-tmp-1-0"));
        assert!(is_cli_temporary(".a.post.post-tmp-123-99"));
        for name in [
            "big.post-tmp-1-0",
            ".big.post-tmp-1",
            ".big.post-tmp-1-",
            ".big.post-tmp--0",
            ".big.post-tmp-1-0a",
            "..post-tmp-1-0",
            ".big.post-tmp-1-0.bak",
            ".x.post-upgrade-tmp-1-2",
            "a.post",
        ] {
            assert!(!is_cli_temporary(name), "{name}");
        }
        // The runner removes only its own pattern.
        assert!(!is_temporary(".big.post-tmp-1-0"));
        assert!(!is_cli_temporary(&temporary_name("a.post", 1, 0)));
    }
}
