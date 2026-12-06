// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! The upgrade target, and what each stored object needs to reach it (spec
//! section 12.6, ADR 0042).

use post_envelope::{ContentSuite, FormatVersion, HeaderInfo, Inspector, KeyId, SuiteState};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

/// The directory, at the store's root, that holds the runner's journal and,
/// by default, its audit log. The runner never treats it as objects.
pub const STATE_DIR: &str = ".post-upgrade";

/// The marker in the names of the runner's temporary files.
pub const TEMP_MARKER: &str = ".post-upgrade-tmp-";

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
}

/// Every regular file of the store, in name order, except runner state
/// directories (at any depth, so a run over a sub-store leaves nothing the
/// outer store would report) and temporary files. Symbolic links are skipped.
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
            } else if ty.is_file() && !file_name.contains(TEMP_MARKER) {
                out.push(Entry {
                    name,
                    path: e.path(),
                    info: None,
                });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    for e in &mut out {
        e.info = File::open(&e.path)
            .ok()
            .and_then(|f| Inspector::inspect_reader(BufReader::new(f)).ok());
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
