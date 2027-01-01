// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Opens the files of `post upgrade run` that live in the store (its lock,
//! journal and audit log) without following a link that leads out of it.
//!
//! Each path is checked before it is opened, and the opened handle is checked
//! against the path again before anything is written through it, so a link put
//! there in between is refused too. This is hardening, not a sandbox: the
//! standard library cannot open a file relative to a directory handle, so
//! someone who can write to the store while a run works on it can still win a
//! race (see "Limits of the runner" in `README.md`).

use crate::plan::{STATE_DIR, link_count};
use std::fs::{DirBuilder, File, Metadata, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};

/// What identifies a file, whatever its name: its device and inode. All files
/// are alike where the platform cannot tell.
fn file_id(meta: &Metadata) -> (u64, u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (0, 0)
    }
}

/// Whether `path` itself (not what a symbolic link there leads to) names the
/// regular file open as `file`.
pub fn names(path: &Path, file: &File) -> bool {
    match (std::fs::symlink_metadata(path), file.metadata()) {
        (Ok(named), Ok(open)) => {
            named.is_file() && open.is_file() && file_id(&named) == file_id(&open)
        }
        _ => false,
    }
}

fn refuse(path: &Path, why: &str) -> String {
    format!("refusing to use the store: {} {why}", path.display())
}

/// The metadata of `path` itself, or `None` if nothing has that name.
fn stat(path: &Path) -> Result<Option<Metadata>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot stat {}: {e}", path.display())),
    }
}

/// Fails if `path` exists and is not a directory itself.
fn check_directory(path: &Path) -> Result<(), String> {
    match stat(path)? {
        Some(m) if m.is_symlink() => Err(refuse(path, "is a symbolic link")),
        Some(m) if !m.is_dir() => Err(refuse(path, "is not a directory")),
        _ => Ok(()),
    }
}

fn check_regular(path: &Path, meta: &Metadata) -> Result<(), String> {
    if meta.is_symlink() {
        Err(refuse(path, "is a symbolic link"))
    } else if !meta.is_file() {
        Err(refuse(path, "is not a regular file"))
    } else if link_count(meta) > 1 {
        let why = format!("has {} hard links", link_count(meta));
        Err(refuse(path, &why))
    } else {
        Ok(())
    }
}

/// Whether `path` exists; fails if it does and is not a regular file with one
/// name.
fn check_file(path: &Path) -> Result<bool, String> {
    let meta = stat(path)?;
    if let Some(m) = &meta {
        check_regular(path, m)?;
    }
    Ok(meta.is_some())
}

/// Checks an open state file, and its name again, before it is used.
fn check_open(path: &Path, file: &File) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        check_directory(dir)?;
    }
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    check_regular(path, &meta)?;
    if names(path, file) {
        Ok(())
    } else {
        Err(refuse(path, "changed while it was being opened"))
    }
}

/// Whether the audit log `path` is in the store, or reached through it. Every
/// directory on the way that is in the store must then be a directory itself:
/// a link there is not the operator's. Outside the store, links are followed.
fn in_store(store: &Path, path: &Path) -> Result<bool, String> {
    let cannot = |e: io::Error| format!("cannot open {}: {e}", path.display());
    let root = store.canonicalize().map_err(cannot)?;
    let path = std::path::absolute(path).map_err(cannot)?;
    let mut dir = PathBuf::new();
    let mut inside = false;
    for component in path.parent().iter().flat_map(|p| p.components()) {
        dir.push(component);
        if inside && matches!(component, Component::Normal(_)) {
            check_directory(&dir)?;
        }
        // A directory that does not exist yet is where its parent is.
        inside = dir
            .canonicalize()
            .map_or(inside, |real| real.starts_with(&root));
    }
    Ok(inside)
}

/// Checks the state directory, the `files` in it and the audit log as they
/// are, before a run changes anything.
pub fn check(store: &Path, files: &[PathBuf], audit_log: &Path) -> Result<(), String> {
    check_directory(&store.join(STATE_DIR))?;
    for path in files {
        check_file(path)?;
    }
    if in_store(store, audit_log)? {
        check_file(audit_log)?;
    }
    Ok(())
}

/// Creates the state directory, private to its owner, unless it exists.
pub fn create_directory(store: &Path) -> Result<(), String> {
    let dir = store.join(STATE_DIR);
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.create(&dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            Err(format!("cannot create {}: {e}", dir.display()))
        }
        _ => check_directory(&dir),
    }
}

/// Opens an existing state file, or returns `None` if there is none.
///
/// Opened for reading and writing even if only read: opening a FIFO that was
/// put there after the check would otherwise wait for its other end.
pub fn open_existing(path: &Path) -> Result<Option<File>, String> {
    if !check_file(path)? {
        return Ok(None);
    }
    match OpenOptions::new().read(true).append(true).open(path) {
        Ok(file) => check_open(path, &file).map(|()| Some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot open {}: {e}", path.display())),
    }
}

/// Creates a state file, or returns `None` if the name exists (as anything,
/// including a dangling symbolic link).
pub fn create_new(path: &Path) -> Result<Option<File>, String> {
    let mut options = OpenOptions::new();
    match options.read(true).append(true).create_new(true).open(path) {
        Ok(file) => check_open(path, &file).map(|()| Some(file)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(None),
        Err(e) => Err(format!("cannot create {}: {e}", path.display())),
    }
}

/// Opens a state file for reading and appending, creating it if needed.
pub fn open_log(path: &Path) -> Result<File, String> {
    if let Some(file) = open_existing(path)? {
        return Ok(file);
    }
    create_new(path)?.ok_or_else(|| refuse(path, "changed while it was being opened"))
}

/// Opens the audit log for appending: like any state file if it is in the
/// store, and otherwise whatever the operator named.
pub fn open_audit_log(store: &Path, path: &Path) -> Result<File, String> {
    let inside = in_store(store, path)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    if !inside {
        return OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()));
    }
    // The directory's real path: the operator may lead into the store through
    // links outside it. Checked again, now that every directory exists.
    let cannot = |e: io::Error| format!("cannot open {}: {e}", path.display());
    let dir = std::path::absolute(path)
        .map_err(cannot)?
        .parent()
        .map_or_else(|| store.canonicalize(), Path::canonicalize)
        .map_err(cannot)?;
    let name = path
        .file_name()
        .ok_or_else(|| refuse(path, "is not a regular file"))?;
    if !in_store(store, path)? || !in_store(store, &dir.join(name))? {
        return Err(refuse(path, "changed while it was being opened"));
    }
    open_log(&dir.join(name))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("post-cli-state-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    /// The check of the handle, for a name that changed after the first check.
    #[test]
    fn an_open_file_must_still_be_what_its_path_names() {
        let d = temp_dir("open");
        let (path, other) = (d.join("journal.jsonl"), d.join("other"));
        let file = open_log(&path).expect("creates");
        assert!(check_open(&path, &file).is_ok());

        // Another file, a link to another file, and a link to the same file.
        std::fs::rename(&path, &other).expect("rename");
        assert!(check_open(&path, &file).is_err(), "nothing there");
        std::fs::write(&path, b"").expect("write");
        assert!(check_open(&path, &file).is_err(), "another file");
        std::fs::remove_file(&path).expect("remove");
        symlink(&other, &path).expect("symlink");
        assert!(check_open(&path, &file).is_err(), "a link to it");
        std::fs::remove_file(&path).expect("remove");
        std::fs::hard_link(&other, &path).expect("link");
        assert!(check_open(&path, &file).is_err(), "a second name");
        std::fs::remove_file(&other).expect("remove");
        assert!(check_open(&path, &file).is_ok(), "the file again");

        // Its directory replaced by a link to where the file now is.
        let (sub, moved) = (d.join("sub"), d.join("moved"));
        std::fs::create_dir(&sub).expect("mkdir");
        let path = sub.join("lock");
        let file = create_new(&path).expect("creates").expect("new");
        std::fs::rename(&sub, &moved).expect("rename");
        symlink(&moved, &sub).expect("symlink");
        assert!(names(&path, &file));
        assert!(check_open(&path, &file).is_err(), "through a link");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Opening as `open_existing` does returns at once for a FIFO without a
    /// peer, and the handle is then refused.
    #[test]
    fn opening_a_fifo_does_not_wait() {
        let d = temp_dir("fifo");
        let path = d.join("lock");
        let made = std::process::Command::new("mkfifo").arg(&path).status();
        assert!(made.expect("mkfifo").success());
        let (done, opened) = std::sync::mpsc::channel();
        let fifo = path.clone();
        std::thread::spawn(move || {
            let _ = done.send(OpenOptions::new().read(true).append(true).open(fifo));
        });
        let file = opened
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("does not wait")
            .expect("opens");
        assert!(check_open(&path, &file).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
