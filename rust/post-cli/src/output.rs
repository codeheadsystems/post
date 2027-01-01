// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Inputs and outputs of `post keygen`, `encrypt` and `decrypt` (ADR 0050).
//!
//! A file output is written to a new temporary file in the destination's
//! directory and gets its name only once it is complete: with a hard link,
//! which never replaces an existing file, or with `--force` a rename. Until
//! then, and on any failure, the destination is untouched and the temporary
//! file is removed when the [`PendingFile`] is dropped.

use post_envelope::SignatureSuite;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// The marker in the names of temporary output files. `post upgrade` skips
/// files of this pattern (`plan::is_cli_temporary`).
pub const TEMP_MARKER: &str = ".post-tmp-";

/// How many temporary names to try before giving up.
const TEMP_ATTEMPTS: u32 = 100;

/// Whether a character can change how a terminal shows the text around it: a
/// control (C0, DEL or C1) or a Unicode bidirectional control.
fn is_control(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// One line for a person or a script, with every control in it written as
/// `\uXXXX`. Lines quote untrusted text (file names, strings of key files,
/// a lock another program wrote), which must not drive the terminal or start
/// a line of its own. In JSON, where such characters occur only in strings,
/// the escape is JSON's own, so the parsed value is the same.
fn escape(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        if is_control(c) {
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Prints a line on standard output, its controls escaped (a newline too:
/// print two lines with two calls), and ignores a failure (a closed pipe):
/// what the line reports is already done, and the exit status (0, 1 or 2,
/// never a panic's 101) is what says whether it succeeded.
pub fn say(line: impl std::fmt::Display) {
    let _ = writeln!(io::stdout(), "{}", escape(&line.to_string()));
}

/// [`say`] on standard error.
pub fn say_err(line: impl std::fmt::Display) {
    let _ = writeln!(io::stderr(), "{}", escape(&line.to_string()));
}

/// The start of the note printed on standard error before signing with a slow
/// suite, or `None` for a fast one. Notes start with `note: `, since a line
/// starting `post: ` is an error (ADR 0050), and come before any report.
pub fn slow_signing(suite: SignatureSuite) -> Option<String> {
    (suite == SignatureSuite::SlhDsaShake256s).then(|| {
        format!(
            "note: signing with {} (S-0x{:04x}) is slow: about a second",
            suite.name(),
            suite.id()
        )
    })
}

/// `--in` or `--out`: a file, or `-` (or absent) for the standard stream.
pub fn file_arg(value: Option<&str>) -> Option<&Path> {
    value.filter(|v| *v != "-").map(Path::new)
}

/// Fails if `dest` exists (as anything, including a dangling symbolic link)
/// and replacing it was not asked for, and, even with `force`, if it is not a
/// regular file (a directory, device, FIFO or socket such as `/dev/null`), or
/// is a symbolic link whose target exists and is not a regular file (such as
/// `/dev/stdout`): a rename would replace a special name, not a file. A link
/// to a regular file, or a dangling one, is replaced itself with `force`.
/// Checked before any work is done; the final link re-checks atomically.
pub fn check_free(dest: &Path, force: bool) -> Result<(), String> {
    let special = |meta: &std::fs::Metadata| {
        !meta.is_file()
            && (!meta.is_symlink() || std::fs::metadata(dest).is_ok_and(|target| !target.is_file()))
    };
    match std::fs::symlink_metadata(dest) {
        Ok(meta) if special(&meta) => Err(format!(
            "{} is not a regular file; omit --out to write to standard output",
            dest.display()
        )),
        Ok(_) if !force => Err(format!(
            "{} exists; it is never replaced without --force",
            dest.display()
        )),
        _ => Ok(()),
    }
}

/// An output file being written under a temporary name.
pub struct PendingFile {
    temp: PathBuf,
    dest: PathBuf,
    file: Option<File>,
    committed: bool,
}

impl PendingFile {
    /// Creates the temporary file next to `dest`, exclusively (never reusing
    /// or following an existing name). A `private` file is readable by its
    /// owner only (mode 0600); any other gets the default mode (0666 less the
    /// umask).
    pub fn create(dest: &Path, private: bool) -> Result<PendingFile, String> {
        let name = dest
            .file_name()
            .ok_or_else(|| format!("{}: not a file name", dest.display()))?
            .to_string_lossy()
            .into_owned();
        let dir = match dest.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        for attempt in 0..TEMP_ATTEMPTS {
            let temp = dir.join(format!(
                ".{name}{TEMP_MARKER}{}-{attempt}",
                std::process::id()
            ));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            if private {
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            }
            #[cfg(not(unix))]
            let _ = private;
            match options.open(&temp) {
                Ok(file) => {
                    return Ok(PendingFile {
                        temp,
                        dest: dest.to_path_buf(),
                        file: Some(file),
                        committed: false,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(format!(
                        "cannot create a temporary file in {}: {}",
                        dir.display(),
                        e.kind()
                    ));
                }
            }
        }
        Err(format!(
            "cannot create a temporary file in {}",
            dir.display()
        ))
    }

    /// The temporary file, for writing.
    pub fn file(&mut self) -> &mut File {
        self.file.as_mut().expect("open until committed")
    }

    /// Syncs the file and gives it its name: a hard link that fails if the
    /// name exists, or with `force` a rename over it. The temporary name is
    /// removed either way.
    pub fn commit(self, force: bool) -> Result<(), String> {
        self.finish(force, "on a file system without hard links, use --force")
    }

    /// [`commit`](Self::commit) without `force`, for `post keygen`, which
    /// never replaces a file and so has no `--force` to suggest.
    pub fn commit_new(self) -> Result<(), String> {
        self.finish(
            false,
            "if this file system does not support hard links, which post keygen needs to \
             avoid overwriting files, write the keys to another one",
        )
    }

    fn finish(mut self, force: bool, no_link_hint: &str) -> Result<(), String> {
        let file = self.file.take().expect("open until committed");
        file.sync_all()
            .map_err(|e| format!("cannot write {}: {}", self.dest.display(), e.kind()))?;
        drop(file);
        if force {
            std::fs::rename(&self.temp, &self.dest)
                .map_err(|e| format!("cannot replace {}: {}", self.dest.display(), e.kind()))?;
        } else {
            std::fs::hard_link(&self.temp, &self.dest).map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    format!(
                        "{} exists; it is never replaced without --force",
                        self.dest.display()
                    )
                } else {
                    format!(
                        "cannot create {} ({}); {no_link_hint}",
                        self.dest.display(),
                        e.kind()
                    )
                }
            })?;
            // The destination now names the file; the temporary name goes.
            let _ = std::fs::remove_file(&self.temp);
        }
        self.committed = true;
        if let Some(dir) = self.dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            // Best effort: the file itself is already synced.
            let _ = File::open(dir).and_then(|d| d.sync_all());
        }
        Ok(())
    }
}

impl Drop for PendingFile {
    fn drop(&mut self) {
        // Not committed (or the commit failed): remove the temporary file.
        drop(self.file.take());
        if !self.committed {
            let _ = std::fs::remove_file(&self.temp);
        }
    }
}

/// Standard input without the standard library's buffer, where the platform
/// allows it, so that plaintext read from it passes only through the
/// caller's (zeroizing) buffer.
pub fn stdin() -> Box<dyn Read> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        if let Ok(fd) = io::stdin().as_fd().try_clone_to_owned() {
            return Box::new(File::from(fd));
        }
    }
    Box::new(io::stdin())
}

/// Standard output without the standard library's buffer, where the platform
/// allows it: each write goes straight to the descriptor, so verified
/// plaintext is neither held back nor left in a buffer that is not erased.
pub fn stdout() -> Box<dyn Write> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        if let Ok(fd) = io::stdout().as_fd().try_clone_to_owned() {
            return Box::new(File::from(fd));
        }
    }
    Box::new(io::stdout())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("post-cli-output-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    fn entries(d: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(d)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn every_control_is_escaped_and_nothing_else() {
        let controls = (0..0x20).chain(0x7f..0xa0).chain([0x61c, 0x200e, 0x200f]);
        let controls: String = controls
            .chain(0x202a..=0x202e)
            .chain(0x2066..=0x2069)
            .filter_map(char::from_u32)
            .collect();
        let escaped = escape(&controls);
        assert!(escaped.is_ascii() && !escaped.contains(is_control));
        // The escapes are JSON's: a JSON string keeps its value.
        assert_eq!(
            serde_json::from_str::<String>(&format!("\"{escaped}\"")).expect("json"),
            controls
        );
        let json = serde_json::json!({ "file": controls }).to_string();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&escape(&json)).expect("json")["file"],
            controls
        );
        let plain = r#"{"path":"a b/é\\u00e9 日本\"\n"} 100% ~\u{a0}"#;
        assert_eq!(escape(plain), plain);
    }

    #[test]
    fn a_committed_file_appears_only_at_the_end() {
        let d = temp_dir("commit");
        let dest = d.join("out.bin");
        let mut p = PendingFile::create(&dest, true).expect("create");
        p.file().write_all(b"data").expect("write");
        assert!(!dest.exists(), "no file under the final name before commit");
        assert_eq!(entries(&d).len(), 1);
        p.commit(false).expect("commit");
        assert_eq!(std::fs::read(&dest).expect("read"), b"data");
        assert_eq!(
            entries(&d),
            vec!["out.bin".to_string()],
            "no temporary left"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_dropped_file_leaves_nothing() {
        let d = temp_dir("drop");
        let dest = d.join("out.bin");
        let mut p = PendingFile::create(&dest, false).expect("create");
        p.file().write_all(b"partial").expect("write");
        drop(p);
        assert!(entries(&d).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_existing_file_is_replaced_only_with_force() {
        let d = temp_dir("force");
        let dest = d.join("out.bin");
        std::fs::write(&dest, b"old").expect("write");
        assert!(check_free(&dest, false).is_err());
        assert!(check_free(&dest, true).is_ok());
        assert!(
            check_free(&d, true).is_err(),
            "a directory is never replaced"
        );

        // A file that appears after the check is not replaced either.
        let mut p = PendingFile::create(&dest, false).expect("create");
        p.file().write_all(b"new").expect("write");
        let e = p.commit(false).expect_err("refused");
        assert!(e.contains("exists"), "{e}");
        assert_eq!(std::fs::read(&dest).expect("read"), b"old");
        assert_eq!(
            entries(&d),
            vec!["out.bin".to_string()],
            "no temporary left"
        );

        let mut p = PendingFile::create(&dest, false).expect("create");
        p.file().write_all(b"new").expect("write");
        p.commit(true).expect("replaced");
        assert_eq!(std::fs::read(&dest).expect("read"), b"new");
        assert_eq!(entries(&d), vec!["out.bin".to_string()]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_symbolic_link_is_not_followed() {
        let d = temp_dir("symlink");
        let target = d.join("elsewhere");
        let dest = d.join("out.bin");
        std::os::unix::fs::symlink(&target, &dest).expect("symlink");
        assert!(check_free(&dest, false).is_err());
        let mut p = PendingFile::create(&dest, false).expect("create");
        p.file().write_all(b"new").expect("write");
        assert!(p.commit(false).is_err());
        assert!(!target.exists(), "the link's target was not written");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn only_a_regular_file_or_a_symbolic_link_is_replaced() {
        let d = temp_dir("special");
        let socket = d.join("socket");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("socket");
        for dest in [Path::new("/dev/null"), &socket, &d] {
            for force in [false, true] {
                let e = check_free(dest, force).expect_err("refused");
                assert!(e.contains("omit --out"), "{e}");
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_to_something_other_than_a_file_is_refused() {
        let d = temp_dir("links");
        let socket = d.join("socket");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("socket");
        let file = d.join("file");
        std::fs::write(&file, b"x").expect("write");
        let link = |name: &str, target: &Path| {
            let l = d.join(name);
            std::os::unix::fs::symlink(target, &l).expect("symlink");
            l
        };
        // `--out /dev/stdout --force` must not rename over /dev/stdout, even
        // as root: a link whose target exists and is not a regular file.
        for target in [Path::new("/dev/null"), &socket, &d] {
            let l = link(
                &format!("to-{}", target.display()).replace('/', "_"),
                target,
            );
            for force in [false, true] {
                let e = check_free(&l, force).expect_err("refused");
                assert!(
                    e.contains("is not a regular file") && e.contains("omit --out"),
                    "{e}"
                );
            }
        }
        // /dev/stdout is refused when it leads to a terminal or a pipe. When
        // the test's own output is redirected to a file it leads to a regular
        // file, which is (correctly) allowed, so check only the other case.
        let stdout = Path::new("/dev/stdout");
        if std::fs::metadata(stdout).is_ok_and(|m| !m.is_file()) {
            assert!(check_free(stdout, true).is_err());
        }
        // A link to a regular file, or a dangling one, is replaced itself
        // with --force, as before.
        for l in [link("to-file", &file), link("dangling", &d.join("absent"))] {
            let e = check_free(&l, false).expect_err("not without --force");
            assert!(e.contains("--force"), "{e}");
            assert!(check_free(&l, true).is_ok());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_failed_link_suggests_force_only_where_there_is_one() {
        let d = temp_dir("nolink");
        // The link fails for another reason than an existing name: the
        // temporary is gone. (A file system without hard links fails here.)
        let p = PendingFile::create(&d.join("k.priv"), true).expect("create");
        std::fs::remove_file(&p.temp).expect("remove");
        let e = p.commit_new().expect_err("no link");
        assert!(e.contains("post keygen needs"), "{e}");
        assert!(!e.contains("--force"), "keygen has no --force: {e}");

        let p = PendingFile::create(&d.join("obj.post"), false).expect("create");
        std::fs::remove_file(&p.temp).expect("remove");
        let e = p.commit(false).expect_err("no link");
        assert!(e.contains("--force"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn file_args() {
        assert_eq!(file_arg(None), None);
        assert_eq!(file_arg(Some("-")), None);
        assert_eq!(file_arg(Some("a")), Some(Path::new("a")));
    }
}
