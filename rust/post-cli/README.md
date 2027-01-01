<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# post: the command-line tool and upgrade runner

`post` makes keys, encrypts and decrypts post objects, and is the reference
upgrade runner of spec section 12.6 (ADR 0042, ADR 0050), built on the Rust
library `post-envelope`. It is pre-1.0: do not protect real data with it.
It is published as the `post-cli` crate (`cargo install --locked post-cli`)
and as release binaries (ADR 0051).

> **`post decrypt` to standard output: trust the output only if the exit
> status is 0.** Without `--out FILE`, `post decrypt` writes each chunk as
> soon as its tag verifies. If the object turns out to be truncated or
> tampered with, or its signature fails, the command exits with a non-zero
> status *after* part of the plaintext has already been written. That part is
> authentic but incomplete, and not yet covered by the signature. Discard the
> output on any non-zero exit status, for example with `set -o pipefail` in a
> shell. With `--out FILE`, nothing appears under `FILE` unless the whole
> object verified.

## Install

```sh
cargo install --locked post-cli     # Rust 1.88 or newer
post --version
```

Or download a binary for Linux (x86_64, aarch64; static musl builds) or
macOS (Apple silicon, Intel) from the
[GitHub releases](https://github.com/codeheadsystems/post/releases), and
check it as [`SECURITY.md`](../../SECURITY.md#verifying-releases) describes.
To build from source, see [Building from source](#building-from-source).

## Quick start

A recipient key, a signing key, then a signed object and its decryption:

```sh
post keygen --private alice.priv.jwks --public alice.pub.jwks       # W-0x0001
post keygen --suite S-0x0001 --private sam.priv.jwks --public sam.pub.jwks
post encrypt --recipients alice.pub.jwks --sign sam.priv.jwks --in report.pdf --out report.pdf.post
post decrypt --keys alice.priv.jwks --verify sam.pub.jwks --in report.pdf.post --out report.pdf
```

## Commands

Options are checked before any key is made or any object is read or written:
an unknown option, an option given twice (other than those marked `...`,
which may be repeated), a missing value or a stray argument is a usage
error. Exit status:

| Status | Meaning |
| --- | --- |
| 0 | Success. For `decrypt`, the object was complete and authentic. |
| 1 | An object failed: `decrypt` could not read it (one of the four error types), or `upgrade` found an object that failed, was blocked or is unreadable. |
| 2 | A usage or setup error: options, key files, a writer configuration the library refuses, an existing output file, an I/O error on an input or output, or a store locked by another run. |
| 3 | A test stop ended an upgrade run (hidden option). |

Errors are one line on standard error starting `post: `. A failure to read
an object is always one of four fixed messages, whatever check failed
(ADR 0031):

| Error type | Message |
| --- | --- |
| `format` | `post: malformed object` |
| `policy` | `post: object refused by policy` |
| `key-unavailable` | `post: no usable key` |
| `authentication` | `post: authentication failed` |

When `decrypt` fails after writing plaintext to standard output, a second
line follows: `post: the plaintext already written to standard output is not
a complete, authentic object; discard it`.

Control characters (C0, DEL, C1) and Unicode bidirectional controls in
anything `post` prints, such as file names or text from a key file, are
written as `\uXXXX`, so they cannot drive the terminal or forge a line. In
JSON output this is JSON's own escape, and the parsed values are unchanged.
Decrypted plaintext is never altered.

A line on standard error starting `note: ` is information, not an error, and
never changes the exit status. Notes come before any report, so a report on
standard error is still the last line.

### `post keygen`

```text
post keygen [--suite SUITE] --private FILE --public FILE [--psk-id TEXT]
```

Makes a new key from the operating system's CSPRNG and writes it as two JWK
Sets of one JWK each (spec section 8.4): `--private` with the seed (`priv`),
`--public` without. Both files can be given directly to the options below.

- `--suite`: `W-0x0001` (MLKEM1024-P384, the default), `W-0x0002` (its PSK
  variant), `W-0x0003` (ML-KEM-1024, the CNSA 2.0 profile), or, for signing,
  `S-0x0001` (ML-DSA-87, recommended) or `S-0x0002` (SLH-DSA-SHAKE-256s, for
  long-lived archives; see [Signing with S-0x0002](#signing-with-s-0x0002)).
  Only Active, standard suites (ADR 0036).
- `--psk-id`: the PSK identifier of a W-0x0002 key (spec section 8.3), 1 to
  255 bytes of text, for example a KMS key name. Required for W-0x0002 and
  refused for the others. It is part of the key ID.

keygen never replaces a file: if either file exists, nothing is written. The
private file is created with mode 0600, the public one with the default mode.
It prints `{"suite":...,"alg":...,"kid":...,"private":...,"public":...}`.

keygen does not make PSKs. Whoever provisions a W-0x0002 recipient's PSK (at
least 32 bytes, 48 recommended) puts it in a PSK file (below), for example:

```sh
kid=$(jq -r '.keys[0].kid' carol.pub.jwks)
psk=$(head -c 48 /dev/urandom | basenc --base64url | tr -d '=\n')
umask 077; printf '{"%s": "%s"}\n' "$kid" "$psk" > carol.psks.json
```

### `post encrypt`

```text
post encrypt --recipients JWKS... [--psks FILE] [--sign JWKS] [--chunk-size-exp N]
             [--format N] [--in FILE] [--out FILE] [--force]
```

- `--recipients` (repeatable): every recipient key in these JWK Sets is a
  recipient; signer keys in them are ignored. Public keys are enough. The
  sets may also hold private JWKs, whose public parts are used, so a private
  set works as a recipient file; this is deliberate. Up to 64 recipients, all
  of the same security class.
- `--psks`: the PSKs of W-0x0002 recipients. As with `post upgrade`, the
  file may name only PSK-suite recipients present in the `--recipients`
  files; any other `kid` is an error.
- `--sign`: a JWK Set holding exactly one signer private key (ML-DSA-87 or
  SLH-DSA-SHAKE-256s), which signs the object with the key's suite.
- `--chunk-size-exp`: 12 to 20 (default 16, chunks of 64 KiB).
- `--format`: the format version (default 0). Format 1 is test-only until
  1.0 (ADR 0039); only a build with the `unstable-format-1` feature writes it.
- `--in`: the plaintext (default, or `-`: standard input).
- `--out`: the object (default, or `-`: standard output).
- `--force`: replace `--out` if it exists.

Only Active suites are written (ADR 0036). The report,
`{"result":"ok","format_major":...,"content_suite":...,"chunk_size_exp":...,"recipients":[...],"signer":...}`,
goes to standard output when the object goes to a file, and to standard
error when the object goes to standard output.

### Signing with S-0x0002

S-0x0002 (SLH-DSA-SHAKE-256s, ADR 0061) rests on hash functions only, so it is
the fallback if lattice cryptography weakens. S-0x0001 stays the recommended
suite. Before choosing S-0x0002:

- **Signing is slow**, about a second per object, whatever the object's size;
  verifying is fast. Each signature adds 29,792 bytes to the object. When
  `encrypt` signs with it, it prints this on standard error first:
  `note: signing with SLH-DSA-SHAKE-256s (S-0x0002) is slow: about a second
  per object` (one line). `upgrade run` prints, before it upgrades anything,
  `note: signing with SLH-DSA-SHAKE-256s (S-0x0002) is slow: about a second
  for each object; objects to sign: N` (one line), unless no object needs an
  upgrade.
- **The implementation is not audited.** The `slh-dsa` crate (0.2.0) behind it
  has had no security audit and makes no constant-time claim. Do not sign
  where an attacker can measure the timing.
- **Not every reader accepts it.** The Go library, `post` 0.2 and the `cnsa`
  policy refuse objects signed with it.

### `post decrypt`

```text
post decrypt --keys JWKS... [--psks FILE] [--verify JWKS...] [--policy NAME]
             [--in FILE] [--out FILE] [--force]
```

- `--keys` (repeatable): JWK Sets holding recipient private keys, and
  optionally signer public keys.
- `--psks`: the PSKs of W-0x0002 recipients. As with `post upgrade`, the
  file may name only PSK-suite recipients present in the `--keys` files;
  any other `kid` is an error.
- `--verify` (repeatable): JWK Sets of signer public keys (private JWKs are
  accepted too, and their public parts used). With `--verify`,
  the object must be signed, by one of these keys, and the signature must
  verify; signer keys in `--keys` are then not used. Without it, a signature
  is verified when `--keys` holds the signer's public key, and not required.
- `--policy`: `default` (Active and Deprecated suites, security class 5, no
  experimental suites; ADR 0032), `strict` (Active suites only) or `cnsa`
  (W-0x0003, C-0x0001 and S-0x0001 only, so not S-0x0002). Objects with
  Retired or Withdrawn suites are for `post upgrade`.
- `--in`: the object (default, or `-`: standard input).
- `--out`: the plaintext (default, or `-`: standard output).
- `--force`: replace `--out` if it exists.

No plaintext is written before the header MAC has verified, and no chunk is
written before its tag has verified; the final chunk is held back until the
signature, if verified, has verified.

- **To a file:** the plaintext goes to a private temporary file (mode 0600)
  next to `--out`. It gets its name only after the final chunk and the
  signature have verified; on any failure it is removed and `--out` is left
  as it was.
- **To standard output:** chunks are written as they verify; see the warning
  at the top. Only exit status 0 means the object was complete and authentic.

The report, `{"result":"ok","signature":...,"signer":...}`, goes to standard
output when the plaintext goes to a file, and to standard error otherwise.
`signature` is `verified`, `not verified` (signed, but no verification key
was given) or `none` (unsigned); `signer` is the declared signer's `kid`.

### Output files

`keygen`, and `encrypt` and `decrypt` with `--out FILE`, write a new
temporary file next to the destination, named `.NAME.post-tmp-PID-N` and
created exclusively. Once it is complete and synced it gets its name with a
hard link, which fails if the name exists, so an existing file is never
replaced, even by another process racing `post`. With `--force` it is
renamed over the name instead (atomic on one file system), and the new file
keeps its own mode. On a file system without hard links, `encrypt` and
`decrypt` need `--force`; `keygen`, which never replaces a file, cannot
write there, so write the keys to another file system.

An existing `--out` that is not a regular file (a directory, device, FIFO or
socket, such as `/dev/null`), or is a symbolic link whose target exists and
is not a regular file (such as `/dev/stdout`), is refused, even with
`--force`: omit `--out` to write to standard output. A symbolic link to a
regular file, or a dangling one, is never written through; with `--force`
the link itself is replaced.

A process killed by a signal (or a machine that crashes) cannot remove its
temporary file, so a `.NAME.post-tmp-PID-N` file may be left next to the
destination. It never has the destination's name. A decrypting one is
private (mode 0600) and holds only plaintext of chunks that verified, but
not necessarily all of them; a keygen one may hold a private key. Remove it
once the command is no longer running. `post upgrade` skips such files in a
store and does not remove them (see "Store layout").

### `post inspect FILE...`

One line per file: format version, content suite, `object_id`, chunk size,
extensions, wrap suites, recipients and signer (as `kid`s), and the header
length; for every trial suite the header uses (ADR 0057, ADR 0061),
`trial_suites` lists its reference, name, tier, state, upstream revision and
review date. The 0.3 registry has no trial suite, so 0.3 never prints this
member: S-0x0002 is not one any more. A file that is not an object prints
`{"file":...,"error":"not a post object"}`. No keys are needed, and nothing
printed is authenticated (spec section 7.3).

### `post upgrade plan` and `post upgrade run`

```text
post upgrade plan --store DIR --keys JWKS [--psks FILE] --to KID[,KID...]
                  [--format N] [--content-suite 0xNNNN] [--chunk-size-exp N]
                  [--signer KID] [--drop-signatures] [--reencrypt]
post upgrade run  (the same options) [--audit-log FILE] [--operator NAME]
```

The **target** says what every object should look like:

- `--to`: the recipients, as JWK `kid`s (base64url) or hex key IDs. The key
  file must hold their public keys, and the private key (with its PSK, for
  PSK suites) of at least one of them, to verify results.
- `--format`: the format version (default: the registry default, 0). Format 1
  is test-only until 1.0 (ADR 0039); only a build with the
  `unstable-format-1` feature writes it.
- `--content-suite`: the content suite (default `0x0001`).
- `--chunk-size-exp`: when given, objects with another chunk size are
  re-encrypted with this one.
- `--signer`: sign every upgraded object with this key; an object not signed
  by it is re-signed. A signed object is re-signed only if its existing
  signature verifies with the keys given (the key file must hold the
  signer's public key); otherwise the object **fails** ("the object is
  signed, and its signature cannot be verified with the keys given") and is
  left unchanged, so the runner never vouches for content it could not check.
  Without `--signer`, a signed object that needs an upgrade is **blocked**
  unless `--drop-signatures` allows dropping its signature; the output line
  and the audit entry of each such object then say whether the dropped
  signature was `verified` or `not verified` (`"dropped_signature"`).
- `--reencrypt`: re-encrypt every object (for a suspected DEK exposure).

For each object the runner applies, in this order (spec section 12.6):

1. **re-encrypt**, if the content suite or chunk size must change or
   `--reencrypt` is given (it also sets recipients, format and signer);
2. otherwise **re-wrap**, if the recipient set must change or the object must
   be re-signed;
3. then the **header transform**, if the format version must change.

An object that already matches the target is left alone, so a second run
changes nothing. Objects with a Withdrawn or Retired suite or format version
are flagged as priority and upgraded first.

`plan` is the dry run: it reads only headers and prints, per object, its
status (`upgrade`, `at-target`, `blocked`, `unreadable`, `not-post` or
`skipped-temporary`), the
operations, the priority flag and its suites, then a summary with counts by
status, format version, suite and operation. It writes nothing and takes no
lock.

A file that starts with the post magic but whose header does not parse
(damaged, or a suite or format version this build does not know) is
**unreadable**: `plan` and `run` report it, `run` records it in the audit log,
and both exit with status 1. A file without the magic is `not-post` and is
skipped. An object with more than one hard link is **blocked** (replacing it
would split the links); upgrade it by hand, or remove the other links.

`run` takes the store's lock (below), then upgrades each object in turn:

1. the journal records the start and the plan;
2. the object's identity (device, inode, size, modification time) is
   recorded, and the source is read once to hash its plaintext (SHA-384);
   a signed source that will be re-signed must verify here;
3. each operation writes a new temporary file next to the object, created
   exclusively (an existing file or symbolic link at that name makes the
   object fail) with mode 0600;
4. the result's header is checked against the target, and the result is read
   back with a target recipient's key: its plaintext hash must equal the
   source's, and a requested signature must verify;
5. the result takes the object's owner and group (if the runner cannot set
   them, the object fails) and its permission bits; the object's identity
   (with its link count) is compared with step 2, and if anything changed
   (another writer, or a new hard link) the object fails and is left as it
   is, as it does if the temporary name no longer names the file the runner
   wrote; then the result is synced and renamed over the object (atomic on
   one file system), and the directory is synced. A failed directory sync
   does not undo the replace; it is reported as `"warning"` in the output line and the audit entry;
6. the audit log and the journal record the outcome.

Extended attributes and ACLs are not copied (see the limits below).

A failure at any step removes the temporary files and leaves the object as it
was. After an interruption, `run` again: it removes stray temporary files
(reported as `removed-temporary`), finishes the records of an object renamed
just before the interruption, and upgrades the rest. At every moment each
object is either its original or its verified new version.

### The lock

A run holds `.post-upgrade/lock` for its whole duration. The file is created
exclusively and holds the run's process ID, host name and start time; it is
removed when the run ends. A second run on the same store is refused (exit
status 2) while the lock is held. A lock left behind by a run that crashed is
**stale**: if it names this host and its process no longer runs, the next
run takes it over and prints a `{"note": ...}` line (see the limits below
for where this works). The
lock assumes every writer of the store goes through `post`; the identity
check of step 5 catches other writers that change an object while it is
being upgraded, except in the short window between that check and the
rename.

### Limits of the runner

The runner is a reference implementation of spec section 12.6, not a bulk
migration service. Plan around these limits; none of them is planned to
change before 1.0.

- **One process.** A run upgrades one object at a time, in one process, and
  the lock admits one run per store. There is no parallelism and no way to
  split a store across processes or machines (other than running on
  separate stores).
- **Local directories only.** The store is a directory tree on a local file
  system. The lock, the identity check and the atomic rename assume local
  POSIX semantics; network file systems are not supported, and object stores
  (S3 and the like) are not supported.
- **Each object is read twice, and its result once.** The source is read in
  full to hash its plaintext (and verify its signature when re-signing),
  then again by the first operation; each further operation reads the
  previous temporary file, and the result is read back to verify it. An
  upgrade costs at least three full reads and one full write per object.
- **Only the owner, group and permission bits are kept.** Extended
  attributes, ACLs, security labels (SELinux and the like), file flags and
  the modification time are not copied: the upgraded object has none of the
  first four and the time of the upgrade.
- **Stale locks are detected only on Linux, on the same host.** Detection
  reads `/proc`; a lock left by a run on another host, or on a system without
  `/proc`, must be removed by hand once no run is active.
- **A window between the final identity check and the rename.** A writer that
  bypasses `post` and changes an object after step 5 compares its identity,
  but before the rename, loses its change: the rename replaces the object
  with the upgrade of its earlier content. The window is short (a stat and a
  rename), but nothing closes it; keep other writers away from a store while
  it is upgraded.
- **Only trusted users may be able to write to the store while it is
  upgraded.** The runner refuses links in the place of its own files (see
  [Store layout](#store-layout)), reads and changes its temporary files
  through the handle it created them with, and checks names again before it
  uses them. This hardening cannot make a hostile store safe: someone who can
  write to the store's directories during a run can still swap a file or a
  directory between a check and its use. Take write access away from everyone
  else first, above all when the runner has more privileges than they do.

## Key files

**`--keys`, `--recipients`, `--sign`, `--verify`**: JWK Sets,
`{"keys": [...]}`, with keys as spec section 8.4 maps them (`post keygen`
writes them):

| Member | Recipient key | Signer key |
| --- | --- | --- |
| `kty` | `"AKP"` | `"AKP"` |
| `alg` | `"post-W-0x0001"` (the wrap suite) | `"ML-DSA-87"` (S-0x0001) or `"SLH-DSA-SHAKE-256s"` (S-0x0002) |
| `use` | `"enc"` (optional) | `"sig"` (optional) |
| `pub` | base64url of the public key | base64url of the public key |
| `priv` | base64url of the private seed (optional) | base64url of the seed: 32 bytes for ML-DSA-87, 96 bytes for SLH-DSA-SHAKE-256s (optional) |
| `kid` | base64url of the post key ID | base64url of the post key ID |
| `post_psk_id` | base64url of the PSK identifier (PSK suites only) | absent |

`post` reads each set as strictly as spec section 8.5 requires (ADR 0048):
one bad JWK, or a `kid` that appears twice, rejects the whole set, except
that a well-formed JWK of a wrap suite this `post` does not know (an `alg`
of `post-W-0x` and four lower-case hex digits that it has no suite for) is
skipped silently (ADR 0053), so a set can gain a newer suite's key without
breaking older tools; known
members must be strings (`null` is not "absent"); duplicate JSON members,
input over 1 MiB and more than 32 levels of nesting are rejected. It
recomputes every key ID from `alg`, `pub` and `post_psk_id` and rejects a JWK
whose `kid` differs, and rejects a `priv` that does not match `pub`.
Keys from several files given to one command are merged, and a `kid` may
appear in only one of them.

For `post upgrade`, the key files must hold the private key of a source
recipient, the public keys of the target recipients, the private key of one
target recipient (to verify the result), and the signer's private key when
signing.

**`--psks`**: a JSON object from each PSK recipient's `kid` to its PSK in
base64url:

```json
{ "Gr5x...": "WlpaWlpa..." }
```

The PSK file must not name a `kid` twice, and every `kid` it names must be a
PSK-suite recipient in the key files given with it. Decoded private seeds
and PSKs, the text of both files, the JWK Set parser's copies of its strings
(ADR 0049), the private JWK text that `keygen` writes, and plaintext passing
through `encrypt` and `decrypt` are erased from memory after use.

Both are formats for local keys. There are no KMS adapters.

## Store layout

The store is a directory tree. Every regular file is a candidate object;
files that are not post objects are reported and skipped, and symbolic links
are skipped. The runner keeps its state in `.post-upgrade/` at the store's
root, which it never treats as objects:

- `.post-upgrade/lock`: the lock of the run in progress.
- `.post-upgrade/journal.jsonl`: start and end events per object, for resume.
- `.post-upgrade/audit.jsonl`: the audit log, unless `--audit-log` names
  another file.

The runner creates `.post-upgrade/` with mode 0700, and uses an existing one
as it is. It refuses to run (exit status 2), before it changes anything, if
`.post-upgrade` is a symbolic link or not a directory, or if the lock, the
journal or the audit log is a symbolic link, is not a regular file or has more
than one hard link. An audit log that `--audit-log` puts elsewhere in the
store is checked in the same way, and so are the directories in the store
that lead to it. One outside the store is the operator's choice: it is opened
as named, links included.

Temporary files are named `.<object>.post-upgrade-tmp-<pid>-<step>` and live
next to their object, so the final rename stays on one file system. Only
names of exactly this pattern (a leading `.`, a name, the marker, then digits,
`-` and digits at the end) are treated as temporaries; any other file, even
one whose name contains the marker, is a candidate object.

Temporary files of `post keygen`, `encrypt` and `decrypt`
(`.NAME.post-tmp-PID-N`, matched just as strictly) are not objects either.
`plan` and `run` report each as `skipped-temporary` and count them in the
summary, but never read, upgrade or remove them: one may belong to a `post
encrypt` that is still running, and those commands take no store lock. Do
not let `post encrypt` or `post decrypt` write into a store while `post
upgrade run` is working on it, and remove leftover `.NAME.post-tmp-PID-N`
files by hand once no such command is running.

The audit log is append-only JSON lines. Each entry has the time (UTC), the
operator (`--operator`, else `$USER`), the path, the source's `object_id`,
format version and suites, the operations, the target, the new header for
upgrades, and the result (`upgraded`, `upgraded (finished after an
interruption)`, `failed: ...`, `blocked: ...` or `unreadable: ...`), with
`dropped_signature` and `warning` when they apply. It never contains
plaintext, plaintext hashes or key material.

## Building from source

```sh
cd rust
cargo build --release -p post-cli                                  # target/release/post
cargo build --release -p post-cli --features unstable-format-1     # the drill build
```

`post` writes format 1 only when its own `unstable-format-1` feature is on.
In a workspace build, `post-interop` turns that feature on in `post-envelope`
(Cargo unifies features), but `post` still refuses `--format 1`; CI checks
this for `cargo build -p post-cli` and for a workspace build.

## Test-only switches

`run` accepts hidden options for the tests and the drill. They are not part
of the interface and may change; none can make a run write anything a normal
run would not:

- `--test-stop after-start|after-write|after-verify|after-rename` stops the
  process (exit status 3) at that point of the first upgraded object, and
  `--test-stop after-objects:N` after N upgraded objects. Like a crash, it
  leaves the lock behind, for the next run to take over.
- `--test-corrupt` flips a bit of each result before verification.
- `--test-substitute` replaces each result with a valid object of other
  plaintext before verification.
- `--test-touch-source` changes each source's modification time after
  verification, as another writer would.
