<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0050. The `post` command-line contract for keygen, encrypt and decrypt

- **Status:** Accepted
- **Date:** 2026-12-09
- **Related:** ADR 0023, ADR 0031, ADR 0032, ADR 0036, ADR 0039, ADR 0042, spec
  sections 7.1, 7.2, 7.4, 8.3, 8.4 and 10, `reports/phase4-plan.md` item 2

## Context

Phase 4 makes post usable from the command line. The `post` tool (ADR 0042)
has `inspect` and `upgrade`; it gains `keygen`, `encrypt` and `decrypt`. A
command-line tool is where the streaming rules of spec section 7.2 meet
files, pipes and partial output: a decrypting command that writes plaintext
before it knows the object is complete can leave a truncated or forged
prefix behind, and an error message that names the failed check becomes an
oracle. The contract has to be settled before scripts start depending on it.

## Decision

### Commands and options

```text
post keygen  [--suite SUITE] --private FILE --public FILE [--psk-id TEXT]
post encrypt --recipients JWKS... [--psks FILE] [--sign JWKS] [--chunk-size-exp N]
             [--format N] [--in FILE] [--out FILE] [--force]
post decrypt --keys JWKS... [--psks FILE] [--verify JWKS...] [--policy NAME]
             [--in FILE] [--out FILE] [--force]
```

`JWKS...` marks the only options that may be repeated (`--recipients`,
`--keys`, `--verify`). Every other option given twice, an unknown option, a
missing value or a stray argument is a usage error, checked before any key
is generated or any input is read, as for `post upgrade`.

### Keys

- **JWK Sets** (spec 8.4) are the only key format: `{"keys": [...]}`, read by
  the same strict reader as `post upgrade` (the `kid` is recomputed and must
  match, `priv` must match `pub`, a `kid` may appear once). Keys from several
  files given to one command are merged; a `kid` in two files is an error.
- **PSKs** for W-0x0002 come from the PSK file of ADR 0042 (`--psks`): a JSON
  object from `kid` to base64url PSK, with no duplicate `kid`.
- **`keygen`** writes one key, as two JWK Sets of one JWK each: the private
  JWK (with `priv`) and the public JWK (without). A set rather than a bare
  JWK, so that both files can be passed straight to `--recipients`, `--keys`,
  `--sign` and `--verify`. `SUITE` is `W-0x0001` (the default),
  `W-0x0002`, `W-0x0003` or `S-0x0001`: only Active, standard suites
  (ADR 0036); the withdrawn test suite W-0x8001 is refused. Seeds come from
  the operating system's CSPRNG through `post-envelope`'s key generation.
  W-0x0002 needs `--psk-id` (the PSK identifier of spec 8.3, 1 to 255 bytes
  of UTF-8). keygen does not make PSKs: whoever provisions a PSK (spec 8.3)
  writes it into a PSK file; the README shows how.
- **`encrypt`**: every recipient key (`alg` `post-W-0x....`) in the
  `--recipients` sets is a recipient; signer keys in those sets are ignored,
  and a set with no recipient key is an error. `--sign` names a set holding
  exactly one ML-DSA-87 private key, which signs the object.
- **`decrypt`**: `--keys` holds the recipient private keys (and may hold
  signer public keys). Without `--verify`, a signature is verified whenever
  `--keys` holds its verification key and is not required (the library
  default, ADR 0032). With `--verify`, a signature is required and must
  verify with a key from those sets; signer keys in `--keys` are then not
  used.
- Decoded seeds, PSKs and the text of every key file are held in zeroizing
  buffers and erased after use; keygen builds the private JWK text in such a
  buffer.

### Writers

`encrypt` follows the writer rules: Active suites only (ADR 0036), format 0
by default. `--format 1` is refused unless the binary was built with the
`unstable-format-1` feature, decided by `post`'s own feature exactly as
`post upgrade` decides it (ADR 0039, ADR 0042). `--chunk-size-exp` is the
content suite's range (12 to 20 for C-0x0001; default 16). There is no option
for test-only or experimental suites.

### Reader policy

`--policy` is `default` (Active and Deprecated suites, class 5, no
experimental IDs; ADR 0032), `strict` (Active only) or `cnsa` (W-0x0003,
C-0x0001 and S-0x0001 only). `--verify` adds "signature required" to any of
them. The upgrade source policy is not offered: objects with Retired or
Withdrawn suites are read by `post upgrade`, which replaces them.

### Input and output

- `--in FILE` reads a file; without `--in`, or with `--in -`, standard input.
- `--out FILE` writes a file; without `--out`, or with `--out -`, standard
  output.
- **To a file**, every command writes a new temporary file in the
  destination's directory (`.NAME.post-tmp-PID-N`, created exclusively, never
  following a symbolic link), syncs it and only then gives it its name.
  Without `--force` the name is given with a hard link, which fails if the
  name exists, so an existing file is never replaced, even by a race; with
  `--force` it is a rename over the name (atomic on one file system). On any
  failure the temporary file is removed and the destination is untouched.
  `keygen` never overwrites and has no `--force`. Private outputs (the
  decrypted plaintext and the private JWK Set) are created with mode 0600;
  ciphertext and public keys with the default mode (0666 less the umask). A
  file replaced with `--force` takes the new file's mode, not the old one's.
- **`decrypt` to a file** writes no byte before the header MAC has verified
  (the library opens the object first) and only chunks whose tags verified;
  the file gets its name only after the final chunk, and the signature when
  verified, have verified.
- **`decrypt` to standard output** streams each chunk as soon as its tag
  verifies, so that large objects need no buffering. The output may then be a
  verified prefix of a truncated object, or content whose signature later
  fails. **Only exit status 0 means that the object was complete and
  authentic;** on any other status the output must be discarded. The README
  says so first, and the command prints a fixed reminder on standard error
  when it fails after writing.

### Reports, exit status and errors

- On success, `keygen` prints one JSON line on standard output. `encrypt` and
  `decrypt` print one JSON report line: on standard output when the data went
  to a file, on standard error when the data went to standard output. The
  decrypt report says whether a signature was `verified`, `not verified` (no
  verification key held) or absent (`none`), and the declared signer's `kid`.
  No report contains plaintext, plaintext digests or key material.
- Exit status, as for `post upgrade`: **0** success; **1** the object failed
  (decrypt: one of the four error types of ADR 0031); **2** a usage or setup
  error (options, key files, a writer configuration the library refuses, an
  existing output file, an I/O error on the input or the output).
- Errors are one line on standard error, starting `post: `, followed by the
  fixed reminder above when plaintext already went to standard output. A
  failure to read an object is reported with exactly one of four fixed
  messages, one per error type (the library's own messages), with no detail
  about which check failed (header MAC, chunk tag, truncation, signature and
  trailing bytes all give the same `authentication` message). Usage and
  key-file errors name the option or the file, since they describe the
  caller's own input (spec 7.4).

## Consequences

- Scripts get one rule for trusting decrypted output: the exit status. Files
  never hold unverified or partial plaintext under their final name.
- A process killed by a signal cannot remove its temporary file. It never
  carries the destination's name, and a decrypting temporary file is private
  (0600) and holds only verified chunks.
- The no-clobber hard link needs a file system with hard links; elsewhere
  `--force` (a rename) is needed.
- JWK Sets everywhere means one key reader in the tool; tools that produce
  bare JWKs need to wrap them in `{"keys": [...]}`.

## Alternatives considered

- **Buffer the whole plaintext before writing to standard output:** safe for
  pipes, but unbounded memory for large objects and still no protection once
  the bytes reach the consumer; the exit status is the contract instead.
- **Write decrypted output in place, then delete it on failure:** a crash or
  a reader racing the writer sees unverified plaintext under the final name.
- **Bare JWK files from keygen:** spec 8.4 distributes keys as JWKs, but every
  input of the tool is a set; one-key sets avoid a second reader.
- **`--to KID` with one key file, as in `post upgrade`:** fine for a store
  operator holding every key, but encrypting to someone's published public
  key file is the common case; `--recipients FILE` serves it directly.
- **Make PSKs in keygen:** the PSK is shared, provisioned by whoever runs
  the PSK's store (spec 8.3), and generating it would need a direct CSPRNG
  dependency in the tool; a PSK file is one line of JSON.
- **Offer the upgrade source policy on decrypt:** it reads withdrawn suites;
  those objects belong to `post upgrade`, which replaces them.

## Amendments

### 2026-12-10: after an internal review

These record behaviour settled after the review; the decision above stands.

- **`post upgrade` skips the commands' temporary files.** A file named
  exactly `.NAME.post-tmp-PID-N` (the pattern above, checked as strictly as
  the runner's own `.NAME.post-upgrade-tmp-PID-STEP`) is not an object: `post
  upgrade plan` and `run` report it as `skipped-temporary` and count it, but
  never read, upgrade or remove it, since it may belong to a command still
  running (these commands take no store lock). The runner removes only its
  own temporaries. `encrypt` and `decrypt` should not write into a store
  while `post upgrade run` works on it; leftover temporaries are removed by
  hand.
- **Only files are replaced.** An existing destination that is not a regular
  file (a directory, device, FIFO or socket, such as `--out /dev/null`), or
  is a symbolic link whose target exists and is not a regular file (such as
  `--out /dev/stdout`, which `--force` would otherwise rename over, as root),
  is refused as a usage error, even with `--force`; the message says to omit
  `--out` to write to standard output. A symbolic link to a regular file, or
  a dangling one, is never written through: `--force` replaces the link
  itself, as before.

### 2026-12-31: before 0.3.0

- **Signer keys may use any signature suite the library implements,** so also
  S-0x0002 (ADR 0061), not only ML-DSA-87.
- **Lines that start with `note: `** on standard error are information. They
  never change the exit status, and come before any report.
- **Printed text is escaped.** C0, DEL, C1 and Unicode bidirectional controls
  in anything the command prints are written as `\uXXXX`, so that a file name
  or a key file cannot drive the terminal or forge a line. In JSON this is
  JSON's own escape. Decrypted plaintext is never altered.
- **`post upgrade run` refuses state files that are links.** The state
  directory, lock, journal and audit log in the store must be what they seem
  (ADR 0042 has the runner; `rust/post-cli/README.md` has the exact rules).
  An audit log outside the store is the operator's choice and is opened as
  named. This is hardening: it does not make a store safe that untrusted
  users can write to.
