<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# post: the command-line tool and upgrade runner

`post` is the reference upgrade runner of spec section 12.6 (ADR 0042), built
on the Rust library `post-envelope`. It is unpublished and pre-1.0: do not
protect real data with it.

```sh
cd rust
cargo build --release -p post-cli                                  # target/release/post
cargo build --release -p post-cli --features unstable-format-1     # the drill build
```

## Commands

Every command prints JSON lines on standard output. Exit status: 0 on
success, 1 if an object failed or was blocked, 2 on a usage or setup error.

### `post inspect FILE...`

One line per file: format version, content suite, `object_id`, chunk size,
extensions, wrap suites, recipients and signer (as `kid`s), and the header
length; or `{"file":...,"error":"not a post object"}`. No keys are needed, and
nothing printed is authenticated (spec section 7.3).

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
  by it is re-signed. Without `--signer`, a signed object that needs an
  upgrade is **blocked** unless `--drop-signatures` allows dropping its
  signature.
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
status (`upgrade`, `at-target`, `blocked` or `not-post`), the operations,
the priority flag and its suites, then a summary with counts by status,
format version, suite and operation. It writes nothing.

`run` upgrades each object in turn:

1. the journal records the start and the plan;
2. the source is read once to hash its plaintext (SHA-384);
3. each operation writes a new temporary file next to the object;
4. the result's header is checked against the target, and the result is read
   back with a target recipient's key: its plaintext hash must equal the
   source's, and a requested signature must verify;
5. the result is synced and renamed over the object (atomic on one file
   system), and the directory is synced;
6. the audit log and the journal record the outcome.

A failure at any step removes the temporary files and leaves the object as it
was. After an interruption, `run` again: it removes stray temporary files,
finishes the records of an object renamed just before the interruption, and
upgrades the rest. At every moment each object is either its original or its
verified new version.

## Key files

**`--keys`**: a JWK Set, `{"keys": [...]}`, with keys as spec section 8.4
maps them:

| Member | Recipient key | Signer key |
| --- | --- | --- |
| `kty` | `"AKP"` | `"AKP"` |
| `alg` | `"post-W-0x0001"` (the wrap suite) | `"ML-DSA-87"` |
| `use` | `"enc"` (optional) | `"sig"` (optional) |
| `pub` | base64url of the public key | base64url of the public key |
| `priv` | base64url of the private seed (optional) | base64url of the 32-byte seed (optional) |
| `kid` | base64url of the post key ID | base64url of the post key ID |
| `post_psk_id` | base64url of the PSK identifier (PSK suites only) | absent |

`post` recomputes every key ID from `alg`, `pub` and `post_psk_id` and rejects
a JWK whose `kid` differs, and rejects a `priv` that does not match `pub`.
Upgrades need the private key of a source recipient, the public keys of the
target recipients, the private key of one target recipient (to verify), and
the signer's private key when signing.

**`--psks`**: a JSON object from each PSK recipient's `kid` to its PSK in
base64url:

```json
{ "Gr5x...": "WlpaWlpa..." }
```

Both are formats for local keys; KMS adapters come later.

## Store layout

The store is a directory tree. Every regular file is a candidate object;
files that are not post objects are reported and skipped, and symbolic links
are skipped. The runner keeps its state in `.post-upgrade/` at the store's
root, which it never treats as objects:

- `.post-upgrade/journal.jsonl`: start and end events per object, for resume.
- `.post-upgrade/audit.jsonl`: the audit log, unless `--audit-log` names
  another file.

Temporary files are named `.<object>.post-upgrade-tmp-<pid>-<step>` and live
next to their object, so the final rename stays on one file system.

The audit log is append-only JSON lines. Each entry has the time (UTC), the
operator (`--operator`, else `$USER`), the path, the source's `object_id`,
format version and suites, the operations, the target, the new header for
upgrades, and the result (`upgraded`, `upgraded (finished after an
interruption)`, `failed: ...` or `blocked: ...`). It never contains
plaintext, plaintext hashes or key material.

## Test-only switches

`run` accepts two hidden options for the tests and the drill: `--test-stop
after-start|after-write|after-verify|after-rename` stops the process (exit
status 3) at that point of the first upgraded object, and `--test-stop
after-objects:N` after N upgraded objects; `--test-corrupt` flips a bit of
each result before verification. They only make the runner stop early or
fail.
