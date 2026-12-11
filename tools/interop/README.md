<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Cross-language interop matrix

Every library encrypts a shared corpus and every library decrypts every other
library's corpus. Then, for each upgrade operation (re-wrap, header transform
and re-encrypt, spec section 12), every library applies it to every corpus and
every library decrypts every result (ADR 0035, spec section 15.3). The shared
vectors prove that each library reads what Java wrote; the matrix proves that
each library writes what the others read, with production randomness.

```sh
tools/interop/run.py                    # java, go, rust and the post tool
tools/interop/run.py --impls java,go    # a subset of libraries
tools/interop/run.py --no-cli           # without the post tool
tools/interop/run.py --operations rewrap,transform   # a subset of operations
```

The driver needs Python 3 (standard library only), a JDK 21 or newer, Go and
Rust. It builds each tool, runs the matrix in `build/interop`, prints the
tables (encrypt then decrypt; for each operation, encrypt, upgrade, then
decrypt), writes `build/interop/results.json`, and exits with status 1 if any
cell fails.

## The post command-line tool

Unless `--no-cli` is given, the `post` tool (`rust/post-cli`, ADR 0050) takes
part as one more writer and reader, `cli` in the tables. It does not
implement the tool contract below; the driver drives it through its own
command line:

- **Writer:** `post encrypt` writes `cli/encrypted/<name>.post` for every
  `encrypt` case (`--recipients` with the public JWK Set of each recipient,
  `--psks` for PSK recipients, `--sign` with the signer's private JWK Set,
  `--chunk-size-exp`). Every library then decrypts that corpus with its
  `decrypt` command, as it does the others.
- **Reader:** `post decrypt` reads every library's corpus, its own, and every
  upgrade result, holding the case's `decrypt_with` keys. A case with the
  `require-signature` policy passes its signers with `--verify`; the
  `strict` and `cnsa` policies become `--policy strict` and `--policy cnsa`.
  `allow-experimental` and `upgrade-source` have no `post` option, so a
  case using them fails for the tool. Each object
  is read twice: from a file to a file (`--in`, `--out`), then from standard
  input to standard output. Both must give the plaintext and exit status 0,
  and for a case with a `signer`, the report must say the signature
  `verified` by that key.

The keys are those of `vectors/keys.json`, written as one private and one
public JWK Set per key (spec 8.4) in `build/interop/cli/keys`. `post upgrade`
is not in the matrix; the upgrade drill (`tools/drill`) covers it.

## The corpus: `cases.json`

- `encrypt`: objects to write. Each case names its `recipients` and optional
  `signer` (keys from `vectors/keys.json`), its `chunk_size_exp` and
  `plaintext_length`, and how to read it back: `decrypt_with` (the keys the
  reader holds) and `policy` (a named policy from spec section 15.2).
- `rewrap`, `transform`, `reencrypt`: upgrade operations. Each takes the
  object written for the `source` case, reads it holding `source_decrypt_with`
  under `source_policy`, applies the operation (signed by `signer` when not
  null), and is read back holding `decrypt_with` under `policy`.
  - `rewrap`: to `new_recipients`.
  - `transform`: to `target_format_major`.
  - `reencrypt`: to `new_recipients`, with `chunk_size_exp` and
    `target_format_major`, and the default content suite.
- Byte `i` of a case's plaintext is `i mod 251`. An upgrade case has the
  plaintext of its source.

The corpus uses only suites a production writer may select; the test-only
suite W-0x8001 is covered by the shared vectors. Format 1 is test-only
(ADR 0039), so the tools write it through their library's test switch: Java's
package-private hook, a Go hook reachable only inside the Go module and
switched on by the `post_unstable_format_1` build tag (ADR 0045), and Rust's
`unstable-format-1` feature (ADR 0042).

## The tool contract

Each library provides a command-line tool, built from its test or tooling
code (never from the published library), that uses the library's public API
with production randomness:

```text
TOOL encrypt    --keys KEYS --cases CASES --out DIR
TOOL rewrap     --keys KEYS --cases CASES --in DIR --out DIR
TOOL transform  --keys KEYS --cases CASES --in DIR --out DIR
TOOL reencrypt  --keys KEYS --cases CASES --in DIR --out DIR
TOOL decrypt    --keys KEYS --cases CASES --set encrypt|rewrap|transform|reencrypt --in DIR
TOOL digest     --keys KEYS --decrypt-with NAME,NAME,... --policy POLICY --in DIR
```

- `encrypt` writes `DIR/<name>.post` for every `encrypt` case.
- `rewrap`, `transform` and `reencrypt` read `IN/<source>.post` and write
  `OUT/<name>.post` for every case of their set. The key provider holds
  `source_decrypt_with`, `new_recipients` (if any) and `signer`.
- `decrypt` reads `DIR/<name>.post` for every case of the named set, and
  checks the plaintext, that the stream completed, and, for a case with a
  `signer`, that the verified signer is that key.
- `digest` (used by the upgrade drill, `tools/drill`) decrypts every regular
  file in `DIR`, in name order, holding the named keys under the named policy,
  and prints `{"name":"<file name>","result":"ok","sha256":"<hex>"}` with the
  SHA-256 of the plaintext, or the result alone on failure. It ignores the
  `--cases` file (it may be omitted).
- Every command prints one JSON object per case and line,
  `{"name":"<case>","result":"<result>"}`, in case order, and nothing else on
  standard output. `result` is `ok`, one of the four error types (`format`,
  `policy`, `key-unavailable`, `authentication`), `mismatch` (wrong
  plaintext or incomplete stream), `signer-mismatch`, `missing` (input file
  absent) or `error` (anything else).
- Exit status: 0 if every result is `ok`, 1 if any is not, 2 on a usage
  error.

| Library | Tool | Built by the driver with |
| --- | --- | --- |
| Java | `InteropTool` in the test source set | `./gradlew :post:writeInteropClasspath`, then `java -cp <classpath> com.codeheadsystems.post.InteropTool` |
| Go | `go/internal/cmd/post-interop` | `go build -tags post_unstable_format_1 -o build/interop/bin/post-interop-go ./internal/cmd/post-interop` (without the tag it refuses format 1 targets, ADR 0045) |
| Rust | the `post-interop` binary, in an unpublished workspace member | `cargo build --release --locked --bin post-interop`, then `rust/target/release/post-interop` |
