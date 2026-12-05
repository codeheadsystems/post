<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Cross-language interop matrix

Every library encrypts a shared corpus, every library decrypts every other
library's corpus, every library re-wraps every corpus, and every library
decrypts every re-wrapped corpus (ADR 0035, spec section 15.3). The shared
vectors prove that each library reads what Java wrote; the matrix proves that
each library writes what the others read, with production randomness.

```sh
tools/interop/run.py                    # java, go and rust
tools/interop/run.py --impls java,go    # a subset
```

The driver needs Python 3 (standard library only), a JDK 21 or newer, Go and
Rust. It builds each tool, runs the matrix in `build/interop`, prints two
tables (encrypt then decrypt; encrypt, re-wrap, then decrypt), writes
`build/interop/results.json`, and exits with status 1 if any cell fails.

## The corpus: `cases.json`

- `encrypt`: objects to write. Each case names its `recipients` and optional
  `signer` (keys from `vectors/keys.json`), its `chunk_size_exp` and
  `plaintext_length`, and how to read it back: `decrypt_with` (the keys the
  reader holds) and `policy` (a named policy from spec section 15.2).
- `rewrap`: re-wrap operations. Each takes the object written for the
  `source` case, reads it holding `source_decrypt_with` under
  `source_policy`, re-wraps it to `new_recipients` (signed by `signer` when
  not null), and is read back holding `decrypt_with` under `policy`.
- Byte `i` of a case's plaintext is `i mod 251`. A re-wrap case has the
  plaintext of its source.

The corpus uses only suites a production writer may select; the test-only
suite W-0x8001 is covered by the shared vectors.

## The tool contract

Each library provides a command-line tool, built from its test or tooling
code (never from the published library), that uses the library's public API
with production randomness:

```text
TOOL encrypt --keys KEYS --cases CASES --out DIR
TOOL rewrap  --keys KEYS --cases CASES --in DIR --out DIR
TOOL decrypt --keys KEYS --cases CASES --set encrypt|rewrap --in DIR
```

- `encrypt` writes `DIR/<name>.post` for every `encrypt` case.
- `rewrap` reads `IN/<source>.post` and writes `OUT/<name>.post` for every
  `rewrap` case. The key provider holds `source_decrypt_with`,
  `new_recipients` and `signer`.
- `decrypt` reads `DIR/<name>.post` for every case of the named set, and
  checks the plaintext, that the stream completed, and, for a case with a
  `signer`, that the verified signer is that key.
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
| Go | `go/internal/cmd/post-interop` | `go build -o build/interop/bin/post-interop-go ./internal/cmd/post-interop` |
| Rust | the `post-interop` binary, in an unpublished workspace member | `cargo build --release --locked --bin post-interop`, then `rust/target/release/post-interop` |
