<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# post

post is a post-quantum envelope encryption format: one language-neutral
specification, one algorithm registry, one set of test vectors, and native
libraries that prove themselves by passing those vectors.

- **Spec-first.** The specification (`/spec`), the registry (`/registry`) and
  the vectors (`/vectors`) are the product. A disagreement between two
  libraries is a spec bug until proven otherwise.
- **Upgrade-first.** Every object names its format version and its algorithm
  suites. Every suite has a lifecycle (Proposed, Active, Deprecated, Retired,
  Withdrawn), and every released combination has a defined upgrade path to the
  current one.
- **Post-quantum by default.** The default wrap suite is the hybrid
  MLKEM1024-P384 KEM through HPKE; a pure ML-KEM-1024 suite serves the CNSA 2.0
  profile.
- **No new primitives.** ML-KEM, ECDH, HPKE, AES-GCM, HKDF, HMAC and ML-DSA
  come from vetted providers. post writes the format layer only.
- **No import from other formats.** post never reads JWE, CMS, age, AWS
  Encryption SDK or Tink objects.

> **Status:** pre-release. Objects written before 1.0 use `format_major = 0`
> and may not be readable by 1.0 libraries without an upgrade. Do not use post
> to protect real data yet.

## Repository layout

| Path        | Contents |
| ----------- | -------- |
| `/spec`     | The specification and the threat model |
| `/registry` | The machine-readable algorithm registry and its code generators |
| `/vectors`  | Shared test vectors (known-answer, negative, upgrade) |
| `/adr`      | Architecture decision records |
| `/java`     | Java reference library (Gradle) |
| `/go`       | Go library, module `github.com/wolpert/post/go` (ADR 0033) |
| `/rust`     | Rust library, crate `post-envelope` (ADR 0034) |
| `/tools`    | The cross-language interop matrix, provider-vector extraction; later the CLI and upgrade runner |
| `/reports`  | Phase reports and survey evidence |
| `/docs`     | The planning documents and the original agent prompt (historical) |

## Building

See [`CLAUDE.md`](CLAUDE.md#build-and-test) for build and test commands, and
[`CONTRIBUTING.md`](CONTRIBUTING.md) before sending a change.

## License

MIT for code, specification, registry and vectors. See [`LICENSE`](LICENSE).
