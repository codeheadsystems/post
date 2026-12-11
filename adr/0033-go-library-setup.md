<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0033. Build the Go library on the standard library alone

- **Status:** Accepted (the module path followed the repository to
  `github.com/codeheadsystems/post/go` on 2026-12-11, as this ADR requires)
- **Date:** 2026-12-05
- **Related:** ADR 0002, ADR 0003, ADR 0004, ADR 0022, ADR 0023, ADR 0026, ADR 0035

## Context

Go is a tier 1 language (ADR 0003). The Phase 0 survey found that Go 1.27.4's
standard library has every primitive post needs: `crypto/hpke` with KEMs
0x0051, 0x0042 and 0x0050 in base mode, `crypto/mlkem`, `crypto/ecdh`,
`crypto/mldsa` (stable since Go 1.27), `crypto/hkdf`, `crypto/hmac`,
`crypto/aes`, `crypto/cipher` and `crypto/sha512`. It lacks HPKE PSK mode,
which ADR 0026 fills for W-0x0002 only.

Go 1.26 and later ignore caller-supplied randomness in most `crypto`
functions: `crypto/hpke.NewSender` and `mldsa.PrivateKey.Sign` always draw
from the system source. `testing/cryptotest.SetGlobalRandom` takes only a
seed, so it cannot replay a vector's `ikmE` or signature randomness.

The repository lives at `github.com/wolpert/post`; the project plan expected
the codeheadsystems GitHub organization, which the Java package name
(`com.codeheadsystems.post`) follows.

## Decision

- **Module path:** `github.com/wolpert/post/go`, package `post`, in `/go`.
  It must resolve where the repository lives today. If the repository moves
  before 1.0, the module path moves with it; after 1.0 it is permanent.
- **Go version:** `go 1.27.0` in `go.mod` (for `crypto/mldsa`); developed and
  tested with Go 1.27.4.
- **Dependencies:** the standard library only. `go.mod` has no `require`
  lines. Test code also uses the standard library only.
- **Providers:** `crypto/hpke` for W-0x0001, W-0x0003 and W-0x8001;
  post's own implementation of MLKEM1024-P384 in HPKE PSK mode for W-0x0002,
  in an internal package, under the conditions of ADR 0026.
- **Test randomness (ADR 0023):** the library draws the DEK, `object_id` and,
  for W-0x0002, `ikmE` from an unexported `io.Reader` that defaults to
  `crypto/rand.Reader`. Only `_test.go` files in the same package can replace
  it, so no production build can select a deterministic source. The test-only
  suite W-0x8001 is writable only through an unexported flag set the same way.
- **What Go reproduces:** every vector is checked on the decrypt side,
  including the section 6 intermediate values. Go rebuilds an object byte for
  byte only when every stanza is W-0x0002 and the object is unsigned; for the
  rest it checks that the body and header MAC it computes from the vector's
  DEK and `object_id` match.
- **Registry:** a standard-library Go generator reads
  `registry/post-registry.json` and writes the Go constants. The generated
  file is committed, because `go get` cannot run generators, and a test fails
  if it differs from a fresh generation.
- **Fuzzing:** native Go fuzzing (`go test -fuzz`) of the header parser, the
  body reader and the W-0x0002 HPKE open path.
- **Provider conformance:** the Go tests run the upstream vectors in
  `tools/provider-vectors/data` that apply to the primitives Go uses
  (draft-05 HPKE, RFC 9180 PSK, the PSK cross-check, ACVP ML-DSA-87).
- **Interop:** a tool in `go/internal/cmd/post-interop` implements the
  contract of ADR 0035.

## Consequences

- Go users get no third-party code, and the Go library follows Go's own
  security releases.
- Secrets are cleared with `clear()` where the library owns the buffer; Go
  cannot guarantee erasure of copies made by the runtime or the standard
  library.
- A move to the codeheadsystems organization changes every import path; do it
  before tagging any Go release.

## Alternatives considered

- **`cloudflare/circl`:** has PSK mode but none of post's KEMs.
- **A vanity import path** such as `codeheadsystems.com/post`: needs a web
  server for the `go-import` meta tag; reconsider at 1.0.
- **`testing/cryptotest.SetGlobalRandom` for known-answer encryption:** it
  cannot inject a specific `ikmE`, so it cannot reproduce Java's vectors.
