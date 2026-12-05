<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0026. Build W-0x0002 in Go on standard-library primitives

- **Status:** Accepted (by the maintainer, 2026-12-05)
- **Date:** 2026-12-05
- **Related:** ADR 0002, ADR 0009, ADR 0022, reports/phase0-library-survey.md (section 5.1)

## Context

W-0x0002 (MLKEM1024-P384, HPKE PSK mode) ships in v1 (ADR 0009). The Phase 0
survey found that Go 1.27.4's `crypto/hpke`:

- supports KEMs 0x0051 and 0x0042 with HKDF-SHA384 and AES-256-GCM, so
  W-0x0001 and W-0x0003 can use it directly;
- hard-codes base mode (mode 0, empty PSK) in its key schedule, so it cannot
  produce or open a PSK-mode stanza;
- keeps `encap` and `decap` unexported and gives its `KEM` interface an
  unexported method, so no caller can reach the KEM shared secret or plug in
  another key schedule.

A PSK-mode API for the standard library is deferred upstream
(golang/go#75300). `cloudflare/circl` has PSK mode but not these KEMs.

The options were: implement the suite on standard-library primitives; call a
Rust core through cgo for this one suite; ship Go without W-0x0002; or drop
W-0x0002 from v1.

## Decision

The Go library implements W-0x0002 itself, on standard-library primitives,
and uses `crypto/hpke` for every other suite.

- **KEM:** MLKEM1024-P384 exactly as draft-irtf-cfrg-concrete-hybrid-kems
  specifies (as profiled by draft-ietf-hpke-pq-05), on `crypto/mlkem`,
  `crypto/ecdh` (P-384) and `crypto/sha3`.
- **Key schedule:** RFC 9180 section 5.1 in PSK mode, on `crypto/hkdf` and
  `crypto/sha512` (HKDF-SHA384), with `crypto/aes` and `crypto/cipher` for
  AES-256-GCM.
- This is the hard rule's exception for implementing a specified algorithm on
  provider primitives. It is acceptable only while all of these pass byte for
  byte:
  - the draft-05 base-mode vectors for KEM 0x0051 (key derivation, `enc`,
    shared secret, and the derived key schedule values);
  - the RFC 9180 key-schedule values for every PSK-mode vector, checked from
    each vector's `shared_secret` so the check does not depend on the KEM;
  - post's own W-0x0002 known-answer vectors from the Java generator, which
    already agree with Bouncy Castle 1.87, Rust `hpke` 0.15.2 and `hpke-rs`
    0.8.1.
- The implementation is internal to the Go library, used only for W-0x0002,
  and fuzzed like the parser.
- When the Go standard library ships HPKE PSK mode for these KEMs, the Go
  library switches to it behind the same tests and deletes its own copy.

## Consequences

- Go keeps full W-0x0002 support, so the interop matrix has no gap.
- The Go library carries a few hundred lines of security-critical code
  that the other libraries get from their providers. External review before
  1.0 must cover it.
- Because the Go implementation can be derandomized, Go can also check
  sender-side known-answer vectors for W-0x0002 (but still only decrypt-side
  vectors for the suites built on `crypto/hpke`).
- The Go maintainers' issue should be followed, and support offered upstream.
