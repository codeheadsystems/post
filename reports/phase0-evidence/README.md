<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Phase 0 provider checks

Scratch harnesses behind [`../phase0-library-survey.md`](../phase0-library-survey.md).
They are evidence, not library code. Phase 1 ports the same checks into the
Java test suite as provider conformance tests (ADR 0022).

## Run

```sh
./run.sh "$(mktemp -d)"
```

`run.sh` downloads every input from a pinned commit or release, checks its
SHA-256, converts the JSON vectors into simple line files (`convert.py`), and
runs:

| Harness | Checks | Result on 2026-12-05 |
| --- | --- | --- |
| `java/KatCheck.java` | Bouncy Castle 1.87 HPKE against all HKDF-based draft-ietf-hpke-pq-05 vectors (key derivation, private-key deserialisation, derandomized encapsulation, every seal, open and export) and every RFC 9180 PSK-mode vector (recipient side). Also checks that pinning `CryptoServicesRegistrar`'s random reproduces the derandomized `enc` in base and PSK mode. | 6548 checks, 0 failures |
| `java/MldsaCheck.java` | Bouncy Castle 1.87 ML-DSA-87 against NIST ACVP keyGen, sigGen (pure, external interface, with context, deterministic and hedged) and sigVer | 70 vectors, 0 failures |
| `java/SymCheck.java` | Bouncy Castle 1.87 HKDF-SHA-384, HMAC-SHA-384 and AES-256-GCM (96-bit IV, 128-bit tag) against Wycheproof | 323 vectors, 0 failures |
| `java/PskCross.java` + `rust/` | HPKE PSK mode for KEMs 0x0042 and 0x0051 (HKDF-SHA384, AES-256-GCM): Bouncy Castle 1.87 vs Rust `hpke` 0.15.2 vs `hpke-rs` 0.8.1 (libcrux). The Rust program also checks both crates against the draft's base-mode vectors. | `enc`, ciphertext and export identical in all three |

## Inputs

| Input | Source | SHA-256 |
| --- | --- | --- |
| draft-ietf-hpke-pq-05 vectors | `hpkewg/hpke-pq` @ `11b5b954` | `35c59f4a…3f613c` |
| RFC 9180 vectors | `cfrg/draft-irtf-cfrg-hpke` @ `5f503c56` | `61fc662f…b3ede6` |
| ACVP ML-DSA keyGen, sigGen, sigVer | `usnistgov/ACVP-Server` @ `c719d09b` | see `run.sh` |
| Wycheproof HKDF, HMAC, AES-GCM | `C2SP/wycheproof` @ `e0df04e0` | see `run.sh` |
| `bcprov-jdk18on-1.87.jar` | Maven Central | `12d2d3dd…65b9aa` |

The vector files are downloaded at run time and are not committed; they keep
their upstream licenses.
