<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Provider conformance vectors

Subsets of upstream test vectors that each library's provider conformance
tests run against its pinned crypto providers (ADR 0022): Java's
`ProviderConformanceTest` against Bouncy Castle, and the Go and Rust
equivalents against their providers. They were extracted by
`tools/provider-vectors/extract.py` from the files that
`reports/phase0-evidence/run.sh` downloads and checks by SHA-256. Each file
keeps its upstream license.

| File | Source | License |
| --- | --- | --- |
| `hpke-pq-05.json` | draft-ietf-hpke-pq-05 test vectors, [hpkewg/hpke-pq](https://github.com/hpkewg/hpke-pq) @ `11b5b954`: KEMs 0x0042, 0x0050, 0x0051 | BSD-3-Clause (IETF Trust Legal Provisions 4.e, Code Components), Copyright IETF Trust and the persons identified as the document authors |
| `rfc9180-psk.json` | RFC 9180 test vectors, [cfrg/draft-irtf-cfrg-hpke](https://github.com/cfrg/draft-irtf-cfrg-hpke) @ `5f503c56`: every PSK-mode vector, first three encryptions | BSD-3-Clause (as above) |
| `hpke-psk-cross-check.json` | Produced in Phase 0: PSK mode for KEMs 0x0042 and 0x0051 on which Bouncy Castle 1.87, Rust `hpke` 0.15.2 and `hpke-rs` 0.8.1 agree byte for byte; key material from `hpke-pq-05.json` | MIT |
| `mldsa87-acvp.json` | NIST ACVP ML-DSA keyGen, sigGen, sigVer (ML-DSA-87, pure, external interface), [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) @ `c719d09b` | NIST software notice, below |
| `slhdsa-shake-256s-acvp.json` | NIST ACVP SLH-DSA keyGen (first 3), sigGen (pure, external interface, first 3 deterministic and 3 hedged) and sigVer (pure, external interface: the first 8 and every valid case), SLH-DSA-SHAKE-256s only, [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) @ `c719d09b`. For S-0x0002 (ADR 0059) | NIST software notice, below |
| `wycheproof-*.json` | [C2SP/wycheproof](https://github.com/C2SP/wycheproof) @ `e0df04e0`: HKDF-SHA-384, HMAC-SHA-384, AES-256-GCM (96-bit IV, 128-bit tag) | Apache-2.0 |

Changes made: only subsetting, and removal of the `comment` and `flags`
fields from Wycheproof tests (2026-12-05); the SLH-DSA subset was added on
2026-12-12, by subsetting only.

## NIST notice for `mldsa87-acvp.json` and `slhdsa-shake-256s-acvp.json`

NIST-developed software is provided by NIST as a public service. You may use,
copy, and distribute copies of the software in any medium, provided that you
keep intact this entire notice. You may improve, modify, and create derivative
works of the software or any portion of the software, and you may copy and
distribute such modifications or works. Modified works should carry a notice
stating that you changed the software and should note the date and nature of
any such change. Please explicitly acknowledge the National Institute of
Standards and Technology as the source of the software.

NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY
OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW,
INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER
REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE
UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES
NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR
THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY,
RELIABILITY, OR USEFULNESS OF THE SOFTWARE.

You are solely responsible for determining the appropriateness of using and
distributing the software and you assume all risks associated with its use,
including but not limited to the risks and costs of program errors,
compliance with applicable laws, damage to or loss of data, programs or
equipment, and the unavailability or interruption of operation. This software
is not intended to be used in any situation where a failure could cause risk
of injury or damage to property. The software developed by NIST employees is
not subject to copyright protection within the United States.

Source: the National Institute of Standards and Technology (NIST), ACVP-Server.
