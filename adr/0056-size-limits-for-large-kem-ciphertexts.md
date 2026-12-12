<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0056. Keep the format 0 limits for the trials; raise the header limit in format 1

- **Status:** Proposed (for the maintainer's review at Gate 1 of the optional-suites trials)
- **Date:** 2026-12-11
- **Related:** ADR 0020, ADR 0029, ADR 0039, ADR 0055, ADR 0057, ADR 0058;
  spec sections 5.2, 5.5, 5.10, 8.2; registry IDs W-0x8101, W-0x8103,
  S-0x0002, S-0x8101, S-0x8102

## Context

The limits of spec 5.10 were set for ML-KEM stanzas of about 1.7 KB. The
trial wrap suites have much larger ciphertexts. Sizes are from the
Bouncy Castle 1.87 parameter classes and their known-answer files
(`reports/optional-suites-survey.md`):

| Suite | KEM ciphertext | P-384 point | `enc` | Public key |
| --- | --- | --- | --- | --- |
| W-0x0001 (today) | ML-KEM-1024 1568 | 97 | 1665 | 1665 |
| W-0x8101 HQC256-P384 | HQC-256 (v5.1.0) 14,421 | 97 | 14,518 | 7237 + 97 = 7334 |
| W-0x8103 FRODO1344SHAKE-P384 | FrodoKEM-1344-SHAKE, salted 21,696 | 97 | 21,793 | 21,520 + 97 = 21,617 |

The hybrid `enc` is the concatenation of the two component ciphertexts in
every framework of draft-irtf-cfrg-hybrid-kems (ADR 0055), so its length
does not depend on the framework chosen.

A stanza is `2 + 1 + key_id_length + 2 + enc_length + 2 +
sealed_dek_length` bytes, which is `enc_length + 87` with today's 32-byte
key IDs and 48-byte sealed DEK. A header without extensions, signed with a
32-byte signer key ID, has 126 bytes outside the stanzas (preamble 6,
content header 36, recipient count 1, signature declaration 35, header
MAC 48).

**Per-field limits.** `enc_length`, `sealed_dek_length` and the length
fields of key IDs and public keys in key IDs (spec 8.2) are u16 or u8 as
today. 21,793 and 21,617 are below 65,535, so every field fits. No
field width changes.

**The header limit** (262,144 bytes) does not fit 64 recipients:

| Wrap suite | Stanza | 64 recipients | Most recipients under 262,144 |
| --- | --- | --- | --- |
| W-0x0001 | 1752 | 112,254 | 64 |
| W-0x8101 | 14,605 | 934,846 | 17 |
| W-0x8103 | 21,880 | 1,400,446 | 11 |

With the most extensions the limits allow (32 of 4096 bytes, 131,200 bytes
in all), the caps fall to 8 (HQC) and 5 (FrodoKEM).

**Signatures** are in the footer, outside the header limit, at a fixed
length per suite: ML-DSA-87 4627, SLH-DSA-SHAKE-256s 29,792, MAYO-5 964,
FAEST-256s 20,696 and FAEST-256f 26,548 bytes. Nothing limits them today
except the suite's registered length, which is enough.

**Keys.** The JWK reader accepts up to 1 MiB of input (ADR 0049). A
FrodoKEM hybrid public key is 21,617 bytes, about 28.8 KB in base64url,
well inside it.

## Decision

1. **Format 0 and the trials: no limit changes.** The header limit stays
   262,144 bytes and every field keeps its width. A writer that would
   exceed the header limit fails before writing anything, with a
   configuration error that names the limit. The trial vectors include the
   largest recipient count that fits for each trial suite.
2. **Format 1, recommended for 1.0:** raise the header limit to 2,097,152
   bytes (2 MiB). It holds 64 FrodoKEM stanzas with the most extensions
   (1,531,646 bytes) with room for a larger KEM, and keeps a reader's
   worst-case header buffer bounded. The recipient limit stays 64. This is a
   wire-format change to format 1 only, made with its own vectors when
   format 1's layout is settled (ADR 0058 proposes another format 1 change).
3. Readers keep the right to lower limits by policy (spec 5.10, 11.3). A
   reader that never expects large suites can keep 262,144 bytes for
   format 1 too.
4. The registry records each suite's `enc_length` and `public_key_length`
   as today; the parser checks `enc_length` against the suite before
   reading the field, so a forged length cannot force a large allocation
   for a suite that does not need it.

## Consequences

- The trials need no wire-format change and no change to any existing
  limit, vector or reader.
- An HQC trial object can have at most 17 recipients and a FrodoKEM one at
  most 11 (fewer with extensions). Mixed objects (ML-KEM and HQC stanzas,
  all class 5) fit more.
- Under recommendation 2, a format 1 reader may buffer up to 2 MiB of
  header before it can check the header MAC, eight times today's bound.
  Memory, not time, is the cost: a reader still opens only the stanzas for
  keys it holds.
- Revisit if a KEM with a ciphertext above about 65 KB is ever proposed
  (Classic McEliece has small ciphertexts but public keys of about 1 MB,
  which would hit the JWK and key ID limits instead).

## Alternatives considered

- **Raise the format 0 header limit now.** Objects with a large header
  would be rejected by every 0.2 reader, which is acceptable only because
  those readers also reject the trial suites; but it widens a limit that
  every core-suite object relies on, before 1.0 and for trial suites only.
- **Per-suite recipient limits.** Precise, but makes the limit depend on
  the mix of suites in an object, which every parser would have to compute
  before reading the stanzas. The header byte limit already does this
  implicitly.
- **Wider length fields (u32).** Not needed: the largest trial `enc` uses a
  third of a u16.
