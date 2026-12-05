<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0025. Declare signatures inside the MAC and sign the body in a footer

- **Status:** Accepted (option A, by the maintainer, 2026-12-05)
- **Date:** 2026-12-05
- **Related:** ADR 0010, ADR 0024, spec/threat-model.md (T9)

## Context

The v0.1 wire-format proposal places an optional signature block after the
header MAC and before the body:

```text
signature?  sig_suite_id (u16) | signer_key_id | signature over preamble .. header_mac
```

This has two weaknesses.

1. **Stripping and ambiguity.** Nothing inside the MAC-covered header says
   whether a signature follows. Anyone, without any key, can delete the block
   and the object still decrypts; a reader cannot tell a signature was removed
   unless its policy demands one. A parser also cannot tell where the block ends
   and the body begins except by guessing from the next bytes.
2. **Insider forgery.** The signature covers the header only. Every recipient
   knows the DEK, so it can derive `K_body` and write a different body under the
   same header; the sender's signature still verifies. In a multi-recipient
   object any recipient can forge content "signed" by the sender to the other
   recipients. (The AWS Encryption SDK signs the header and body in a footer
   for this reason.)

## Options

**A. Declare in the header, sign in a footer (recommended).**

- The header gains `sig_suite_id` (u16, `0x0000` means unsigned) and, when
  non-zero, `signer_key_id`, placed after the recipients and before the header
  MAC, so the MAC covers them.
- The signature (fixed length per suite) follows the final chunk as a footer.
- The signature covers the header and the body: ML-DSA-87 with context string
  `"post/<major>/signature"` over `SHA-384(preamble .. header_mac) ||
  SHA-384(body)`. Using two digests lets every language sign without a
  streaming signer.
- A reader verifies the footer after the final chunk; the stream reports
  success only after the signature verifies. Plaintext released earlier is
  authenticated by the header MAC and the chunk tags, but not yet by the
  sender, exactly as with truncation today. The spec says so.
- Re-wrap and header transform change the header MAC, so they re-sign (with the
  signer's key from the KeyProvider) or drop the signature (set
  `sig_suite_id = 0`, remove the footer). The body chunks are untouched either
  way.

**B. Fix stripping only.** Move the declaration inside the MAC as in A, keep
the signature over the header, and document that signatures authenticate the
sender only against non-recipients.

**C. Sign a body digest carried in the header.** Needs the writer to buffer the
body or make two passes; not streaming.

## Decision

Option A, agreed by the maintainer on 2026-12-05.

- The header declares the signature: `sig_suite_id` (u16, `0x0000` for
  unsigned) and, when non-zero, `signer_key_id`, after the recipients and
  before the header MAC. The MAC covers the declaration, so a signature cannot
  be stripped without breaking the MAC.
- The signature is a footer of fixed length (set by the signature suite) after
  the final chunk.
- The signature covers the header and the body: ML-DSA-87 with context string
  `"post/<major>/signature"` over
  `SHA-384(header from the magic through the header MAC) || SHA-384(body)`,
  where the body is every chunk's ciphertext and tag as on the wire.
- A reader verifies the footer after the final chunk. The stream reports
  success only after both the final chunk and the signature verify.
- Re-wrap and header transform re-sign with the signer's key from the
  KeyProvider, or drop the signature (`sig_suite_id = 0`, no footer). The body
  chunks are untouched either way.
- The exact encoding is in the Phase 1 spec.

## Consequences

- No recipient can replace the body of a signed object without the signature
  failing.
- A streaming reader holds back the last chunk plus the signature length
  before deciding where the body ends; at most 1 MiB + 16 + 4627 bytes.
- Plaintext released before the end of the stream is authenticated by the
  header MAC and chunk tags but not yet by the signer. The API documentation
  says so; callers that need sender authenticity act only after success.
