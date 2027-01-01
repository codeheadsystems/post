<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# post: post-quantum envelope encryption

- **Specification version:** 0.3 (draft)
- **Format versions:** `format_major = 0`; `format_major = 1` as a test-only
  preview of 1.0 (section 5.12)
- **Registry snapshot:** `registry/post-registry.json` version 0.3.0
- **Date:** 2026-12-31
- **License:** MIT

> **Status.** This is a pre-1.0 draft. Objects written under it use
> `format_major = 0`. Version 1.0 freezes `format_major = 1`, which this draft
> already defines as a test-only preview; 0.x objects are brought forward with
> the header transform (section 12.3). Do not protect real data with v0.3.

## Contents

1. Introduction
2. Conventions, terminology and notation
3. Cryptographic dependencies
4. Object model
5. Wire format
6. Key schedule
7. Processing: encryption, decryption, inspection, errors
8. Recipient and signer keys
9. Key provider interface
10. Sender authentication
11. Registry, suites and reader policy
12. Versioning and upgrades
13. Security considerations
14. Implementation requirements
15. Conformance and test vectors
- Appendix A. Decision records
- Appendix B. Worked example
- Appendix C. Change log

## 1. Introduction

post encrypts one plaintext (an *object*) for one or more recipients. A fresh
random data encryption key (DEK) encrypts the content in authenticated chunks;
the DEK is sealed separately to each recipient with HPKE and a post-quantum
or hybrid KEM; a MAC keyed from the DEK authenticates the whole header and
commits the object to one DEK; an optional signature authenticates
the sender over the header and the body.

Every object names its format version and its suites, so readers can apply
policy and old objects can be upgraded by defined operations (section 12).

This document is precise enough to build a conforming library without reading
any existing implementation. The threat model is in
[`threat-model.md`](threat-model.md); the decisions behind this document are in
`/adr` (Appendix A).

Non-goals: importing or converting other formats (JWE, CMS, age, AWS
Encryption SDK, Tink); hiding who can read an object or its size; running key
infrastructure.

## 2. Conventions, terminology and notation

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" are to be
interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when,
they appear in all capitals.

| Term | Meaning |
| --- | --- |
| object | One encrypted plaintext: header, body and optional footer. |
| DEK | The 32-byte data encryption key of one object. |
| recipient | A key that can open the object. |
| stanza | The part of the header that seals the DEK to one recipient. |
| suite | A registered combination of algorithms with a 16-bit ID: wrap (W), content (C) or signature (S). |
| security class | The NIST post-quantum security category of a suite (1, 3 or 5). |
| writer, reader | Software that produces, respectively consumes, objects. |
| key provider | The component that supplies keys to a library (section 9). |

Notation:

- `u8`, `u16`, `u32`: unsigned integers of 1, 2 and 4 bytes, **big-endian**.
- `a || b`: concatenation of byte strings.
- `"text"`: the ASCII bytes of the text, with no length prefix and no
  terminator.
- `x[i:j]`: bytes `i` (inclusive) to `j` (exclusive) of `x`.
- `len(x)`: length of `x` in bytes.
- `<major>`: `format_major` written in decimal ASCII without leading zeros
  (`0` for this version).
- Hex values are written `0x...`; byte strings in hex are written without a
  prefix, for example `c0706f0a`.

## 3. Cryptographic dependencies

post defines no new primitive and no new combiner. It uses:

| Primitive | Reference | Used for |
| --- | --- | --- |
| HPKE | RFC 9180 | Sealing the DEK in stanzas (base and PSK modes) |
| ML-KEM and hybrid HPKE KEMs | draft-ietf-hpke-pq-05; FIPS 203; draft-irtf-cfrg-concrete-hybrid-kems-03 | KEMs 0x0042 (ML-KEM-1024), 0x0051 (MLKEM1024-P384), 0x0050 (MLKEM768-P256) |
| HKDF | RFC 5869 with SHA-384 | Deriving the header and body keys |
| HMAC | RFC 2104 with SHA-384 | The header MAC |
| SHA-384 | FIPS 180-4 | Key IDs, object context, signature input |
| AES-GCM | NIST SP 800-38D, AES-256, 96-bit nonce, 128-bit tag | Body chunks |
| ML-DSA | FIPS 204, ML-DSA-87, pure (external) interface with a context string | Optional signatures |
| SLH-DSA | FIPS 205, SLH-DSA-SHAKE-256s, pure (external) interface with a context string | Optional signatures (S-0x0002; ADR 0059) |

Each registry entry records the documents and revisions it follows (section
11). If a draft changes behaviour on its way to RFC, the changed behaviour
receives a new suite ID; an existing ID is never redefined.

## 4. Object model

```text
+--------------------------------------------------------------+
| Header                                                       |
|   preamble            magic, format_major                    |
|   content header      content suite, object_id, chunk size,  |
|                       extensions                             |
|   recipients          one stanza per recipient               |
|   signature decl.     signature suite, signer key ID (or 0)  |
|   header MAC          HMAC-SHA-384 over everything above     |
+--------------------------------------------------------------+
| Body                  chunk_0 || chunk_1 || ... || chunk_n   |
|                       (AES-256-GCM, last chunk flagged)      |
+--------------------------------------------------------------+
| Footer (if signed)    signature over header + body           |
+--------------------------------------------------------------+
```

- The body is bound to the DEK and the *object context* (content suite,
  `object_id`, chunk size), not to the stanzas, so re-wrap never touches the
  body.
- The header MAC covers every header byte before it, including the stanzas
  and the signature declaration, and is keyed from the DEK: it makes the header
  tamper-evident and commits the object to one DEK.
- The signature covers the header (including the MAC) and the body.

## 5. Wire format

### 5.1 Encoding rules

- Integers are fixed-width and big-endian. There are no variable-length
  integers.
- Every variable-length field is preceded by its length as a fixed-width
  integer.
- Fields appear in exactly the order below. There are no optional encodings,
  no padding and no alignment.
- Exactly one valid encoding exists for any header (section 5.11).

### 5.2 Layout

```text
object = header || body || footer

header =
    preamble
    content_header
    recipients
    signature_declaration
    header_mac

preamble =
    magic            [4]   = c0 70 6f 0a
    format_major     u16   = 0x0000

content_header =
    content_suite_id u16
    object_id        [32]
    chunk_size_exp   u8
    extension_count  u8
    extension        [extension_count]

extension =
    ext_type         u16   = critical (bit 15) | number (bits 0-14)
    ext_length       u16
    ext_value        [ext_length]

recipients =
    recipient_count  u8
    stanza           [recipient_count]

stanza =
    wrap_suite_id    u16
    key_id_length    u8
    key_id           [key_id_length]
    enc_length       u16
    enc              [enc_length]
    sealed_dek_length u16
    sealed_dek       [sealed_dek_length]

signature_declaration =
    sig_suite_id     u16   (0x0000 = unsigned)
    if sig_suite_id != 0x0000:
        signer_key_id_length u8
        signer_key_id        [signer_key_id_length]

header_mac           [Nmac]   (48 for C-0x0001)

body =
    chunk            [n + 1]  (n >= 0)

chunk =
    ciphertext       [plaintext length of the chunk]
    tag              [16]

footer =
    signature        [Nsig]   (present only if sig_suite_id != 0x0000;
                               4627 for S-0x0001,
                               29792 for S-0x0002)
```

### 5.3 Preamble

- `magic` MUST be `c0 70 6f 0a` (ADR 0018).
- `format_major` MUST be a format version of the registry (section 5.12): `0`
  or `1` in this version. A reader MUST reject any other value. Writers
  produce `0`; only test builds write `1` (section 5.12).

### 5.4 Content header

- `content_suite_id` MUST name a content suite in the reader's registry
  snapshot; otherwise the object is malformed. It determines the DEK length,
  the header MAC length (`Nmac`), the body AEAD and the allowed chunk sizes.
- `object_id` is 32 bytes from a cryptographically secure random number
  generator, fresh for every object.
- `chunk_size_exp` determines the chunk size `CS = 2^chunk_size_exp` bytes of
  plaintext. For C-0x0001 it MUST be between 12 and 20 inclusive; writers
  SHOULD use 16 (64 KiB) unless they have a reason not to.
- `extension_count` MUST be at most 32.
- Extensions:
  - `number = ext_type & 0x7fff` MUST NOT be 0. `critical = ext_type >> 15`.
  - Extensions MUST appear in strictly increasing order of `number`
    (so numbers are unique).
  - `ext_length` MUST be at most 4096.
  - A reader that does not know `number` MUST reject the object if `critical`
    is 1, and MUST otherwise ignore the extension. Readers keep the bytes of
    every extension when they re-wrap (the content header is copied byte for
    byte).
  - For a registered extension, `critical` MUST equal the criticality the
    registry gives it.
  - Extension number ranges: `0x0000` reserved; `0x0001`-`0x3fff` standard;
    `0x4000`-`0x7eff` experimental; `0x7f00`-`0x7fff` private use (ADR 0030).
  - The v0.3 registry defines no extensions.

### 5.5 Recipients

- `recipient_count` MUST be between 1 and 64.
- For each stanza:
  - `wrap_suite_id` MUST name a wrap suite in the reader's registry snapshot.
    If any stanza names an unknown wrap suite, the whole object is malformed
    (ADR 0029).
  - `key_id_length` MUST be between 1 and 255.
  - `enc_length` MUST equal the wrap suite's `Nenc` (1665 for W-0x0001 and
    W-0x0002, 1568 for W-0x0003, 1153 for W-0x8001).
  - `sealed_dek_length` MUST equal the wrap suite's registered sealed DEK
    length: the 32-byte DEK plus the 16-byte tag of its HPKE AEAD, 48 for every
    v0.3 suite. After opening, a reader MUST also check that the DEK has the
    content suite's DEK length (32 for C-0x0001).
- Stanzas MUST appear in strictly increasing order of `key_id`, compared as
  unsigned byte strings lexicographically, where a byte string that is a
  proper prefix of another sorts first. Key IDs within an object are therefore
  unique (ADR 0029).

### 5.6 Signature declaration

- `sig_suite_id = 0x0000` means the object is unsigned and has no footer.
- Otherwise `sig_suite_id` MUST name a signature suite in the reader's registry
  snapshot, `signer_key_id_length` MUST be between 1 and 255, and the object
  ends with a footer of exactly that suite's signature length.

### 5.7 Header MAC

`header_mac` is `Nmac` bytes (48 for C-0x0001), computed as in section 6.5
over every header byte from the start of `magic` to the end of the signature
declaration, exactly as they appear on the wire.

### 5.8 Body

- The body is a sequence of chunks numbered `i = 0, 1, ..., n`. Chunk `n` is the
  final chunk.
- Every chunk except the final one carries exactly `CS` bytes of plaintext
  (`CS + 16` bytes on the wire).
- The final chunk carries between 0 and `CS` bytes of plaintext. It carries 0
  bytes if and only if the whole plaintext is empty, in which case it is chunk
  0. When the plaintext length is a non-zero multiple of `CS`, the final chunk
  is a full chunk.
- The number of chunks MUST be at most 2^32 (chunk indices 0 to 2^32 - 1).
- Chunks have no length prefix and no separator. The end of the body is
  determined by the end of the object minus the footer length.

### 5.9 Footer

If the object is signed, the last `Nsig` bytes of the object are the signature
(section 6.7). Nothing follows the footer. An unsigned object ends with its
final chunk.

### 5.10 Limits

| Item | Limit |
| --- | --- |
| Recipients | 1 to 64 |
| Key ID, signer key ID | 1 to 255 bytes |
| Extensions | 0 to 32, values 0 to 4096 bytes |
| Header (magic through header MAC) | at most 262,144 bytes |
| `chunk_size_exp` | 12 to 20 (C-0x0001) |
| Chunks | at most 2^32 |
| PSK | at least 32 bytes (not on the wire) |
| PSK identifier | 1 to 255 bytes (not on the wire) |

A reader MUST reject any object exceeding a limit, MUST check each length
against its limit before reading or allocating, and MAY apply lower limits by
policy (section 11.3).

### 5.11 Canonical encoding

A reader MUST treat as malformed any header that a conforming writer would not
produce, including: a wrong magic; an unknown `format_major`; an unknown
content, wrap or signature suite; a reserved, duplicate or out-of-order
extension number; an unknown critical extension; an extension whose critical
bit disagrees with the registry; a duplicate or out-of-order key ID; an empty
key ID; a length that differs from the suite's fixed length; a value outside
its limits; and a header that ends before its MAC. Bytes after the end of the
object are detected by the body rules (section 7.2) and fail authentication.

### 5.12 Format versions

Format versions are registry entries with a lifecycle, like suites (ADR 0039).

| `format_major` | State | Layout | Labels that carry the version |
| --- | --- | --- | --- |
| 0 | Active | sections 5.2 to 5.11 | `"post/0/header"`, `"post/0/signature"` |
| 1 | Active, test-only (preview of 1.0) | identical to format 0 | `"post/1/header"`, `"post/1/signature"` |

Format 1 differs from format 0 only in the `format_major` field and in the two
labels that carry the version (section 6.1). Everything bound to the object
context (stanzas and body, section 6.2) is identical, so a header transform
between the two copies them unchanged (section 12.3).

Readers accept both versions; the reader policy checks a version's state as it
checks a suite's (section 11.3). Writers apply the writer rules to the format
version (section 7.1): format 1 is written only by test builds until 1.0 makes
it the default and moves format 0 to Deprecated.

## 6. Key schedule

### 6.1 Labels

| Label | Bytes |
| --- | --- |
| `"post/stanza"` | `706f73742f7374616e7a61` |
| `"post/body"` | `706f73742f626f6479` |
| `"post/<major>/header"` | `"post/0/header"` = `706f73742f302f686561646572`; `"post/1/header"` = `706f73742f312f686561646572` |
| `"post/<major>/signature"` | `"post/0/signature"` = `706f73742f302f7369676e6174757265`; `"post/1/signature"` = `706f73742f312f7369676e6174757265` |
| `"post/key-id"` | `706f73742f6b65792d6964` |

### 6.2 Object context

```text
OC   = u16(content_suite_id) || object_id || u8(chunk_size_exp)     (35 bytes)
H_OC = SHA-384(OC)                                                  (48 bytes)
```

The object context identifies the object and its body framing. It does not
include `format_major` or the extensions, so a header transform leaves the body
and the stanzas valid (ADR 0024). Body framing belongs to the content suite: a
future format version that changes body framing uses new content suite IDs.

### 6.3 DEK

`DEK` is 32 bytes from a cryptographically secure random number generator,
fresh for every object. It is never reused, never derived from other keys, and
erased after use.

### 6.4 Stanza seal

For a recipient with public key `pkR` and key ID `key_id`, under wrap suite `W`
with HPKE suite (KEM, KDF, AEAD, mode):

```text
info = "post/stanza" || H_OC
aad  = u16(wrap_suite_id) || key_id

base mode:  (enc, ctx) = SetupBaseS(pkR, info)
PSK mode:   (enc, ctx) = SetupPSKS(pkR, info, psk, psk_id = key_id)

sealed_dek = ctx.Seal(aad, DEK)           (first and only message: sequence 0)
```

`SetupBaseS`, `SetupPSKS` and `Seal` are those of RFC 9180 with the KEM from
draft-ietf-hpke-pq-05. Opening is the mirror image with `SetupBaseR` or
`SetupPSKR` and `ctx.Open(aad, sealed_dek)`.

The stanza is bound to its object through `info`, to its key and wrap suite
through `aad`, and to its HPKE suite and mode through HPKE's own key schedule.
Every recipient gets a fresh encapsulation.

### 6.5 Header key and header MAC

```text
K_hdr      = HKDF-SHA-384(salt = object_id, IKM = DEK,
                          info = "post/<major>/header", L = 48)
header_mac = HMAC-SHA-384(K_hdr, header[0 : mac_offset])
```

`mac_offset` is the position of `header_mac`, so the MAC covers the preamble,
content header, recipients and signature declaration. Readers MUST compute the
MAC over the bytes exactly as read and MUST compare it in constant time.

### 6.6 Body key, nonces and associated data

```text
K_body  = HKDF-SHA-384(salt = object_id, IKM = DEK,
                       info = "post/body" || u16(content_suite_id), L = 32)
nonce_i = u88(i) || u8(final)          (12 bytes: an 11-byte big-endian chunk
                                        index, then 0x01 for the final chunk
                                        and 0x00 otherwise)
aad     = H_OC
chunk_i = AES-256-GCM-Encrypt(K_body, nonce_i, aad, plaintext_i)
                                       (ciphertext || 16-byte tag)
```

### 6.7 Signature

For a signed object with signature suite S-0x0001 (ML-DSA-87):

```text
M         = SHA-384(header) || SHA-384(body)         (96 bytes)
ctx       = "post/<major>/signature"
signature = ML-DSA.Sign(sk, M, ctx)                  (FIPS 204, Algorithm 2)
```

`header` is every header byte from `magic` through `header_mac`; `body` is
every chunk byte as on the wire. Writers SHOULD use hedged signing: the 32
bytes `rnd` of FIPS 204 come from a cryptographically secure random number
generator. Test vectors record that `rnd` (`signature_rnd`) so the signature
can be reproduced with FIPS 204's internal signing function; they do not use
the deterministic variant (`rnd` all zero). Verification is
`ML-DSA.Verify(pk, M, signature, ctx)` (FIPS 204, Algorithm 3).

Signature suite S-0x0002 (SLH-DSA-SHAKE-256s; ADR 0059, ADR 0061) signs the
same `M` with the same `ctx`: `signature = slh_sign(M, ctx, SK)` (FIPS 205,
Algorithm 22, pure), 29,792 bytes. Writers SHOULD use hedged signing: the 32
bytes `opt_rand` come from a cryptographically secure random number
generator, and test vectors record them as `signature_rnd`. Verification is `slh_verify(M, signature, ctx, PK)`
(FIPS 205, Algorithm 24). In the processing steps of sections 7 and 12,
`ML-DSA.Sign` and `ML-DSA.Verify` stand for the declared suite's signing and
verification.

### 6.8 Erasure

`DEK`, `K_hdr`, `K_body`, PSKs and private key seeds MUST be erased after use
where the platform allows.

## 7. Processing

### 7.1 Encryption

```text
encrypt(recipients, plaintext, content_suite = C-0x0001, chunk_size_exp = 16,
        signer = none, format_major = 0):
    for each recipient: resolve pkR (and psk for PSK suites) from the key provider
    require 1 <= len(recipients) <= 64, key IDs distinct
    require the format version, every wrap suite, the content suite and any
        signature suite to be Active; a test-only one or one with an
        experimental ID only in test builds (ADR 0036, ADR 0039); a trial
        suite (section 11.3) only in test builds, and in state Proposed or
        Active (ADR 0057); a suite the library leaves out (section 15.3)
        never (ADR 0061)
    require every recipient's wrap suite to have the same security class
    validate every pkR (HPKE DeserializePublicKey checks)

    object_id = random(32); DEK = random(32)
    OC = u16(content_suite_id) || object_id || u8(chunk_size_exp); H_OC = SHA-384(OC)
    sort recipients by key_id (section 5.5)
    stanzas = [seal(r) for r in recipients]                       (section 6.4)
    head = preamble || content_header || recipients || signature_declaration
    K_hdr = ...; header = head || HMAC-SHA-384(K_hdr, head)       (section 6.5)
    require len(header) <= 262144
    K_body = ...; erase DEK and K_hdr
    output header

    split plaintext into chunks of CS bytes; the last chunk holds the
        remainder (an empty plaintext gives one empty chunk; a plaintext that is
        a multiple of CS ends with a full chunk)
    require the number of chunks <= 2^32
    for i, p in chunks: output AES-256-GCM(K_body, nonce(i, i == last), H_OC, p)
    erase K_body
    if signer: output ML-DSA.Sign(sk, SHA-384(header) || SHA-384(body), ctx)
```

A streaming writer emits a full chunk as non-final only once it knows more
plaintext follows.

### 7.2 Decryption

```text
decrypt(input, key_provider, policy):
    header = parse(input)             strict parse, sections 5.3 to 5.11  -> format
    policy.check(header)              section 11.3                        -> policy

    DEK = none; tried = false
    for each stanza, in wire order:
        skip it unless the key provider holds the private key for key_id with
            this wrap suite, and, for PSK suites, the PSK for key_id (a
            provider failure, or an answer for another key ID or suite, is
            "not held"; section 9)
        tried = true
        d = Open(stanza)                                   (section 6.4)
        if Open fails or len(d) != the content suite's DEK length (32 for C-0x0001): continue
        if HMAC-SHA-384(K_hdr(d), header[0:mac_offset]) == header_mac
                (constant time): DEK = d; break
    if DEK is none: fail (tried ? authentication : key-unavailable)

    verify = false
    if signed:
        if the key provider holds the verification key for signer_key_id with
            this signature suite: verify = true
        else if policy requires a signature: fail key-unavailable

    K_body = ...; F = footer length (0 if unsigned)
    for i = 0, 1, ...:
        read ahead until at least CS + 16 + F + 1 bytes are buffered or the input ends
        if more than CS + 16 + F bytes remain:
            chunk = next CS + 16 bytes; final = false
        else:
            final = true
            chunk = everything except the last F bytes; footer = the last F bytes
            if len(chunk) < 16: fail authentication             (truncated)
            if i > 0 and len(chunk) == 16: fail authentication  (empty final chunk)
        if i >= 2^32: fail authentication
        p = AES-256-GCM-Decrypt(K_body, nonce(i, final), H_OC, chunk)
        if the tag fails: fail authentication
        if final:
            if verify and not ML-DSA.Verify(pk, SHA-384(header) || SHA-384(body),
                                            footer, ctx): fail authentication
            release p; report success; stop
        release p
```

Streaming rules:

- A reader MUST NOT release any plaintext before the header MAC verifies.
- A reader MUST NOT release plaintext from a chunk whose tag has not verified.
- A reader MUST report success only after the final chunk and, if it verifies
  signatures, the signature have verified. Plaintext released before success is
  authenticated by the header MAC and the chunk tags but may be a prefix
  (truncation), and is not yet authenticated by the signer. Applications that
  must act only on complete or signed content MUST wait for success.
- After any failure, including an error from the input stream, the reader
  MUST NOT release further plaintext and MUST NOT report success; it does not
  resume reading.
- If several stanzas are addressed to keys the reader holds, the reader MAY try
  them in any order; any DEK that verifies the header MAC is the DEK.

### 7.3 Inspection

An inspector parses the header exactly as in section 7.2 (and rejects what the
parser rejects) but uses no keys and applies no policy. It reports
`format_major`, the content suite, `object_id`, the chunk size, the extensions
(number, critical bit, length), each stanza's wrap suite and key ID, the
signature declaration and the header length. For every trial suite the header
uses (section 11.3), it also reports the tier, the lifecycle state, the
pinned upstream revision and the review date, from its registry snapshot
(ADR 0057). A suite that the registry records upstream metadata for but that is
not a trial suite, such as S-0x0002, is not reported this way (ADR 0061). An
inspector in a library that leaves a suite out (section 15.3) still reports an
object that uses it, like any other. Nothing it reports is authenticated.

### 7.4 Errors

Every failure to read an object maps to exactly one of four error types
(ADR 0031). An implementation MUST NOT reveal, through the error, its message
or its timing beyond what is unavoidable, which check failed.

The four types cover reading objects (decryption, inspection and the source
side of an upgrade), and reading JWKs and JWK Sets, which fails only with
`format` (section 8.5). Errors raised by the caller's own input or output stream
are returned unchanged, and a writer's configuration errors (an unknown or
unwritable suite, a recipient the key provider does not hold, a chunk size out
of range) are usage errors in the implementation's idiom. Neither reveals
anything about an object's contents.

| Error | Conditions |
| --- | --- |
| `format` | Any violation of section 5: bad magic, unknown version or suite, unknown critical extension, ordering, duplicates, lengths, limits, truncated header. |
| `policy` | The object is well formed but the reader's policy refuses it (section 11.3), including stanzas of different security classes and a missing required signature, or it uses a suite that the library leaves out (section 15.3). |
| `key-unavailable` | No stanza names a key the key provider holds (with its PSK, for PSK suites), or a required verification key is missing. |
| `authentication` | Stanza open failure, header MAC mismatch, chunk tag failure, truncation, missing or extra chunks, trailing bytes, an empty final chunk after other chunks, too many chunks, or a signature failure. |

## 8. Recipient and signer keys

### 8.1 Encodings

| Kind | Public key | Private key |
| --- | --- | --- |
| W-0x0001, W-0x0002 (MLKEM1024-P384) | `SerializePublicKey` of KEM 0x0051: 1665 bytes | 32-byte seed (`SerializePrivateKey`) |
| W-0x0003 (ML-KEM-1024) | 1568-byte encapsulation key | 64-byte seed `(d, z)` |
| W-0x8001 (MLKEM768-P256) | 1249 bytes | 32-byte seed |
| S-0x0001 (ML-DSA-87) | 2592-byte public key | 32-byte seed `xi` (FIPS 204) |
| S-0x0002 (SLH-DSA-SHAKE-256s) | 64 bytes: `PK.seed \|\| PK.root` (FIPS 205) | 96-byte seed `SK.seed \|\| SK.prf \|\| PK.seed`, the inputs of `slh_keygen_internal` (FIPS 205, Algorithm 18) |

Keys have no ASN.1 or X.509 wrapping. Writers MUST validate recipient public
keys with HPKE `DeserializePublicKey` (which includes the ML-KEM modulus check
and the elliptic-curve point check) before use.

The hybrid KEMs derive the elliptic-curve private key from the seed by
rejection sampling (draft-irtf-cfrg-concrete-hybrid-kems). A seed for which
sampling fails is not a valid key: implementations MUST reject it rather than
sample further. The probability is below 2^-192 for P-384; Go's `crypto/hpke`
samples further instead (golang/go#83018), so a Go writer could accept such a
key that other libraries reject.

### 8.2 Key IDs

```text
key_id = SHA-384( "post/key-id"
                  || u8(kind)              0x01 recipient, 0x02 signer
                  || u16(suite_id)         wrap suite or signature suite ID
                  || u16(len(public_key)) || public_key
                  || u8(len(psk_identifier)) || psk_identifier )[0:32]
```

`psk_identifier` is empty (length 0) except for recipients of PSK wrap suites.
Key IDs created this way are 32 bytes; the wire allows 1 to 255 bytes so that
future key-provider types can use other identifiers.

### 8.3 PSK recipients

A recipient of a PSK wrap suite (W-0x0002) is identified by its public key and
a *PSK identifier* (1 to 255 bytes) chosen by whoever provisions the PSK, for
example a KMS key name. Both go into its key ID, so rotating the PSK changes the
key ID. The HPKE `psk_id` is the key ID. The PSK MUST be at least 32 bytes and
SHOULD be 48 bytes or longer (HKDF-SHA-384's `Nh`). Writers and readers obtain
the PSK from their key providers by key ID (ADR 0028).

### 8.4 JWK mapping

Keys are distributed as JWKs (RFC 7517) of key type `AKP` (RFC 9964):

| Member | Recipient key (any wrap suite) | Signer key (S-0x0001) |
| --- | --- | --- |
| `kty` | `"AKP"` | `"AKP"` |
| `alg` | `"post-W-0x0001"` (`post-W-0x`, then the wrap suite ID as exactly four lower-case hex digits) | The signature suite's registry name: `"ML-DSA-87"` (registered by RFC 9964) or `"SLH-DSA-SHAKE-256s"` (FIPS 205's parameter-set name) |
| `use` | `"enc"` | `"sig"` |
| `pub` | base64url (no padding) of the public key | base64url of the public key |
| `priv` | base64url of the private key seed (private JWKs only) | base64url of the seed of section 8.1 (private JWKs only) |
| `kid` | base64url of the post key ID (section 8.2) | base64url of the post key ID |
| `post_psk_id` | base64url of the PSK identifier (PSK suites only) | absent |

The `kid` is post's key ID, not an RFC 7638 thumbprint; a JWKS server MAY
publish both. Readers MUST recompute the key ID from `alg`, `pub` and
`post_psk_id` and reject a JWK whose `kid` differs.

A JWK Set (RFC 7517 section 5) is a JSON object whose `keys` member is an
array of such JWKs.

### 8.5 Reading JWKs

A JWK or JWK Set is read strictly (ADR 0048). A reader MUST reject the input
if any of the following holds, and the rejection is the `format` error of
section 7.4, whichever rule failed.

**JSON (ADR 0049).** The input is UTF-8 JSON (RFC 8259) under the I-JSON
rules (RFC 7493), and also:

- it is longer than 1 MiB (1,048,576 bytes);
- it is not well-formed UTF-8 (RFC 3629: no overlong forms, no encoded
  surrogates, nothing above U+10FFFF), or starts with a byte order mark;
- it is not exactly one JSON value, with only JSON whitespace (space, tab,
  line feed, carriage return) around it;
- an object has two members with the same name, compared after escapes are
  decoded;
- a `\u` escape is a lone surrogate (a high surrogate not followed by a
  `\u` low surrogate, or a low surrogate alone);
- more than 32 arrays and objects are open at once (the outermost value
  counts as one).

**Members.** Member names and values are compared exactly, case-sensitively,
after escapes are decoded. `kty`, `alg`, `use`, `pub`, `priv`, `kid` and
`post_psk_id`, when present, MUST be strings: `null` or any other type is an
error, not an absent member. Other members are ignored, whatever their type
(RFC 7517 section 4); they are still subject to the JSON rules above.

- `kty` is missing or is not `"AKP"`.
- `alg` is missing, or is neither `post-W-0x` followed by four lower-case hex
  digits naming a wrap suite in the reader's registry snapshot (in any
  lifecycle state; policy applies when an object is read, not when a key is)
  nor the registry name of a signature suite.
- `use` is present and is not `"enc"` (wrap suites) or `"sig"` (signature
  suites). `use` is optional.
- `pub`, `kid`, or (for PSK suites) `post_psk_id` is missing; `post_psk_id` is
  present for a suite that does not use a PSK.
- A base64url member is not base64url without padding (RFC 4648 section 5)
  in its only valid form: a character outside the 64-character URL-safe
  alphabet (including `=`, `+`, `/`, white space and line breaks), a length
  that is 1 modulo 4, or non-zero unused bits in the last character.
- `pub` does not have the length of section 8.1 or fails HPKE
  `DeserializePublicKey` (ML-DSA and SLH-DSA public keys: the length only);
  `post_psk_id` is not 1 to 255 bytes.
- `kid` differs from the key ID (section 8.2) recomputed from `alg`, `pub` and
  `post_psk_id`.
- Reading a public key: `priv` is present. Reading a private key: `priv` is
  missing, does not have the length of section 8.1, is not a valid seed
  (section 8.1), or derives a public key other than `pub`.
- The key is of the other kind than the one asked for (a signer JWK where a
  recipient key is expected, or the reverse).

**JWK Sets.** The input is not an object with a `keys` member that is an
array of objects; any member of `keys` is not a valid JWK under the rules
above, except a JWK that is skipped as described below; or two JWKs,
skipped or not, have the same `kid`. A set read as public keys rejects any
JWK with `priv`; a set read as key material may mix public and private JWKs.
Other members of the set are ignored. An empty `keys` array is a valid, empty
set.

**Unknown wrap suites (ADR 0053).** A member of `keys` is skipped, giving no
key, if it is an object whose `kty` is `"AKP"` and whose `alg` is exactly
`post-W-0x` followed by four lower-case hex digits naming a suite ID that is
not `0x0000` and not in the reader's registry snapshot. A skipped JWK MUST
still satisfy the rules that do not depend on the suite, or the set is
rejected: `use`, `pub`, `priv`, `kid` and `post_psk_id` are strings when
present; `use` is absent or `"enc"`; `pub` and `kid` are present; `pub`,
`kid`, `priv` and `post_psk_id` are base64url as above; `kid` has 1 to 255
bytes and `post_psk_id` 1 to 255 bytes; and, in a set read as public keys,
`priv` is absent. The length and validity of `pub` and `priv`, whether `priv`
derives `pub`, whether `post_psk_id` is required, and whether `kid` matches
`pub` are not checked. Readers do not skip JWKs of unknown signature
algorithms or of any other `alg` shape, and a single JWK (not in a set) of
an unknown wrap suite is rejected.

**Signature suites a library leaves out (ADR 0061).** A library may leave out
a signature suite that is in its registry snapshot, and then accepts no key of
it. Such a library MUST skip a member of `keys` whose `alg` is the registry
name of that suite, giving no key, so that one such key does not cost the
reader the rest of the set. The suite is known, so the JWK MUST still satisfy
every rule above for a JWK of that suite, or the set is rejected, with one
exception: whether `priv` derives `pub` is not checked. In particular `use`,
the lengths of `pub` and `priv`, the base64url form, the recomputed `kid`, the
absence of `post_psk_id`, and, in a set read as public keys, the absence of
`priv` are checked. A single JWK (not in a set) of such a suite is rejected.
A library that implements every signature suite in its registry snapshot skips
no JWK under this rule.

Readers MUST erase decoded private seeds, and the decoded text of `priv`,
after use where the language allows (section 6.8).

## 9. Key provider interface

Libraries reach keys only through a key provider, which keeps KMS, HSM and
local key storage out of the format. It answers, by key ID:

- the recipient public key (writers);
- the recipient private key, or an equivalent unwrap capability (readers);
- the PSK for a PSK-suite key ID (writers and readers);
- the signing key (signing writers);
- the verification key (readers).

Any answer may be "not held". An answer for another key ID or another suite
than the one asked for counts as "not held". The reference library provides an
in-memory provider; KMS and HSM adapters implement the same interface.

Readers query the key provider with key IDs taken from the header **before**
the header MAC is verified: up to 64 recipient lookups (and PSK lookups) and
one signer lookup per object, all attacker-chosen. Key providers MUST treat key
IDs as untrusted input, SHOULD answer from local or cached state, and SHOULD
rate-limit any remote lookups. A reader MUST treat a provider failure as "not
held", so that it surfaces only as one of the four error types.

## 10. Sender authentication

HPKE with post-quantum KEMs has no authenticated mode, so without a signature
anyone holding a recipient's public key can create an object for it.

A signed object declares its signature suite and signer key ID inside the
MAC-covered header (so the signature cannot be stripped without breaking the
MAC) and carries the signature in the footer over the header and the body (so
no recipient can replace the body under the sender's signature; ADR 0025).

A reader verifies the signature whenever its key provider holds the
verification key, and MUST fail with `key-unavailable` if its policy requires a
signature and it does not hold the key. A reader that does not require
signatures MAY skip verification when it does not hold the key, but still
treats the footer as part of the object. This covers a missing key only: a
library that leaves the signature suite out refuses the object instead
(section 15.3).

Re-wrap and header transform change the header, which invalidates the
signature: they either re-sign with the signer's key or produce an unsigned
object.

## 11. Registry, suites and reader policy

### 11.1 Registry

`registry/post-registry.json`, validated by `registry/registry.schema.json`, is
the single source of truth for every identifier (ADR 0019). Libraries generate
their constants from it. IDs are never reused or redefined.

The registry lists format versions (section 5.12) as well as suites and
extensions; a format version has a state and a history like a suite.

ID ranges for wrap, content and signature suites (u16): `0x0000` reserved;
`0x0001`-`0x7fff` standard; `0x8000`-`0xfeff` experimental, refused by default
policy; `0xff00`-`0xffff` private use.

### 11.2 Suites in v0.3

A library MAY leave out a suite whose state says "may be left out"; section
15.3 says what it must then do. It implements every other Active suite.

| ID | Name | Components | Class | State |
| --- | --- | --- | --- | --- |
| W-0x0001 | MLKEM1024-P384-BASE | HPKE KEM 0x0051, KDF 0x0002 (HKDF-SHA384), AEAD 0x0002 (AES-256-GCM), base | 5 | Active, default |
| W-0x0002 | MLKEM1024-P384-PSK | as W-0x0001, PSK mode | 5 | Active |
| W-0x0003 | MLKEM1024-BASE | HPKE KEM 0x0042, 0x0002, 0x0002, base | 5 | Active (CNSA 2.0 profile) |
| W-0x8001 | TEST-MLKEM768-P256-BASE | HPKE KEM 0x0050, 0x0001 (HKDF-SHA256), 0x0001 (AES-128-GCM), base | 3 | Withdrawn in 0.2 (ADR 0027, ADR 0041) |
| C-0x0001 | AES-256-GCM-STREAM | sections 6.5 and 6.6; HMAC-SHA-384 header MAC; chunk exponent 12 to 20, default 16 | 5 | Active, default |
| S-0x0001 | ML-DSA-87 | FIPS 204 pure ML-DSA-87 with context string; 4627-byte signature | 5 | Active, default |
| S-0x0002 | SLH-DSA-SHAKE-256s | FIPS 205 pure SLH-DSA-SHAKE-256s with context string; 29,792-byte signature | 5 | Active from 0.3; may be left out (ADR 0059, ADR 0061) |

S-0x0001 is the signature suite to use unless there is a reason not to.
S-0x0002 rests on hash functions only, so it does not share S-0x0001's lattice
assumption. It is meant for long-lived archives: signing takes about a second
and a signature is 29,792 bytes.

The KDF and AEAD pairings of W-0x0001, W-0x0003 and W-0x8001 are exactly those
for which draft-ietf-hpke-pq-05 publishes test vectors (Appendices A.6, A.3 and
A.4).

### 11.3 Lifecycle and reader policy

| State | Writers | Readers (default policy) | Upgrade tool |
| --- | --- | --- | --- |
| Proposed | No (trial suites: test builds only) | Refuse (trial suites: unless admitted, below) | Refuse (trial suites: unless admitted) |
| Active | Yes | Accept | Source and target |
| Deprecated | Refuse | Accept (implementations SHOULD warn) | Source |
| Retired | No | Refuse unless the legacy setting is on | Source |
| Withdrawn | No | Refuse | Source, flagged for priority upgrade |

A suite stays Deprecated for at least two minor specification releases and 12
months before it is Retired. A patch release MAY move an Active suite straight
to Withdrawn; the registry records the reason and the advisory (ADR 0012).
Format versions follow the same table.

**The emergency path, rehearsed in 0.2:** W-0x8001 moved from Active to
Withdrawn (ADR 0041). From 0.2, only the upgrade source policy accepts an object
with a W-0x8001 stanza, no writer produces one, and an upgrade runner flags
such objects for priority re-wrap (section 12.6).

A reader policy decides which well-formed objects to accept. The **default
policy** (ADR 0032):

- accepts suites and format versions in state Active or Deprecated;
- refuses experimental IDs;
- requires security class 5 for every suite in the object;
- does not require a signature.

Every policy, including custom ones, enforces:

- every stanza's wrap suite has the same security class (one weak recipient
  would undo the rest);
- the format version passes the state check (format versions have no
  allowed-set; narrow them by state), and the content suite, every
  wrap suite and any signature suite pass the state, experimental-range,
  minimum-class and allowed-set checks;
- a required signature is present.

**Trial suites (ADR 0057, ADR 0061).** Every registry entry has a *tier*:
`core`, `optional` (pending a final standard, experimental IDs) or
`experimental` (experimental IDs). A suite is a *trial suite* if and only if
its tier is not `core` or its state is Proposed (no suite in the 0.3 registry
is one; S-0x0002 was, until it became Active). A core suite therefore stops
being a trial suite when it leaves Proposed, and then follows the table above
like any other; an Optional or Experimental suite is a trial suite in every
state. The registry
MUST record a trial suite's upstream revision, the known-answer files used and
a review date, and MAY keep them for other suites; they are provenance and
never affect admission. A trial suite is refused by every policy unless the
policy admits it:

- `allowSuites`, a set of suite references, admits each suite it names; it is
  the only way to admit an Experimental-tier suite or a Proposed core suite;
- `optionalTier` admits every Optional-tier suite, and nothing else.

Naming a suite that is not a trial suite in `allowSuites` has no effect.

An admitted trial suite passes the state check in state Proposed as well as
in the states the policy accepts, and passes the experimental-range check;
it must pass the minimum-class, allowed-set and same-class checks. The
range-wide experimental setting (`allow-experimental`) admits only core-tier
suites. Writers produce trial suites only in test builds.

**Suites a library leaves out (ADR 0061).** No policy setting admits a suite
that the library leaves out (section 15.3).

Policies MAY narrow the limits of section 5.10 (for example a lower maximum
chunk size or fewer recipients) but MUST NOT widen them. Named policies used by
the vectors are listed in section 15.2.

### 11.4 Adding and retiring algorithms

1. An ADR states the threat, the primitives and their standards status.
2. A Proposed registry entry with an experimental ID.
3. Implementations in Java and one other tier 1 language, with the entry
   Active and test-only so that only test builds write it (ADR 0036).
4. Known-answer, negative and upgrade vectors.
5. External review for any new combiner or construction.
6. A standard ID and Active state in a minor specification release.

Retirement runs the same way in reverse: ADR, Deprecated, the window, Retired.

## 12. Versioning and upgrades

### 12.1 Version axes

The format version (`format_major`) changes structure and changes rarely.
Suite IDs change algorithms and change as often as cryptanalysis requires.
Optional data travels in non-critical extensions; required new behaviour in
critical extensions; structural change in a new `format_major`.

### 12.2 Re-wrap

Use: rotating recipient keys, changing wrap suites, adding or removing
recipients.

```text
rewrap(source, new_recipients, signer = none):
    read source as in section 7.2 (under the caller's source policy, by
        default the upgrade source policy), obtaining
        header and DEK; authenticate every chunk and any verifiable signature
    require the new recipients and any signer to meet the writer rules
        (section 7.1); the source's content suite, chunk size and format
        version are kept whatever their state (ADR 0036)
    stanzas' = seal DEK to each new recipient with info = "post/stanza" || H_OC
               (H_OC from the unchanged content header)
    head' = preamble || content_header || recipients(stanzas') || sig_decl'
            (preamble and content_header copied byte for byte from the source)
    output head' || HMAC-SHA-384(K_hdr, head')
    output every body chunk byte for byte
    if signer: output a new signature over the new header and the body
```

Re-wrap keeps the source's format version. It needs one existing recipient
key (or its key provider) and the new recipients' public keys. The body is not
re-encrypted. Unknown non-critical extensions are preserved. An existing
signature is either replaced (with the signer's key) or dropped.

**Re-signing (all three operations, ADR 0043):** a new signature attests to
the content. If the source declares a signature that the upgrader cannot
verify (it does not hold the verification key), an operation with a new
signer MUST fail before writing anything, unless the caller has explicitly
allowed re-signing unverified content. Dropping such a signature (no new
signer) is allowed. A signature the upgrader can verify is verified as the
source is read.

### 12.3 Header transform

Use: moving an object to another `format_major` that keeps body framing (for
example 0 to 1 at 1.0). ADR 0040.

```text
transform(source, target_major, signer = none):
    read source as in section 7.2 (under the caller's source policy, by
        default the upgrade source policy), obtaining
        header and DEK; authenticate every chunk and any verifiable signature
    require target_major != the source's format_major (otherwise a usage
        error, section 7.4, raised before anything is written)
    require target_major and any signer to meet the writer rules (section 7.1);
        wrap suites and the content suite are kept whatever their state
    preamble' = magic || u16(target_major)
    head' = preamble' || content_header || recipients || sig_decl'
            (content_header, with every extension, and the stanzas copied byte
            for byte from the source; sig_decl' declares the signer, or none)
    output head' || HMAC-SHA-384(K_hdr for target_major, head')
    output every body chunk byte for byte
    if signer: output ML-DSA.Sign(sk, SHA-384(header') || SHA-384(body),
                                  "post/<target_major>/signature")
```

It needs only the DEK, which one recipient key provides. This works because
the body and the stanzas are bound to the object context, not to
`format_major` (ADR 0024): the stanzas' `info` and the chunks' associated data
are unchanged. An existing signature cannot be kept, because the header
changes; it is replaced by the signer's (under the re-signing rule of section
12.2) or dropped. If the source fails to
authenticate, the output is incomplete (it has no final chunk) and MUST be
discarded.

### 12.4 Re-encrypt

Use: a content suite change, a suspected DEK exposure, or new body framing.
ADR 0040.

```text
reencrypt(source, new_recipients, signer = none, content_suite, chunk_size_exp,
          format_major):
    read source as in section 7.2 (under the caller's source policy, by
        default the upgrade source policy)
    write a new object exactly as section 7.1 does, under every writer rule,
        with a fresh DEK and object_id, the given recipients, content suite,
        chunk size, format version and signer, and the source's extensions
        (registered and unknown non-critical) copied as raw entries in order
    feed the new object the source's plaintext chunk by chunk; write its final
        chunk only after the source's final chunk and any verifiable signature
        have verified
```

A new signer is subject to the re-signing rule of section 12.2. If the source
fails, the new object has no final chunk, no reader accepts it, and it MUST be
discarded. Re-encrypt is the only operation that removes the
old DEK's exposure, and only for copies that can still be deleted
(section 12.5).

### 12.5 Residual risk

Upgrades do not protect copies taken before them (backups, replicas,
breaches). Only re-encrypt followed by deleting old copies removes the old
DEK's exposure, and only for copies that can still be deleted.

### 12.6 Upgrade runners

A tool that upgrades stored objects in bulk (an upgrade runner) MUST:

- **Plan before acting:** offer a dry run that reads only headers and reports
  the operations each object needs, with counts by format version and suite,
  and flags objects with a Withdrawn or Retired suite for priority.
- **Order the operations:** re-encrypt when the content suite or the chunk size
  must change (a chunk size change is new body framing) or re-encrypt is
  requested; it also sets recipients and format version. Otherwise re-wrap
  when the recipients must change (a recipient's key ID covers its wrap suite,
  section 8.2); then the header transform when the format version must change.
- **Be idempotent:** skip an object that already matches the target, so that a
  second run changes nothing. An object matches the target when its format
  version, content suite, chunk size (if the target names one) and set of
  recipient key IDs equal the target's and, if the target names a signer, its
  signature declaration names that signer.
- **Keep signatures deliberate:** never drop a signature silently. Re-sign with
  a configured signer, or drop signatures only when told to; otherwise leave
  the object as it is and report it.
- **Verify before replacing:** read the new object back with a target
  recipient's key and compare a digest of its plaintext with the source's
  before the original is replaced; a failed check leaves the original in
  place.
- **Replace atomically and resume:** each object is either the original or
  the verified new version at every moment; after an interruption, a new run
  finishes the remaining objects.
- **Keep an append-only audit log:** for each object, the time, the operator,
  the location, the source and new `object_id`, the source and target format
  versions and suites, the operations and the result. The log MUST NOT
  contain plaintext, plaintext digests or key material.

The reference runner is the `post` tool (ADR 0042).

## 13. Security considerations

The threat model ([`threat-model.md`](threat-model.md)) covers each threat in
detail. In summary:

- **Harvest now, decrypt later:** every Active wrap suite is post-quantum; the
  default hybrid also hedges lattice cryptanalysis; the PSK suite survives the
  failure of every public-key algorithm in it.
- **Downgrade:** suite IDs and the version are inside the header MAC; policy
  checks every suite; mixed security classes are refused.
- **Splicing and key commitment:** `info` binds stanzas to the object; the
  DEK-keyed header MAC commits the object to one DEK, which also defeats
  multi-DEK ("invisible salamanders") attacks on AES-GCM.
- **Nonce use:** `K_body` is unique per object (fresh DEK, `object_id` salt), so
  counter nonces never repeat under one key; at most 2^32 chunks per object.
- **Truncation and reordering:** chunk indices and the final flag are in the
  nonce; success is reported only after the final chunk.
- **Metadata:** key IDs, sizes and suites are visible; see the threat model,
  T8.
- **Sender authenticity:** only with signatures; plaintext released before
  success is not yet signer-authenticated.

## 14. Implementation requirements

- Use vetted providers for every primitive; implement no primitive and no
  combiner. An implementation of a draft's algorithm on a provider's primitives
  is acceptable only if it reproduces the draft's test vectors byte for byte.
- Parse strictly (section 5.11). Check every length against its limit before
  reading or allocating.
- Map every failure to the four error types without revealing which check
  failed (section 7.4).
- Compare MACs and tags in constant time.
- Erase DEKs, derived keys, PSKs and seeds after use where the platform allows.
- Follow the streaming rules of section 7.2.
- Never select deterministic randomness outside tests (ADR 0023). Every
  random value, including HPKE encapsulation randomness, MUST come from a
  cryptographically secure generator. In Java, Bouncy Castle draws HPKE
  encapsulation randomness from the JVM-wide
  `CryptoServicesRegistrar.getSecureRandom()`; applications MUST NOT install a
  weak or deterministic source there.
- Never re-encode a header to verify it; MAC and signature inputs are the raw
  bytes as read.

## 15. Conformance and test vectors

### 15.1 Vector files

All vectors are JSON (UTF-8, LF), in `/vectors`. Byte strings are lower-case
hex, suite IDs are strings such as `"0x0001"`, lengths and numbers are JSON
numbers, and an absent value is `null`. Every file has the top-level members
`format`, `version`, `spec_version` and `license`. `kat.json`,
`negative.json`, `upgrade.json` and `jwk.json` also have `registry_version`
and `vectors`, a list in which every vector has an `id` and a `description`.

- `keys.json` has `recipients` and `signers`, every test key by `name`.
  Recipient keys: `wrap_suite`, `private_seed`, `public_key`,
  `psk_identifier` and `psk` (both `null` except for PSK suites), `key_id`.
  Signer keys: `signature_suite`, `private_seed`, `public_key`, `key_id`.
- `kat.json`, known-answer vectors: `format_major`, `recipients` and `signer`
  (key names; `signer` is `null` for unsigned objects), `decrypt_with` (the
  keys the reader holds), `policy` (section 15.2), `chunk_size_exp`, `extensions`
  (each `{number, critical, value}`, in wire order), `plaintext`, `inputs`,
  `intermediates` and `object`.
  - `inputs`: `object_id`; `dek`; `stanza_ikme`, the HPKE encapsulation
    randomness `ikmE` of each stanza in wire order, as defined by
    draft-ietf-hpke-pq-05 Appendix A; `signature_rnd`, the 32-byte signing
    randomness: ML-DSA's `rnd` or SLH-DSA's `opt_rand` (`null` if unsigned).
  - `intermediates` (section 6): `object_context`, `object_context_hash`,
    `stanza_info`, `k_hdr`, `k_body`, `header_length`, `header_mac`,
    `signature_message` (`null` if unsigned). `k_hdr`, `header_mac` and the
    signature use the labels of the vector's `format_major` (section 6.1).
  - A conforming library MUST decrypt `object` to `plaintext` holding the keys
    in `decrypt_with` under `policy`, and, if `signer` is not `null`, report
    that key as the verified signer.
  - A library that can derandomize every random input of the object (each
    stanza's encapsulation and, if signed, ML-DSA signing) SHOULD also
    reproduce `object` byte for byte from `inputs`. To do so it needs test-only
    switches to write the vector's raw `extensions`, test-only and withdrawn
    suites, and format 1 (ADR 0041). A
    library that cannot derandomize every input SHOULD check that the header
    MAC and the body it computes from `dek` and `object_id` match.
- `jwk.json`: JWKs and JWK Sets (sections 8.4 and 8.5). Every vector has
  `read_as`, `input`, `input_padded_to`, `expected_error` and `keys`. `input`
  is the bytes to read, in hex (so that invalid UTF-8 can be expressed). If
  `input_padded_to` is not `null`, the bytes to read are `input` followed by
  spaces (0x20) up to `input_padded_to` bytes in all; vectors at the size
  limit use it so that the file need not spell out 1 MiB. `read_as` is one of
  `recipient-public`, `recipient-private`, `signer-public`, `signer-private`
  (one JWK, which must give that kind of key), `set-public` (a JWK Set of
  public keys only) or `set` (a JWK Set whose JWKs may be public or private).
  If `expected_error` is `null`, the input MUST be read, giving exactly the
  keys in `keys`, each with `name` (informative), `kind` (`recipient` or
  `signer`), `suite`, `key_id`, `public_key`, `private_seed` (`null` for a
  public key) and `psk_identifier` (`null` except for PSK suites); keys are
  matched by `key_id`. Skipped JWKs of unknown wrap suites give no entry, and
  the vectors use the unregistered IDs `0xff01`, `0xff02` and `0x0099` for
  them. Otherwise `keys` is `null` and reading MUST fail with
  that error type (always `format` in this version).
- `negative.json`: each vector has `decrypt_with`, `policy`, `expected_error`
  (`format`, `policy`, `key-unavailable` or `authentication`) and `object`. A
  conforming library MUST fail with exactly that error type, also when the
  object arrives in small pieces.
- `upgrade.json`: upgrade vectors. Every vector has `operation`, `source`,
  `source_policy`, `decrypt_with` (the keys that read `source`), `signer` (or
  `null`), `expected_with`, `expected_policy`, `inputs`, `plaintext` and
  `expected`. A conforming library MUST decrypt `source` to `plaintext`
  holding `decrypt_with` under `source_policy`, and decrypt `expected` to
  `plaintext` holding `expected_with` under `expected_policy`. A library that
  can derandomize SHOULD reproduce `expected` byte for byte by applying the
  operation to `source` with the recorded `inputs`.
  - `"rewrap"` (section 12.2): `new_recipients`; `inputs` has `stanza_ikme`
    and `signature_rnd`.
  - `"transform"` (section 12.3): `target_format_major`; `inputs` has only
    `signature_rnd`.
  - `"reencrypt"` (section 12.4): `new_recipients`, `content_suite`,
    `chunk_size_exp` and `target_format_major`; `inputs` has `object_id`,
    `dek`, `stanza_ikme` and `signature_rnd`.
  - `expected_with` names the keys that read `expected`: the first of
    `new_recipients` for re-wrap and re-encrypt, `decrypt_with` for transform,
    plus `signer` when it is not `null`.
- `s-0x0002.json` (format `post-suite`): the vectors of S-0x0002, a suite that
  a library may leave out, in one file so that such a library has one file to
  treat differently (section 15.3). It has `registry_version`, `suite` (the
  suite reference, `"S-0x0002"`) and, instead of `vectors`, the lists `kat`,
  `negative` and `upgrade`, whose vectors have the members of `kat.json`,
  `negative.json` and `upgrade.json`. Its keys are in `keys.json`.
- `ikmE` layouts: ML-KEM-1024 (KEM 0x0042) takes 32 bytes, the ML-KEM
  encapsulation randomness `m`. MLKEM1024-P384 (KEM 0x0051) takes 80 bytes:
  `m`, then the 48-byte seed of the ephemeral P-384 key. MLKEM768-P256
  (KEM 0x0050) takes 160 bytes: `m`, then 128 bytes from which the ephemeral
  P-256 key is sampled in 32-byte candidates. Treat `ikmE` as a stream: an
  implementation whose rejection sampling succeeds early reads only a prefix.

### 15.2 Named policies

| Name | Policy |
| --- | --- |
| `default` | The default policy (section 11.3). |
| `allow-experimental` | The default policy, plus experimental IDs, with minimum class 3. |
| `require-signature` | The default policy, plus a required signature. |
| `upgrade-source` | Every known suite and format version in any released state (not Proposed), experimental IDs allowed, minimum class 1. |
| `allow:<suite>` | The default policy, plus `allowSuites` = {suite}, for example `allow:S-0x0002` (ADR 0057). No effect on a suite that is not a trial suite, which includes S-0x0002 from 0.3 (ADR 0061). |
| `optional-tier` | The default policy, plus `optionalTier`. |

None of the other named policies admits a trial suite. Names join with `+`:
a base policy from these tables (the default policy if the first part is a
trial setting), then any number of `allow:<suite>` and `optional-tier`
settings, for example `upgrade-source+optional-tier` or
`require-signature+allow:S-0x0002`.

From 0.2, W-0x8001 is Withdrawn: of these policies, only `upgrade-source`
accepts it. From 0.3, S-0x0002 is Active: every policy above accepts it.

Libraries MAY offer more presets. A library that offers presets with the
following names MUST give them these meanings, so that a policy name means the
same in every language:

| Name | Policy |
| --- | --- |
| `strict` | The default policy, with Active suites only. |
| `cnsa` | The default policy, restricted to W-0x0003, C-0x0001 and S-0x0001 (the CNSA 2.0 profile, ADR 0008). It refuses S-0x0002. |

One vector, `s0002-neg-cnsa-policy`, uses `cnsa`. A library without that preset
builds the policy from its settings to run the vector.

### 15.3 Claiming conformance

A library conforms to this specification version if it passes every vector
in `/vectors` for this version (decrypting every known-answer and upgrade
vector, failing every negative vector with the expected error type, and, if
it reads JWKs, reading every `jwk.json` vector as specified) and
interoperates in the cross-language matrix (every library decrypts every other
library's corpus). Each library declares the specification version and
registry snapshot it implements.

**Suites a library leaves out (ADR 0061).** A library still conforms if it
leaves out a suite that section 11.2 marks "may be left out", today S-0x0002
only. The suite stays in its registry snapshot and its generated constants.
Such a library:

- MUST refuse every well-formed object that uses the suite, with the `policy`
  error, under every policy including custom ones, whatever the suite's
  lifecycle state, and before it queries the key provider for the object or
  releases plaintext. This holds for decryption and for the source of every
  upgrade operation. In an upgrade, a library MAY resolve the keys of the
  target (the new recipients and the new signer) before it reads the source;
  the keys that must not be queried are the source's: its recipients' private
  keys and PSKs, and its signer's verification key;
- MUST NOT write the suite, as a new object or as the result of an upgrade, and
  MUST NOT accept a key of it (section 8.5 says how it reads a JWK Set that has
  one);
- MUST name the suites it leaves out in its documentation;
- MUST pass every vector outside the suite's own vector file. For that file,
  it MUST report `policy` for every `object` and every upgrade `source`,
  whatever the file expects;
- takes part in the interop matrix with that refusal, which the matrix checks
  in place of the round trip.

Deciding this from a list of the suites the library implements, rather than
from the registry's states, keeps it true when a registry update adds a suite
or changes a state.

A library that implements the suite MUST pass the suite's vector file like
every other.

**Trial suites.** The vectors of a trial suite (section 11.3) are not in the
files above: they go into files of their own in `/vectors/trial/`. There are
none in this version. A library that implements a trial suite MUST pass its
vectors; one that does not still conforms, and MUST refuse objects that use it.

## Appendix A. Decision records

| Topic | ADR |
| --- | --- |
| Binary header encoding | 0001 |
| Default, PSK and CNSA wrap suites | 0006, 0009, 0008 |
| Optional signatures and their placement | 0010, 0025 |
| Chunk size | 0011 |
| Deprecation window and emergency path | 0012 |
| Keys, key IDs and JWK mapping | 0013, 0028 |
| Reading JWKs and their JSON | 0048, 0049, 0053 |
| Magic bytes | 0018 |
| Registry format | 0019 |
| Limits | 0020 |
| Binding the body and stanzas to the object | 0024 |
| Test-only suite | 0027 |
| Canonical order and unknown suites | 0029 |
| Extension types | 0030 |
| Error types | 0031 |
| Default reader policy | 0032 |
| Writer rules for suite states | 0036 |
| Format versions and format 1 | 0039 |
| Header transform and re-encrypt | 0040 |
| W-0x8001 withdrawn (emergency path) | 0041 |
| Upgrade runner | 0042 |
| Re-signing unverified sources | 0043 |
| Trial suites: tiers and admission | 0057, 0061 |
| S-0x0002 (SLH-DSA-SHAKE-256s), and suites a library may leave out | 0059, 0061 |

## Appendix B. Worked example

Vector `kat-w0001-single-chunk` in `/vectors/kat.json` gives, for one object
with one W-0x0001 recipient: the key (in `keys.json`), every input (`object_id`,
`dek`, `stanza_ikme`), every intermediate value of section 6 (`OC`, `H_OC`,
stanza `info`, `K_hdr`, `K_body`, `header_mac`) and the resulting object. The
vectors are generated by the reference library and are byte-identical on
regeneration.

## Appendix C. Change log

- **0.1 (2026-12-05):** first draft. Wire format with magic `c0706f0a`,
  `format_major = 0`; key schedule with object-context binding; footer
  signatures; suites W-0x0001, W-0x0002, W-0x0003, W-0x8001, C-0x0001,
  S-0x0001.
- **0.1, Phase 2 clarifications (2026-12-05):** found by building the Go and
  Rust libraries from this text; no change to the wire format, the key
  schedule or the vectors. The scope of the four error types (7.4); writer
  rules for suite states (7.1, 11.3, 11.4, 12.2; ADR 0036); key-provider
  answers for another key ID or suite (7.2, 9); the DEK length check and an
  input-stream error ending the read (7.2);
  rejection of seeds whose sampling fails (8.1); the `ikmE` layouts, what a
  library that cannot derandomize checks, and the exact JSON members of every
  vector file (15.1); the `strict` and `cnsa` presets (15.2).
- **0.2 (2026-12-05):** format versions in the registry, and format 1 as a
  test-only preview of 1.0 with format 0's layout (5.3, 5.12, 6.1; ADR 0039);
  the header transform and re-encrypt specified (12.3, 12.4; ADR 0040);
  W-0x8001 withdrawn through the emergency path (11.2, 11.3, 15.2;
  ADR 0041); requirements for upgrade runners (12.6; ADR 0042); vector formats
  for the new operations and format 1 (15.1). Registry 0.2.0. Format 0 objects
  are unchanged.
- **0.2, clarifications (2026-12-05):** from building Go and Rust: the
  source policy is the caller's (12.2 to 12.4); a transform to the same version
  is a usage error (12.3); re-wrap keeps the format version (12.2); format
  versions take the state check only (11.3); a runner's notion of "matches the
  target", chunk size changes, and signatures (12.6); the labels used by
  format-1 vectors and the inputs of transform vectors (15.1). No wire-format,
  key-schedule or vector change.
- **0.2, re-signing (2026-12-06):** an upgrade with a new signer refuses a
  source whose declared signature it cannot verify, unless the caller opts in
  (12.2 to 12.4; ADR 0043). No wire-format or vector change.
- **0.2, JWK reading (2026-12-09):** how JWKs and JWK Sets are read (8.4,
  8.5; ADR 0048, ADR 0049): a strict JSON profile with size and nesting
  limits, known members as strings only, `use` optional, a signature suite's
  `alg` as its registry name, keys of every registered suite, a JWK Set
  rejected as a whole for one bad JWK or a repeated `kid`, and every failure
  a `format` error. New vector file `jwk.json` (15.1). No wire-format change.
- **0.2, unknown wrap suites in JWK Sets (2026-12-10):** a JWK Set member
  whose `alg` names a wrap suite the reader does not know is skipped, not
  fatal; every other defect still rejects the set (8.5; ADR 0053). No
  wire-format change.
- **0.2, trial suites (2026-12-12):** registry tiers and trial
  metadata; the trial-suite policy settings `allowSuites` and `optionalTier`,
  the named policies `allow:<suite>`, `optional-tier` and
  `upgrade-source+optional-tier`; inspection of trial suites (7.3, 11.3,
  15.2; ADR 0057). Signature suite S-0x0002 SLH-DSA-SHAKE-256s, Proposed, as
  trial T1 (3, 6.7, 8.1, 8.4, 11.2, 15.3; ADR 0059). The negative vector
  `neg-unknown-signature-suite` now uses the unregistered ID 0xff01.
- **0.3 (2026-12-31):** signature suite S-0x0002 SLH-DSA-SHAKE-256s moves from
  Proposed to Active, with its ID, encodings, context string and signature
  format unchanged (3, 6.7, 11.2; ADR 0061). Every named policy but `cnsa`
  now accepts it (15.2), and production writers may write it (7.1). A library
  may leave it out, and must then refuse it (7.1, 7.3, 7.4, 10, 11.2, 11.3,
  15.3), and skips its keys in JWK Sets (8.5). A trial suite is defined by its
  tier and state alone; recording upstream metadata no longer makes a suite
  one (7.3, 11.3). The suite's vectors move from `vectors/trial/` to
  `vectors/s-0x0002.json` and its keys to `keys.json`: every object keeps its
  bytes, IDs lose the prefix `trial-`, four negative vectors that now read are
  removed, and `s0002-neg-cnsa-policy` is new (15.1, 15.3). Registry 0.3.0. No
  wire-format or key-schedule change.
