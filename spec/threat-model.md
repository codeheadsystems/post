<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# post threat model

- **Version:** 0.3 draft, 2026-12-31 (first written for 0.1, 2026-12-05;
  reviewed for 0.2; signature assumptions updated for 0.3)
- **Applies to:** format version `format_major = 0` and the v0.3 registry
- **Status:** informative. The normative rules live in `post.md`.

This document states what post protects, against whom, under which
assumptions, and what it deliberately leaves to the caller. Every threat
names its mitigations and the residual risk. Section numbers in `post.md`
are filled in when the spec exists.

Design questions raised while writing this model are settled in ADRs 0024
and 0025.

## 1. What post protects

| Asset | Description |
| --- | --- |
| Content | The plaintext of an object. |
| DEK | The 32-byte data encryption key, fresh per object. Every other object key derives from it. |
| Recipient private keys | KEM seeds held by recipients or by their key provider (KMS, HSM, local store). |
| PSKs | Symmetric secrets mixed into W-0x0002 stanzas, supplied by the key provider. |
| Signer keys | ML-DSA-87 private keys of senders who sign. |
| Metadata | Who can open an object, who signed it, its size, its suites. post protects little of this; see T8. |

## 2. Security goals

1. **Confidentiality** of the content against an adversary with a
   cryptographically relevant quantum computer (CRQC), now or later, for every
   Active suite.
2. **Integrity** of every header byte and every body byte against anyone who
   does not hold the DEK, checked before any plaintext is released.
3. **Key commitment:** an object decrypts under at most one DEK. Two recipients
   of the same object never accept different plaintexts.
4. **Binding:** a stanza cannot be moved to another object, and chunks cannot be
   moved, reordered, dropped, truncated or extended.
5. **Downgrade resistance:** an attacker cannot make a reader accept a weaker
   suite, an older format, or a weaker recipient than the reader's policy
   allows.
6. **Fail-closed parsing:** malformed input is rejected with a uniform error,
   with bounded resources, before any key is used.
7. **Optional sender authenticity:** when signatures are used, a reader can
   tell which signer produced the object, header and body (ADR 0025).
8. **Upgradeability:** any object a released version wrote can be brought to the
   current suites by a defined operation.

Non-goals: hiding who can read an object, hiding the plaintext length, deleting
old copies, authenticating recipient public keys, and protecting endpoints.

## 3. Adversaries

| ID | Adversary | Capabilities |
| --- | --- | --- |
| A1 | Harvester | Records objects today and keeps them for decades. Later gains a CRQC or a classical break. |
| A2 | Active attacker | Reads, modifies, truncates, reorders, splices and replays objects in storage or in transit. Holds no keys. |
| A3 | Malicious recipient | Holds one recipient private key, so knows the DEK of every object addressed to it. |
| A4 | Malicious sender | Crafts objects to confuse or mislead different recipients of the same object. |
| A5 | Cryptanalytic progress | Weakens one primitive family: 256-bit elliptic curves, or structured lattices. |
| A6 | Parser attacker | Sends arbitrary bytes to any component that parses a header before authentication. |
| A7 | Observer | Sees objects (and their sizes and timing) but cannot decrypt them. |

## 4. Assumptions

- The crypto providers implement ML-KEM (FIPS 203), the MLKEM1024-P384 hybrid
  (draft-ietf-hpke-pq-05), HPKE (RFC 9180), AES-GCM (SP 800-38D), HKDF
  (RFC 5869), HMAC and SHA-384 (FIPS 180-4), ML-DSA (FIPS 204) and SLH-DSA
  (FIPS 205) correctly.
  post checks this against upstream vectors (ADR 0022) but does not audit the
  providers.
- The platform CSPRNG is sound in production.
- For the hybrid suites, at least one of ML-KEM-1024 and P-384 ECDH is secure.
- For signed objects, the signature suite used is secure. S-0x0001 (ML-DSA-87)
  rests on structured lattices. S-0x0002 (SLH-DSA-SHAKE-256s) rests only on
  the security of the hash function SHAKE256, so a lattice break does not
  affect it (ADR 0061). Both also rest on SHA-384, which hashes what is signed.
- AES-256, SHA-384 and HMAC-SHA-384 are secure, including against quantum
  attackers at the margins CNSA 2.0 accepts.
- Recipient and signer public keys reach writers and readers through an
  authenticated channel (for example ML-DSA-signed key manifests). post does
  not authenticate them.
- Endpoints are not compromised while they handle plaintext or keys.

## 5. Threats

### T1. Harvest now, decrypt later (A1)

Every wrapped DEK sits next to its ciphertext, so every copy of an object is
already harvested. An object is only as durable as its weakest stanza.

**Mitigations.** Every Active wrap suite is post-quantum: W-0x0001 and W-0x0002
use the MLKEM1024-P384 hybrid, W-0x0003 uses ML-KEM-1024. No classical-only
path exists for new objects. Content uses AES-256 and SHA-384 throughout.
Every recipient stanza in an object must meet the same security class, so one
weak recipient cannot undo the rest. The registry lifecycle and the upgrade
operations let stored objects move to new suites as cryptanalysis advances.

**Residual risk.** Objects keep whatever protection they were written with
until upgraded. Copies taken before an upgrade keep their old stanzas (T11).

### T2. Classical break of 256-bit elliptic curves (A1, A5)

The project's risk assessment (Rev. 2) follows the reading of the December
2026 NSA advisory under which P-256, X25519 and Ed25519 may be broken or
significantly weakened, possibly by a classical attack.

**Mitigations.** No Active suite uses a 256-bit curve. The hybrid uses P-384,
and its security does not depend on P-384 alone: if ML-KEM-1024 holds, the
hybrid holds. There is no X-Wing (X25519) suite (ADR 0007). Signatures use
ML-DSA-87 or SLH-DSA-SHAKE-256s, not ECDSA or EdDSA.

**Residual risk.** The test-only suite W-0x8001 uses MLKEM768-P256. It is
experimental, refused by default policy, and withdrawn in v0.2. If P-384 also
falls, the hybrid relies on ML-KEM-1024 alone, the same as W-0x0003.

### T3. Erosion of lattice security margins (A1, A5)

The risk assessment records a November 2026 quantum algorithm for structured
lattices that is impractical today but may improve. ML-KEM and ML-DSA both rest
on structured lattices.

**Mitigations.** The highest ML-KEM parameter set (ML-KEM-1024, NIST
category 5). The default hybrid adds P-384 from a different mathematical
family, so a lattice break alone does not expose W-0x0001 objects. W-0x0002
adds a PSK, so objects survive the failure of every public-key algorithm in
the suite. The registry can add a lattice plus non-lattice KEM (HQC, FrodoKEM
or Classic McEliece) as a new suite once a reviewed combiner exists. The
emergency path (ADR 0012) can withdraw a suite in a patch release.

**Residual risk.** W-0x0003 (CNSA) has no hedge; that is the price of
compliance. An object carries one signature, so an ML-DSA-87 signature has no
hedge of its own; S-0x0002 (hash-based) is the alternative on an unrelated
assumption, and re-signing with it replaces an ML-DSA-87 signature. A
simultaneous lattice and P-384 break leaves only the PSK.

### T4. Downgrade (A2)

An attacker rewrites an object (or strips stanzas, signatures or extensions)
so that a reader processes it under weaker rules.

**Mitigations.**

- `format_major`, the content suite, every wrap suite ID, every extension and
  the signature declaration (see ADR 0025) are inside the header MAC, which
  is keyed from the DEK and verified before any plaintext is released.
- Each stanza's HPKE key schedule includes the HPKE suite ID and mode, so a
  stanza cannot be reinterpreted under another HPKE suite or mode.
- Reader policy enforces allowed suites and a minimum security class.
  Experimental IDs (`0x8000`-`0xFEFF`) and Deprecated suites under strict
  policy are refused; Retired and Withdrawn suites need the legacy module.
- An object whose stanzas have different security classes is rejected.
- Unknown versions, suites and critical extensions are hard errors.

**Residual risk.** A recipient (A3) can always re-encrypt the content however
it likes; post cannot stop an insider from producing a weaker object. Reader
policy is what refuses it.

### T5. Stanza splicing and multi-DEK confusion (A2, A4)

An attacker moves a stanza from one object to another, or a malicious sender
gives different recipients different DEKs so they see different plaintexts
(the "invisible salamanders" problem of non-committing AEADs such as AES-GCM).

**Mitigations.**

- Each stanza's HPKE `info` binds it to its object: it includes a hash of
  the content suite, `object_id` (32 random bytes) and the chunk size
  (ADR 0024). Its HPKE `aad` binds it to its key ID.
- The header MAC covers every stanza and is keyed from the DEK through
  HKDF-SHA-384, so it commits the object to one DEK: a recipient whose stanza
  yields a different DEK fails the MAC check. Finding two DEKs with the same
  MAC over the same header is a SHA-384 collision-level problem.
- Body keys and nonces derive from the DEK and `object_id`, so a body cannot be
  combined with another object's header.

**Residual risk.** None known within the model. Negative vectors cover "two
stanzas sealing different DEKs" and "a stanza moved from another object".

### T6. Truncation, reordering, dropping and extension of the body (A2)

**Mitigations.** Each chunk's nonce is an 11-byte big-endian counter and a
1-byte last-chunk flag, so a chunk only verifies at its own position and only
the true final chunk verifies with the flag set. A stream reports success
only after the final chunk verifies; a stream that ends without a valid final
chunk fails. Bytes after the final chunk make the final tag fail. An empty
plaintext is a single, final, empty chunk, so it cannot be confused with a
truncated object. Objects are limited to 2^32 chunks (ADR 0020).

**Residual risk.** A streaming caller receives verified chunks before the end
of the stream. If it acts on them before the stream reports success, it may
act on a prefix. The API documentation must say so, and buffering callers
should wait for success.

### T7. The pre-authentication parser as attack surface (A6)

The header is parsed before the MAC can be checked, and a recipient must
decapsulate an attacker-chosen `enc` to get the DEK.

**Mitigations.**

- One canonical encoding (ADR 0001). The parser rejects duplicate or
  out-of-order entries, trailing bytes, non-minimal or inconsistent lengths,
  unknown versions and suites, unknown critical extensions, and anything over
  the limits in ADR 0020. Unknown non-critical extensions are skipped but kept.
- Every length is checked against its limit before any allocation, so memory is
  bounded by the limits, not by attacker-claimed lengths.
- Every parse, decapsulation, unwrap and authentication failure maps to a small
  set of uniform errors that do not reveal which check failed. Provider
  exceptions are caught and mapped (ADR 0022).
- MACs and tags are compared in constant time. ML-KEM decapsulation uses
  implicit rejection, and the subsequent HPKE open fails like any other
  authentication failure.
- Every parser is fuzzed (Jazzer in Java), and the negative vectors fix the
  expected error for each rejection rule.

**Residual risk.** Decapsulation cost is spent before the MAC is checked; an
attacker can make a recipient spend one decapsulation per stanza addressed to
it. Readers should try only stanzas whose key IDs they hold.

### T8. Metadata leaked by key IDs and sizes (A7)

**What leaks.** Key IDs are stable thumbprints, so anyone who sees an object
learns which keys can open it, can link objects addressed to the same key, and
learns the number of recipients. The signer key ID reveals the sender. Suite
IDs reveal the configuration (for example, the CNSA profile). The object's
length reveals the plaintext length exactly. `object_id` is random and links
nothing.

**Mitigations.** Documented as a non-goal for 0.x. An anonymous-recipient
extension (empty or randomised key IDs, with trial decryption) and a padding
extension can be added later without a format change.

**Residual risk.** Deployments that must hide recipients or sizes need to wrap
post objects in their own protections until those extensions exist.

### T9. Sender authenticity (A2, A3)

HPKE with post-quantum KEMs has no authenticated mode. Without a signature,
anyone who has a recipient's public key can create a valid object for it.

**Mitigations.** Optional signatures with ML-DSA-87 (ADR 0010) or
SLH-DSA-SHAKE-256s (ADR 0059, ADR 0061); reader policy can require a
signature from a given signer.

**Decided (ADR 0025).** The signature is declared inside the MAC-covered
header, so stripping it breaks the header MAC. It sits in a footer and covers
both the header and the body, so no recipient of a multi-recipient object can
replace the body under the sender's signature. Plaintext released before the
stream reports success is not yet authenticated by the signer (see T6).

### T10. Key and nonce misuse

**Mitigations.** The DEK is 32 fresh random bytes per object; every recipient
gets a fresh encapsulation; shared secrets and DEKs are never reused across
objects. The body key derives from the DEK with `object_id` as salt, so it is
unique per object, which makes deterministic counter nonces safe. Each HPKE
context seals exactly one message. The public API exposes no nonces or raw
keys. DEKs and derived keys are zeroized after use where the JVM allows.

**Residual risk.** The JVM may keep copies of key material (garbage-collected
arrays, provider internals) that post cannot erase.

### T11. Copies that predate an upgrade

Re-wrap replaces stanzas in the copy it rewrites. Backups, replicas and
exfiltrated copies keep their old stanzas, and the DEK they protect is
unchanged.

**Mitigations.** Documented. Re-encrypt (new DEK and `object_id`) plus purging
old copies is the only remedy, and it does not help for copies already taken.

**Residual risk.** Accepted, as in the Rev. 2 risk assessment.

### T12. Randomness failure and test-only randomness

**Mitigations.** Production randomness comes from the platform CSPRNG. The
deterministic source used for vectors exists only in test code and cannot be
selected through the public API (ADR 0023).

**Residual risk.** A broken platform CSPRNG breaks every object it touches;
post does not try to detect that.

### T13. Release of unverified plaintext

**Mitigations.** The header MAC is verified before any plaintext leaves the
library. Chunk plaintext is released only after that chunk's tag verifies.
Success is reported only after the final chunk and, for signed objects, the
signature verify.

### T14. Error and timing oracles (A2, A6)

**Mitigations.** Uniform error types; constant-time comparison of MACs and tags;
no error message or type distinguishes "wrong key" from "corrupt header" from
"bad tag". Implementations avoid early exits that depend on secret data.

**Residual risk.** Coarse timing differences between "no stanza for my key
ID" and "stanza present but failed" remain observable; key IDs are public
anyway (T8).

## 6. Out of scope

- Compromised endpoints, memory disclosure on the host, and malicious key
  providers.
- Authenticity of recipient and signer public keys (key distribution).
- Side channels inside the crypto providers.
- Hiding recipient identities, object sizes or timing (see T8).
- Deleting old copies (see T11).
- Transport security, access control, searchable or deterministic encryption.
- Objects in other formats; post never imports them.

## 7. Threat-to-mitigation summary

| Threat | Main mitigations | Covered by vectors |
| --- | --- | --- |
| T1 Harvest now, decrypt later | PQ-only Active suites; same-class rule; upgrades | KATs for every Active suite; upgrade vectors |
| T2 256-bit curve break | No 256-bit curves in Active suites; P-384 hybrid | |
| T3 Lattice erosion | ML-KEM-1024; P-384 hybrid; PSK suite; emergency path | PSK KATs; W-0x8001 withdrawal rehearsal in v0.2 |
| T4 Downgrade | MAC-covered suite IDs; policy; class rule | Experimental suite under default policy; mixed classes; unknown critical extension |
| T5 Splicing, multi-DEK | Object-bound HPKE `info`; key-ID `aad`; DEK-committing MAC | Stanza from another object; two stanzas with different DEKs; flipped MAC bit |
| T6 Truncation and reordering | Counter and last-chunk nonce; final-chunk rule | Truncated body; reordered and dropped chunks |
| T7 Parser | Canonical encoding; limits; uniform errors; fuzzing | Duplicate and trailing fields; over-limit fields |
| T8 Metadata | Documented non-goal | |
| T9 Sender authenticity | ML-DSA-87 or SLH-DSA-SHAKE-256s footer signature over header and body (ADR 0025) | Signed KAT; flipped signature; removed footer |
