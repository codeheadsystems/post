# PQC Envelope Encryption: Risks and Target Architecture (Rev. 2)

Dec 5, 2026 · @Ned Wolpert

## Summary

Build the envelope as an HPKE-style KEM-DEM with a hybrid KEM (ML-KEM-1024 + P-384) by default, committing AES-256-GCM for content, an optional symmetric KMS secret mixed into the wrap, and algorithm agility rehearsed as routine. That design holds under every current reading of the December 2026 news.

Two separate things happened. On November 30, Anthropic published a quantum attack on structured (module) lattices, the math under ML-KEM and ML-DSA; the Cryptography Incident Review Group (CIRG) judged it "galactic" and impractical, but flagged future improvement as the open question. On December 2, the NSA urged an immediate move to post-quantum cryptography, citing undisclosed findings from frontier AI companies. Filippo Valsorda reads the NSA advisory as a sign that 256-bit elliptic curves (P-256, X25519, Ed25519) are broken or significantly weakened; other experts consider that plausible but unconfirmed.

The design therefore hedges both ways:

- **Against classical public-key failure (ECC, possibly RSA):** no new envelope is wrapped only with ECC or RSA; P-256 and X25519 data is migrated first.
- **Against lattice margin erosion:** a classical half in the hybrid, the highest ML-KEM level, a planned non-lattice KEM, and a symmetric layer that survives a total public-key failure.
- **Against the next surprise:** suite IDs in every header, a re-wrap pipeline, and rehearsed algorithm swaps.

## What happened and how experts read it

The lattice result and the NSA advisory are separate events; the lattice result does not explain the NSA's warning about curves. Matthew Prince described the lattice papers and his own government briefing as "two completely separate things" ([postquantum.com](https://postquantum.com/security-pqc/nsa-post-quantum-advisory/)).

### The lattice result (November 30)

- Anthropic reported a quantum, quasi-polynomial-time algorithm for certain Module-LWE and Module-SIS problems, and no improvement to classical attacks or to unstructured lattices ([CIRG statement](https://cirg.org/statements/1/)).
- Cost against ML-KEM and ML-DSA is far above the best prior attacks. Cloudflare estimates more than 2^1000 operations for ML-DSA against a 2^128 target, needing billions of logical qubits ([Cloudflare](https://blog.cloudflare.com/pq-is-still-safe/)).
- The speedup grows with ring degree n. ML-KEM fixes n = 256 and raises security through rank k, so the asymptotic gain applies differently to the standard ([CIRG](https://cirg.org/statements/1/)).
- CIRG's open question: whether later optimizations bring the cost down for practical structured-lattice parameters. It expects improvements soon.
- CIRG recommends: continue the migration, use the highest security level supported, use hybrids that combine different mathematical foundations, build agile systems, and standardize more diverse public-key designs.
- Related AI cryptanalysis from 2026: a 200 to 800 times speedup on a deliberately round-reduced AES and roughly halved effective key strength for the HAWK signature candidate, with no production impact ([BetaNews](https://betanews.com/article/anthropic-claude-lattice-cryptography-papers/)).

### The NSA advisory (December 2)

The advisory names no algorithm. Three readings are in circulation, and all lead to the same immediate actions.

| Reading | Who holds it | What it implies for envelopes |
| --- | --- | --- |
| 256-bit ECC broken or much weaker, probably by a classical attack | [Filippo Valsorda](https://words.filippo.io/nsa-advisory/); many cryptographers work on this assumption ([postquantum.com](https://postquantum.com/security-pqc/nsa-post-quantum-advisory/)) | P-256 and X25519 wraps are exposed now, not only to a future quantum computer; forgery on P-256 signatures is a live risk |
| The inventory list restates CNSA 1.0, which never approved P-256 or EdDSA for national security systems | [Ryan Hurst](https://unmitigatedrisk.com/2026/12/why-the-nsa-wants-you-to-hurry/); [Cloud Security Alliance note](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/12/CSA_research_note_nsa_immediate_pqc_directive_private_disclosure_20261203-csa-styled-r2.pdf) | Urgency comes from AI accelerating math in general; harvest-now-decrypt-later remains the main threat |
| AI improved quantum circuits for discrete log (fewer qubits needed) | Alternative raised by [postquantum.com](https://postquantum.com/security-pqc/nsa-post-quantum-advisory/) | ECC and likely RSA fall sooner to quantum attack; recorded ciphertext is the exposure |

This design follows Filippo's reading for prioritization, because it is the most demanding and its actions are a superset of the others. Supporting signals: Chrome plans to distrust P-256 CA keys from March 15, 2027, and Prince advised assuming anything using RSA or elliptic curves is affected. Schneier initially worried that PQ algorithms are the likelier AI targets, being newer; he later reported hearing that P-256 specifically was broken.

## Risks to content encryption today

The top risk is any data key (DEK) wrapped with, or delivered over, classical public-key crypto: the wrapped DEK sits next to the ciphertext, so every copy is already harvested. Symmetric content encryption (AES-256) and symmetric KMS key-encryption keys are not the problem.

| # | Risk | Why it matters now | Severity |
| --- | --- | --- | --- |
| 1 | DEKs wrapped with ECIES, ECDH-ES or HPKE DHKEM on P-256 or X25519 (JWE ECDH-ES+A256KW, age X25519 recipients, HPKE 0x0010/0x0020) | Under the ECC reading this may fall to a classical attack, not just a future quantum computer | Critical |
| 2 | Plaintext DEKs crossing classical TLS (KMS GenerateDataKey and Decrypt responses, key-service APIs, internal RPC) | Recorded sessions expose DEKs even when the at-rest wrap is symmetric | Critical |
| 3 | DEKs wrapped with RSA-OAEP | Quantum-vulnerable; the quantum-circuit reading and Prince's guidance put RSA in the same bucket as ECC | High, scheduled right after 1 and 2 |
| 4 | Long confidentiality lifetimes (5 to 30 years) | Harvest-now-decrypt-later exposure grows with how long the data must stay secret | High |
| 5 | Authentication on 256-bit curves (ES256/EdDSA envelope signatures, ES256 JWKS keys, P-256 CA chains, P-256 passkeys) | Not retroactive, but a practical P-256 forgery lets an attacker substitute recipient public keys and redirect future envelopes | High |
| 6 | Single-family dependence on structured lattices | A PQ-only envelope rests on one math family whose margin CIRG says may erode; pure ML-KEM has no fallback | Medium, strategic |
| 7 | Non-committing AEAD (AES-GCM) in multi-recipient or KMS-rotation settings | Invisible-salamanders attacks; AWS added key commitment to its S3 Encryption Clients in December 2025 (AWS-2025-032) | Medium |
| 8 | Crypto rigidity (no algorithm IDs in headers, hard-coded KEK types) | Blocks a fast swap when the next result lands; CIRG expects further improvements soon | Medium, strategic |

If the OPRF/OPAQUE deployments use ristretto255 or P-256, and the JWKS server publishes ES256 keys, they share risk 5 under the ECC reading. A P-384 OPRF suite is the stopgap; no standardized PQ OPRF exists yet. Use AES-256 everywhere AES-128 remains, for CNSA alignment and margin.

## Standards to build on (December 2026)

HPKE with the IETF post-quantum KEM suites is the right core; CMS (RFC 9629 + RFC 9936) is the most finished PQ envelope standard today, and JOSE-HPKE is close behind.

| Area | Status | Relevance |
| --- | --- | --- |
| NIST FIPS 203 / 204 / 205 (ML-KEM, ML-DSA, SLH-DSA) | Final, August 2024 | Core primitives |
| HQC (FIPS 207) | Selected March 2025; no public draft as of October 2026, final expected 2027 | Non-lattice backup KEM |
| FrodoKEM, Classic McEliece | Not NIST standards; FrodoKEM is unstructured-lattice, McEliece is code-based | Diversity options; CIRG's results strengthen confidence in unstructured lattices |
| CNSA 2.0 | ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512; new NSS acquisitions comply from January 1, 2027 | Forces pure ML-KEM-1024 for NSS customers |
| EO 14412 | PQ key establishment for high-value federal systems by December 31, 2030 | Possible contractor clock via FAR |
| HPKE (RFC 9180 + draft-ietf-hpke-pq) | Draft; IANA codepoints: ML-KEM 0x0040 to 0x0042, MLKEM768-P256 0x0050, MLKEM1024-P384 0x0051, X-Wing 0x647A | Envelope core |
| JOSE | RFC 9964 (ML-DSA JWS, kty AKP) published; PQ JWE via draft-ietf-jose-hpke-pq-pqt in last call | JWKS server and JWE rendering |
| CMS | RFC 9629 (KEMRecipientInfo) and RFC 9936 (ML-KEM in CMS) published | Most standardized envelope path |
| TLS hybrids (RFC 10024) | Published; X25519MLKEM768, SecP384r1MLKEM1024 | Transport to KMS and key services |
| age | v1.3 added an X-Wing recipient; v1.4 warns on non-PQ keys and refuses mixed PQ/classic recipients | Interop target and a policy worth copying |

## Target architecture

One random 256-bit DEK per object encrypts the content; the DEK is sealed separately to each recipient with a hybrid KEM through HPKE, and the whole header is authenticated.

&#91;embedded content: envelope structure · DEK, per-recipient seals, optional PSK\]

The DEK is the only secret public-key crypto protects; the optional PSK adds a symmetric secret to each seal, and the header binds every parameter as AAD.

### Envelope format

```
Header (authenticated as AAD):
  format_version
  suite_id            -- KEM | KDF | AEAD | commitment scheme | psk flag
  kek_ref[]           -- per recipient: key ID + KEM ID (JWK thumbprint / KMS ARN)
  recipient_stanza[]  -- HPKE enc (KEM ciphertext) + HPKE-sealed DEK
  chunk_size, content_alg, commitment_value
Body:
  STREAM-style chunked AES-256-GCM under keys derived from the DEK
```

- Fresh KEM encapsulation per recipient per object; never reuse shared secrets (an RFC 9629 MUST).
- The suite ID, recipient key IDs, object ID and context are bound into AAD, blocking downgrade and recipient splicing.
- The same sealed DEK can be rendered later as CMS KEMRecipientInfo or JWE HPKE-\*-KE without new cryptography.
- Every recipient stanza in an object is post-quantum; one classical recipient would undo the protection.

### KEM suites

Hybrid is the default, because it hedges structured-lattice risk with a different math family, as CIRG recommends. Pure ML-KEM is used only where compliance requires it.

| Suite | Role | Pros | Cons |
| --- | --- | --- | --- |
| MLKEM1024-P384 (HPKE 0x0051, JOSE HPKE-10) | Default | Highest ML-KEM level; classical half on NSA's stopgap curve, not an implicated one | 1,568-byte ML-KEM ciphertext; Java support for 0x0051 unconfirmed; P-384 is not in CNSA 2.0 |
| Pure ML-KEM-1024 (0x0042, JOSE HPKE-13) | CNSA 2.0 / NSS customers only, or until 0x0051 ships | Simplest; already in Bouncy Castle HPKE | No hedge against lattice cryptanalysis |
| X-Wing (ML-KEM-768 + X25519, 0x647A) | Interop with age and GCP KMS | Widest ecosystem; proven combiner | X25519 implicated under the ECC reading; still hedges lattice risk |
| Lattice + non-lattice (ML-KEM-1024 with HQC, FrodoKEM or Classic McEliece) | Planned high-assurance suite | Two PQ math families; McEliece's large public key and small ciphertext suit long-lived recipient keys | No HPKE codepoint or standard combiner yet; needs a reviewed design |

Use only IETF-specified combiners. X-Wing's security proof does not carry over to other ways of mixing secrets, so a home-made combiner is out.

### Content encryption

- AES-256-GCM with the DEK expanded through HKDF (SHA-384/512 or SHAKE256 to match the suite) into per-object keys plus a key-commitment value in the header; verify the commitment before releasing plaintext.
- Deterministic nonces from a chunk counter and last-chunk flag; a fresh DEK per object removes cross-object nonce budgets.
- Authenticated chunk boundaries against truncation and reordering.
- A second content AEAD ID (for example a committing CTR+HMAC suite) reserved.

### Symmetric layer

For the highest-value data, mix a KMS-held AES-256 secret into each wrap using HPKE PSK mode (Bouncy Castle's PQ HPKE supports base and PSK modes). An object then stays protected even if every public-key algorithm in its suite fails, which follows Schneier's argument that symmetric primitives are the most robust layer. The cost is a KMS dependency at decrypt time and PSK distribution.

### Envelope authentication

- PQ KEMs in HPKE are not authenticated KEMs, so HPKE Auth mode is unavailable.
- Where sender authenticity is needed, sign the header plus a content digest with ML-DSA-65 or ML-DSA-87, or a composite ML-DSA + P-384 signature while verifiers catch up.
- Recipient key distribution is the weak spot: sign recipient ML-KEM key manifests and JWKS with ML-DSA (RSA-3072 or P-384 as a stopgap), never P-256.

### Key management and rotation

- AES-256 symmetric KMS KEKs are acceptable; fix the transport first with hybrid TLS.
- AWS KMS offers ML-KEM-512/768/1024 encapsulation and decapsulation (October 2026, FIPS 140-3 Level 3 HSMs). Google Cloud KMS has ML-KEM and X-Wing in preview. Azure Key Vault support is unverified.
- Rotation re-seals the DEK and leaves content untouched; run it as an idempotent, audited background job.
- Algorithm swaps are rehearsed on a schedule, not saved for emergencies.

### Migrating existing ciphertext

1. Inventory objects by wrap algorithm: P-256/X25519, RSA-OAEP, symmetric KMS, and DEKs that crossed classical TLS.
2. Re-wrap: unwrap the old DEK, re-seal under the PQ suite, delete the old stanza. This protects against future theft of the primary store.
3. Copies already taken (backups, replicas, logs, breaches) still carry the old wrap. Re-encryption with a new DEK helps only if old copies are purged; data already exfiltrated is accepted residual risk.
4. Order: P-256/X25519 with long lifetimes, then DEKs that crossed classical TLS, then RSA-OAEP, then symmetric-KEK data (mostly a transport fix).

## Java/JVM readiness

The primitives exist, but post-quantum HPKE is not yet in the JDK and no validated pure-Java ML-KEM module exists; build on Bouncy Castle behind your own suite abstraction keyed by IANA IDs.

| Component | Status | Notes |
| --- | --- | --- |
| javax.crypto.KEM (JEP 452) | JDK 21 | The right abstraction for the KEM layer |
| ML-KEM / ML-DSA (JEP 496/497) | JDK 24 | JDK 27 adds the latest private-key encodings |
| HPKE Cipher (JDK-8366437) | JDK 26, classical DHKEM only | PQ suites planned once draft-ietf-hpke-pq becomes an RFC |
| Hybrid TLS (JEP 527) | JDK 27 | X25519MLKEM768 default; SecP384r1MLKEM1024 supported, not default |
| X-Wing in the JDK | Not integrated | OpenJDK waiting for the RFC |
| Bouncy Castle 1.87 | X-Wing via javax.crypto.KEM; composite ML-KEM; FrodoKEM, Classic McEliece and HQC in its PQC provider | 1.87 has breaking changes against 1.86; pin versions |
| Bouncy Castle HPKE | X-Wing (0x647A) and ML-KEM-512/768/1024 (0x0040 to 0x0042), base and PSK modes | Added July 2026; tested against KEM-level vectors only; 0x0051 unconfirmed |
| FIPS | BC-FJA 2.1.1 (CMVP #4943) lacks ML-KEM; bc-fips 2.2.0 under test; AWS-LC (CMVP #5595) lists ML-KEM | Native provider or AWS KMS HSMs if validation is needed now |
| JOSE libraries | RFC 9964 ML-DSA JWS; ML-DSA planned for Nimbus, jose4j and JJWT | PQ JWE only via HPKE drafts |

Content AEAD stays on JDK AES-GCM with HKDF from the JDK 25 KDF API. Cross-test against age's X-Wing stanza and Go/Rust HPKE vectors as soon as draft-ietf-hpke-pq publishes them, and plan an independent review of the Bouncy Castle PQ HPKE path.

## Recommendations

Start with inventory and transport this month; the format and re-wrap pipeline follow.

- [ ] Inventory every DEK wrapped with P-256, X25519 or RSA, and every DEK that crosses classical TLS.
- [ ] Turn on hybrid TLS (JDK 27 or BCJSSE) for all KMS and key-service calls.
- [ ] Stop creating classically wrapped envelopes; use symmetric KMS KEKs as the interim wrap.
- [ ] Build the HPKE format: suite IDs, MLKEM1024-P384 default (pure ML-KEM-1024 for CNSA), X-Wing interop, committing AES-256-GCM, full-header AAD.
- [ ] Add the optional PSK mode with a KMS-held AES-256 secret for high-value data.
- [ ] Ship the re-wrap pipeline; run it on P-256/X25519 data first, then RSA-OAEP; purge old wrapped copies where policy allows.
- [ ] Move JWKS signing and recipient-key manifests to ML-DSA (RFC 9964 AKP keys), with RSA-3072 or P-384 as the stopgap.
- [ ] Reserve suite IDs for a lattice + non-lattice suite (HQC, FrodoKEM or Classic McEliece) and prototype it in Bouncy Castle.
- [ ] Rehearse an emergency suite swap end to end at least once a quarter.
- [ ] Track CIRG statements, NIST HQC (FIPS 207) and draft-ietf-hpke-pq; adjust suites as results land.

## Caveats and decisions

The 256-bit ECC weakness is an inference from the advisory's wording, not a disclosed fact; if it proves narrower or wrong, the architecture stands and only the migration order changes.

### Caveats

- The NSA has not named the affected algorithm, and the government has not said which company disclosed what.
- CIRG treats ML-KEM and ML-DSA as uncompromised but not immune to future work; the attack's practical cost after optimization is the open question.
- draft-ietf-hpke-pq, draft-ietf-jose-hpke-pq-pqt and X-Wing are drafts; version-gate the format.
- Bouncy Castle's PQ HPKE is new and tested only against KEM-level vectors.
- Azure status, AWS-LC ML-DSA coverage and GCP preview scope come partly from secondary sources; verify before contractual commitments.

### Decisions to make

1. Compliance target: do any customers fall under CNSA 2.0 (pure ML-KEM-1024, AES-256, ML-DSA-87) or the EO 14412 clock?
2. Classical half of the hybrid: P-384 (recommended), X25519 for ecosystem reach, or none for CNSA purity.
3. Non-lattice suite: HQC (standard expected 2027), FrodoKEM, or Classic McEliece, and which combiner design to review.
4. Symmetric PSK layer: which data classes justify the KMS dependency at decrypt time.
5. Format: internal HPKE container with CMS and JWE renderings, or one of those as the primary format.
6. FIPS: validated ML-KEM now (AWS KMS HSMs or a native provider) or wait for bc-fips 2.2.0.
7. Custody: KMS-held ML-KEM private keys or application-held keys.
8. Sender authentication: ML-DSA signatures on envelopes, or KMS access control plus AEAD.
9. Legacy data: re-wrap only, or re-encrypt and purge backups; which residual risk is formally accepted.
10. Adjacent systems: plan for OPAQUE/OPRF groups, P-256 passkeys and ES256 JWKS keys under the ECC reading.

## Appendix: P-384 rather than P-521

P-384 is the classical curve for both the hybrid KEM and the interim signatures. P-521 is cryptographically acceptable, but it loses on standards, compliance and support, and adds little security against the threats in play.

| Factor | P-384 | P-521 |
| --- | --- | --- |
| Standardized hybrid with ML-KEM-1024 | HPKE 0x0051, JOSE HPKE-10, TLS SecP384r1MLKEM1024 | None in HPKE or JOSE; would need a custom combiner |
| NSS / CNSA status | The NSA-named curve; required by CNSA 1.0 | Not permitted by CNSSP-15 without an NSA exception ([NSA FAQ, quoted](https://lists.centos.org/pipermail/centos/2016-October/336162.html)) |
| Classical security | About 192 bits | About 256 bits |
| Quantum security | Broken by Shor's algorithm | Broken by Shor's algorithm with modestly more qubits |
| Cost | Smaller and faster; 97-byte uncompressed point | Slower; 133-byte uncompressed point |
| Ecosystem | Broad HSM, KMS, TLS and JOSE (ES384) support | Patchier; dropped from Chrome's TLS curves in 2015 |
| Java | SunEC and Bouncy Castle | SunEC and Bouncy Castle |

P-521's extra margin helps only against a classical attack strong enough to hurt P-384 but not P-521. In the hybrid, the classical half exists to cover an ML-KEM failure, and P-384's margin is ample for that.

Chrome's 2015 removal was a maintenance and usage decision, not a security finding. BoringSSL dropped P-521 from its default curves in January 2015 ([commit](https://boringssl.googlesource.com/boringssl/+/e9fc3e547e557492316932b62881c3386973ceb2%5E!)); Internet Explorer also offered only P-256 and P-384 ([Mozilla bug 1128792](https://bugzilla.mozilla.org/show_bug.cgi?id=1128792)). BoringSSL maintainers later noted its P-384 and P-521 code was a generic implementation and that EC cost grows cubically with size ([Envoy issue 10855](https://github.com/envoyproxy/envoy/issues/10855)). Android re-added P-521 to its ClientHello for compatibility until X25519 arrived ([Android commit](https://android.googlesource.com/platform/external/boringssl/+/62d0588)).

## Sources

- [NSA press release, December 2, 2026](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [Filippo Valsorda: What to make of the NSA advisory](https://words.filippo.io/nsa-advisory/)
- [Bruce Schneier: NSA urging transition to post-quantum cryptography](https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html)
- [Bruce Schneier: Will AI break cryptography this week?](https://www.schneier.com/blog/archives/2026/11/will-ai-break-cryptography-this-week.html)
- [CIRG Statement 1](https://cirg.org/statements/1/)
- [Cloudflare: Post-quantum cryptography is still safe](https://blog.cloudflare.com/pq-is-still-safe/)
- [Ryan Hurst: Why the NSA wants you to hurry](https://unmitigatedrisk.com/2026/12/why-the-nsa-wants-you-to-hurry/)
- [postquantum.com: NSA post-quantum advisory, accelerate, don't panic](https://postquantum.com/security-pqc/nsa-post-quantum-advisory/)
- [Cloud Security Alliance research note](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/12/CSA_research_note_nsa_immediate_pqc_directive_private_disclosure_20261203-csa-styled-r2.pdf)
- [BetaNews: Anthropic lattice cryptography papers](https://betanews.com/article/anthropic-claude-lattice-cryptography-papers/)
- [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) · [IANA HPKE registry](https://www.iana.org/assignments/hpke) · [draft-ietf-jose-hpke-pq-pqt](https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/)
- [RFC 9629](https://www.rfc-editor.org/rfc/rfc9629.html) · [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936.pdf)
- [age PQ warning](https://age-encryption.org/pq-warning)
- [AWS KMS ML-KEM announcement](https://aws.amazon.com/about-aws/whats-new/2026/10/kms-ml-kem-post-quantum/)
- [OpenJDK JDK-8366437 (HPKE)](https://bugs.openjdk.org/browse/JDK-8366437) · [JDK 27 release notes](https://www.oracle.com/java/technologies/javase/27-relnote-issues.html)
- [Bouncy Castle release notes](https://github.com/bcgit/bc-java/blob/main/docs/releasenotes.md) · [Bouncy Castle FIPS roadmap](https://www.bouncycastle.org/download/bouncy-castle-java-fips/roadmap/)
