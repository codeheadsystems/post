<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0028. Bind the wrap suite in the stanza AAD and derive the PSK identifier from the key ID

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0009, ADR 0013, ADR 0024

## Context

The v0.1 proposal sealed each stanza with `aad = key_id` and did not say how
a PSK recipient learns which PSK and `psk_id` the writer used. HPKE binds its
own suite (KEM, KDF, AEAD, mode) into the key schedule, but two post wrap
suites could one day map to the same HPKE suite with different post-level
meaning, and key IDs from future key-provider types may not be post
thumbprints.

## Decision

- Stanza `aad = u16(wrap_suite_id) || key_id`.
- A PSK recipient is identified by its public key **and** a PSK identifier
  (1 to 255 bytes, chosen by whoever provisions the PSK, for example a KMS key
  name). Both go into the key ID (see the spec's key ID definition), so
  rotating the PSK gives a new key ID.
- For PSK suites the HPKE `psk_id` is the stanza's key ID. The key provider
  maps a key ID to the private key and the PSK.
- No new wire field is needed.

## Consequences

- A stanza is bound to its wrap suite even if two post suites share an HPKE
  suite, and even for key IDs that are not post thumbprints.
- The same KEM key pair registered for W-0x0001 and W-0x0002 has two different
  key IDs.
