<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0053. Skip JWKs of unknown wrap suites in JWK Sets

- **Status:** Accepted; supersedes the set rule of ADR 0048 for JWKs of unknown wrap suites
- **Date:** 2026-12-10
- **Related:** ADR 0048, ADR 0049, ADR 0050, spec sections 8.2, 8.4, 8.5, 11.1 and 15.1

## Context

ADR 0048 made one bad JWK reject the whole JWK Set, including a JWK whose
`alg` names a wrap suite the reader's registry snapshot does not have. That
locks older readers out as soon as a shared set gains a key of a new suite:
the set that held yesterday's keys is rejected today, and so is every key in
it. post is upgrade-first: adding a new suite's key next to the old ones is
exactly how a migration starts, and the upgrade runner (ADR 0042), which may
be older than the keys it is handed, must keep reading the keys it knows.
The maintainer decided on 2026-12-10 (reports/phase4-plan.md) that JWK Sets
skip keys of unknown post suites and that every other defect still rejects
the set.

A reader cannot check what depends on a suite it does not know: the key
length, `DeserializePublicKey`, the seed, whether a PSK identifier is
required, or (without trusting `pub`) the key ID. It can check everything
else.

## Decision

In a JWK Set, a member of `keys` is **skipped** if it is an object whose
`kty` is the string `"AKP"` and whose `alg` is a string of exactly
`post-W-0x` followed by four lower-case hex digits (the shape of spec section
8.4, compared exactly and case-sensitively) naming a suite ID that is neither
`0x0000` (reserved) nor in the reader's registry snapshot. A skipped JWK gives
no key, but it must still satisfy every rule that does not depend on the
suite, or the whole set is rejected:

- the JSON rules of spec section 8.5 (they apply to the whole input);
- `use`, `pub`, `priv`, `kid` and `post_psk_id`, when present, are strings
  (`null` is an error);
- `use` is absent or `"enc"`;
- `pub` and `kid` are present;
- `pub`, `kid`, `priv` and `post_psk_id`, when present, are base64url without
  padding in their only valid form;
- `kid` decodes to 1 to 255 bytes (the key ID range of section 8.2);
  `post_psk_id`, when present, to 1 to 255 bytes (section 8.3);
- in a set read as public keys, `priv` is absent.

Not checked for a skipped JWK: the length and validity of `pub` and `priv`,
whether `priv` derives `pub`, whether `post_psk_id` is required or
forbidden, and whether `kid` is the key ID of `pub`.

A skipped JWK's `kid` takes part in the duplicate-`kid` check: two JWKs with
the same `kid`, skipped or not, reject the set. A reader that knows the suite
would reject that set, so an older one does too, and a skipped JWK cannot
hide a second copy of a known `kid`.

Everything else still rejects the whole set as ADR 0048 says, in particular
an `alg` of any other shape (upper-case hex, five digits, `post-S-...`), an
unknown signature algorithm, a `kty` other than `"AKP"`, and `post-W-0x0000`.
Reading a single JWK (not in a set) of an unknown suite still fails with the
`format` error. The libraries do not report skipped JWKs; the `post` tool
skips them silently too, and a command that then lacks a key fails as it
would for a missing key.

## Consequences

- A publisher can add a key of a new wrap suite to a shared JWK Set without
  breaking readers that predate the suite, which keep reading the keys they
  know.
- A malformed key of an unknown suite can be accepted by an older reader and
  rejected by a newer one, but only for the suite-dependent checks listed
  above; every suite-independent defect fails in every reader.
- The shared vectors gain sets with skipped JWKs (valid) and skipped JWKs
  with suite-independent defects (invalid), with the private-use suite ID
  `0xff01` and the unregistered `0x0099` as the unknown suites.
- New signature suites do not get the same treatment: their `alg` is a
  registry name without a post shape (ADR 0048), so a reader cannot tell a
  future post signature suite from a typing mistake. That needs its own
  decision when a second signature suite is registered.

## Alternatives considered

- **Keep ADR 0048's all-or-nothing rule:** locks out older readers and the
  upgrade runner whenever a shared set gains a new suite's key, which is the
  opposite of upgrade-first.
- **Skip any JWK the reader cannot use (RFC 7517 section 5):** would also
  hide typing mistakes in `alg`, `kty` and the signature algorithms, which is
  what ADR 0048 set out to prevent.
- **Check only `kty` and the `alg` shape of a skipped JWK:** simpler, but a
  set with a skipped JWK whose known members are malformed would be accepted
  by old readers whatever its content; the suite-independent checks cost
  little and keep old and new readers in agreement on everything they can
  both check.
- **Recompute the `kid` of a skipped JWK:** the key ID formula (section 8.2)
  does not depend on the suite, but the reader cannot validate the `pub` it
  would hash, and the wire allows key IDs from other key-provider types, so
  the check would only add a way for older and newer readers to disagree.
- **Leave skipped `kid`s out of the duplicate check:** a set with two copies
  of one `kid` would then read differently in old and new readers.
