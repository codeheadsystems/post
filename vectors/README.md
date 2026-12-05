<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# vectors

Shared test vectors, in JSON, consumed by every library's test suite.

Phase 1 adds known-answer vectors for every Active suite, negative vectors, and
upgrade vectors, all produced by the Java generator under a deterministic,
test-only randomness source. Regenerating them must produce byte-identical
files. See [ADR 0023](../adr/0023-test-only-deterministic-randomness.md).
