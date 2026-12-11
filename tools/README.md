<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# tools

Tools for testing and releasing post. The `post` command itself (keygen,
encrypt, decrypt, inspect and the upgrade runner) is the Rust crate
[`post-cli`](../rust/post-cli/README.md), not here.

| Path | Contents |
| --- | --- |
| [`interop/`](interop/README.md) | The cross-language matrix: every library reads every other library's objects and upgrade output (ADR 0035). |
| [`drill/`](drill/README.md) | The upgrade drill: a store of objects from all three libraries, upgraded with `post upgrade` through an interruption and a resume. |
| `provider-vectors/` | Extracts the provider conformance vectors in `provider-vectors/data` from the upstream test vectors. |
| `release/` | The release checker (`release.py`) and the signing helpers of the release workflow ([`RELEASING.md`](../RELEASING.md)). |
| `check-licenses.py` | Checks that every dependency is permissively licensed (ADR 0037). |
