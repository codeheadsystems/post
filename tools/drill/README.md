<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# The upgrade drill

`run.py` checks, end to end, that a store of old objects can be upgraded
with the `post` command and still reads the same in every library (spec
section 12.6, ADR 0042). CI runs it on every change.

```sh
tools/drill/run.py              # build the tools and run the drill
tools/drill/run.py --skip-build # reuse tools built earlier
```

It needs what the interop matrix needs ([`../interop/README.md`](../interop/README.md)):
a JDK, Go and Rust, because it builds each library's interop tool and the
`post` command (with the test-only `unstable-format-1` feature).

What it does:

1. Builds a store of format 0 objects: the interop corpus written by Java,
   Go and Rust, and the format 0 known-answer vectors, including the
   withdrawn suite W-0x8001 and an unknown non-critical extension. Every
   library must read every object, so the corpus cases that use a suite some
   library leaves out (S-0x0002, ADR 0061) are not in the store; the interop
   matrix covers their upgrades.
2. Records every object's plaintext digest, read by all three libraries.
3. Runs `post upgrade plan` (a dry run), then `post upgrade run` towards the
   target (recipients `alice-w0001` and `bob-w0001`, format 1, signed by
   `sam-s0001`), interrupted part-way and resumed. It runs it again, which
   must change nothing, and then forces a re-encrypt on part of the store.
4. Checks every object: format 1, exactly the target recipients, no
   withdrawn suite, signed by `sam-s0001`, and its plaintext unchanged as
   read by Java, Go and Rust. It also checks that the audit log holds no
   plaintext digest.

Exit status 0 means every check passed; 1 means at least one failed, and
the output names it. The keys are the shared test keys in
`vectors/keys.json`.
