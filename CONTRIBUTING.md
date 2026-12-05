<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Contributing to post

Thank you for helping. post is cryptographic software, so the bar for changes
is high and the process is deliberate. Please read this whole page before
opening a pull request.

## Developer Certificate of Origin (DCO)

Every commit must be signed off under the
[Developer Certificate of Origin 1.1](https://developercertificate.org/).
By signing off you certify that you wrote the change, or otherwise have the
right to submit it under the project's MIT license.

Sign off by adding a trailer to each commit message:

```text
Signed-off-by: Your Name <you@example.com>
```

`git commit -s` adds it for you. To sign off commits you have already made on a
branch, run `git rebase --signoff main`. Pull requests with unsigned commits
cannot be merged.

Dependabot pull requests (`.github/dependabot.yml`, ADR 0038) cannot carry a
sign-off. The maintainer who merges one signs it off: squash-merge it with a
`Signed-off-by` trailer for themselves in the merge commit message.

## Ground rules

1. **Spec first.** A change to the wire format, key schedule, limits or error
   behaviour lands in `/spec` in the same commit as the code that implements
   it. A pull request that changes one without the other will be sent back.
2. **Every registry change needs an ADR.** Adding, deprecating, retiring or
   withdrawing a suite, or changing an entry's fields, starts with an ADR in
   `/adr`. Identifiers are never reused or redefined.
3. **Vectors prove behaviour.** New behaviour comes with vectors in `/vectors`:
   known-answer, negative, and (for suites) an upgrade from the current default.
   Regenerating vectors must produce byte-identical files.
4. **No new primitives and no home-made constructions.** Primitives come from
   vetted providers. The only combiners allowed are those specified in
   draft-ietf-hpke-pq. Anything else needs an ADR and external review first.
<!-- REUSE-IgnoreStart -->
5. **SPDX headers.** Every file carries
   `SPDX-FileCopyrightText: <year> The post authors` and
   `SPDX-License-Identifier: MIT` in a comment. Files that cannot hold a comment
   (JSON, binaries) are covered by [`REUSE.toml`](REUSE.toml), and the license
   texts are in [`LICENSES/`](LICENSES/).
<!-- REUSE-IgnoreEnd -->
6. **Dependencies.** Library code depends only on its platform and its pinned
   crypto providers: Bouncy Castle in Java, the standard library in Go, `hpke`
   and RustCrypto in Rust, each at an exact version. Test-only libraries are
   allowed in test scope. Every dependency tree is permissively licensed
   (ADR 0037). New dependencies need an ADR.

The engineering rules that every implementation follows (source-first
verification, uniform errors, constant-time comparison, zeroization, streaming
rules and test-only randomness) are listed in
[`CLAUDE.md`](CLAUDE.md#hard-rules). They apply to human contributors too.

## Code owners

`/spec`, `/registry`, `/vectors` and `/adr` are covered by
[`CODEOWNERS`](CODEOWNERS); a code owner must approve changes there.

## Architecture decision records

ADRs live in `/adr`, one file per decision, numbered in order. Copy
[`adr/template.md`](adr/template.md), take the next free number, and add the
record to [`adr/README.md`](adr/README.md). An accepted ADR is never edited to
change its decision; write a new ADR that supersedes it.

## Commits and pull requests

- Keep commits small and logical, with a clear message: a short summary line,
  a blank line, then the why.
- Run the full build and test suite before pushing (see
  [`CLAUDE.md`](CLAUDE.md#build-and-test)).
- Describe in the pull request which spec sections, registry entries and
  vectors the change touches.

## Reporting security problems

Never in a public issue. See [`SECURITY.md`](SECURITY.md).
