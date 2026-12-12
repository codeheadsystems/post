<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0060. Publish to crates.io with an organization secret

- **Status:** Accepted (by the maintainer, 2026-12-12); supersedes ADR
  0051's "each environment holds only its own secrets" for the crates.io
  token
- **Date:** 2026-12-12
- **Related:** ADR 0051, ADR 0054; `RELEASING.md`;
  `.github/workflows/release.yml` (job `publish-crates`)

## Context

ADR 0051 put the crates.io API token, `CARGO_REGISTRY_TOKEN`, in the
`release-crates` environment, so that only a job approved for that
environment could read it. ADR 0054 already moved the Maven Central and
PGP secrets to the codeheadsystems organization's secrets.

For the 0.2.0 release, the maintainer created `CARGO_REGISTRY_TOKEN` as an
organization secret of codeheadsystems, not as an environment secret. Its
repository access includes post. The token is limited to publishing
`post-envelope` and `post-cli` (scopes `publish-new` and `publish-update`).

## Decision

- The `publish-crates` job reads `CARGO_REGISTRY_TOKEN` from the
  organization's secrets. No other job names it. The workflow does not
  change: `secrets.CARGO_REGISTRY_TOKEN` resolves to an environment secret
  first, then a repository secret, then an organization secret. A secret of
  that name in the `release-crates` environment would therefore take
  precedence, and none should exist.
- The organization secret's repository access is limited to the
  repositories that publish these crates (today post only), and the token
  stays limited to `post-envelope` and `post-cli` with the two publish
  scopes.
- The rest of ADR 0051 stands: the `release-crates` environment with its
  required reviewer and `v*` tag rule, `cargo publish --no-verify` after
  `cargo package`, and the comparison against the attested build.

## Consequences

- **Isolation drops to the same level as ADR 0054.** GitHub gives
  organization secrets to any job in any workflow of a repository that
  names them, with no approval. Anyone who can push a workflow to a branch
  of post could read the token. Pull requests from forks get no secrets.
  The environment approval still gates the publish job, and the tag ruleset
  still matters.
- **A leaked token can publish only the two crates.** Its crate scope
  limits it to new versions of `post-envelope` and `post-cli`; it cannot
  yank or change owners.
- **One place for release secrets.** Every release secret is now an
  organization secret, managed in the organization's settings.

## Alternatives considered

- **Keep the environment secret (ADR 0051).** Stronger isolation: only an
  approved `release-crates` job could read the token. The maintainer chose
  to manage release secrets in one place, as ADR 0054 does for Maven
  Central.
- **crates.io trusted publishing (OIDC).** It removes the stored token. It
  can only be set up after the crates exist, and it needs a workflow change.
  It remains the intended next step after 0.2.0.
