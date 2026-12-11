<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0045. Put Go's format 1 preview switch behind a build tag

- **Status:** Accepted
- **Date:** 2026-12-09
- **Related:** ADR 0033, ADR 0035, ADR 0036, ADR 0039, ADR 0042; spec
  sections 5.12 and 7.1; `reports/phase3-report.md`, `reports/phase4-plan.md`
  item 4

## Context

Format 1 is a test-only preview of 1.0 (ADR 0039): only test builds, the
vector generators and a runner built for the drill write it. Each library
has a switch for that:

- Java: package-private builder hooks in a sealed package, reachable only
  from the test source set.
- Rust: `#[cfg(test)]` hooks, and the `unstable-format-1` cargo feature
  (ADR 0042), off by default, for the `post` runner the drill uses.
- Go: unexported hooks for in-package tests, and `internal/preview`, which
  package `post` filled in from an `init` function in every build so that
  the interop tool (`go/internal/cmd/post-interop`) could write format 1.

Go's `internal` rule restricts imports, not builds or installs. Anyone can
run `go install github.com/codeheadsystems/post/go/internal/cmd/post-interop@<ver>`
and get a tool that writes format 1 objects, which no real data should be
in until 1.0 (Phase 3 report, "Open issues").

The Phase 4 plan proposed moving the interop tool to its own module. That
does not work: a separate module cannot import
`github.com/codeheadsystems/post/go/internal/preview`, and making the switch
importable from another module would put it in the published API, which is
worse.

## Decision

- `go/preview.go`, the `init` function that sets `internal/preview`'s
  switch, carries the build constraint `//go:build post_unstable_format_1`.
  The tag is the Go counterpart of Rust's `unstable-format-1` feature, and
  goes away with it at 1.0.
- Without the tag, `preview.EncryptOption` and `preview.Upgrader` stay nil
  and `preview.Enabled()` reports false. The published API is unchanged: it
  never could write format 1.
- The interop tool uses the switch only when it is enabled. Built without
  the tag, a `transform` or `reencrypt` command whose cases target a
  test-only format version exits with status 2 (the tool's usage error) and
  a message naming the tag, before it writes anything.
- `tools/interop/run.py` (and through it the upgrade drill) builds the Go
  tool with `-tags post_unstable_format_1`.
- CI runs `go vet` and `go test` both without and with the tag (each build
  has a test that checks the switch is off or on), and checks that a default
  build of the interop tool refuses the format 1 cases.

## Consequences

- `go install` and `go build` of anything in the module, without the tag,
  produce binaries that cannot write format 1. Writing it takes an explicit
  `-tags post_unstable_format_1`, as it takes an explicit
  `--features unstable-format-1` in Rust.
- Two Go build configurations must be tested; CI runs both.
- A build tag is global to a build: anyone who builds with the tag, in any
  program that imports `post`, still cannot reach the switch from outside
  this module (`internal/preview` is not importable), so the tag widens
  nothing beyond the module's own commands.
- At 1.0, when format 1 becomes the default (ADR 0039), the tag, the
  `preview` package and the tool's refusal are removed.

## Alternatives considered

- **Move the interop tool to its own module** (the plan's wording): it
  could not import `internal/preview`, and exporting the switch would make
  format 1 writable through the published API.
- **Leave it as it was:** a `go install` away from a tool that writes
  format 1, which the Phase 3 report flagged.
- **Turn the tool into a `_test.go` harness** run through `go test`: `go
  install` could not build it, but the driver would have to drive a test
  binary with flags, and the tool's command-line contract
  (`tools/interop/README.md`) would change for one library; a build tag
  keeps the tool as it is.
- **Tag the whole `preview` package:** a default build of the interop tool
  would then fail to compile instead of refusing with a clear message, and
  `go vet ./...` without the tag would fail.
