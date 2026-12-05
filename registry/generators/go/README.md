<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Go registry generator

The Go generator lives inside the Go module, so the module's own tests can
run it (ADR 0033):

- [`go/internal/registrygen`](../../../go/internal/registrygen): the
  generator (standard library only), with the same consistency checks as the
  Java generator.
- [`go/internal/cmd/genregistry`](../../../go/internal/cmd/genregistry): the
  command `go generate` runs.

```sh
cd go
go generate ./...       # rewrites go/registry_gen.go
go test -run TestRegistry .
```

The output, `go/registry_gen.go`, is committed because `go get` cannot run
generators. `TestRegistryUpToDate` fails if it differs from a fresh
generation.
