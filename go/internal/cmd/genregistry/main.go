// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

// Command genregistry writes the Go registry constants of package post from
// registry/post-registry.json. Run it through `go generate` in /go.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/codeheadsystems/post/go/internal/registrygen"
)

func main() {
	in := flag.String("registry", "../registry/post-registry.json", "the registry JSON file")
	out := flag.String("out", "registry_gen.go", "the Go file to write")
	flag.Parse()
	data, err := os.ReadFile(*in)
	if err != nil {
		fmt.Fprintln(os.Stderr, "genregistry:", err)
		os.Exit(1)
	}
	src, err := registrygen.Generate(data)
	if err != nil {
		fmt.Fprintln(os.Stderr, "genregistry:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, src, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "genregistry:", err)
		os.Exit(1)
	}
}
