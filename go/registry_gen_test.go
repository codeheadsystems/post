// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/codeheadsystems/post/go/internal/registrygen"
)

// TestRegistryUpToDate fails if registry_gen.go differs from a fresh
// generation from registry/post-registry.json. Fix it with `go generate`.
func TestRegistryUpToDate(t *testing.T) {
	registry, err := os.ReadFile(filepath.Join("..", "registry", "post-registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := registrygen.Generate(registry)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("registry_gen.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("registry_gen.go is out of date with registry/post-registry.json; run `go generate` in /go")
	}
}

// TestRegistryGeneratorChecks feeds the generator inconsistent registries.
func TestRegistryGeneratorChecks(t *testing.T) {
	registry, err := os.ReadFile(filepath.Join("..", "registry", "post-registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string][2]string{
		"duplicate wrap id":   {`"id": "0x0002"`, `"id": "0x0001"`},
		"reserved id":         {`"id": "0x0003"`, `"id": "0x0000"`},
		"upper-case hex":      {`"id": "0x8001"`, `"id": "0x800A"`},
		"two defaults":        {`"default": false`, `"default": true`},
		"bad state":           {`"state": "active",` + "\n      \"history\"", `"state": "dormant",` + "\n      \"history\""},
		"history mismatch":    {`"state": "active",` + "\n      \"history\"", `"state": "deprecated",` + "\n      \"history\""},
		"bad class":           {`"security_class": 3`, `"security_class": 4`},
		"bad mode":            {`"mode": "psk"`, `"mode": "auth"`},
		"bad name":            {`"name": "MLKEM1024-BASE"`, `"name": "mlkem1024-base"`},
		"exponents unordered": {`"chunk_size_exp_default": 16`, `"chunk_size_exp_default": 21`},
		// Format versions (ADR 0039).
		"duplicate format":    {`"major": 1`, `"major": 0`},
		"negative format":     {`"major": 1`, `"major": -1`},
		"two default formats": {`"major": 1,` + "\n      \"default\": false", `"major": 1,` + "\n      \"default\": true"},
		"test-only default":   {`"default": true,` + "\n      \"test_only\": false", `"default": true,` + "\n      \"test_only\": true"},
		"format history":      {`"test_only": true,` + "\n      \"state\": \"active\"", `"test_only": true,` + "\n      \"state\": \"deprecated\""},
		"no default format":   {`"major": 0,` + "\n      \"default\": true", `"major": 0,` + "\n      \"default\": false"},
	} {
		broken := bytes.Replace(registry, []byte(edit[0]), []byte(edit[1]), 1)
		if bytes.Equal(broken, registry) {
			t.Fatalf("%s: the edit did not apply", name)
		}
		if _, err := registrygen.Generate(broken); err == nil {
			t.Errorf("%s: the generator accepted an inconsistent registry", name)
		}
	}
}
