<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# go

The Go library for post (tier 1): module `github.com/wolpert/post/go`,
package `post`, specification 0.1, registry snapshot 0.1.0. Pre-1.0: do not
protect real data with it.

It uses the Go standard library only (ADR 0033): `crypto/hpke` for wrap
suites W-0x0001, W-0x0003 and W-0x8001, and its own implementation of HPKE
PSK mode with MLKEM1024-P384 for W-0x0002 (`internal/hpkepsk`, ADR 0026),
because `crypto/hpke` has no PSK mode yet (golang/go#75300).

```go
keys := post.NewLocalKeyProvider().AddRecipientPublicKey(alicePublic)
enc, err := post.NewEncryptor(keys, []post.KeyID{alicePublic.KeyID()})
w, err := enc.Encrypt(dst) // writes the header
_, err = io.Copy(w, plaintext)
err = w.Close() // writes the final chunk (and the signature)

r, err := post.NewDecryptor(aliceKeys).Decrypt(src) // authenticates the header
_, err = io.Copy(out, r) // io.EOF only after the final chunk verifies
```

Every failure to read an object is `post.ErrFormat`, `post.ErrPolicy`,
`post.ErrKeyUnavailable` or `post.ErrAuthentication` (compare with
`errors.Is`, or use `post.KindOf`); an I/O error from your own reader is
returned unchanged.

## Build and test

Requirements: Go 1.27 or newer. Nothing else: the module has no
dependencies.

```sh
cd go
gofmt -l .                # must print nothing
go vet ./...
go test ./...             # vectors, provider conformance, round trips, fuzz seeds
go generate ./...         # rewrite registry_gen.go from ../registry (see below)
```

- `registry_gen.go` is generated from `registry/post-registry.json` by
  `internal/registrygen` and committed, because `go get` cannot run
  generators. `TestRegistryUpToDate` fails if it is out of date.
- The vector tests read `../vectors`; the provider conformance tests read
  `../tools/provider-vectors/data`.
- `internal/cmd/post-interop` is the Go side of the interop matrix
  (`tools/interop/run.py`, ADR 0035).

## Fuzzing

Native Go fuzzing. Large seed inputs make Go's minimizer stall for up to a
minute per new input, so cap it:

```sh
go test -run '^$' -fuzz '^FuzzHeaderParser$' -fuzztime 10m -fuzzminimizetime 1s .
go test -run '^$' -fuzz '^FuzzBodyReader$'   -fuzztime 3m  -fuzzminimizetime 1s .
go test -run '^$' -fuzz '^FuzzOpenPSK$'      -fuzztime 3m  -fuzzminimizetime 1s ./internal/hpkepsk
```

A failing input is written to `testdata/fuzz/<target>/`; commit it with the
fix so it stays a regression test.

## Known-answer vectors

Go 1.26 and later ignore caller randomness in `crypto/hpke` and
`crypto/mldsa`, so Go rebuilds objects byte for byte only where every input
is under its control: unsigned objects whose stanzas are all W-0x0002 (the
three `kat-w0002-*` vectors). For every other vector it checks the decrypt
side, the section 6 intermediate values, the header MAC and the body
re-encrypted from the recorded DEK and `object_id` (ADR 0033).

## FIPS 140-3 mode

The library works with `GODEBUG=fips140=on`. It does not support
`GODEBUG=fips140=only`: that mode refuses AES-GCM with caller-built nonces,
which the body's counter nonces (spec section 6.6) and the HPKE key schedule
of W-0x0002 need. A FIPS-only Go mode would need a FIPS module that accepts
these constructions.
