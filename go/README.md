<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# post for Go

The Go library for post (tier 1): module `github.com/codeheadsystems/post/go`,
package `post`, specification 0.2, registry snapshot 0.2.0. Pre-1.0: do not
protect real data with it. It reads format versions 0 and 1 and writes 0;
format 1 is a test-only preview of 1.0 (ADR 0039).

```sh
go get github.com/codeheadsystems/post/go@v0.2.0
```

Releases are tagged `go/vX.Y.Z`, because the module lives in `/go` (ADR 0051).
The package is named `post`; import it as
`post "github.com/codeheadsystems/post/go"`.

It uses the Go standard library only (ADR 0033): `crypto/hpke` for wrap
suites W-0x0001, W-0x0003 and W-0x8001, and its own implementation of HPKE
PSK mode with MLKEM1024-P384 for W-0x0002 (`internal/hpkepsk`, ADR 0026),
because Go's `crypto/hpke` has no PSK mode as of Go 1.27: the package
(golang/go#75300, Go 1.26) shipped with base mode only.

It leaves out one registered suite, the signature suite S-0x0002
SLH-DSA-SHAKE-256s, because Go's standard library has no SLH-DSA (ADR 0061).
It refuses every object that uses a suite it leaves out with
`post.ErrPolicy`, under every policy, and it accepts no key of such a suite
and never writes one. `post.Inspect` still describes these objects. A JWK Set
may hold keys of such a signature suite: they are checked and skipped.

A key is made from a random seed of the suite's length (the package has no
`Generate`), and kept by its seed: Go cannot write JWKs yet (`post keygen`
can). Error handling is left out here; `example_test.go` has the full,
tested example.

```go
suite := post.WrapMLKEM1024P384Base
seed := make([]byte, suite.PrivateKeyLength())
_, err := rand.Read(seed) // crypto/rand
alice, err := post.NewRecipientPrivateKey(suite, seed, nil)
keys := post.NewLocalKeyProvider().AddRecipientPrivateKey(alice)

enc, err := post.NewEncryptor(keys, []post.KeyID{alice.KeyID()})
object, err := enc.EncryptBytes(plaintext)
back, err := post.NewDecryptor(keys).DecryptBytes(object)

w, err := enc.Encrypt(dst) // writes the header
_, err = io.Copy(w, src)
err = w.Close() // writes the final chunk (and the signature); without it the object never decrypts

r, err := post.NewDecryptor(keys).Decrypt(stored) // authenticates the header
_, err = io.Copy(out, r) // nil only once the final chunk verifies
```

**Streaming decryption:** each chunk is authenticated before `Read` returns
its plaintext, but the object is complete and authentic only when `Read`
returns `io.EOF` (`r.Complete()` reports it). Until then, do not act on the
plaintext; on any error, discard what was read. `Reader.Close` does not close
the source, and `Read` after `Close` returns `post.ErrClosed`.

To sign, make a key with `post.NewSignerPrivateKey(post.SignatureMLDSA87,
seed)` (a 32-byte seed), add it with `AddSignerPrivateKey`, and pass
`post.WithSigner(signer.KeyID())` to `NewEncryptor`.

`post.Upgrader` implements the three upgrade operations of spec section 12:
`Rewrap` (new recipients), `Transform` (another format version; content
header, stanzas and body copied byte for byte) and `Reencrypt` (a new object
with a fresh DEK and `object_id`, taking the same options as
`NewEncryptor`). If one fails, discard its output: it never ends with a final
chunk that verifies.

Format 1 is written only through test switches: unexported hooks in tests,
and `internal/preview`, which only code inside this module (the interop tool)
can import and which is switched on only in builds with the
`post_unstable_format_1` build tag (ADR 0045), the counterpart of the Rust
crate's `unstable-format-1` feature. A default build, including one made with
`go install`, cannot write format 1. W-0x8001 is withdrawn from 0.2 (ADR 0041): only
`post.UpgradeSourcePolicy()` reads it, and only tests write it, as fixtures.

Keys are read from JWKs and JWK Sets as spec sections 8.4 and 8.5 map them
(ADR 0048), with a strict JSON reader of the package's own rather than
`encoding/json` (ADR 0049): `post.ParseRecipientPublicKeyJWK`,
`post.ParseRecipientPrivateKeyJWK`, `post.ParseSignerPublicKeyJWK`,
`post.ParseSignerPrivateKeyJWK`, and `post.ParseJWKSet` (public and private
JWKs) or `post.ParsePublicJWKSet` (public JWKs only); `JWKSet.AddTo` puts a
set's keys into a `LocalKeyProvider`. Every failure is `post.ErrFormat`.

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
go test -tags post_unstable_format_1 ./...   # the same, with the format 1 preview switch
go generate ./...         # rewrite registry_gen.go from ../registry (see below)
```

- `registry_gen.go` is generated from `registry/post-registry.json` by
  `internal/registrygen` and committed, because `go get` cannot run
  generators. `TestRegistryUpToDate` fails if it is out of date.
- The vector tests read `../vectors`; the provider conformance tests read
  `../tools/provider-vectors/data`.
- `internal/cmd/post-interop` is the Go side of the interop matrix
  (`tools/interop/run.py`, ADR 0035). Build it with
  `-tags post_unstable_format_1` to run the format 1 cases; without the tag
  it refuses them with exit status 2.

## Fuzzing

Native Go fuzzing. Large seed inputs make Go's minimizer stall for up to a
minute per new input, so cap it:

```sh
go test -run '^$' -fuzz '^FuzzHeaderParser$' -fuzztime 10m -fuzzminimizetime 1s .
go test -run '^$' -fuzz '^FuzzBodyReader$'   -fuzztime 3m  -fuzzminimizetime 1s .
go test -run '^$' -fuzz '^FuzzOpenPSK$'      -fuzztime 3m  -fuzzminimizetime 1s ./internal/hpkepsk
go test -run '^$' -fuzz '^FuzzJWK$'          -fuzztime 10m -fuzzminimizetime 1s .
```

A failing input is written to `testdata/fuzz/<target>/`; commit it with the
fix so it stays a regression test.

## Known-answer vectors

Go 1.26 and later ignore caller randomness in `crypto/hpke` and
`crypto/mldsa`, so Go rebuilds objects byte for byte only where every input
is under its control: unsigned objects whose stanzas are all W-0x0002 (the
three `kat-w0002-*` vectors), the three unsigned header transforms (which use
no randomness), and the unsigned re-encrypt to W-0x0002. For every other
vector it checks the decrypt side, the section 6 intermediate values, the
header MAC and the body re-encrypted from the recorded DEK and `object_id`
(ADR 0033); a signed transform must match the expected object up to its
footer, and a re-encrypt its content header and body.

## FIPS 140-3 mode

The library works with `GODEBUG=fips140=on`. It does not support
`GODEBUG=fips140=only`: that mode refuses AES-GCM with caller-built nonces,
which the body's counter nonces (spec section 6.6) and the HPKE key schedule
of W-0x0002 need. A FIPS-only Go mode would need a FIPS module that accepts
these constructions.
