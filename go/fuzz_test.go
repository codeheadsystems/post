// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

// Native Go fuzz targets. Run, for example:
//
//	go test -run '^$' -fuzz '^FuzzHeaderParser$' -fuzztime 10m .
//	go test -run '^$' -fuzz '^FuzzBodyReader$' -fuzztime 3m .
//
// Without -fuzz, `go test` runs every seed once.

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// addHeaderSeeds adds the header of every known-answer and upgrade object, and
// the Java fuzz seeds.
func addHeaderSeeds(f *testing.F) {
	for _, v := range loadVectors[katVector](f, "kat.json", "post-kat") {
		header := unhex(f, v.Object)[:v.Intermediates.HeaderLength]
		f.Add(header)
		// The same header in the other format version (spec section 5.12).
		other := bytes.Clone(header)
		other[5] ^= 1
		f.Add(other)
	}
	seeds, _ := filepath.Glob(filepath.Join("..", "java", "post", "src", "fuzz", "seeds", "*.bin"))
	for _, s := range seeds {
		if b, err := os.ReadFile(s); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte{})
	f.Add([]byte{magic0, magic1, magic2, magic3, 0, 0})
}

// FuzzHeaderParser: the parser either rejects with ErrFormat or accepts a
// header that re-encodes to exactly the bytes it read (one valid encoding per
// header, spec section 5.11), within the size limit, with every field in
// range.
func FuzzHeaderParser(f *testing.F) {
	addHeaderSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := parseHeader(bytes.NewReader(data))
		if err != nil {
			if err != ErrFormat {
				t.Fatalf("parser returned %v, not ErrFormat", err)
			}
			if _, ierr := InspectBytes(data); ierr != ErrFormat {
				t.Fatalf("Inspect disagrees with the parser: %v", ierr)
			}
			return
		}
		if len(h.raw) > maxHeaderLength || !bytes.Equal(h.raw, data[:len(h.raw)]) {
			t.Fatal("raw header bytes differ from the input")
		}
		if enc := encodeHeader(h); !bytes.Equal(enc, h.raw) {
			t.Fatalf("re-encoding differs from the accepted bytes:\n got %x\nwant %x", enc, h.raw)
		}
		if len(h.stanzas) < 1 || len(h.stanzas) > maxRecipients || len(h.extensions) > maxExtensions {
			t.Fatal("accepted a count outside its limit")
		}
		if !isRegisteredFormat(h.format) {
			t.Fatal("accepted an unregistered format version")
		}
		if !(preambleLength < h.contentHeaderEnd && h.contentHeaderEnd < h.recipientsEnd && h.recipientsEnd < h.macOffset) {
			t.Fatal("header offsets out of order")
		}
		info, err := InspectBytes(data)
		if err != nil || info.HeaderLength != len(h.raw) {
			t.Fatalf("Inspect disagrees with the parser: %v", err)
		}
	})
}

var bodyFuzz struct {
	once    sync.Once
	keys    *LocalKeyProvider
	headers [2][]byte
	bodies  [2][]byte
	pt      []byte
}

func bodyFuzzSetup(tb testing.TB) {
	bodyFuzz.once.Do(func() {
		key, err := NewRecipientPrivateKey(WrapMLKEM1024Base, bytes.Repeat([]byte{0x42}, 64), nil)
		if err != nil {
			tb.Fatal(err)
		}
		signer, err := NewSignerPrivateKey(SignatureMLDSA87, bytes.Repeat([]byte{0x24}, 32))
		if err != nil {
			tb.Fatal(err)
		}
		bodyFuzz.keys = NewLocalKeyProvider().AddRecipientPrivateKey(key).AddSignerPrivateKey(signer)
		bodyFuzz.pt = pattern(2*4096 + 100)
		for i := range 2 {
			opts := []EncryptOption{WithChunkSizeExp(12)}
			if i == 1 {
				opts = append(opts, WithSigner(signer.KeyID()))
			}
			e, err := NewEncryptor(bodyFuzz.keys, []KeyID{key.KeyID()}, opts...)
			if err != nil {
				tb.Fatal(err)
			}
			obj, err := e.EncryptBytes(bodyFuzz.pt)
			if err != nil {
				tb.Fatal(err)
			}
			info, err := InspectBytes(obj)
			if err != nil {
				tb.Fatal(err)
			}
			bodyFuzz.headers[i] = obj[:info.HeaderLength]
			bodyFuzz.bodies[i] = obj[info.HeaderLength:]
		}
	})
}

// FuzzBodyReader puts fuzzed bytes after a valid header (unsigned or signed):
// either a whole new body or a mutation of the real one. The only acceptable
// outcomes are ErrAuthentication, or the real plaintext from the real body.
// Any other error, a panic, or a different accepted body is a finding.
func FuzzBodyReader(f *testing.F) {
	bodyFuzzSetup(f)
	f.Add([]byte{0, 0})
	f.Add([]byte{2, 0})
	f.Add([]byte{3, 0})
	f.Add([]byte{3, 0x80, 1})
	f.Add(append([]byte{1}, bodyFuzz.bodies[1]...))
	f.Add(append([]byte{0}, bodyFuzz.bodies[0][:4112]...))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 2 {
			return
		}
		variant := int(data[0] & 1)
		var body []byte
		if data[0]&2 == 0 {
			body = data[1:]
		} else {
			real := bodyFuzz.bodies[variant]
			body = make([]byte, max(0, len(real)+int(int8(data[1]))))
			copy(body, real)
			for i := 2; i < len(data) && i-2 < len(body); i++ {
				body[i-2] ^= data[i]
			}
		}
		obj := append(bytes.Clone(bodyFuzz.headers[variant]), body...)
		d := NewDecryptor(bodyFuzz.keys).WithPolicy(DefaultPolicy().WithRequireSignature(variant == 1))
		pt, err := d.DecryptBytes(obj)
		if err != nil {
			if !errors.Is(err, ErrAuthentication) {
				t.Fatalf("unexpected error %v", err)
			}
			if pt != nil {
				t.Fatal("DecryptBytes returned plaintext with an error")
			}
			return
		}
		if !bytes.Equal(body, bodyFuzz.bodies[variant]) || !bytes.Equal(pt, bodyFuzz.pt) {
			t.Fatal("accepted a body other than the real one")
		}
	})
}
