// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// vectorsDir holds the shared vectors (spec section 15).
var vectorsDir = filepath.Join("..", "vectors")

// providerVectorsDir holds the provider vectors (ADR 0022).
var providerVectorsDir = filepath.Join("..", "tools", "provider-vectors", "data")

func loadJSON(t testing.TB, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parseID16(t testing.TB, s string) uint16 {
	t.Helper()
	v, err := strconv.ParseUint(s[2:], 16, 16)
	if err != nil {
		t.Fatal(err)
	}
	return uint16(v)
}

// testKey is one entry of vectors/keys.json.
type testKey struct {
	Name           string `json:"name"`
	WrapSuite      string `json:"wrap_suite"`
	SignatureSuite string `json:"signature_suite"`
	PrivateSeed    string `json:"private_seed"`
	PublicKey      string `json:"public_key"`
	PSKIdentifier  string `json:"psk_identifier"`
	PSK            string `json:"psk"`
	KeyID          string `json:"key_id"`
	signer         bool
}

// testKeys are the named keys of vectors/keys.json.
type testKeys map[string]*testKey

func loadTestKeys(t testing.TB) testKeys {
	t.Helper()
	var f struct {
		Recipients []*testKey `json:"recipients"`
		Signers    []*testKey `json:"signers"`
	}
	loadJSON(t, filepath.Join(vectorsDir, "keys.json"), &f)
	keys := testKeys{}
	for _, k := range f.Recipients {
		keys[k.Name] = k
	}
	for _, k := range f.Signers {
		k.signer = true
		keys[k.Name] = k
	}
	return keys
}

func (ks testKeys) entry(t testing.TB, name string) *testKey {
	t.Helper()
	k, ok := ks[name]
	if !ok {
		t.Fatalf("no key named %s", name)
	}
	return k
}

func (ks testKeys) recipient(t testing.TB, name string) *RecipientPrivateKey {
	t.Helper()
	e := ks.entry(t, name)
	suite, ok := WrapSuiteByID(parseID16(t, e.WrapSuite))
	if !ok {
		t.Fatalf("unknown wrap suite %s", e.WrapSuite)
	}
	var pskID []byte
	if suite.UsesPSK() {
		pskID = unhex(t, e.PSKIdentifier)
	}
	k, err := NewRecipientPrivateKey(suite, unhex(t, e.PrivateSeed), pskID)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return k
}

func (ks testKeys) signerKey(t testing.TB, name string) *SignerPrivateKey {
	t.Helper()
	e := ks.entry(t, name)
	suite, ok := SignatureSuiteByID(parseID16(t, e.SignatureSuite))
	if !ok {
		t.Fatalf("unknown signature suite %s", e.SignatureSuite)
	}
	k, err := NewSignerPrivateKey(suite, unhex(t, e.PrivateSeed))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return k
}

// leftOut reports whether e is a signer key of a suite that this library
// leaves out (ADR 0061), so that the library cannot load it.
func (e *testKey) leftOut(t testing.TB) bool {
	t.Helper()
	return e.signer && !implementsSignatureSuite(parseID16(t, e.SignatureSuite))
}

// provider returns a key provider holding the named keys (and each PSK
// recipient's PSK), except signer keys of a suite this library leaves out.
func (ks testKeys) provider(t testing.TB, names ...string) *LocalKeyProvider {
	t.Helper()
	p := NewLocalKeyProvider()
	for _, n := range names {
		e := ks.entry(t, n)
		if e.leftOut(t) {
			continue
		}
		if e.signer {
			p.AddSignerPrivateKey(ks.signerKey(t, n))
			continue
		}
		k := ks.recipient(t, n)
		p.AddRecipientPrivateKey(k)
		if e.PSK != "" {
			psk, err := NewPreSharedKey(unhex(t, e.PSK))
			if err != nil {
				t.Fatal(err)
			}
			p.AddPreSharedKey(k.KeyID(), psk)
		}
	}
	return p
}

func (ks testKeys) keyID(t testing.TB, name string) KeyID {
	t.Helper()
	if e := ks.entry(t, name); e.leftOut(t) {
		id, err := ParseKeyID(e.KeyID)
		if err != nil {
			t.Fatal(err)
		}
		return id
	} else if e.signer {
		return ks.signerKey(t, name).KeyID()
	}
	return ks.recipient(t, name).KeyID()
}

func (ks testKeys) keyIDs(t testing.TB, names []string) []KeyID {
	t.Helper()
	out := make([]KeyID, 0, len(names))
	for _, n := range names {
		out = append(out, ks.keyID(t, n))
	}
	return out
}

func mustPolicy(t testing.TB, name string) Policy {
	t.Helper()
	p, ok := PolicyByName(name)
	if !ok {
		t.Fatalf("unknown policy %s", name)
	}
	return p
}

// trickleReader returns 1 to 7 bytes per read.
type trickleReader struct {
	b   []byte
	rng *rand.Rand
}

func newTrickleReader(b []byte) *trickleReader {
	return &trickleReader{b: b, rng: rand.New(rand.NewPCG(1, 2))}
}

func (r *trickleReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), len(r.b), 1+r.rng.IntN(7))
	copy(p, r.b[:n])
	r.b = r.b[n:]
	return n, nil
}
