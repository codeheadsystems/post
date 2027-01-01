// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"testing"
)

type jwkVectorKey struct {
	Name          string  `json:"name"`
	Kind          string  `json:"kind"`
	Suite         string  `json:"suite"`
	KeyID         string  `json:"key_id"`
	PublicKey     string  `json:"public_key"`
	PrivateSeed   *string `json:"private_seed"`
	PSKIdentifier *string `json:"psk_identifier"`
}

type jwkVector struct {
	ID            string         `json:"id"`
	ReadAs        string         `json:"read_as"`
	Input         string         `json:"input"`
	InputPaddedTo *int           `json:"input_padded_to"`
	ExpectedError *string        `json:"expected_error"`
	Keys          []jwkVectorKey `json:"keys"`
}

// describeKey gives a read key in the vectors' terms, without the name.
func describeKey(k jwkKey) jwkVectorKey {
	str := func(b []byte) *string { s := hex.EncodeToString(b); return &s }
	var d jwkVectorKey
	switch {
	case k.recipientPublic != nil || k.recipientPrivate != nil:
		pk := k.recipientPublic
		if pk == nil {
			pk = k.recipientPrivate.PublicKey()
		}
		d = jwkVectorKey{Kind: "recipient", Suite: fmt.Sprintf("0x%04x", pk.Suite().ID()),
			PublicKey: hex.EncodeToString(pk.Encoded())}
		if pk.Suite().UsesPSK() {
			d.PSKIdentifier = str(pk.PSKIdentifier())
		}
	default:
		pk := k.signerPublic
		if pk == nil {
			pk = k.signerPrivate.PublicKey()
		}
		d = jwkVectorKey{Kind: "signer", Suite: fmt.Sprintf("0x%04x", pk.Suite().ID()),
			PublicKey: hex.EncodeToString(pk.Encoded())}
	}
	d.KeyID = k.keyID().String()
	return d
}

// readAs reads input the way a vector's read_as says, giving every key read.
func readAs(readAs string, input []byte) ([]jwkKey, error) {
	one := func(k jwkKey, err error) ([]jwkKey, error) {
		if err != nil {
			return nil, err
		}
		return []jwkKey{k}, nil
	}
	switch readAs {
	case "recipient-public":
		k, err := ParseRecipientPublicKeyJWK(input)
		return one(jwkKey{recipientPublic: k}, err)
	case "recipient-private":
		k, err := ParseRecipientPrivateKeyJWK(input)
		return one(jwkKey{recipientPrivate: k}, err)
	case "signer-public":
		k, err := ParseSignerPublicKeyJWK(input)
		return one(jwkKey{signerPublic: k}, err)
	case "signer-private":
		k, err := ParseSignerPrivateKeyJWK(input)
		return one(jwkKey{signerPrivate: k}, err)
	case "set-public", "set":
		parse := ParseJWKSet
		if readAs == "set-public" {
			parse = ParsePublicJWKSet
		}
		s, err := parse(input)
		if err != nil {
			return nil, err
		}
		var out []jwkKey
		for _, k := range s.RecipientPublicKeys {
			out = append(out, jwkKey{recipientPublic: k})
		}
		for _, k := range s.RecipientPrivateKeys {
			out = append(out, jwkKey{recipientPrivate: k})
		}
		for _, k := range s.SignerPublicKeys {
			out = append(out, jwkKey{signerPublic: k})
		}
		for _, k := range s.SignerPrivateKeys {
			out = append(out, jwkKey{signerPrivate: k})
		}
		return out, nil
	}
	panic("unknown read_as " + readAs)
}

// isPrivate says whether a key was read with its private key.
func isPrivate(k jwkKey) bool { return k.recipientPrivate != nil || k.signerPrivate != nil }

func TestJWKVectors(t *testing.T) {
	vectors := loadVectors[jwkVector](t, "jwk.json", "post-jwk")
	if len(vectors) == 0 {
		t.Fatal("no JWK vectors")
	}
	for _, v := range vectors {
		t.Run(v.ID, func(t *testing.T) {
			input := unhex(t, v.Input)
			if v.InputPaddedTo != nil {
				input = padded(input, *v.InputPaddedTo)
			}
			keys, err := readAs(v.ReadAs, input)
			if v.ExpectedError != nil {
				if err == nil || KindOf(err).String() != *v.ExpectedError {
					t.Fatalf("got %v, want %s", err, *v.ExpectedError)
				}
				return
			}
			if err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if len(keys) != len(v.Keys) {
				t.Fatalf("got %d keys, want %d", len(keys), len(v.Keys))
			}
			for _, want := range v.Keys {
				i := slices.IndexFunc(keys, func(k jwkKey) bool { return k.keyID().String() == want.KeyID })
				if i < 0 {
					t.Fatalf("no key %s", want.KeyID)
				}
				got := describeKey(keys[i])
				if got.Kind != want.Kind || got.Suite != want.Suite || got.PublicKey != want.PublicKey ||
					!equalOptional(got.PSKIdentifier, want.PSKIdentifier) {
					t.Fatalf("key %s: got %+v, want %+v", want.Name, got, want)
				}
				if isPrivate(keys[i]) != (want.PrivateSeed != nil) {
					t.Fatalf("key %s: private %v", want.Name, isPrivate(keys[i]))
				}
				if want.PrivateSeed != nil {
					checkSeed(t, keys[i], unhex(t, *want.PrivateSeed))
				}
			}
		})
	}
}

func equalOptional(a, b *string) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

// checkSeed rebuilds the key from the expected seed and compares: the
// library does not keep seeds.
func checkSeed(t *testing.T, k jwkKey, seed []byte) {
	t.Helper()
	if k.recipientPrivate != nil {
		pk := k.recipientPrivate.PublicKey()
		r, err := NewRecipientPrivateKey(pk.Suite(), seed, pk.PSKIdentifier())
		if err != nil || r.KeyID() != pk.KeyID() {
			t.Fatalf("the expected seed gives another key: %v", err)
		}
		return
	}
	pk := k.signerPrivate.PublicKey()
	s, err := NewSignerPrivateKey(pk.Suite(), seed)
	if err != nil || s.KeyID() != pk.KeyID() {
		t.Fatalf("the expected seed gives another key: %v", err)
	}
}

func aliceJWK(t testing.TB) []byte {
	k := loadTestKeys(t).recipient(t, "alice-w0001")
	b64 := base64.RawURLEncoding.EncodeToString
	return []byte(`{"kty":"AKP","alg":"post-W-0x0001","kid":"` + b64(k.KeyID().Bytes()) + `","pub":"` +
		b64(k.PublicKey().Encoded()) + `"}`)
}

func padded(b []byte, n int) []byte {
	return append(bytes.Clone(b), bytes.Repeat([]byte{' '}, n-len(b))...)
}

func TestJWKSizeLimit(t *testing.T) {
	jwk := aliceJWK(t)
	if _, err := ParseRecipientPublicKeyJWK(padded(jwk, maxJWKInputLength)); err != nil {
		t.Fatalf("input at the limit: %v", err)
	}
	if _, err := ParseRecipientPublicKeyJWK(padded(jwk, maxJWKInputLength+1)); err != ErrFormat {
		t.Fatalf("input over the limit: %v", err)
	}
	set := []byte(`{"keys":[` + string(jwk) + `]}`)
	if _, err := ParsePublicJWKSet(padded(set, maxJWKInputLength+1)); err != ErrFormat {
		t.Fatalf("set over the limit: %v", err)
	}
}

func TestJWKParserErasesStrings(t *testing.T) {
	p := &jsonParser{in: []byte(`{"priv":"c2VjcmV0"}`)}
	v, ok := p.parse()
	if !ok {
		t.Fatal("rejected")
	}
	priv := v.member("priv").str
	if string(priv) != "c2VjcmV0" {
		t.Fatalf("got %q", priv)
	}
	p.erase()
	if !bytes.Equal(priv, make([]byte, len(priv))) {
		t.Fatal("not erased")
	}
}

func TestJWKSetAddTo(t *testing.T) {
	jwk := aliceJWK(t)
	s, err := ParseJWKSet([]byte(`{"keys":[` + string(jwk) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	p := s.AddTo(NewLocalKeyProvider())
	id := s.RecipientPublicKeys[0].KeyID()
	if k, err := p.RecipientPublicKey(id); err != nil || k.KeyID() != id {
		t.Fatalf("not added: %v", err)
	}
}

// FuzzJWK: every reader either rejects with ErrFormat or gives a key; a JWK
// reads as at most one kind of key; a JWK accepted alone is accepted as the
// only member of a set; the public and mixed set readers agree.
func FuzzJWK(f *testing.F) {
	for _, v := range loadVectors[jwkVector](f, "jwk.json", "post-jwk") {
		f.Add(unhex(f, v.Input))
	}
	f.Add(jwkSetOf(string(aliceJWK(f)), leftOutJWK(f, "tess-s0002", true, nil))) // skipped (ADR 0061)
	f.Fuzz(func(t *testing.T, data []byte) {
		var single []jwkKey
		for _, how := range []string{"recipient-public", "recipient-private", "signer-public", "signer-private"} {
			keys, err := readAs(how, data)
			if err != nil {
				if err != ErrFormat {
					t.Fatalf("%s: %v", how, err)
				}
				continue
			}
			single = append(single, keys...)
		}
		if len(single) > 1 {
			t.Fatal("a JWK read as more than one kind of key")
		}
		if len(single) == 1 {
			wrapped := append(append([]byte(`{"keys":[`), data...), "]}"...)
			p := &jsonParser{in: data}
			v, _ := p.parse()
			if len(wrapped) <= maxJWKInputLength && jsonDepth(v)+2 <= maxJWKDepth {
				keys, err := readAs("set", wrapped)
				if err != nil || len(keys) != 1 || keys[0].keyID() != single[0].keyID() {
					t.Fatalf("a JWK accepted alone gives %v in a set", err)
				}
			}
		}
		mixed, errMixed := readAs("set", data)
		public, errPublic := readAs("set-public", data)
		for _, err := range []error{errMixed, errPublic} {
			if err != nil && err != ErrFormat {
				t.Fatalf("set: %v", err)
			}
		}
		if errPublic == nil && (errMixed != nil || len(mixed) != len(public)) {
			t.Fatal("a public set is rejected as mixed")
		}
		// A skipped JWK (ADR 0053) with "priv" is rejected by the public
		// reader only, so look for "priv" in every JWK, read or skipped.
		if errMixed == nil && !jwkSetHasPriv(data) && errPublic != nil {
			t.Fatal("a set without private keys is rejected as public")
		}
	})
}

// jwkSetHasPriv says whether a JWK Set that parses has a JWK with "priv".
func jwkSetHasPriv(data []byte) bool {
	p := &jsonParser{in: data}
	defer p.erase()
	v, _ := p.parse()
	return slices.ContainsFunc(v.member("keys").items, func(k *jsonValue) bool { return k.member("priv") != nil })
}

func jsonDepth(v *jsonValue) int {
	inner := 0
	switch v.kind {
	case jsonObject:
		for _, m := range v.members {
			inner = max(inner, jsonDepth(m.value))
		}
	case jsonArray:
		for _, i := range v.items {
			inner = max(inner, jsonDepth(i))
		}
	default:
		return 0
	}
	return inner + 1
}
