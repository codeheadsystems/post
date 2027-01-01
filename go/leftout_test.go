// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

// Tests of the suites this library leaves out (ADR 0061). Go leaves out
// S-0x0002: it must refuse every object that uses it, whatever the policy and
// whatever the suite's lifecycle state.

var allStates = []SuiteState{StateProposed, StateActive, StateDeprecated, StateRetired, StateWithdrawn}

// slhDSAVectors is vectors/s-0x0002.json (spec section 15.3).
type slhDSAVectors struct {
	Format          string           `json:"format"`
	SpecVersion     string           `json:"spec_version"`
	RegistryVersion string           `json:"registry_version"`
	Suite           string           `json:"suite"`
	KAT             []katVector      `json:"kat"`
	Negative        []negativeVector `json:"negative"`
	Upgrade         []upgradeVector  `json:"upgrade"`
}

func loadSLHDSAVectors(t testing.TB) slhDSAVectors {
	t.Helper()
	var f slhDSAVectors
	loadJSON(t, filepath.Join(vectorsDir, "s-0x0002.json"), &f)
	if f.Format != "post-suite" || f.Suite != "S-0x0002" || f.SpecVersion != SpecVersion || f.RegistryVersion != RegistryVersion {
		t.Fatalf("s-0x0002.json: format %q, suite %q, versions %q and %q", f.Format, f.Suite, f.SpecVersion, f.RegistryVersion)
	}
	return f
}

// slhDSAObject returns the object of s0002-single-chunk, signed with S-0x0002
// for alice-w0001, and the key ID of its signer.
func slhDSAObject(t testing.TB) (object []byte, signer KeyID) {
	t.Helper()
	for _, v := range loadSLHDSAVectors(t).KAT {
		if v.ID == "s0002-single-chunk" {
			return unhex(t, v.Object), loadTestKeys(t).keyID(t, *v.Signer)
		}
	}
	t.Fatal("no vector s0002-single-chunk")
	return nil, KeyID{}
}

// slhDSAKey returns a named S-0x0002 test key as recorded; this library
// cannot load it.
func slhDSAKey(t testing.TB, name string) *testKey {
	t.Helper()
	k := loadTestKeys(t).entry(t, name)
	if !k.leftOut(t) {
		t.Fatalf("%s is not an S-0x0002 key", name)
	}
	return k
}

// setSignatureSuiteState puts a registered suite in another lifecycle state
// for one test, as a registry change would. State is an unexported field, so
// only this package's tests can do it; tests that use it must not be parallel.
func setSignatureSuiteState(t *testing.T, s *SignatureSuite, state SuiteState) {
	t.Helper()
	old := s.state
	s.state = state
	t.Cleanup(func() { s.state = old })
}

// recordingProvider records the name of every lookup.
type recordingProvider struct {
	KeyProvider
	calls []string
}

func (p *recordingProvider) RecipientPublicKey(id KeyID) (*RecipientPublicKey, error) {
	p.calls = append(p.calls, "RecipientPublicKey")
	return p.KeyProvider.RecipientPublicKey(id)
}

func (p *recordingProvider) RecipientPrivateKey(id KeyID) (*RecipientPrivateKey, error) {
	p.calls = append(p.calls, "RecipientPrivateKey")
	return p.KeyProvider.RecipientPrivateKey(id)
}

func (p *recordingProvider) PreSharedKey(id KeyID) (*PreSharedKey, error) {
	p.calls = append(p.calls, "PreSharedKey")
	return p.KeyProvider.PreSharedKey(id)
}

func (p *recordingProvider) SignerPrivateKey(id KeyID) (*SignerPrivateKey, error) {
	p.calls = append(p.calls, "SignerPrivateKey")
	return p.KeyProvider.SignerPrivateKey(id)
}

func (p *recordingProvider) SignerPublicKey(id KeyID) (*SignerPublicKey, error) {
	p.calls = append(p.calls, "SignerPublicKey")
	return p.KeyProvider.SignerPublicKey(id)
}

type namedPolicy struct {
	name   string
	policy Policy
}

// leftOutPolicies are the presets, each alone and with every setting that
// could be mistaken for permission to read S-0x0002.
func leftOutPolicies() []namedPolicy {
	var out []namedPolicy
	for _, p := range []namedPolicy{
		{"default", DefaultPolicy()},
		{"strict", StrictPolicy()},
		{"cnsa", CNSAPolicy()},
		{"upgrade-source", UpgradeSourcePolicy()},
		{"allow-experimental", mustNamed("allow-experimental")},
		{"require-signature", mustNamed("require-signature")},
	} {
		named := p.policy.WithSignatureSuites(SignatureSLHDSAShake256s)
		out = append(out, p,
			namedPolicy{p.name + "+suite", named},
			namedPolicy{p.name + "+proposed", p.policy.WithAllowedStates(StateProposed, StateActive)},
			namedPolicy{p.name + "+suite+proposed", named.WithAllowedStates(StateProposed, StateActive)},
			namedPolicy{p.name + "+suite+any-state", named.WithAllowedStates(allStates...)})
	}
	return out
}

func mustNamed(name string) Policy {
	p, ok := PolicyByName(name)
	if !ok {
		panic("unknown policy " + name)
	}
	return p
}

// leftOutObjects are the object as written and with one bit of its signature
// flipped.
func leftOutObjects(t testing.TB) map[string][]byte {
	object, _ := slhDSAObject(t)
	corrupted := bytes.Clone(object)
	corrupted[len(corrupted)-1] ^= 1
	return map[string][]byte{"intact": object, "corrupted-signature": corrupted}
}

func TestLeftOutSuiteIsRefused(t *testing.T) {
	keys := loadTestKeys(t).provider(t, "alice-w0001")
	objects := leftOutObjects(t)
	for _, state := range allStates {
		for _, p := range leftOutPolicies() {
			for what, object := range objects {
				t.Run(state.String()+"/"+p.name+"/"+what, func(t *testing.T) {
					setSignatureSuiteState(t, SignatureSLHDSAShake256s, state)
					rec := &recordingProvider{KeyProvider: keys}
					d := NewDecryptor(rec).WithPolicy(p.policy)
					if pt, err := d.DecryptBytes(object); err != ErrPolicy || pt != nil {
						t.Errorf("DecryptBytes: %d bytes of plaintext, error %v; want ErrPolicy", len(pt), err)
					}
					if r, err := d.Decrypt(bytes.NewReader(object)); err != ErrPolicy || r != nil {
						t.Errorf("Decrypt: reader %v, error %v; want ErrPolicy", r != nil, err)
					}
					if len(rec.calls) != 0 {
						t.Errorf("the key provider was queried: %v", rec.calls)
					}
				})
			}
		}
	}
}

// TestLeftOutSuiteVectors runs vectors/s-0x0002.json as spec section 15.3 asks
// of a library that leaves the suite out: every object and every upgrade
// source gives the policy error under every policy, whatever the file expects,
// before any key lookup, and can still be inspected.
func TestLeftOutSuiteVectors(t *testing.T) {
	keys := loadTestKeys(t)
	f := loadSLHDSAVectors(t)
	if len(f.KAT) != 3 || len(f.Negative) != 6 || len(f.Upgrade) != 1 {
		t.Fatalf("%d known-answer, %d negative and %d upgrade vectors; want 3, 6 and 1",
			len(f.KAT), len(f.Negative), len(f.Upgrade))
	}
	policies := leftOutPolicies()
	refused := func(id, policyName string, decryptWith []string, object string) {
		t.Run(id, func(t *testing.T) {
			b := unhex(t, object)
			own := false
			for _, p := range policies {
				own = own || p.name == policyName
				rec := &recordingProvider{KeyProvider: keys.provider(t, decryptWith...)}
				d := NewDecryptor(rec).WithPolicy(p.policy)
				if pt, err := d.DecryptBytes(b); err != ErrPolicy || pt != nil {
					t.Errorf("%s: DecryptBytes: %d bytes of plaintext, error %v; want ErrPolicy", p.name, len(pt), err)
				}
				if r, err := d.Decrypt(newTrickleReader(b)); err != ErrPolicy || r != nil {
					t.Errorf("%s: Decrypt: reader %v, error %v; want ErrPolicy", p.name, r != nil, err)
				}
				if len(rec.calls) != 0 {
					t.Errorf("%s: the key provider was queried: %v", p.name, rec.calls)
				}
			}
			if !own {
				t.Errorf("the vector's own policy %s was not tried", policyName)
			}
			info, err := InspectBytes(b)
			if err != nil {
				t.Fatalf("inspect: %v", err)
			}
			if info.SignatureSuite != SignatureSLHDSAShake256s || info.SignerKeyID != keys.keyID(t, "tess-s0002") {
				t.Errorf("inspect: got %+v", info)
			}
		})
	}
	for _, v := range f.KAT {
		refused(v.ID, v.Policy, v.DecryptWith, v.Object)
	}
	for _, v := range f.Negative {
		refused(v.ID, v.Policy, v.DecryptWith, v.Object)
	}
	for _, v := range f.Upgrade {
		refused(v.ID+"/source", v.SourcePolicy, v.DecryptWith, v.Source)
		// The re-wrapped object is signed with S-0x0001, so it reads.
		d := NewDecryptor(keys.provider(t, v.ExpectedWith...)).WithPolicy(mustPolicy(t, v.ExpectedPolicy))
		if pt, err := d.DecryptBytes(unhex(t, v.Expected)); err != nil || !bytes.Equal(pt, unhex(t, v.Plaintext)) {
			t.Errorf("%s: expected: %v", v.ID, err)
		}
	}
}

func TestLeftOutSuiteIsRefusedAsUpgradeSource(t *testing.T) {
	keys := loadTestKeys(t)
	held := keys.provider(t, "alice-w0001", "bob-w0001", "sam-s0001")
	bob, sam := []KeyID{keys.keyID(t, "bob-w0001")}, keys.keyID(t, "sam-s0001")
	operations := map[string]func(*Upgrader, io.Writer, io.Reader) error{
		"rewrap":         func(u *Upgrader, w io.Writer, r io.Reader) error { return u.Rewrap(w, r, bob, KeyID{}) },
		"rewrap-sign":    func(u *Upgrader, w io.Writer, r io.Reader) error { return u.Rewrap(w, r, bob, sam) },
		"transform":      func(u *Upgrader, w io.Writer, r io.Reader) error { return u.Transform(w, r, Format1, KeyID{}) },
		"transform-sign": func(u *Upgrader, w io.Writer, r io.Reader) error { return u.Transform(w, r, Format1, sam) },
		"reencrypt":      func(u *Upgrader, w io.Writer, r io.Reader) error { return u.Reencrypt(w, r, bob) },
		"reencrypt-sign": func(u *Upgrader, w io.Writer, r io.Reader) error { return u.Reencrypt(w, r, bob, WithSigner(sam)) },
	}
	objects := leftOutObjects(t)
	for _, state := range allStates {
		for _, p := range leftOutPolicies() {
			for op, run := range operations {
				for what, object := range objects {
					t.Run(state.String()+"/"+p.name+"/"+op+"/"+what, func(t *testing.T) {
						setSignatureSuiteState(t, SignatureSLHDSAShake256s, state)
						rec := &recordingProvider{KeyProvider: held}
						u := NewUpgrader(rec).WithSourcePolicy(p.policy).WithResigningUnverified()
						u.hooks = &hooks{allowTestOnlyFormats: true}
						var out bytes.Buffer
						if err := run(u, &out, bytes.NewReader(object)); err != ErrPolicy {
							t.Errorf("error %v; want ErrPolicy", err)
						}
						if out.Len() != 0 {
							t.Errorf("wrote %d bytes", out.Len())
						}
						// The target's keys are resolved before the source is
						// read; the source's keys must not be looked up.
						for _, c := range rec.calls {
							if c != "RecipientPublicKey" && c != "SignerPrivateKey" {
								t.Errorf("the key provider was queried for the source: %s", c)
							}
						}
					})
				}
			}
		}
	}
}

// TestUnlistedSuitesAreRefused: a suite of any kind that nobody added to the
// implemented list is refused by an otherwise permissive policy, although it
// is Active and has the properties of a suite that is accepted.
func TestUnlistedSuitesAreRefused(t *testing.T) {
	const unlisted = 0x00f0
	var signed []byte
	for _, v := range loadVectors[katVector](t, "kat.json", "post-kat") {
		if v.Signer != nil {
			signed = unhex(t, v.Object)
			break
		}
	}
	permissive := UpgradeSourcePolicy().WithAllowedStates(allStates...)
	if err := permissive.check(mustParse(t, signed)); err != nil {
		t.Fatalf("the unchanged header: %v", err)
	}
	for kind, change := range map[string]func(*header){
		"wrap": func(h *header) {
			s := *h.stanzas[len(h.stanzas)-1].suite
			s.id = unlisted
			h.stanzas[len(h.stanzas)-1].suite = &s
		},
		"content": func(h *header) {
			s := *h.content
			s.id = unlisted
			h.content = &s
		},
		"signature": func(h *header) {
			s := *h.sigSuite
			s.id = unlisted
			h.sigSuite = &s
		},
	} {
		h := mustParse(t, signed)
		change(h)
		if err := permissive.check(h); err != ErrPolicy {
			t.Errorf("%s suite: got %v, want ErrPolicy", kind, err)
		}
	}
}

// TestUnlistedSuitesAreNotWritten: a newly registered suite is not accepted
// for keys or writing until someone adds it to the implemented list, even if
// the HPKE or ML-DSA code would handle it.
func TestUnlistedSuitesAreNotWritten(t *testing.T) {
	keys := loadTestKeys(t)
	alice, sam := keys.entry(t, "alice-w0001"), keys.entry(t, "sam-s0001")
	wrap, content, sig := *WrapMLKEM1024P384Base, *ContentAES256GCMStream, *SignatureMLDSA87
	wrap.id, content.id, sig.id = 0x00f0, 0x00f0, 0x00f0
	oldWrap, oldContent, oldSig := wrapSuites, contentSuites, signatureSuites
	t.Cleanup(func() { wrapSuites, contentSuites, signatureSuites = oldWrap, oldContent, oldSig })
	wrapSuites = append(WrapSuites(), &wrap)
	contentSuites = append(ContentSuites(), &content)
	signatureSuites = append(SignatureSuites(), &sig)

	if _, err := NewRecipientPublicKey(&wrap, unhex(t, alice.PublicKey), nil); err == nil {
		t.Error("accepted a recipient public key")
	}
	if _, err := NewRecipientPrivateKey(&wrap, unhex(t, alice.PrivateSeed), nil); err == nil {
		t.Error("accepted a recipient private key")
	}
	if _, err := NewSignerPublicKey(&sig, unhex(t, sam.PublicKey)); err == nil {
		t.Error("accepted a signer public key")
	}
	if _, err := NewSignerPrivateKey(&sig, unhex(t, sam.PrivateSeed)); err == nil {
		t.Error("accepted a signer private key")
	}
	p := keys.provider(t, "alice-w0001")
	if _, err := NewEncryptor(p, []KeyID{keys.keyID(t, "alice-w0001")}, WithContentSuite(&content)); err == nil {
		t.Error("accepted a content suite to write")
	}
}

// TestLeftOutSuiteHasNoKeysOrWriter: no key of S-0x0002 can be made in any
// state, so nothing can be signed with it.
func TestLeftOutSuiteHasNoKeysOrWriter(t *testing.T) {
	keys := loadTestKeys(t)
	k := slhDSAKey(t, "tess-s0002")
	pub, seed := unhex(t, k.PublicKey), unhex(t, k.PrivateSeed)
	tess := keys.keyID(t, "tess-s0002")
	p := keys.provider(t, "alice-w0001")
	alice := []KeyID{keys.keyID(t, "alice-w0001")}
	source, err := mustEncryptor(t, p, alice).EncryptBytes([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range allStates {
		t.Run(state.String(), func(t *testing.T) {
			setSignatureSuiteState(t, SignatureSLHDSAShake256s, state)
			if k, err := NewSignerPublicKey(SignatureSLHDSAShake256s, pub); err == nil || k != nil {
				t.Error("accepted a public key")
			}
			if k, err := NewSignerPrivateKey(SignatureSLHDSAShake256s, seed); err == nil || k != nil {
				t.Error("accepted a private key")
			}
			var out bytes.Buffer
			if _, err := mustEncryptor(t, p, alice, WithSigner(tess)).Encrypt(&out); err == nil {
				t.Error("the encryptor accepted the signer")
			}
			if err := NewUpgrader(p).Rewrap(&out, bytes.NewReader(source), alice, tess); err == nil {
				t.Error("the upgrader accepted the signer")
			}
			if out.Len() != 0 {
				t.Errorf("wrote %d bytes", out.Len())
			}
		})
	}
}

func mustEncryptor(t testing.TB, p KeyProvider, recipients []KeyID, opts ...EncryptOption) *Encryptor {
	t.Helper()
	e, err := NewEncryptor(p, recipients, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// TestLeftOutSuiteCanBeInspected: inspection needs no key and no policy, so it
// still describes an object that this library refuses to read.
func TestLeftOutSuiteCanBeInspected(t *testing.T) {
	object, signer := slhDSAObject(t)
	for _, state := range allStates {
		t.Run(state.String(), func(t *testing.T) {
			setSignatureSuiteState(t, SignatureSLHDSAShake256s, state)
			info, err := InspectBytes(object)
			if err != nil {
				t.Fatal(err)
			}
			if info.SignatureSuite != SignatureSLHDSAShake256s || info.SignerKeyID != signer ||
				len(info.Recipients) != 1 || info.Recipients[0].WrapSuite != WrapMLKEM1024P384Base {
				t.Errorf("got %+v", info)
			}
		})
	}
}

// TestEveryRegisteredSuiteIsDecided: every suite of the registry snapshot is
// either implemented or listed here as left out. When a registry change adds a
// suite, implement it and add it to the implemented list (suites.go), or add
// it here and to the README.
func TestEveryRegisteredSuiteIsDecided(t *testing.T) {
	leftOut := map[string]bool{
		SignatureSLHDSAShake256s.String(): true, // ADR 0061: not in Go's standard library
	}
	check := func(suite string, implemented bool) {
		t.Helper()
		if implemented == leftOut[suite] {
			t.Errorf("%s: implemented %v, listed as left out %v; want exactly one", suite, implemented, leftOut[suite])
		}
		delete(leftOut, suite)
	}
	for _, s := range WrapSuites() {
		check(s.String(), implementsWrapSuite(s.id))
	}
	for _, s := range ContentSuites() {
		check(s.String(), implementsContentSuite(s.id))
	}
	for _, s := range SignatureSuites() {
		check(s.String(), implementsSignatureSuite(s.id))
	}
	for s := range leftOut {
		t.Errorf("%s is listed as left out but is not registered", s)
	}
}

// leftOutJWK returns a JWK of an S-0x0002 test key. Each edit
// sets a member, or removes it if the value is nil.
func leftOutJWK(t testing.TB, name string, private bool, edits map[string]any) string {
	t.Helper()
	k := slhDSAKey(t, name)
	b64 := base64.RawURLEncoding.EncodeToString
	jwk := map[string]any{"kty": "AKP", "alg": "SLH-DSA-SHAKE-256s", "use": "sig",
		"pub": b64(unhex(t, k.PublicKey)), "kid": b64(unhex(t, k.KeyID))}
	if private {
		jwk["priv"] = b64(unhex(t, k.PrivateSeed))
	}
	for m, v := range edits {
		if v == nil {
			delete(jwk, m)
		} else {
			jwk[m] = v
		}
	}
	out, err := json.Marshal(jwk)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func jwkSetOf(jwks ...string) []byte { return []byte(`{"keys":[` + strings.Join(jwks, ",") + `]}`) }

// TestLeftOutSuiteIsSkippedInJWKSets: a well-formed JWK of S-0x0002 gives no
// key and does not cost the reader the set's other keys (ADR 0061).
func TestLeftOutSuiteIsSkippedInJWKSets(t *testing.T) {
	alice := string(aliceJWK(t))
	b64 := base64.RawURLEncoding.EncodeToString
	seed := unhex(t, slhDSAKey(t, "tess-s0002").PrivateSeed)
	seed[0] ^= 1
	public, private := leftOutJWK(t, "tess-s0002", false, nil), leftOutJWK(t, "tess-s0002", true, nil)
	for _, c := range []struct {
		name       string
		set        []byte
		alsoPublic bool // ParsePublicJWKSet accepts it too
		recipients int
	}{
		{"public before", jwkSetOf(public, alice), true, 1},
		{"public after", jwkSetOf(alice, public), true, 1},
		{"private", jwkSetOf(alice, private), false, 1},
		{"alone", jwkSetOf(public), true, 0},
		{"two keys", jwkSetOf(public, alice, leftOutJWK(t, "trent-s0002", false, nil)), true, 1},
		{"no use", jwkSetOf(alice, leftOutJWK(t, "tess-s0002", false, map[string]any{"use": nil})), true, 1},
		{"unknown member", jwkSetOf(alice, leftOutJWK(t, "tess-s0002", false, map[string]any{"x": 1})), true, 1},
		// The one check that needs the suite: priv is not matched with pub.
		{"another key's priv", jwkSetOf(alice, leftOutJWK(t, "tess-s0002", true, map[string]any{"priv": b64(seed)})), false, 1},
	} {
		for _, state := range []SuiteState{StateProposed, StateActive} {
			t.Run(c.name+"/"+state.String(), func(t *testing.T) {
				setSignatureSuiteState(t, SignatureSLHDSAShake256s, state)
				check := func(how string, s *JWKSet, err error) {
					t.Helper()
					if err != nil {
						t.Errorf("%s: %v", how, err)
						return
					}
					if len(s.RecipientPublicKeys) != c.recipients ||
						len(s.RecipientPrivateKeys)+len(s.SignerPublicKeys)+len(s.SignerPrivateKeys) != 0 {
						t.Errorf("%s: got %+v", how, s)
					}
				}
				s, err := ParseJWKSet(c.set)
				check("ParseJWKSet", s, err)
				s, err = ParsePublicJWKSet(c.set)
				if c.alsoPublic {
					check("ParsePublicJWKSet", s, err)
				} else if err != ErrFormat {
					t.Errorf("ParsePublicJWKSet: got %v, want ErrFormat for a set with priv", err)
				}
			})
		}
	}
}

// TestMalformedLeftOutJWKRejectsTheSet: a skipped JWK is still checked for
// everything except that priv derives pub.
func TestMalformedLeftOutJWKRejectsTheSet(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	k, other := slhDSAKey(t, "tess-s0002"), slhDSAKey(t, "trent-s0002")
	pub, seed, kid := unhex(t, k.PublicKey), unhex(t, k.PrivateSeed), unhex(t, k.KeyID)
	// kidOf gives a public key of the wrong length the kid that matches it, so
	// that only its length is wrong.
	kidOf := func(pub []byte) string {
		return b64(computeKeyID(keyKindSigner, SignatureSLHDSAShake256s.id, pub, nil).Bytes())
	}
	long := append(bytes.Clone(pub), 0)
	for name, edits := range map[string]map[string]any{
		"kty":                      {"kty": "OKP"},
		"kty missing":              {"kty": nil},
		"alg case":                 {"alg": "SLH-DSA-SHAKE-256S"},
		"alg of no suite":          {"alg": "SLH-DSA-SHAKE-128s"},
		"alg post-S":               {"alg": "post-S-0x0002"},
		"use enc":                  {"use": "enc"},
		"use not a string":         {"use": 1},
		"pub missing":              {"pub": nil},
		"pub not a string":         {"pub": []int{1}},
		"pub short":                {"pub": b64(pub[:63]), "kid": kidOf(pub[:63])},
		"pub long":                 {"pub": b64(long), "kid": kidOf(long)},
		"pub empty":                {"pub": "", "kid": kidOf(nil)},
		"pub padded":               {"pub": base64.URLEncoding.EncodeToString(pub)},
		"pub unused bits":          {"pub": b64(pub)[:85] + nextBase64URL(b64(pub)[85])},
		"kid missing":              {"kid": nil},
		"kid not a string":         {"kid": 1},
		"kid of another key":       {"kid": b64(unhex(t, other.KeyID))},
		"kid short":                {"kid": b64(kid[:31])},
		"kid empty":                {"kid": ""},
		"kid padded":               {"kid": base64.URLEncoding.EncodeToString(kid)},
		"kid of a recipient key":   {"kid": b64(computeKeyID(keyKindRecipient, SignatureSLHDSAShake256s.id, pub, nil).Bytes())},
		"kid of another suite":     {"kid": b64(computeKeyID(keyKindSigner, SignatureMLDSA87.id, pub, nil).Bytes())},
		"post_psk_id":              {"post_psk_id": b64([]byte("id"))},
		"post_psk_id not a string": {"post_psk_id": 1},
		"priv not a string":        {"priv": 1},
		"priv short":               {"priv": b64(seed[:95])},
		"priv long":                {"priv": b64(append(bytes.Clone(seed), 0))},
		"priv empty":               {"priv": ""},
		"priv bad character":       {"priv": "+" + b64(seed)[1:]},
	} {
		t.Run(name, func(t *testing.T) {
			set := jwkSetOf(string(aliceJWK(t)), leftOutJWK(t, "tess-s0002", false, edits))
			for how, parse := range map[string]func([]byte) (*JWKSet, error){
				"ParseJWKSet": ParseJWKSet, "ParsePublicJWKSet": ParsePublicJWKSet,
			} {
				if s, err := parse(set); err != ErrFormat || s != nil {
					t.Errorf("%s: got %v, want ErrFormat", how, err)
				}
			}
		})
	}

	null := strings.Replace(leftOutJWK(t, "tess-s0002", false, map[string]any{"priv": "NULL"}), `"NULL"`, "null", 1)
	public, private := leftOutJWK(t, "tess-s0002", false, nil), leftOutJWK(t, "tess-s0002", true, nil)
	aliceKid := b64(loadTestKeys(t).keyID(t, "alice-w0001").Bytes())
	unknownWrap := `{"kty":"AKP","alg":"post-W-0xff01","pub":"AA","kid":"` + b64(kid) + `"}`
	for name, set := range map[string][]byte{
		"priv null":                      jwkSetOf(null),
		"repeated member":                jwkSetOf(strings.Replace(public, `{`, `{"use":"sig",`, 1)),
		"duplicate, public":              jwkSetOf(public, public),
		"duplicate, public and private":  jwkSetOf(public, private),
		"duplicate, unknown wrap before": jwkSetOf(unknownWrap, public),
		"duplicate, unknown wrap after":  jwkSetOf(public, unknownWrap),
		"kid of a key that is read":      jwkSetOf(string(aliceJWK(t)), leftOutJWK(t, "tess-s0002", false, map[string]any{"kid": aliceKid})),
	} {
		t.Run(name, func(t *testing.T) {
			if s, err := ParseJWKSet(set); err != ErrFormat || s != nil {
				t.Errorf("got %v, want ErrFormat", err)
			}
		})
	}
}

// nextBase64URL sets the lowest, unused bit of a final base64url character.
func nextBase64URL(c byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	return string(alphabet[strings.IndexByte(alphabet, c)|1])
}

// TestLeftOutJWKAloneIsRejected: only a set skips a JWK; one read by itself
// gives no key, which is a format error.
func TestLeftOutJWKAloneIsRejected(t *testing.T) {
	for _, state := range allStates {
		t.Run(state.String(), func(t *testing.T) {
			setSignatureSuiteState(t, SignatureSLHDSAShake256s, state)
			for _, private := range []bool{false, true} {
				jwk := []byte(leftOutJWK(t, "tess-s0002", private, nil))
				for _, as := range []string{"recipient-public", "recipient-private", "signer-public", "signer-private"} {
					if keys, err := readAs(as, jwk); err != ErrFormat || keys != nil {
						t.Errorf("%s, private %v: got %v, want ErrFormat", as, private, err)
					}
				}
			}
		})
	}
}
