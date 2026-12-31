// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bytes"
	"io"
	"path/filepath"
	"testing"
)

// Tests of the suites this library leaves out (ADR 0061). Go leaves out
// S-0x0002: it must refuse every object that uses it, whatever the policy and
// whatever the suite's lifecycle state.

var allStates = []SuiteState{StateProposed, StateActive, StateDeprecated, StateRetired, StateWithdrawn}

// slhDSAObject returns the object of trial-s0002-single-chunk, signed with
// S-0x0002 for alice-w0001, and the key ID of its signer.
func slhDSAObject(t testing.TB) (object []byte, signer KeyID) {
	t.Helper()
	var f struct {
		KAT []katVector `json:"kat"`
	}
	loadJSON(t, filepath.Join(vectorsDir, "trial", "s-0x0002.json"), &f)
	for _, v := range f.KAT {
		if v.ID != "trial-s0002-single-chunk" {
			continue
		}
		id, err := ParseKeyID(slhDSAKey(t, *v.Signer).KeyID)
		if err != nil {
			t.Fatal(err)
		}
		return unhex(t, v.Object), id
	}
	t.Fatal("no vector trial-s0002-single-chunk")
	return nil, KeyID{}
}

// slhDSAKey returns a named S-0x0002 test key as recorded; this library
// cannot load it.
func slhDSAKey(t testing.TB, name string) *testKey {
	t.Helper()
	var f struct {
		Signers []*testKey `json:"signers"`
	}
	loadJSON(t, filepath.Join(vectorsDir, "trial", "keys.json"), &f)
	for _, k := range f.Signers {
		if k.Name == name {
			return k
		}
	}
	t.Fatalf("no S-0x0002 key named %s", name)
	return nil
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
	tess, err := ParseKeyID(k.KeyID)
	if err != nil {
		t.Fatal(err)
	}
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
