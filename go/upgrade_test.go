// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/wolpert/post/go/internal/preview"
)

// previewEncryptOption and previewUpgrader use the module-internal switch
// exactly as the interop tool does.
func previewEncryptOption() EncryptOption { return preview.EncryptOption.(EncryptOption) }

func previewUpgrader(u *Upgrader) *Upgrader { return preview.Upgrader(u).(*Upgrader) }

// formatHooks lets writers in these tests produce format 1 (ADR 0039).
func formatHooks() *hooks { return &hooks{allowTestOnlyFormats: true} }

// upgraderWith returns an upgrader for the named keys with the given hooks.
func upgraderWith(t *testing.T, keys testKeys, h *hooks, names ...string) *Upgrader {
	u := NewUpgrader(keys.provider(t, names...))
	u.hooks = h
	return u
}

// TestTransform: the header transform (spec section 12.3) copies the content
// header, the stanzas and the body byte for byte, makes the header MAC and
// any signature for the target version, and round-trips 0 to 1 to 0.
func TestTransform(t *testing.T) {
	keys := loadTestKeys(t)
	p := keys.provider(t, "alice-w0001", "carol-w0002", "sam-s0001")
	alice, carol, sam := keys.keyID(t, "alice-w0001"), keys.keyID(t, "carol-w0002"), keys.keyID(t, "sam-s0001")
	for _, srcSigned := range []bool{false, true} {
		for _, newSigned := range []bool{false, true} {
			opts := []EncryptOption{WithChunkSizeExp(12), withHooks(&hooks{extensions: []extension{{number: 0x0101, value: []byte("meta")}}})}
			if srcSigned {
				opts = append(opts, WithSigner(sam))
			}
			e, err := NewEncryptor(p, []KeyID{alice, carol}, opts...)
			if err != nil {
				t.Fatal(err)
			}
			pt := pattern(3*4096 + 7)
			src, err := e.EncryptBytes(pt)
			if err != nil {
				t.Fatal(err)
			}
			var signer KeyID
			if newSigned {
				signer = sam
			}
			u := upgraderWith(t, keys, formatHooks(), "alice-w0001", "sam-s0001")
			out, err := u.TransformBytes(src, Format1, signer)
			if err != nil {
				t.Fatalf("srcSigned=%v newSigned=%v: %v", srcSigned, newSigned, err)
			}
			sh, oh := mustParse(t, src), mustParse(t, out)
			if oh.format != Format1 {
				t.Fatal("not format 1")
			}
			if !bytes.Equal(sh.raw[preambleLength:sh.recipientsEnd], oh.raw[preambleLength:oh.recipientsEnd]) {
				t.Fatal("content header and stanzas not copied byte for byte")
			}
			srcFooter, outFooter := 0, 0
			if srcSigned {
				srcFooter = SignatureMLDSA87.signatureLength
			}
			if newSigned {
				outFooter = SignatureMLDSA87.signatureLength
				if oh.sigSuite != SignatureMLDSA87 || oh.signerKeyID != sam {
					t.Fatal("signature declaration not set")
				}
			} else if oh.sigSuite != nil {
				t.Fatal("unsigned transform declares a signature")
			}
			if !bytes.Equal(src[len(sh.raw):len(src)-srcFooter], out[len(oh.raw):len(out)-outFooter]) {
				t.Fatal("body not copied byte for byte")
			}
			// Every recipient, including the PSK one, reads it; with the
			// signer key the signature verifies under the format 1 context.
			for _, who := range [][]string{{"alice-w0001", "sam-s0001"}, {"carol-w0002", "sam-s0001"}} {
				got, r, err := decryptAll(NewDecryptor(keys.provider(t, who...)), bytes.NewReader(out))
				if err != nil || !bytes.Equal(got, pt) {
					t.Fatalf("%v reads the transformed object: %v", who, err)
				}
				if s, ok := r.VerifiedSigner(); ok != newSigned || (ok && s != sam) {
					t.Fatal("verified signer differs")
				}
			}
			// Back to format 0: an unsigned round trip gives the source back
			// byte for byte.
			back, err := u.TransformBytes(out, Format0, signer)
			if err != nil {
				t.Fatal(err)
			}
			if !srcSigned && !newSigned && !bytes.Equal(back, src) {
				t.Fatal("transform 0 to 1 to 0 differs from the source")
			}
			if got, err := NewDecryptor(p).DecryptBytes(back); err != nil || !bytes.Equal(got, pt) {
				t.Fatal(err)
			}
		}
	}
}

// TestTransformRules: the target must be writable and differ from the
// source; the source's suites are kept whatever their state; a source that
// fails gives an output no reader accepts.
func TestTransformRules(t *testing.T) {
	keys := loadTestKeys(t)
	p := keys.provider(t, "alice-w0001")
	alice := keys.keyID(t, "alice-w0001")
	e, _ := NewEncryptor(p, []KeyID{alice}, WithChunkSizeExp(12))
	pt := pattern(10000)
	src, err := e.EncryptBytes(pt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewUpgrader(p).TransformBytes(src, Format1, KeyID{}); err == nil {
		t.Fatal("a production upgrader wrote the test-only format 1")
	}
	if _, err := NewUpgrader(p).TransformBytes(src, Format0, KeyID{}); err == nil || KindOf(err) != 0 {
		t.Fatalf("transform to the same version: %v", err)
	}
	if _, err := NewUpgrader(p).TransformBytes(src, &FormatVersion{}, KeyID{}); err == nil {
		t.Fatal("transform to a format version made outside the registry")
	}
	u := upgraderWith(t, keys, formatHooks(), "alice-w0001")
	if _, err := u.TransformBytes(src, Format1, keys.keyID(t, "sam-s0001")); err == nil {
		t.Fatal("signed with a key the provider does not hold")
	}
	// A source that fails part-way: every truncation and a corrupt chunk.
	info, _ := InspectBytes(src)
	for _, bad := range [][]byte{src[:len(src)-1], src[:info.HeaderLength+4096+16+5], corruptAt(src, info.HeaderLength+4096+16+100)} {
		var out bytes.Buffer
		err := u.Transform(&out, bytes.NewReader(bad), Format1, KeyID{})
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("failing source: %v", err)
		}
		if _, err := NewDecryptor(p).DecryptBytes(out.Bytes()); err == nil {
			t.Fatal("the output of a failed transform decrypts")
		}
	}
	// A withdrawn suite is kept: transform does not re-wrap (spec 12.3).
	pe := keys.provider(t, "erin-w8001")
	ee, _ := NewEncryptor(pe, []KeyID{keys.keyID(t, "erin-w8001")}, withHooks(&hooks{allowAnyState: true}))
	w8001, err := ee.EncryptBytes([]byte("legacy"))
	if err != nil {
		t.Fatal(err)
	}
	ue := upgraderWith(t, keys, formatHooks(), "erin-w8001")
	out, err := ue.TransformBytes(w8001, Format1, KeyID{})
	if err != nil {
		t.Fatalf("transform of a withdrawn-suite object: %v", err)
	}
	if got, err := NewDecryptor(pe).WithPolicy(UpgradeSourcePolicy()).DecryptBytes(out); err != nil || string(got) != "legacy" {
		t.Fatal(err)
	}
	// The default source policy refuses it; the source policy is the caller's.
	if _, err := ue.WithSourcePolicy(DefaultPolicy()).TransformBytes(w8001, Format1, KeyID{}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("default source policy: %v", err)
	}
}

func corruptAt(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 1
	return c
}

// TestReencrypt: a new object with a fresh DEK and object_id, the source's
// extensions copied, every writer rule applied, and the final chunk written
// only after the source has verified (spec section 12.4).
func TestReencrypt(t *testing.T) {
	keys := loadTestKeys(t)
	all := []string{"alice-w0001", "bob-w0001", "carol-w0002", "dave-w0003", "sam-s0001"}
	p := keys.provider(t, all...)
	alice, bob, carol, dave, sam := keys.keyID(t, "alice-w0001"), keys.keyID(t, "bob-w0001"),
		keys.keyID(t, "carol-w0002"), keys.keyID(t, "dave-w0003"), keys.keyID(t, "sam-s0001")
	exts := []extension{{number: 0x0101, value: []byte("first")}, {number: 0x0202, value: []byte("second")}}
	e, _ := NewEncryptor(p, []KeyID{dave}, WithChunkSizeExp(14), WithSigner(sam), withHooks(&hooks{extensions: exts}))
	pt := pattern(50000)
	src, err := e.EncryptBytes(pt)
	if err != nil {
		t.Fatal(err)
	}
	srcInfo, _ := InspectBytes(src)
	u := upgraderWith(t, keys, formatHooks(), all...)
	for _, c := range []struct {
		recipients []KeyID
		opts       []EncryptOption
		format     *FormatVersion
		exp        int
		signer     KeyID
	}{
		{[]KeyID{alice, bob}, []EncryptOption{WithChunkSizeExp(12)}, Format0, 12, KeyID{}},
		{[]KeyID{carol}, []EncryptOption{WithChunkSizeExp(20), WithFormatVersion(Format1), WithSigner(sam)}, Format1, 20, sam},
		{[]KeyID{dave}, nil, Format0, 16, KeyID{}},
	} {
		out, err := u.ReencryptBytes(src, c.recipients, c.opts...)
		if err != nil {
			t.Fatal(err)
		}
		info, err := InspectBytes(out)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(info.ObjectID, srcInfo.ObjectID) {
			t.Fatal("object_id not fresh")
		}
		if info.Format != c.format || info.ChunkSizeExp != c.exp || info.SignerKeyID != c.signer {
			t.Fatalf("format, chunk size or signer differs: %+v", info)
		}
		oh := mustParse(t, out)
		if len(oh.extensions) != 2 || oh.extensions[0].number != 0x0101 || string(oh.extensions[1].value) != "second" {
			t.Fatal("extensions not copied in order")
		}
		reader := keys.provider(t, "alice-w0001", "carol-w0002", "dave-w0003", "sam-s0001")
		got, r, err := decryptAll(NewDecryptor(reader), bytes.NewReader(out))
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("re-encrypted object: %v", err)
		}
		if s, ok := r.VerifiedSigner(); ok != !c.signer.IsZero() || (ok && s != c.signer) {
			t.Fatal("verified signer differs")
		}
	}
	// Writer rules: format 1 without the switch, a withdrawn suite, a bad
	// chunk size.
	if _, err := NewUpgrader(p).ReencryptBytes(src, []KeyID{alice}, WithFormatVersion(Format1)); err == nil {
		t.Fatal("a production upgrader re-encrypted to the test-only format 1")
	}
	pe := keys.provider(t, "dave-w0003", "erin-w8001")
	if _, err := NewUpgrader(pe).ReencryptBytes(src, []KeyID{keys.keyID(t, "erin-w8001")}); err == nil {
		t.Fatal("re-encrypted to a withdrawn suite")
	}
	if _, err := u.ReencryptBytes(src, []KeyID{alice}, WithChunkSizeExp(21)); err == nil {
		t.Fatal("accepted chunk size exponent 21")
	}
}

// TestReencryptFailingSource: a source that fails part-way (truncated, a
// corrupt chunk, a bad signature, an input error) leaves an output with no
// final chunk, which no reader accepts, and no plaintext of an unverified
// chunk ever reaches it.
func TestReencryptFailingSource(t *testing.T) {
	keys := loadTestKeys(t)
	p := keys.provider(t, "alice-w0001", "bob-w0001", "sam-s0001")
	alice, bob, sam := keys.keyID(t, "alice-w0001"), keys.keyID(t, "bob-w0001"), keys.keyID(t, "sam-s0001")
	e, _ := NewEncryptor(p, []KeyID{alice}, WithChunkSizeExp(12), WithSigner(sam))
	pt := pattern(5*4096 + 3)
	src, err := e.EncryptBytes(pt)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := InspectBytes(src)
	u := upgraderWith(t, keys, nil, "alice-w0001", "bob-w0001", "sam-s0001").
		WithSourcePolicy(UpgradeSourcePolicy().WithRequireSignature(true))
	cases := map[string][]byte{
		"truncated in the footer": src[:len(src)-10],
		"truncated in a chunk":    src[:info.HeaderLength+2*(4096+16)+50],
		"corrupt middle chunk":    corruptAt(src, info.HeaderLength+3*(4096+16)+7),
		"corrupt final chunk":     corruptAt(src, len(src)-SignatureMLDSA87.signatureLength-5),
		"bad signature":           corruptAt(src, len(src)-1),
	}
	for name, bad := range cases {
		for _, exp := range []int{12, 14} {
			var out bytes.Buffer
			err := u.Reencrypt(&out, bytes.NewReader(bad), []KeyID{bob}, WithChunkSizeExp(exp))
			if !errors.Is(err, ErrAuthentication) {
				t.Fatalf("%s (exp %d): %v", name, exp, err)
			}
			if _, err := NewDecryptor(p).DecryptBytes(out.Bytes()); err == nil {
				t.Fatalf("%s (exp %d): the output of a failed re-encrypt decrypts", name, exp)
			}
			// The output holds at most the plaintext of verified chunks: it
			// decrypts to an error, and a streaming read releases only a
			// prefix of the plaintext.
			r, err := NewDecryptor(p).Decrypt(bytes.NewReader(out.Bytes()))
			if err == nil {
				var got []byte
				buf := make([]byte, 1000)
				for {
					n, err := r.Read(buf)
					got = append(got, buf[:n]...)
					if err != nil {
						if !errors.Is(err, ErrAuthentication) {
							t.Fatalf("%s: %v", name, err)
						}
						break
					}
				}
				if !bytes.HasPrefix(pt, got) || r.Complete() {
					t.Fatalf("%s: the failed output released more than a verified prefix", name)
				}
			}
		}
	}
	// An input error mid-way ends it the same way.
	var out bytes.Buffer
	err = u.Reencrypt(&out, &failOnceReader{data: src, failAt: info.HeaderLength + 4096 + 16}, []KeyID{bob})
	if err == nil || KindOf(err) != 0 {
		t.Fatalf("input error: %v", err)
	}
	if _, err := NewDecryptor(p).DecryptBytes(out.Bytes()); err == nil {
		t.Fatal("the output of an interrupted re-encrypt decrypts")
	}
}

// TestPreviewHook: the module-internal switch (internal/preview) allows
// test-only format versions and nothing else.
func TestPreviewHook(t *testing.T) {
	keys := loadTestKeys(t)
	p := keys.provider(t, "alice-w0001", "erin-w8001")
	opt := previewEncryptOption()
	e, err := NewEncryptor(p, []KeyID{keys.keyID(t, "alice-w0001")}, WithFormatVersion(Format1), opt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.EncryptBytes([]byte("x")); err != nil {
		t.Fatalf("the preview switch did not allow format 1: %v", err)
	}
	e, _ = NewEncryptor(p, []KeyID{keys.keyID(t, "erin-w8001")}, opt)
	if _, err := e.EncryptBytes([]byte("x")); err == nil {
		t.Fatal("the preview switch allowed a withdrawn test-only suite")
	}
	u := previewUpgrader(NewUpgrader(p))
	if u.hooks == nil || !u.hooks.allowTestOnlyFormats || u.hooks.allowTestOnly || u.hooks.allowAnyState || u.hooks.random != nil {
		t.Fatal("the preview upgrader switch is wider than test-only formats")
	}
}

// TestUpgradesRefuseToReSignAnUnverifiableSignature checks spec 12.2 and
// ADR 0043: a new signature over a source whose signature cannot be verified
// needs WithResigningUnverified; dropping the signature does not.
func TestUpgradesRefuseToReSignAnUnverifiableSignature(t *testing.T) {
	keys := loadTestKeys(t)
	full := keys.provider(t, "alice-w0001", "sam-s0001")
	e, err := NewEncryptor(full, []KeyID{keys.keyID(t, "alice-w0001")}, WithSigner(keys.keyID(t, "sam-s0001")), WithChunkSizeExp(12))
	if err != nil {
		t.Fatal(err)
	}
	pt := pattern(5000)
	object, err := e.EncryptBytes(pt)
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewSignerPrivateKey(SignatureMLDSA87, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	// Holds the recipient keys and another signer, but not sam.
	p := keys.provider(t, "alice-w0001", "bob-w0001").AddSignerPrivateKey(other)
	bob := []KeyID{keys.keyID(t, "bob-w0001")}
	strict := NewUpgrader(p)
	strict.hooks = &hooks{allowTestOnlyFormats: true}

	var sink bytes.Buffer
	if err := strict.Rewrap(&sink, bytes.NewReader(object), bob, other.KeyID()); !errors.Is(err, ErrResignUnverified) {
		t.Fatalf("rewrap: %v, want ErrResignUnverified", err)
	}
	if err := strict.Transform(&sink, bytes.NewReader(object), Format1, other.KeyID()); !errors.Is(err, ErrResignUnverified) {
		t.Fatalf("transform: %v, want ErrResignUnverified", err)
	}
	if err := strict.Reencrypt(&sink, bytes.NewReader(object), bob, WithSigner(other.KeyID())); !errors.Is(err, ErrResignUnverified) {
		t.Fatalf("reencrypt: %v, want ErrResignUnverified", err)
	}
	if sink.Len() != 0 {
		t.Fatalf("%d bytes written although re-signing was refused", sink.Len())
	}

	// Dropping the unverifiable signature is allowed.
	dropped, err := strict.RewrapBytes(object, bob, KeyID{})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := NewDecryptor(p).DecryptBytes(dropped); err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("dropped: %v", err)
	}

	// The explicit opt-in allows re-signing.
	optedIn, err := NewUpgrader(p).WithResigningUnverified().RewrapBytes(object, bob, other.KeyID())
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewDecryptor(p).WithPolicy(DefaultPolicy().WithRequireSignature(true)).Decrypt(bytes.NewReader(optedIn))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("opted in: %v", err)
	}
	if signer, ok := r.VerifiedSigner(); !ok || signer != other.KeyID() {
		t.Fatal("the opted-in re-signature does not verify")
	}

	// A provider that can verify sam's signature may re-sign without the opt-in.
	withSam := keys.provider(t, "alice-w0001", "bob-w0001", "sam-s0001").AddSignerPrivateKey(other)
	if _, err := NewUpgrader(withSam).RewrapBytes(object, bob, other.KeyID()); err != nil {
		t.Fatalf("verifiable source: %v", err)
	}
}
