// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

// TestRoundTrip encrypts with production randomness and decrypts, for every
// writable suite and the chunk boundary sizes, through Write calls of varied
// sizes.
func TestRoundTrip(t *testing.T) {
	keys := loadTestKeys(t)
	const exp = 12
	cs := 1 << exp
	for _, name := range []string{"alice-w0001", "carol-w0002", "dave-w0003"} {
		for _, n := range []int{0, 1, cs - 1, cs, cs + 1, 2 * cs, 3*cs + 17} {
			pt := pattern(n)
			p := keys.provider(t, name)
			e, err := NewEncryptor(p, []KeyID{keys.keyID(t, name)}, WithChunkSizeExp(exp))
			if err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			w, err := e.Encrypt(&buf)
			if err != nil {
				t.Fatal(err)
			}
			for rest, step := pt, 1; len(rest) > 0; step = step*3 + 1 {
				k := min(step, len(rest))
				if _, err := w.Write(rest[:k]); err != nil {
					t.Fatal(err)
				}
				rest = rest[k:]
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			chunks := max(1, (n+cs-1)/cs)
			info, err := InspectBytes(buf.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if got := buf.Len() - info.HeaderLength; got != n+16*chunks {
				t.Fatalf("%s, %d bytes: body is %d bytes, want %d", name, n, got, n+16*chunks)
			}
			got, err := NewDecryptor(p).DecryptBytes(buf.Bytes())
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("%s, %d bytes: %v", name, n, err)
			}
		}
	}
}

// TestMultiRecipientAndSigned writes one signed object for four recipients
// and reads it with each.
func TestMultiRecipientAndSigned(t *testing.T) {
	keys := loadTestKeys(t)
	names := []string{"dave-w0003", "alice-w0001", "carol-w0002", "bob-w0001"}
	p := keys.provider(t, append(names, "sam-s0001")...)
	e, err := NewEncryptor(p, keys.keyIDs(t, names), WithSigner(keys.keyID(t, "sam-s0001")), WithChunkSizeExp(14))
	if err != nil {
		t.Fatal(err)
	}
	pt := pattern(40000)
	obj, err := e.EncryptBytes(pt)
	if err != nil {
		t.Fatal(err)
	}
	info, err := InspectBytes(obj)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Recipients) != 4 || info.SignatureSuite != SignatureMLDSA87 {
		t.Fatal("header does not list four recipients and a signature")
	}
	for i := 1; i < 4; i++ {
		if compareKeyIDs(info.Recipients[i-1].KeyID, info.Recipients[i].KeyID) >= 0 {
			t.Fatal("stanzas are not in key ID order")
		}
	}
	for _, n := range names {
		r, err := NewDecryptor(keys.provider(t, n, "sam-s0001")).WithPolicy(mustPolicy(t, "require-signature")).
			Decrypt(bytes.NewReader(obj))
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("%s: %v", n, err)
		}
		if s, ok := r.VerifiedSigner(); !ok || s != keys.keyID(t, "sam-s0001") {
			t.Fatalf("%s: signer not verified", n)
		}
		// Without the verification key, a reader that does not require
		// signatures still reads it, unverified.
		r, err = NewDecryptor(keys.provider(t, n)).Decrypt(bytes.NewReader(obj))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, pt) {
			t.Fatal(err)
		}
		if _, ok := r.VerifiedSigner(); ok {
			t.Fatal("reported a signer it did not verify")
		}
	}
	if _, err := NewDecryptor(keys.provider(t, "alice-w0001")).WithPolicy(mustPolicy(t, "require-signature")).
		DecryptBytes(obj); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("missing verification key under require-signature: %v", err)
	}
	if _, err := NewDecryptor(keys.provider(t, "alice-w0001")).WithPolicy(CNSAPolicy()).DecryptBytes(obj); !errors.Is(err, ErrPolicy) {
		t.Fatalf("CNSA policy accepted W-0x0001: %v", err)
	}
	if got, err := NewDecryptor(keys.provider(t, "dave-w0003")).DecryptBytes(obj); err != nil || !bytes.Equal(got, pt) {
		t.Fatal(err)
	}
}

// TestTruncationAndExtension cuts a signed and an unsigned object at every
// position (format inside the header, authentication after it) and appends
// bytes (authentication).
func TestTruncationAndExtension(t *testing.T) {
	keys := loadTestKeys(t)
	for _, signed := range []bool{false, true} {
		p := keys.provider(t, "alice-w0001", "sam-s0001")
		opts := []EncryptOption{WithChunkSizeExp(12)}
		if signed {
			opts = append(opts, WithSigner(keys.keyID(t, "sam-s0001")))
		}
		e, err := NewEncryptor(p, []KeyID{keys.keyID(t, "alice-w0001")}, opts...)
		if err != nil {
			t.Fatal(err)
		}
		obj, err := e.EncryptBytes(pattern(5000))
		if err != nil {
			t.Fatal(err)
		}
		info, _ := InspectBytes(obj)
		d := NewDecryptor(p)
		step := 1
		for cut := 0; cut < len(obj); cut += step {
			got, err := d.DecryptBytes(obj[:cut])
			if got != nil {
				t.Fatalf("signed=%v cut at %d: DecryptBytes returned %d bytes with the error", signed, cut, len(got))
			}
			want := ErrAuthentication
			if cut < info.HeaderLength {
				want = ErrFormat
			}
			if !errors.Is(err, want) {
				t.Fatalf("signed=%v cut at %d of %d: %v, want %v", signed, cut, len(obj), err, want)
			}
			if cut > info.HeaderLength+64 && cut < len(obj)-64 {
				step = 61
			} else {
				step = 1
			}
		}
		for _, extra := range [][]byte{{0}, make([]byte, 16), make([]byte, 4096+16)} {
			if _, err := d.DecryptBytes(append(bytes.Clone(obj), extra...)); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("appended %d bytes: %v", len(extra), err)
			}
		}
	}
}

// TestChunkLimit runs the chunk-index overflow branches (spec sections 5.8,
// 7.1 and 7.2) with the limit lowered from 2^32 to three chunks. The limit
// is unexported state of bodyWriter and objectReader, which only tests in
// this package can lower.
func TestChunkLimit(t *testing.T) {
	keys := loadTestKeys(t)
	const cs, limit = 4096, 3
	p := keys.provider(t, "dave-w0003")
	e, err := NewEncryptor(p, []KeyID{keys.keyID(t, "dave-w0003")}, WithChunkSizeExp(12))
	if err != nil {
		t.Fatal(err)
	}
	encrypt := func(pt []byte, maxChunks uint64) ([]byte, error) {
		var buf bytes.Buffer
		w, err := e.Encrypt(&buf)
		if err != nil {
			t.Fatal(err)
		}
		w.(*bodyWriter).maxChunks = maxChunks
		if _, err = w.Write(pt); err == nil {
			err = w.Close()
		}
		return buf.Bytes(), err
	}
	decrypt := func(obj []byte) *Reader {
		r, err := NewDecryptor(p).Decrypt(bytes.NewReader(obj))
		if err != nil {
			t.Fatal(err)
		}
		r.or.maxChunks = limit
		return r
	}

	// Writer: three chunks (the last one full and final) fit; a fourth does not.
	full := pattern(limit * cs)
	obj, err := encrypt(full, limit)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := NewDecryptor(p).DecryptBytes(obj); err != nil || !bytes.Equal(got, full) {
		t.Fatalf("at the limit: %v", err)
	}
	over := pattern(limit*cs + 1)
	partial, err := encrypt(over, limit)
	if err == nil || KindOf(err) != 0 {
		t.Fatalf("a fourth chunk: got %v, want a usage error", err)
	}
	if _, err := NewDecryptor(p).DecryptBytes(partial); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("the partial output: %v, want ErrAuthentication", err)
	}

	// Reader: three chunks read to the end; at chunk index 3 the reader fails
	// authentication after releasing the three verified chunks.
	r := decrypt(obj)
	if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, full) || !r.Complete() {
		t.Fatalf("reading at the limit: %v", err)
	}
	obj, err = encrypt(over, e.content.maxChunks)
	if err != nil {
		t.Fatal(err)
	}
	r = decrypt(obj)
	got := make([]byte, limit*cs)
	if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, over[:limit*cs]) {
		t.Fatalf("the first three chunks: %v", err)
	}
	for range 2 { // and it stays failed
		if n, err := r.Read(got); n != 0 || !errors.Is(err, ErrAuthentication) {
			t.Fatalf("chunk index 3: %d bytes, %v; want ErrAuthentication", n, err)
		}
	}
	if r.Complete() {
		t.Fatal("complete after a failure")
	}
}

// failingProvider fails or panics on every lookup.
type failingProvider struct{ panics bool }

func (f failingProvider) fail() error {
	if f.panics {
		panic("provider failure")
	}
	return errors.New("remote key service unavailable")
}

func (f failingProvider) RecipientPublicKey(KeyID) (*RecipientPublicKey, error) {
	return nil, f.fail()
}
func (f failingProvider) RecipientPrivateKey(KeyID) (*RecipientPrivateKey, error) {
	return nil, f.fail()
}
func (f failingProvider) PreSharedKey(KeyID) (*PreSharedKey, error) { return nil, f.fail() }
func (f failingProvider) SignerPrivateKey(KeyID) (*SignerPrivateKey, error) {
	return nil, f.fail()
}
func (f failingProvider) SignerPublicKey(KeyID) (*SignerPublicKey, error) { return nil, f.fail() }

// wrongKeyProvider answers every recipient lookup with one fixed key.
type wrongKeyProvider struct {
	LocalKeyProvider
	key *RecipientPrivateKey
}

func (w *wrongKeyProvider) RecipientPrivateKey(KeyID) (*RecipientPrivateKey, error) {
	return w.key, nil
}

// TestKeyProviderFailures: provider errors, panics and wrong keys count as
// "not held" and surface only as one of the four errors (spec section 9).
func TestKeyProviderFailures(t *testing.T) {
	keys := loadTestKeys(t)
	p := keys.provider(t, "alice-w0001", "carol-w0002")
	e, err := NewEncryptor(p, keys.keyIDs(t, []string{"alice-w0001", "carol-w0002"}))
	if err != nil {
		t.Fatal(err)
	}
	obj, err := e.EncryptBytes([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	for _, kp := range []KeyProvider{failingProvider{}, failingProvider{panics: true},
		&wrongKeyProvider{LocalKeyProvider: *NewLocalKeyProvider(), key: keys.recipient(t, "bob-w0001")}} {
		if _, err := NewDecryptor(kp).DecryptBytes(obj); !errors.Is(err, ErrKeyUnavailable) {
			t.Fatalf("%T: %v", kp, err)
		}
	}
	// A PSK recipient without its PSK is not held.
	noPSK := NewLocalKeyProvider().AddRecipientPrivateKey(keys.recipient(t, "carol-w0002"))
	if _, err := NewDecryptor(noPSK).DecryptBytes(obj); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("PSK recipient without its PSK: %v", err)
	}
	// The wrong PSK is an authentication failure.
	if _, err := NewDecryptor(keys.provider(t, "carol-w0002-wrong-psk")).DecryptBytes(obj); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("wrong PSK: %v", err)
	}
	// An error from the source itself passes through unchanged.
	boom := errors.New("disk failure")
	r := io.MultiReader(bytes.NewReader(obj[:100]), errReader{boom})
	if _, err := NewDecryptor(p).Decrypt(r); err != boom {
		t.Fatalf("source error: %v", err)
	}
	r = io.MultiReader(bytes.NewReader(obj[:len(obj)-5]), errReader{boom})
	rd, err := NewDecryptor(p).Decrypt(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(rd); err != boom {
		t.Fatalf("source error in the body: %v", err)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// TestWriterRules: recipient list shape, security classes, test-only suites
// and keys the provider does not hold.
func TestWriterRules(t *testing.T) {
	keys := loadTestKeys(t)
	p := keys.provider(t, "alice-w0001", "erin-w8001", "sam-s0001")
	alice, erin := keys.keyID(t, "alice-w0001"), keys.keyID(t, "erin-w8001")
	if _, err := NewEncryptor(p, nil); err == nil {
		t.Fatal("accepted no recipients")
	}
	if _, err := NewEncryptor(p, []KeyID{alice, alice}); err == nil {
		t.Fatal("accepted a duplicate recipient")
	}
	many := make([]KeyID, 65)
	for i := range many {
		many[i], _ = NewKeyID([]byte{byte(i), 1})
	}
	if _, err := NewEncryptor(p, many); err == nil {
		t.Fatal("accepted 65 recipients")
	}
	if _, err := NewEncryptor(p, []KeyID{alice}, WithChunkSizeExp(11)); err == nil {
		t.Fatal("accepted chunk size exponent 11")
	}
	if _, err := NewEncryptor(p, []KeyID{alice}, WithChunkSizeExp(21)); err == nil {
		t.Fatal("accepted chunk size exponent 21")
	}
	e, _ := NewEncryptor(p, []KeyID{erin})
	if _, err := e.EncryptBytes(nil); err == nil {
		t.Fatal("wrote the withdrawn test-only suite without a test hook")
	}
	// W-0x8001 is Withdrawn from 0.2 (ADR 0041): the test-only switch alone
	// does not make it writable; only the fixture switch does.
	e, _ = NewEncryptor(p, []KeyID{erin}, withHooks(&hooks{allowTestOnly: true}))
	if _, err := e.EncryptBytes(nil); err == nil {
		t.Fatal("wrote a withdrawn suite with the test-only switch")
	}
	e, _ = NewEncryptor(p, []KeyID{alice, erin}, withHooks(&hooks{allowAnyState: true}))
	if _, err := e.EncryptBytes(nil); err == nil {
		t.Fatal("wrote recipients of different security classes")
	}
	e, _ = NewEncryptor(p, []KeyID{keys.keyID(t, "bob-w0001")})
	if _, err := e.EncryptBytes(nil); err == nil {
		t.Fatal("wrote to a key the provider does not hold")
	}
	e, _ = NewEncryptor(p, []KeyID{alice}, WithSigner(keys.keyID(t, "bob-w0001")))
	if _, err := e.EncryptBytes(nil); err == nil {
		t.Fatal("signed with a key the provider does not hold")
	}
	// A W-0x8001 fixture, written with the fixture switch: from 0.2 only the
	// upgrade source policy reads it (spec section 11.3).
	e, _ = NewEncryptor(p, []KeyID{erin}, withHooks(&hooks{allowAnyState: true}))
	obj, err := e.EncryptBytes([]byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"default", "allow-experimental"} {
		if _, err := NewDecryptor(p).WithPolicy(mustPolicy(t, name)).DecryptBytes(obj); !errors.Is(err, ErrPolicy) {
			t.Fatalf("%s policy read the withdrawn W-0x8001: %v", name, err)
		}
	}
	if got, err := NewDecryptor(p).WithPolicy(mustPolicy(t, "upgrade-source")).DecryptBytes(obj); err != nil || string(got) != "test" {
		t.Fatal(err)
	}
}

// TestFormatVersions: format 1 (ADR 0039) is written only through a test
// switch, read by every policy, and uses its own labels; the parser rejects
// unregistered versions.
func TestFormatVersions(t *testing.T) {
	keys := loadTestKeys(t)
	p := keys.provider(t, "alice-w0001", "sam-s0001")
	alice, sam := keys.keyID(t, "alice-w0001"), keys.keyID(t, "sam-s0001")
	if Format0.Major() != 0 || !Format0.IsDefault() || Format0.IsTestOnly() || Format0.State() != StateActive {
		t.Fatal("format 0 is not the default, Active format version")
	}
	if Format1.Major() != 1 || Format1.IsDefault() || !Format1.IsTestOnly() || Format1.State() != StateActive {
		t.Fatal("format 1 is not an Active, test-only preview")
	}
	if _, ok := FormatVersionByMajor(2); ok {
		t.Fatal("format 2 is registered")
	}
	// Production writers refuse format 1 and unregistered versions.
	e, _ := NewEncryptor(p, []KeyID{alice}, WithFormatVersion(Format1))
	if _, err := e.EncryptBytes(nil); err == nil {
		t.Fatal("wrote the test-only format 1 without a test switch")
	}
	if _, err := NewEncryptor(p, []KeyID{alice}, WithFormatVersion(&FormatVersion{})); err == nil {
		t.Fatal("accepted a format version made outside the registry")
	}
	if _, err := NewEncryptor(p, []KeyID{alice}, WithFormatVersion(nil)); err == nil {
		t.Fatal("accepted a nil format version")
	}
	// The narrow switch writes format 1 but not test-only suites.
	pe := keys.provider(t, "erin-w8001")
	e, _ = NewEncryptor(pe, []KeyID{keys.keyID(t, "erin-w8001")}, withHooks(&hooks{allowTestOnlyFormats: true}))
	if _, err := e.EncryptBytes(nil); err == nil {
		t.Fatal("the format switch allowed a test-only suite")
	}
	for _, signed := range []bool{false, true} {
		opts := []EncryptOption{WithFormatVersion(Format1), withHooks(&hooks{allowTestOnlyFormats: true}), WithChunkSizeExp(12)}
		if signed {
			opts = append(opts, WithSigner(sam))
		}
		e, err := NewEncryptor(p, []KeyID{alice}, opts...)
		if err != nil {
			t.Fatal(err)
		}
		pt := pattern(5000)
		obj, err := e.EncryptBytes(pt)
		if err != nil {
			t.Fatal(err)
		}
		info, err := InspectBytes(obj)
		if err != nil || info.FormatMajor != 1 || info.Format != Format1 {
			t.Fatalf("inspect: %v", err)
		}
		for name, pol := range map[string]Policy{"default": DefaultPolicy(), "strict": StrictPolicy(), "upgrade-source": UpgradeSourcePolicy()} {
			got, err := NewDecryptor(p).WithPolicy(pol).DecryptBytes(obj)
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("signed=%v %s policy: %v", signed, name, err)
			}
		}
		// The header MAC uses "post/1/header": the same object relabelled as
		// format 0 fails authentication, and format 2 is a format error.
		as0 := bytes.Clone(obj)
		as0[5] = 0
		if _, err := NewDecryptor(p).DecryptBytes(as0); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("format 1 object read as format 0: %v", err)
		}
		as2 := bytes.Clone(obj)
		as2[5] = 2
		if _, err := NewDecryptor(p).DecryptBytes(as2); !errors.Is(err, ErrFormat) {
			t.Fatalf("format 2: %v", err)
		}
		if _, err := InspectBytes(as2); !errors.Is(err, ErrFormat) {
			t.Fatalf("inspect format 2: %v", err)
		}
	}
	// A policy that refuses Active refuses both format versions.
	e, _ = NewEncryptor(p, []KeyID{alice})
	obj, _ := e.EncryptBytes([]byte("x"))
	if _, err := NewDecryptor(p).WithPolicy(DefaultPolicy().WithAllowedStates(StateDeprecated)).DecryptBytes(obj); !errors.Is(err, ErrPolicy) {
		t.Fatalf("a Deprecated-only policy read an Active format: %v", err)
	}
}

// TestRewrapKeepsExtensionsAndBody re-wraps the vector object that carries an
// unknown non-critical extension, and re-wraps a signed object to unsigned.
func TestRewrapKeepsExtensionsAndBody(t *testing.T) {
	keys := loadTestKeys(t)
	var v katVector
	for _, k := range loadVectors[katVector](t, "kat.json", "post-kat") {
		if len(k.Extensions) > 0 {
			v = k
		}
	}
	obj := unhex(t, v.Object)
	p := keys.provider(t, "dave-w0003", "carol-w0002")
	out, err := NewUpgrader(p).RewrapBytes(obj, []KeyID{keys.keyID(t, "carol-w0002")}, KeyID{})
	if err != nil {
		t.Fatal(err)
	}
	src, dst := mustParse(t, obj), mustParse(t, out)
	if !bytes.Equal(src.raw[:src.contentHeaderEnd], dst.raw[:dst.contentHeaderEnd]) || len(dst.extensions) != 1 {
		t.Fatal("content header or extension not kept")
	}
	if !bytes.Equal(obj[len(src.raw):], out[len(dst.raw):]) {
		t.Fatal("body not kept")
	}
	if got, err := NewDecryptor(keys.provider(t, "carol-w0002")).DecryptBytes(out); err != nil || !bytes.Equal(got, unhex(t, v.Plaintext)) {
		t.Fatal(err)
	}
	if _, err := NewDecryptor(keys.provider(t, "dave-w0003")).DecryptBytes(out); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("old recipient still reads the re-wrapped object: %v", err)
	}
	// A source the upgrader cannot read fails with one of the four errors.
	if _, err := NewUpgrader(keys.provider(t, "carol-w0002")).RewrapBytes(obj, []KeyID{keys.keyID(t, "carol-w0002")}, KeyID{}); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("unreadable source: %v", err)
	}
	tampered := bytes.Clone(obj)
	tampered[len(tampered)-1] ^= 1
	if _, err := NewUpgrader(p).RewrapBytes(tampered, []KeyID{keys.keyID(t, "carol-w0002")}, KeyID{}); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("tampered source: %v", err)
	}
}

func TestKeyIDsAndKeys(t *testing.T) {
	if _, err := NewKeyID(nil); err == nil {
		t.Fatal("accepted an empty key ID")
	}
	if _, err := NewKeyID(make([]byte, 256)); err == nil {
		t.Fatal("accepted a 256-byte key ID")
	}
	id, err := ParseKeyID("00ff")
	if err != nil || id.String() != "00ff" || !bytes.Equal(id.Bytes(), []byte{0, 0xff}) {
		t.Fatal("ParseKeyID")
	}
	a, _ := NewKeyID([]byte{1})
	b, _ := NewKeyID([]byte{1, 0})
	c, _ := NewKeyID([]byte{2})
	if compareKeyIDs(a, b) >= 0 || compareKeyIDs(b, c) >= 0 {
		t.Fatal("key ID order: a proper prefix sorts first")
	}
	if _, err := NewPreSharedKey(make([]byte, 31)); err == nil {
		t.Fatal("accepted a 31-byte PSK")
	}
	if _, err := NewRecipientPublicKey(&WrapSuite{}, nil, nil); err == nil {
		t.Fatal("accepted an unregistered suite")
	}
	if _, err := NewRecipientPublicKey(WrapMLKEM1024P384Base, make([]byte, 1665), nil); err == nil {
		t.Fatal("accepted an invalid public key")
	}
	if _, err := NewRecipientPrivateKey(WrapMLKEM1024P384PSK, make([]byte, 32), nil); err == nil {
		t.Fatal("accepted a PSK key without a PSK identifier")
	}
	if _, err := NewRecipientPrivateKey(WrapMLKEM1024P384Base, make([]byte, 32), []byte("x")); err == nil {
		t.Fatal("accepted a PSK identifier for a base suite")
	}
}

// TestReadAfterClose checks that a closed Reader never looks fully read: Read
// returns ErrClosed after Close, whether or not the object was complete.
func TestReadAfterClose(t *testing.T) {
	keys := loadTestKeys(t)
	p := keys.provider(t, "alice-w0001")
	e, err := NewEncryptor(p, []KeyID{keys.keyID(t, "alice-w0001")}, WithChunkSizeExp(12))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{100, 10000} { // one chunk (complete once buffered), three chunks
		obj, err := e.EncryptBytes(pattern(n))
		if err != nil {
			t.Fatal(err)
		}
		r, err := NewDecryptor(p).Decrypt(bytes.NewReader(obj))
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 10)
		if _, err := io.ReadFull(r, buf); err != nil {
			t.Fatal(err)
		}
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		if k, err := r.Read(buf); k != 0 || !errors.Is(err, ErrClosed) {
			t.Fatalf("%d bytes: Read after Close = %d, %v; want 0, ErrClosed", n, k, err)
		}
	}
}

// zeroSignerProvider answers signing-key lookups with a zero-value key.
type zeroSignerProvider struct{ *LocalKeyProvider }

func (zeroSignerProvider) SignerPrivateKey(KeyID) (*SignerPrivateKey, error) {
	return &SignerPrivateKey{}, nil
}

// TestZeroValueSignerKey checks that a provider answering with a zero-value
// signing key gives an error, not a panic.
func TestZeroValueSignerKey(t *testing.T) {
	keys := loadTestKeys(t)
	p := zeroSignerProvider{keys.provider(t, "alice-w0001", "sam-s0001")}
	e, err := NewEncryptor(p, []KeyID{keys.keyID(t, "alice-w0001")}, WithSigner(keys.keyID(t, "sam-s0001")))
	if err == nil {
		_, err = e.EncryptBytes(pattern(10))
	}
	if err == nil {
		t.Fatal("a zero-value signing key was accepted")
	}
}

// TestStreamingReads reads objects through sources that return one byte at a
// time, half of what was asked, or data together with io.EOF; cuts them at
// (nearly) every offset; and appends bytes. Adapted from the independent
// review's probe.
func TestStreamingReads(t *testing.T) {
	keys := loadTestKeys(t)
	wrappers := map[string]func(io.Reader) io.Reader{
		"plain":   func(r io.Reader) io.Reader { return r },
		"onebyte": iotest.OneByteReader,
		"dataerr": iotest.DataErrReader,
		"half":    iotest.HalfReader,
	}
	for _, name := range []string{"alice-w0001", "carol-w0002"} {
		p := keys.provider(t, name, "sam-s0001")
		for _, signed := range []bool{false, true} {
			opts := []EncryptOption{WithChunkSizeExp(12)}
			if signed {
				opts = append(opts, WithSigner(keys.keyID(t, "sam-s0001")))
			}
			e, err := NewEncryptor(p, []KeyID{keys.keyID(t, name)}, opts...)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range []int{0, 1, 4095, 4096, 4097, 8192, 8193, 12288} {
				pt := pattern(n)
				obj, err := e.EncryptBytes(pt)
				if err != nil {
					t.Fatal(err)
				}
				for how, wrap := range wrappers {
					r, err := NewDecryptor(p).Decrypt(wrap(bytes.NewReader(obj)))
					if err != nil {
						t.Fatalf("%s %s n=%d: %v", name, how, n, err)
					}
					got, err := io.ReadAll(r)
					if err != nil || !bytes.Equal(got, pt) || !r.Complete() {
						t.Fatalf("%s %s n=%d signed=%v: err=%v, %d bytes", name, how, n, signed, err, len(got))
					}
				}
				info, err := InspectBytes(obj)
				if err != nil {
					t.Fatal(err)
				}
				footer := 0
				if signed {
					footer = 4627
				}
				near := func(cut, at int) bool { return cut >= at-24 && cut <= at+24 }
				for cut := info.HeaderLength; cut < len(obj); cut++ {
					body := cut - info.HeaderLength
					// Every offset near a chunk boundary, the footer and the
					// end; every 97th offset elsewhere.
					if !near(body%(4096+16), 0) && !near(body%(4096+16), 4096+16) &&
						!near(cut, len(obj)-footer) && !near(cut, len(obj)) && cut%97 != 0 {
						continue
					}
					r, err := NewDecryptor(p).Decrypt(bytes.NewReader(obj[:cut]))
					if err != nil {
						continue // a cut header; TestTruncationAndExtension checks the error
					}
					if _, err := io.ReadAll(r); !errors.Is(err, ErrAuthentication) || r.Complete() {
						t.Fatalf("%s n=%d signed=%v cut at %d: %v", name, n, signed, cut, err)
					}
				}
				for _, extra := range [][]byte{{0}, make([]byte, 16), make([]byte, 4096+16), make([]byte, 4627), make([]byte, 4627+16)} {
					r, err := NewDecryptor(p).Decrypt(bytes.NewReader(append(bytes.Clone(obj), extra...)))
					if err != nil {
						t.Fatal(err)
					}
					if _, err := io.ReadAll(r); !errors.Is(err, ErrAuthentication) || r.Complete() {
						t.Fatalf("%s n=%d signed=%v: %d trailing bytes: %v", name, n, signed, len(extra), err)
					}
				}
			}
		}
	}
}

// failOnceReader returns an error once, after failAt bytes, then would
// continue.
type failOnceReader struct {
	data   []byte
	pos    int
	failAt int
	failed bool
}

func (f *failOnceReader) Read(p []byte) (int, error) {
	if !f.failed && f.pos >= f.failAt {
		f.failed = true
		return 0, errors.New("source failed")
	}
	if f.pos == len(f.data) {
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), 1000)], f.data[f.pos:])
	f.pos += n
	return n, nil
}

// TestInputErrorEndsTheStream checks spec 7.2: after an error from the
// input, the reader releases nothing more and does not resume.
func TestInputErrorEndsTheStream(t *testing.T) {
	keys := loadTestKeys(t)
	p := keys.provider(t, "alice-w0001")
	e, err := NewEncryptor(p, []KeyID{keys.keyID(t, "alice-w0001")}, WithChunkSizeExp(12))
	if err != nil {
		t.Fatal(err)
	}
	pt := pattern(5 * 4096)
	obj, err := e.EncryptBytes(pt)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := InspectBytes(obj)
	r, err := NewDecryptor(p).Decrypt(&failOnceReader{data: obj, failAt: info.HeaderLength + 4096 + 16})
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4096)
	if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, pt[:4096]) {
		t.Fatalf("first chunk: %v", err)
	}
	if _, err := r.Read(got); err == nil || err.Error() != "source failed" {
		t.Fatalf("got %v, want the source's error", err)
	}
	for range 3 {
		if k, err := r.Read(got); k != 0 || err == nil {
			t.Fatalf("read after the input error: %d bytes, %v", k, err)
		}
	}
	if r.Complete() {
		t.Fatal("complete after an input error")
	}
}
