// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"io"
	"path/filepath"
	"testing"
)

type katExtension struct {
	Number   uint16 `json:"number"`
	Critical bool   `json:"critical"`
	Value    string `json:"value"`
}

type katVector struct {
	ID           string         `json:"id"`
	FormatMajor  int            `json:"format_major"`
	Policy       string         `json:"policy"`
	Recipients   []string       `json:"recipients"`
	Signer       *string        `json:"signer"`
	DecryptWith  []string       `json:"decrypt_with"`
	ChunkSizeExp int            `json:"chunk_size_exp"`
	Extensions   []katExtension `json:"extensions"`
	Inputs       struct {
		ObjectID     string   `json:"object_id"`
		DEK          string   `json:"dek"`
		StanzaIKME   []string `json:"stanza_ikme"`
		SignatureRnd *string  `json:"signature_rnd"`
	} `json:"inputs"`
	Intermediates struct {
		ObjectContext     string  `json:"object_context"`
		ObjectContextHash string  `json:"object_context_hash"`
		StanzaInfo        string  `json:"stanza_info"`
		KHdr              string  `json:"k_hdr"`
		KBody             string  `json:"k_body"`
		HeaderLength      int     `json:"header_length"`
		HeaderMAC         string  `json:"header_mac"`
		SignatureMessage  *string `json:"signature_message"`
	} `json:"intermediates"`
	Plaintext string `json:"plaintext"`
	Object    string `json:"object"`
}

type negativeVector struct {
	ID            string   `json:"id"`
	Policy        string   `json:"policy"`
	DecryptWith   []string `json:"decrypt_with"`
	ExpectedError string   `json:"expected_error"`
	Object        string   `json:"object"`
}

// upgradeVector is an upgrade vector of spec section 15.1; each operation uses
// the fields it needs.
type upgradeVector struct {
	ID                string   `json:"id"`
	Operation         string   `json:"operation"`
	SourcePolicy      string   `json:"source_policy"`
	DecryptWith       []string `json:"decrypt_with"`
	NewRecipients     []string `json:"new_recipients"`
	TargetFormatMajor *int     `json:"target_format_major"`
	ContentSuite      *string  `json:"content_suite"`
	ChunkSizeExp      *int     `json:"chunk_size_exp"`
	Signer            *string  `json:"signer"`
	ExpectedWith      []string `json:"expected_with"`
	ExpectedPolicy    string   `json:"expected_policy"`
	Inputs            struct {
		ObjectID     string   `json:"object_id"`
		DEK          string   `json:"dek"`
		StanzaIKME   []string `json:"stanza_ikme"`
		SignatureRnd *string  `json:"signature_rnd"`
	} `json:"inputs"`
	Plaintext string `json:"plaintext"`
	Source    string `json:"source"`
	Expected  string `json:"expected"`
}

type vectorFile[V any] struct {
	Format      string `json:"format"`
	SpecVersion string `json:"spec_version"`
	RegistryVer string `json:"registry_version"`
	Vectors     []V    `json:"vectors"`
}

func loadVectors[V any](t testing.TB, name, format string) []V {
	t.Helper()
	var f vectorFile[V]
	loadJSON(t, filepath.Join(vectorsDir, name), &f)
	if f.Format != format || f.SpecVersion != SpecVersion {
		t.Fatalf("%s: format %q, spec version %q", name, f.Format, f.SpecVersion)
	}
	if f.RegistryVer != "" && f.RegistryVer != RegistryVersion {
		t.Fatalf("%s: registry version %q, library %q", name, f.RegistryVer, RegistryVersion)
	}
	return f.Vectors
}

func TestKeysFileIsConsistent(t *testing.T) {
	keys := loadTestKeys(t)
	leftOut := 0
	for name, e := range keys {
		if e.leftOut(t) {
			// The recorded key ID still follows spec section 8.2.
			suite, _ := SignatureSuiteByID(parseID16(t, e.SignatureSuite))
			if computeKeyID(keyKindSigner, suite.id, unhex(t, e.PublicKey), nil).String() != e.KeyID {
				t.Errorf("%s: key ID differs", name)
			}
			leftOut++
			continue
		}
		if e.signer {
			k := keys.signerKey(t, name)
			if hex.EncodeToString(k.PublicKey().Encoded()) != e.PublicKey || k.KeyID().String() != e.KeyID {
				t.Errorf("%s: public key or key ID differs", name)
			}
			continue
		}
		k := keys.recipient(t, name)
		if hex.EncodeToString(k.PublicKey().Encoded()) != e.PublicKey || k.KeyID().String() != e.KeyID {
			t.Errorf("%s: public key or key ID differs", name)
		}
		// The public key alone gives the same key ID.
		pub, err := NewRecipientPublicKey(k.Suite(), unhex(t, e.PublicKey), k.PublicKey().PSKIdentifier())
		if err != nil || pub.KeyID() != k.KeyID() {
			t.Errorf("%s: public key round trip: %v", name, err)
		}
	}
	if len(keys) != 10 || leftOut != 2 {
		t.Errorf("expected 10 keys, 2 of them of S-0x0002; found %d and %d", len(keys), leftOut)
	}
}

// decryptAll decrypts through the streaming API and checks completion.
func decryptAll(d *Decryptor, src io.Reader) ([]byte, *Reader, error) {
	r, err := d.Decrypt(src)
	if err != nil {
		return nil, nil, err
	}
	pt, err := io.ReadAll(r)
	if err != nil {
		return nil, r, err
	}
	if !r.Complete() {
		return nil, r, errors.New("reader ended without completing")
	}
	return pt, r, nil
}

// replayRandom serves object_id and the DEK (ADR 0023), then fails.
func replayRandom(parts ...[]byte) io.Reader {
	return bytes.NewReader(bytes.Join(parts, nil))
}

func mlkemDerand(ek *mlkem.EncapsulationKey1024, m []byte) ([]byte, []byte, error) {
	return mlkemtest.Encapsulate1024(ek, m)
}

// ikmEScript serves a vector's stanza ikmE values in order.
func ikmEScript(t *testing.T, values []string) func() ([]byte, error) {
	i := 0
	return func() ([]byte, error) {
		if i >= len(values) {
			return nil, errors.New("ikmE script exhausted")
		}
		v := unhex(t, values[i])
		i++
		return v, nil
	}
}

func TestKnownAnswerVectors(t *testing.T) {
	keys := loadTestKeys(t)
	vectors := loadVectors[katVector](t, "kat.json", "post-kat")
	if len(vectors) != 17 {
		t.Fatalf("expected 17 known-answer vectors, found %d", len(vectors))
	}
	rebuilt := 0
	for _, v := range vectors {
		t.Run(v.ID, func(t *testing.T) {
			object, pt := unhex(t, v.Object), unhex(t, v.Plaintext)
			d := NewDecryptor(keys.provider(t, v.DecryptWith...)).WithPolicy(mustPolicy(t, v.Policy))

			// Decrypt, in one piece and through a source that trickles.
			for _, src := range []io.Reader{bytes.NewReader(object), newTrickleReader(object)} {
				got, r, err := decryptAll(d, src)
				if err != nil {
					t.Fatalf("decrypt: %v", err)
				}
				if !bytes.Equal(got, pt) {
					t.Fatal("plaintext differs")
				}
				signer, ok := r.VerifiedSigner()
				if v.Signer != nil {
					if !ok || signer != keys.keyID(t, *v.Signer) {
						t.Fatal("signer not verified")
					}
				} else if ok {
					t.Fatal("unsigned object reports a signer")
				}
			}
			if got, err := d.DecryptBytes(object); err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("DecryptBytes: %v", err)
			}

			// The intermediate values of spec section 6.
			info, err := InspectBytes(object)
			if err != nil {
				t.Fatal(err)
			}
			im := v.Intermediates
			objectID, dek := unhex(t, v.Inputs.ObjectID), unhex(t, v.Inputs.DEK)
			if !bytes.Equal(info.ObjectID, objectID) || info.ChunkSizeExp != v.ChunkSizeExp || int(info.FormatMajor) != v.FormatMajor {
				t.Fatal("header fields differ from the inputs")
			}
			oc := objectContext(info.ContentSuite.ID(), objectID, uint8(v.ChunkSizeExp))
			hOC := objectContextHash(oc)
			kHdr := headerKey(dek, objectID, info.FormatMajor, 48)
			kBody := bodyKey(dek, objectID, info.ContentSuite.ID(), 32)
			for _, c := range []struct {
				what string
				got  []byte
				want string
			}{
				{"object_context", oc, im.ObjectContext},
				{"object_context_hash", hOC, im.ObjectContextHash},
				{"stanza_info", stanzaInfo(hOC), im.StanzaInfo},
				{"k_hdr", kHdr, im.KHdr},
				{"k_body", kBody, im.KBody},
				{"header_mac (on the wire)", object[im.HeaderLength-48 : im.HeaderLength], im.HeaderMAC},
				{"header_mac (computed)", headerMAC(kHdr, object[:im.HeaderLength-48]), im.HeaderMAC},
			} {
				if hex.EncodeToString(c.got) != c.want {
					t.Errorf("%s: got %x, want %s", c.what, c.got, c.want)
				}
			}
			if info.HeaderLength != im.HeaderLength {
				t.Errorf("header length %d, want %d", info.HeaderLength, im.HeaderLength)
			}
			if len(v.Inputs.StanzaIKME) != len(info.Recipients) {
				t.Errorf("%d ikmE values for %d stanzas", len(v.Inputs.StanzaIKME), len(info.Recipients))
			}

			// The body, re-encrypted from the DEK and object_id, byte for byte.
			footer := 0
			if info.SignatureSuite != nil {
				footer = info.SignatureSuite.SignatureLength()
			}
			body := object[im.HeaderLength : len(object)-footer]
			var buf bytes.Buffer
			bw := &bodyWriter{dst: &buf, aead: newBodyAEAD(kBody), hOC: hOC, chunkSize: 1 << v.ChunkSizeExp,
				maxChunks: info.ContentSuite.MaxChunks(), buf: make([]byte, 0, 1<<v.ChunkSizeExp)}
			if _, err := bw.Write(pt); err != nil {
				t.Fatal(err)
			}
			if err := bw.Close(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buf.Bytes(), body) {
				t.Error("body re-encryption differs")
			}
			if im.SignatureMessage != nil {
				hh := sha512.Sum384(object[:im.HeaderLength])
				hb := sha512.Sum384(body)
				if hex.EncodeToString(append(hh[:], hb[:]...)) != *im.SignatureMessage {
					t.Error("signature message differs")
				}
			}

			// Rebuild the whole object where Go can derandomize every input
			// (ADR 0033): unsigned objects whose stanzas are all W-0x0002.
			allPSK := true
			for _, r := range info.Recipients {
				allPSK = allPSK && r.WrapSuite == WrapMLKEM1024P384PSK
			}
			if !allPSK || v.Signer != nil {
				return
			}
			var exts []extension
			for _, e := range v.Extensions {
				exts = append(exts, extension{number: e.Number, critical: e.Critical, value: unhex(t, e.Value)})
			}
			e, err := NewEncryptor(keys.provider(t, v.Recipients...), keys.keyIDs(t, v.Recipients),
				WithChunkSizeExp(v.ChunkSizeExp), WithFormatVersion(info.Format), withHooks(&hooks{
					random:        replayRandom(objectID, dek),
					ikmE:          ikmEScript(t, v.Inputs.StanzaIKME),
					mlkemDerand:   mlkemDerand,
					extensions:    exts,
					allowAnyState: true, // fixtures may use format 1 (ADR 0041)
				}))
			if err != nil {
				t.Fatal(err)
			}
			again, err := e.EncryptBytes(pt)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(again, object) {
				t.Fatal("re-encryption from the recorded inputs differs")
			}
			rebuilt++
		})
	}
	if rebuilt != 3 {
		t.Errorf("rebuilt %d objects byte for byte, expected the 3 unsigned W-0x0002 vectors", rebuilt)
	}
}

func TestNegativeVectors(t *testing.T) {
	keys := loadTestKeys(t)
	vectors := loadVectors[negativeVector](t, "negative.json", "post-negative")
	if len(vectors) != 47 {
		t.Fatalf("expected 47 negative vectors, found %d", len(vectors))
	}
	counts := map[string]int{}
	for _, v := range vectors {
		counts[v.ExpectedError]++
		t.Run(v.ID, func(t *testing.T) {
			object := unhex(t, v.Object)
			d := NewDecryptor(keys.provider(t, v.DecryptWith...)).WithPolicy(mustPolicy(t, v.Policy))
			check := func(how string, err error) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s: decrypted an invalid object", how)
				}
				if KindOf(err).String() != v.ExpectedError {
					t.Fatalf("%s: got %v, want %s", how, err, v.ExpectedError)
				}
				var e *Error
				if !errors.As(err, &e) || errors.Unwrap(err) != nil {
					t.Fatalf("%s: the error must be one of the four, with no cause", how)
				}
			}
			got, err := d.DecryptBytes(object)
			check("in memory", err)
			if got != nil {
				t.Fatalf("DecryptBytes returned %d bytes with the error", len(got))
			}
			_, _, err = decryptAll(d, newTrickleReader(object))
			check("trickle", err)
		})
	}
	want := map[string]int{"format": 24, "authentication": 17, "policy": 4, "key-unavailable": 2}
	for k, n := range want {
		if counts[k] != n {
			t.Errorf("%s vectors: %d, want %d", k, counts[k], n)
		}
	}
}

func TestUpgradeVectors(t *testing.T) {
	keys := loadTestKeys(t)
	vectors := loadVectors[upgradeVector](t, "upgrade.json", "post-upgrade")
	ops := map[string]int{}
	rebuilt := map[string]int{} // upgraded objects rebuilt byte for byte, by operation
	for _, v := range vectors {
		ops[v.Operation]++
		t.Run(v.ID, func(t *testing.T) {
			pt, source, expected := unhex(t, v.Plaintext), unhex(t, v.Source), unhex(t, v.Expected)
			got, err := NewDecryptor(keys.provider(t, v.DecryptWith...)).
				WithPolicy(mustPolicy(t, v.SourcePolicy)).DecryptBytes(source)
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("source: %v", err)
			}
			if len(v.ExpectedWith) == 0 {
				t.Fatal("no expected_with keys")
			}
			reader := NewDecryptor(keys.provider(t, v.ExpectedWith...)).WithPolicy(mustPolicy(t, v.ExpectedPolicy))
			got, r, err := decryptAll(reader, bytes.NewReader(expected))
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("expected: %v", err)
			}
			if s, ok := r.VerifiedSigner(); (v.Signer != nil) != ok || (ok && s != keys.keyID(t, *v.Signer)) {
				t.Fatal("expected object's signer not verified as recorded")
			}

			held := append(append([]string{}, v.DecryptWith...), v.NewRecipients...)
			var signer KeyID
			if v.Signer != nil {
				held = append(held, *v.Signer)
				signer = keys.keyID(t, *v.Signer)
			}
			u := NewUpgrader(keys.provider(t, held...)).WithSourcePolicy(mustPolicy(t, v.SourcePolicy))
			// Fixtures may use format 1 and withdrawn suites (ADR 0041).
			u.hooks = &hooks{allowAnyState: true}
			footer := func(obj []byte) int {
				info, err := InspectBytes(obj)
				if err != nil {
					t.Fatal(err)
				}
				if info.SignatureSuite == nil {
					return 0
				}
				return info.SignatureSuite.SignatureLength()
			}
			body := func(obj []byte) []byte {
				info, _ := InspectBytes(obj)
				return obj[info.HeaderLength : len(obj)-footer(obj)]
			}

			var out []byte
			switch v.Operation {
			case "rewrap":
				// Go cannot derandomize the target suites' encapsulation (ADR
				// 0033), so compare everything but the stanzas, the MAC and
				// the signature.
				if out, err = u.RewrapBytes(source, keys.keyIDs(t, v.NewRecipients), signer); err != nil {
					t.Fatalf("rewrap: %v", err)
				}
				src, oh := mustParse(t, source), mustParse(t, out)
				if !bytes.Equal(src.raw[:src.contentHeaderEnd], oh.raw[:oh.contentHeaderEnd]) {
					t.Fatal("preamble and content header not copied byte for byte")
				}
				if !bytes.Equal(body(source), body(out)) || !bytes.Equal(body(out), body(expected)) {
					t.Fatal("body not copied byte for byte")
				}
			case "transform":
				// Deterministic except for the signature randomness, which Go
				// does not take: everything before the footer must match.
				if v.TargetFormatMajor == nil {
					t.Fatal("no target_format_major")
				}
				target, ok := FormatVersionByMajor(uint16(*v.TargetFormatMajor))
				if !ok {
					t.Fatal("unregistered target format version")
				}
				if out, err = u.TransformBytes(source, target, signer); err != nil {
					t.Fatalf("transform: %v", err)
				}
				f := footer(out)
				if len(out) != len(expected) || !bytes.Equal(out[:len(out)-f], expected[:len(expected)-f]) {
					t.Fatal("transform differs from the expected object before the footer")
				}
				if f == 0 {
					if !bytes.Equal(out, expected) {
						t.Fatal("unsigned transform differs from the expected object")
					}
					rebuilt["transform"]++
				}
			case "reencrypt":
				if v.TargetFormatMajor == nil || v.ChunkSizeExp == nil || v.ContentSuite == nil {
					t.Fatal("reencrypt vector without target_format_major, chunk_size_exp or content_suite")
				}
				target, ok := FormatVersionByMajor(uint16(*v.TargetFormatMajor))
				if !ok {
					t.Fatal("unregistered target format version")
				}
				cs, ok := ContentSuiteByID(parseID16(t, *v.ContentSuite))
				if !ok {
					t.Fatal("unregistered content suite")
				}
				u.hooks.random = replayRandom(unhex(t, v.Inputs.ObjectID), unhex(t, v.Inputs.DEK))
				u.hooks.ikmE = ikmEScript(t, v.Inputs.StanzaIKME)
				u.hooks.mlkemDerand = mlkemDerand
				opts := []EncryptOption{WithFormatVersion(target), WithContentSuite(cs), WithChunkSizeExp(*v.ChunkSizeExp)}
				if v.Signer != nil {
					opts = append(opts, WithSigner(signer))
				}
				if out, err = u.ReencryptBytes(source, keys.keyIDs(t, v.NewRecipients), opts...); err != nil {
					t.Fatalf("reencrypt: %v", err)
				}
				// The body depends only on the DEK, object_id and plaintext.
				if !bytes.Equal(body(out), body(expected)) {
					t.Fatal("re-encrypted body differs from the expected object")
				}
				oh, eh := mustParse(t, out), mustParse(t, expected)
				if !bytes.Equal(oh.raw[:oh.contentHeaderEnd], eh.raw[:eh.contentHeaderEnd]) {
					t.Fatal("preamble or content header differs from the expected object")
				}
				allPSK := true
				for _, s := range oh.stanzas {
					allPSK = allPSK && s.suite == WrapMLKEM1024P384PSK
				}
				if allPSK && v.Signer == nil {
					if !bytes.Equal(out, expected) {
						t.Fatal("re-encrypt from the recorded inputs differs")
					}
					rebuilt["reencrypt"]++
				}
			default:
				t.Fatalf("unknown operation %s", v.Operation)
			}
			// Whatever this library wrote reads back like the expected object.
			if got, err := reader.DecryptBytes(out); err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("this library's upgraded object: %v", err)
			}
			wantInfo, _ := InspectBytes(expected)
			gotInfo, _ := InspectBytes(out)
			if gotInfo.FormatMajor != wantInfo.FormatMajor || len(gotInfo.Recipients) != len(wantInfo.Recipients) ||
				gotInfo.SignerKeyID != wantInfo.SignerKeyID || gotInfo.HeaderLength != wantInfo.HeaderLength {
				t.Fatal("format, recipients, signer or header length differ from the expected object")
			}
			for i := range wantInfo.Recipients {
				if gotInfo.Recipients[i] != wantInfo.Recipients[i] {
					t.Fatal("stanza order or key IDs differ from the expected object")
				}
			}
		})
	}
	want := map[string]int{"rewrap": 5, "transform": 6, "reencrypt": 3}
	if len(vectors) != 14 {
		t.Errorf("expected 14 upgrade vectors, found %d", len(vectors))
	}
	for op, n := range want {
		if ops[op] != n {
			t.Errorf("%s vectors: %d, want %d", op, ops[op], n)
		}
	}
	// Byte for byte where ADR 0033 allows: the unsigned transforms, and the
	// unsigned re-encrypt whose stanzas are all W-0x0002.
	if rebuilt["transform"] != 4 || rebuilt["reencrypt"] != 1 {
		t.Errorf("rebuilt %v byte for byte, expected 4 transforms and 1 re-encrypt", rebuilt)
	}
}

func mustParse(t *testing.T, object []byte) *header {
	t.Helper()
	h, err := parseHeader(bytes.NewReader(object))
	if err != nil {
		t.Fatal(err)
	}
	return h
}
