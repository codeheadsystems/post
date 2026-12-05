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

type upgradeVector struct {
	ID             string   `json:"id"`
	Operation      string   `json:"operation"`
	SourcePolicy   string   `json:"source_policy"`
	DecryptWith    []string `json:"decrypt_with"`
	NewRecipients  []string `json:"new_recipients"`
	Signer         *string  `json:"signer"`
	ExpectedPolicy string   `json:"expected_policy"`
	Plaintext      string   `json:"plaintext"`
	Source         string   `json:"source"`
	Expected       string   `json:"expected"`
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
	for name, e := range keys {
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
	if len(keys) != 8 {
		t.Errorf("expected 8 keys, found %d", len(keys))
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
	if len(vectors) != 15 {
		t.Fatalf("expected 15 known-answer vectors, found %d", len(vectors))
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
			if !bytes.Equal(info.ObjectID, objectID) || info.ChunkSizeExp != v.ChunkSizeExp {
				t.Fatal("header fields differ from the inputs")
			}
			oc := objectContext(info.ContentSuite.ID(), objectID, uint8(v.ChunkSizeExp))
			hOC := objectContextHash(oc)
			kHdr := headerKey(dek, objectID, 0, 48)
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
				WithChunkSizeExp(v.ChunkSizeExp), withHooks(&hooks{
					random:      replayRandom(objectID, dek),
					ikmE:        ikmEScript(t, v.Inputs.StanzaIKME),
					mlkemDerand: mlkemDerand,
					extensions:  exts,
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
		t.Errorf("rebuilt %d objects byte for byte, expected the 3 W-0x0002 vectors", rebuilt)
	}
}

func TestNegativeVectors(t *testing.T) {
	keys := loadTestKeys(t)
	vectors := loadVectors[negativeVector](t, "negative.json", "post-negative")
	if len(vectors) != 44 {
		t.Fatalf("expected 44 negative vectors, found %d", len(vectors))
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
	want := map[string]int{"format": 24, "authentication": 15, "policy": 3, "key-unavailable": 2}
	for k, n := range want {
		if counts[k] != n {
			t.Errorf("%s vectors: %d, want %d", k, counts[k], n)
		}
	}
}

func TestUpgradeVectors(t *testing.T) {
	keys := loadTestKeys(t)
	vectors := loadVectors[upgradeVector](t, "upgrade.json", "post-upgrade")
	if len(vectors) != 3 {
		t.Fatalf("expected 3 upgrade vectors, found %d", len(vectors))
	}
	for _, v := range vectors {
		t.Run(v.ID, func(t *testing.T) {
			if v.Operation != "rewrap" {
				t.Fatalf("unknown operation %s", v.Operation)
			}
			pt, source, expected := unhex(t, v.Plaintext), unhex(t, v.Source), unhex(t, v.Expected)
			got, err := NewDecryptor(keys.provider(t, v.DecryptWith...)).
				WithPolicy(mustPolicy(t, v.SourcePolicy)).DecryptBytes(source)
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("source: %v", err)
			}
			readers := []string{v.NewRecipients[0]}
			if v.Signer != nil {
				readers = append(readers, *v.Signer)
			}
			reader := NewDecryptor(keys.provider(t, readers...)).WithPolicy(mustPolicy(t, v.ExpectedPolicy))
			if got, err := reader.DecryptBytes(expected); err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("expected: %v", err)
			}

			// Re-wrap with this library; Go cannot derandomize the target
			// suite's encapsulation, so compare everything but the stanzas,
			// the MAC and the signature.
			all := append(append([]string{}, v.DecryptWith...), v.NewRecipients...)
			var signer KeyID
			if v.Signer != nil {
				all = append(all, *v.Signer)
				signer = keys.keyID(t, *v.Signer)
			}
			out, err := NewUpgrader(keys.provider(t, all...)).WithSourcePolicy(mustPolicy(t, v.SourcePolicy)).
				RewrapBytes(source, keys.keyIDs(t, v.NewRecipients), signer)
			if err != nil {
				t.Fatalf("rewrap: %v", err)
			}
			for _, obj := range [][]byte{out, expected} {
				if got, err := reader.DecryptBytes(obj); err != nil || !bytes.Equal(got, pt) {
					t.Fatalf("re-wrapped object: %v", err)
				}
			}
			before, _ := InspectBytes(source)
			after, _ := InspectBytes(out)
			want, _ := InspectBytes(expected)
			srcHeader := mustParse(t, source)
			outHeader := mustParse(t, out)
			if !bytes.Equal(srcHeader.raw[:srcHeader.contentHeaderEnd], outHeader.raw[:outHeader.contentHeaderEnd]) {
				t.Fatal("preamble and content header not copied byte for byte")
			}
			if len(after.Recipients) != len(want.Recipients) {
				t.Fatal("recipient count differs")
			}
			for i := range want.Recipients {
				if after.Recipients[i] != want.Recipients[i] {
					t.Fatal("stanza order or key IDs differ from the expected object")
				}
			}
			if (after.SignatureSuite == nil) != (want.SignatureSuite == nil) || after.SignerKeyID != want.SignerKeyID {
				t.Fatal("signature declaration differs")
			}
			body := func(obj []byte, info *HeaderInfo) []byte {
				f := 0
				if info.SignatureSuite != nil {
					f = info.SignatureSuite.SignatureLength()
				}
				return obj[info.HeaderLength : len(obj)-f]
			}
			if !bytes.Equal(body(source, before), body(out, after)) || !bytes.Equal(body(out, after), body(expected, want)) {
				t.Fatal("body not copied byte for byte")
			}
			if after.HeaderLength != want.HeaderLength || len(out) != len(expected) {
				t.Fatal("lengths differ from the expected object")
			}
		})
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
