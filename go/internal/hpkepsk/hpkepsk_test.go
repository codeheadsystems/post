// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package hpkepsk

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash"
	"os"
	"path/filepath"
	"testing"
)

// The provider vectors of ADR 0022, shared by every library.
// POST_PROVIDER_VECTORS overrides the directory, to check a re-extraction.
var providerDir = func() string {
	if d := os.Getenv("POST_PROVIDER_VECTORS"); d != "" {
		return d
	}
	return filepath.Join("..", "..", "..", "tools", "provider-vectors", "data")
}()

type encryption struct {
	AAD   string `json:"aad"`
	CT    string `json:"ct"`
	Nonce string `json:"nonce"`
	PT    string `json:"pt"`
}

type export struct {
	Context string `json:"exporter_context"`
	L       int    `json:"L"`
	Value   string `json:"exported_value"`
}

type hpkeVector struct {
	Mode           int          `json:"mode"`
	KEMID          uint16       `json:"kem_id"`
	KDFID          uint16       `json:"kdf_id"`
	AEADID         uint16       `json:"aead_id"`
	Info           string       `json:"info"`
	IKME           string       `json:"ikmE"`
	IKMR           string       `json:"ikmR"`
	SKRm           string       `json:"skRm"`
	PKRm           string       `json:"pkRm"`
	Enc            string       `json:"enc"`
	SharedSecret   string       `json:"shared_secret"`
	Key            string       `json:"key"`
	BaseNonce      string       `json:"base_nonce"`
	ExporterSecret string       `json:"exporter_secret"`
	PSK            string       `json:"psk"`
	PSKID          string       `json:"psk_id"`
	Encryptions    []encryption `json:"encryptions"`
	Exports        []export     `json:"exports"`
}

func load(t testing.TB, name string, v any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(providerDir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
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

func eq(t *testing.T, what string, got []byte, want string) {
	t.Helper()
	if hex.EncodeToString(got) != want {
		t.Errorf("%s: got %x, want %s", what, got, want)
	}
}

func mlkemDerand(ek *mlkem.EncapsulationKey1024, m []byte) ([]byte, []byte, error) {
	return mlkemtest.Encapsulate1024(ek, m)
}

// testContext builds a context from a key schedule's outputs, in any mode.
func testContext(t *testing.T, key, baseNonce []byte) *Context {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return &Context{aead: a, baseNonce: baseNonce}
}

// TestDraft05MLKEM1024P384 checks the KEM and the key schedule against the
// draft-ietf-hpke-pq-05 vector for KEM 0x0051 with HKDF-SHA384 and
// AES-256-GCM (base mode): key derivation, derandomized encapsulation,
// decapsulation, the shared secret, the key schedule, every encryption and
// every export (ADR 0026).
func TestDraft05MLKEM1024P384(t *testing.T) {
	var f struct{ Vectors []hpkeVector }
	load(t, "hpke-pq-05.json", &f)
	n := 0
	for _, v := range f.Vectors {
		if v.KEMID != KEMID || v.KDFID != KDFID || v.AEADID != AEADID || v.Mode != ModeBase {
			continue
		}
		n++
		// DeriveKeyPair (from the provider) gives the seed; this package expands it.
		derived, err := hpke.MLKEM1024P384().DeriveKeyPair(unhex(t, v.IKMR))
		if err != nil {
			t.Fatal(err)
		}
		seed, err := derived.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		eq(t, "skRm from ikmR", seed, v.SKRm)
		sk, err := NewPrivateKey(unhex(t, v.SKRm))
		if err != nil {
			t.Fatal(err)
		}
		eq(t, "pkRm", sk.PublicKey().Bytes(), v.PKRm)
		pk, err := NewPublicKey(unhex(t, v.PKRm))
		if err != nil {
			t.Fatal(err)
		}
		eq(t, "pkRm round trip", pk.Bytes(), v.PKRm)

		ss, enc, err := EncapDerand(pk, unhex(t, v.IKME), mlkemDerand)
		if err != nil {
			t.Fatal(err)
		}
		eq(t, "enc", enc, v.Enc)
		eq(t, "shared_secret (encap)", ss, v.SharedSecret)
		ss2, err := sk.Decap(unhex(t, v.Enc))
		if err != nil {
			t.Fatal(err)
		}
		eq(t, "shared_secret (decap)", ss2, v.SharedSecret)

		key, baseNonce, exp, err := KeySchedule(W0002Params, ModeBase, ss, unhex(t, v.Info), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		eq(t, "key", key, v.Key)
		eq(t, "base_nonce", baseNonce, v.BaseNonce)
		eq(t, "exporter_secret", exp, v.ExporterSecret)
		sender := testContext(t, key, baseNonce)
		receiver := testContext(t, key, baseNonce)
		for i, e := range v.Encryptions {
			eq(t, "nonce", sender.nonce(), e.Nonce)
			ct, err := sender.Seal(unhex(t, e.AAD), unhex(t, e.PT))
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "ciphertext", ct, e.CT)
			pt, err := receiver.Open(unhex(t, e.AAD), unhex(t, e.CT))
			if err != nil {
				t.Fatalf("encryption %d: %v", i, err)
			}
			eq(t, "plaintext", pt, e.PT)
		}
		for _, x := range v.Exports {
			got, err := Export(W0002Params, exp, unhex(t, x.Context), x.L)
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "export", got, x.Value)
		}
	}
	if n != 1 {
		t.Fatalf("expected one 0x0051 vector, found %d", n)
	}
}

// dhkemSharedSecret is a test-only oracle for the RFC 9180 DHKEM shared
// secret (section 4.1), so the PSK key schedule can be checked from vectors
// that do not record their shared secret.
func dhkemSharedSecret(t *testing.T, v hpkeVector) ([]byte, bool) {
	t.Helper()
	var curve ecdh.Curve
	var h func() hash.Hash
	var nSecret int
	switch v.KEMID {
	case 0x0010:
		curve, h, nSecret = ecdh.P256(), sha256.New, 32
	case 0x0012:
		curve, h, nSecret = ecdh.P521(), sha512.New, 64
	case 0x0020:
		curve, h, nSecret = ecdh.X25519(), sha256.New, 32
	default:
		return nil, false // X448 (0x0021) is not in Go's standard library
	}
	kem := hpke.DHKEM(curve)
	sk, err := kem.DeriveKeyPair(unhex(t, v.IKMR))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "pkRm", sk.PublicKey().Bytes(), v.PKRm)
	skBytes, err := sk.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := curve.NewPrivateKey(skBytes)
	if err != nil {
		t.Fatal(err)
	}
	pkE, err := curve.NewPublicKey(unhex(t, v.Enc))
	if err != nil {
		t.Fatal(err)
	}
	dh, err := priv.ECDH(pkE)
	if err != nil {
		t.Fatal(err)
	}
	suiteID := binary.BigEndian.AppendUint16([]byte("KEM"), v.KEMID)
	prk, err := hkdf.Extract(h, append(append(append([]byte("HPKE-v1"), suiteID...), "eae_prk"...), dh...), nil)
	if err != nil {
		t.Fatal(err)
	}
	kemContext := append(unhex(t, v.Enc), unhex(t, v.PKRm)...)
	info := binary.BigEndian.AppendUint16(nil, uint16(nSecret))
	info = append(append(append(append(info, "HPKE-v1"...), suiteID...), "shared_secret"...), kemContext...)
	ss, err := hkdf.Expand(h, prk, string(info), nSecret)
	if err != nil {
		t.Fatal(err)
	}
	return ss, true
}

// TestRFC9180PSKKeySchedule checks the PSK-mode key schedule against every
// RFC 9180 PSK vector whose shared secret is known: the base nonce, the AES-GCM
// encryptions and the exports. The shared secret comes from the vector when it
// records one and otherwise from the DHKEM oracle (ADR 0026).
func TestRFC9180PSKKeySchedule(t *testing.T) {
	var f struct{ Vectors []hpkeVector }
	load(t, "rfc9180-psk.json", &f)
	checked, skipped := 0, 0
	for _, v := range f.Vectors {
		if v.Mode != ModePSK {
			t.Fatalf("not a PSK vector: mode %d", v.Mode)
		}
		var ss []byte
		if v.SharedSecret != "" {
			ss = unhex(t, v.SharedSecret)
		} else {
			var ok bool
			if ss, ok = dhkemSharedSecret(t, v); !ok {
				skipped++
				continue
			}
		}
		p := ScheduleParams{KEMID: v.KEMID, KDFID: v.KDFID, AEADID: v.AEADID, Nn: 12}
		switch v.KDFID {
		case 0x0001:
			p.Hash = sha256.New
		case 0x0002:
			p.Hash = sha512.New384
		case 0x0003:
			p.Hash = sha512.New
		default:
			t.Fatalf("unexpected KDF %d", v.KDFID)
		}
		switch v.AEADID {
		case 0x0001:
			p.Nk = 16
		case 0x0002, 0x0003:
			p.Nk = 32
		default:
			t.Fatalf("unexpected AEAD %d", v.AEADID)
		}
		key, baseNonce, exp, err := KeySchedule(p, ModePSK, ss, unhex(t, v.Info), unhex(t, v.PSK), unhex(t, v.PSKID))
		if err != nil {
			t.Fatal(err)
		}
		if v.Key != "" {
			eq(t, "key", key, v.Key)
			eq(t, "base_nonce", baseNonce, v.BaseNonce)
			eq(t, "exporter_secret", exp, v.ExporterSecret)
		}
		eq(t, "first nonce (base_nonce)", baseNonce, v.Encryptions[0].Nonce)
		if v.AEADID != 0x0003 { // ChaCha20-Poly1305 is not in Go's public standard library
			c := testContext(t, key, baseNonce)
			for _, e := range v.Encryptions {
				eq(t, "nonce", c.nonce(), e.Nonce)
				ct, err := c.Seal(unhex(t, e.AAD), unhex(t, e.PT))
				if err != nil {
					t.Fatal(err)
				}
				eq(t, "ciphertext", ct, e.CT)
			}
		}
		for _, x := range v.Exports {
			got, err := Export(p, exp, unhex(t, x.Context), x.L)
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "export", got, x.Value)
		}
		checked++
	}
	t.Logf("RFC 9180 PSK vectors: %d checked, %d skipped (X448 without a recorded shared secret)", checked, skipped)
	if checked < 18 {
		t.Fatalf("only %d PSK vectors checked", checked)
	}
}

type crossVector struct {
	KEMID         uint16 `json:"kem_id"`
	PKRm          string `json:"pkRm"`
	SKRm          string `json:"skRm"`
	Info          string `json:"info"`
	IKME          string `json:"ikmE"`
	PSK           string `json:"psk"`
	PSKID         string `json:"psk_id"`
	Enc           string `json:"enc"`
	AAD           string `json:"aad"`
	PT            string `json:"pt"`
	CT            string `json:"ct"`
	ExportContext string `json:"exporter_context"`
	L             int    `json:"L"`
	ExportedValue string `json:"exported_value"`
}

// TestPSKCrossCheck reproduces the PSK-mode values on which Bouncy Castle
// 1.87, Rust hpke 0.15.2 and hpke-rs 0.8.1 agree (Phase 0): for KEM 0x0051
// through this package end to end, and for KEM 0x0042 through its key
// schedule over standard-library ML-KEM.
func TestPSKCrossCheck(t *testing.T) {
	var f struct{ Vectors []crossVector }
	load(t, "hpke-psk-cross-check.json", &f)
	seen := map[uint16]bool{}
	for _, v := range f.Vectors {
		seen[v.KEMID] = true
		info, psk, pskID := unhex(t, v.Info), unhex(t, v.PSK), unhex(t, v.PSKID)
		switch v.KEMID {
		case KEMID:
			pk, err := NewPublicKey(unhex(t, v.PKRm))
			if err != nil {
				t.Fatal(err)
			}
			enc, s, err := SetupPSKSDerand(pk, info, psk, pskID, unhex(t, v.IKME), mlkemDerand)
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "enc", enc, v.Enc)
			ct, err := s.Seal(unhex(t, v.AAD), unhex(t, v.PT))
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "ct", ct, v.CT)
			x, err := s.Export(unhex(t, v.ExportContext), v.L)
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "export", x, v.ExportedValue)

			sk, err := NewPrivateKey(unhex(t, v.SKRm))
			if err != nil {
				t.Fatal(err)
			}
			r, err := SetupPSKR(unhex(t, v.Enc), sk, info, psk, pskID)
			if err != nil {
				t.Fatal(err)
			}
			pt, err := r.Open(unhex(t, v.AAD), unhex(t, v.CT))
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "pt", pt, v.PT)
			// The wrong PSK must not open.
			bad, err := SetupPSKR(unhex(t, v.Enc), sk, info, bytes.Repeat([]byte{0x5b}, 32), pskID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := bad.Open(unhex(t, v.AAD), unhex(t, v.CT)); err == nil {
				t.Fatal("opened with the wrong PSK")
			}
		case 0x0042:
			dk, err := mlkem.NewDecapsulationKey1024(unhex(t, v.SKRm))
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "pkRm", dk.EncapsulationKey().Bytes(), v.PKRm)
			ss, enc, err := mlkemtest.Encapsulate1024(dk.EncapsulationKey(), unhex(t, v.IKME))
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "enc", enc, v.Enc)
			p := W0002Params
			p.KEMID = 0x0042
			key, baseNonce, exp, err := KeySchedule(p, ModePSK, ss, info, psk, pskID)
			if err != nil {
				t.Fatal(err)
			}
			ct, err := testContext(t, key, baseNonce).Seal(unhex(t, v.AAD), unhex(t, v.PT))
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "ct", ct, v.CT)
			x, err := Export(p, exp, unhex(t, v.ExportContext), v.L)
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "export", x, v.ExportedValue)
		default:
			t.Fatalf("unexpected KEM %d", v.KEMID)
		}
	}
	if !seen[KEMID] || !seen[0x0042] {
		t.Fatalf("missing cross-check vectors: %v", seen)
	}
}

// TestRandomizedRoundTrip seals with production randomness and opens.
func TestRandomizedRoundTrip(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, SeedSize)
	sk, err := NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	psk := bytes.Repeat([]byte{9}, 48)
	enc, s, err := SetupPSKS(sk.PublicKey(), []byte("info"), psk, []byte("id"))
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != EncSize {
		t.Fatalf("enc length %d", len(enc))
	}
	ct, err := s.Seal([]byte("aad"), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := SetupPSKR(enc, sk, []byte("info"), psk, []byte("id"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := r.Open([]byte("aad"), ct)
	if err != nil || string(pt) != "secret" {
		t.Fatalf("round trip: %q %v", pt, err)
	}
	for _, bad := range []struct{ info, psk, id, aad []byte }{
		{[]byte("other"), psk, []byte("id"), []byte("aad")},
		{[]byte("info"), bytes.Repeat([]byte{8}, 48), []byte("id"), []byte("aad")},
		{[]byte("info"), psk, []byte("other"), []byte("aad")},
		{[]byte("info"), psk, []byte("id"), []byte("other")},
	} {
		r, err := SetupPSKR(enc, sk, bad.info, bad.psk, bad.id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Open(bad.aad, ct); err == nil {
			t.Fatal("opened with a wrong input")
		}
	}
	// Malformed enc values fail cleanly.
	for _, e := range [][]byte{nil, enc[:EncSize-1], append(append([]byte{}, enc[:pqCiphertextSize]...), make([]byte, p384PointSize)...)} {
		if _, err := SetupPSKR(e, sk, []byte("info"), psk, []byte("id")); err == nil {
			t.Fatal("accepted a malformed enc")
		}
	}
	// Malformed P-384 parts of enc: a compressed point, an off-curve point
	// and the identity encoding, each padded to the fixed length.
	pointAt := func(point []byte) []byte {
		e := append([]byte{}, enc[:pqCiphertextSize]...)
		return append(e, point...)
	}
	good := enc[pqCiphertextSize:]
	compressed := append([]byte{0x02}, good[1:49]...)
	compressed = append(compressed, make([]byte, p384PointSize-len(compressed))...)
	offCurve := append([]byte{}, good...)
	offCurve[p384PointSize-1] ^= 1
	identity := append([]byte{0x00}, make([]byte, p384PointSize-1)...)
	for name, point := range map[string][]byte{"compressed": compressed, "off-curve": offCurve, "identity": identity} {
		if _, err := SetupPSKR(pointAt(point), sk, []byte("info"), psk, []byte("id")); err == nil {
			t.Fatalf("accepted an enc with a %s P-384 point", name)
		}
	}
	// A flipped ML-KEM ciphertext byte decapsulates (implicit rejection) to
	// another shared secret, so the stanza does not open.
	flipped := append([]byte{}, enc...)
	flipped[10] ^= 1
	if r, err := SetupPSKR(flipped, sk, []byte("info"), psk, []byte("id")); err == nil {
		if _, err := r.Open([]byte("aad"), ct); err == nil {
			t.Fatal("opened with a flipped ML-KEM ciphertext")
		}
	}
	// PSK inputs are required in PSK mode.
	if _, _, err := SetupPSKS(sk.PublicKey(), nil, nil, []byte("id")); err == nil {
		t.Fatal("accepted an empty PSK")
	}
	if _, _, err := SetupPSKS(sk.PublicKey(), nil, psk, nil); err == nil {
		t.Fatal("accepted an empty PSK ID")
	}
}

// TestRejectionSampling checks that a P-384 scalar candidate that is zero or
// not below the group order fails, as draft-irtf-cfrg-concrete-hybrid-kems-03
// section 3.1.1 requires when Nseed = Nscalar.
func TestRejectionSampling(t *testing.T) {
	if _, err := randomScalarP384(make([]byte, 48)); err == nil {
		t.Fatal("accepted the zero scalar")
	}
	if _, err := randomScalarP384(bytes.Repeat([]byte{0xff}, 48)); err == nil {
		t.Fatal("accepted a scalar above the order")
	}
	order, _ := hex.DecodeString("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973")
	if _, err := randomScalarP384(order); err == nil {
		t.Fatal("accepted the group order")
	}
	order[47]--
	if _, err := randomScalarP384(order); err != nil {
		t.Fatal("rejected order - 1")
	}
}
