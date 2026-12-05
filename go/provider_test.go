// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

// Provider conformance (ADR 0022, ADR 0033): the standard-library primitives
// this library calls, checked against the shared upstream vectors in
// tools/provider-vectors/data. W-0x0002's own implementation is checked in
// internal/hpkepsk.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
)

func hexEq(t *testing.T, what string, got []byte, want string) {
	t.Helper()
	if hex.EncodeToString(got) != strings.ToLower(want) {
		t.Errorf("%s: got %x, want %s", what, got, want)
	}
}

// TestProviderHPKE checks crypto/hpke against the draft-ietf-hpke-pq-05
// vectors for KEMs 0x0042, 0x0050 and 0x0051 on the recipient side: key
// derivation, key expansion, every encryption and every export. Go cannot
// derandomize crypto/hpke's sender, so the sender side is covered by round
// trips and the interop matrix.
func TestProviderHPKE(t *testing.T) {
	var f struct {
		Vectors []struct {
			Mode        int    `json:"mode"`
			KEMID       uint16 `json:"kem_id"`
			KDFID       uint16 `json:"kdf_id"`
			AEADID      uint16 `json:"aead_id"`
			Info        string `json:"info"`
			IKMR        string `json:"ikmR"`
			SKRm        string `json:"skRm"`
			PKRm        string `json:"pkRm"`
			Enc         string `json:"enc"`
			Encryptions []struct {
				AAD string `json:"aad"`
				CT  string `json:"ct"`
				PT  string `json:"pt"`
			} `json:"encryptions"`
			Exports []struct {
				Context string `json:"exporter_context"`
				L       int    `json:"L"`
				Value   string `json:"exported_value"`
			} `json:"exports"`
		}
	}
	loadJSON(t, filepath.Join(providerVectorsDir, "hpke-pq-05.json"), &f)
	seen := map[uint16]bool{}
	for _, v := range f.Vectors {
		seen[v.KEMID] = true
		kem, err := hpke.NewKEM(v.KEMID)
		if err != nil {
			t.Fatal(err)
		}
		kdf, err := hpke.NewKDF(v.KDFID)
		if err != nil {
			t.Fatal(err)
		}
		aead, err := hpke.NewAEAD(v.AEADID)
		if err != nil {
			t.Fatal(err)
		}
		derived, err := kem.DeriveKeyPair(unhex(t, v.IKMR))
		if err != nil {
			t.Fatal(err)
		}
		skBytes, err := derived.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		hexEq(t, "skRm", skBytes, v.SKRm)
		sk, err := kem.NewPrivateKey(unhex(t, v.SKRm))
		if err != nil {
			t.Fatal(err)
		}
		hexEq(t, "pkRm", sk.PublicKey().Bytes(), v.PKRm)
		if _, err := kem.NewPublicKey(unhex(t, v.PKRm)); err != nil {
			t.Fatal(err)
		}
		r, err := hpke.NewRecipient(unhex(t, v.Enc), sk, kdf, aead, unhex(t, v.Info))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range v.Encryptions {
			pt, err := r.Open(unhex(t, e.AAD), unhex(t, e.CT))
			if err != nil {
				t.Fatalf("KEM 0x%04x: %v", v.KEMID, err)
			}
			hexEq(t, "pt", pt, e.PT)
		}
		for _, x := range v.Exports {
			got, err := r.Export(string(unhex(t, x.Context)), x.L)
			if err != nil {
				t.Fatal(err)
			}
			hexEq(t, "export", got, x.Value)
		}
	}
	for _, kem := range []uint16{0x0042, 0x0050, 0x0051} {
		if !seen[kem] {
			t.Errorf("no vector for KEM 0x%04x", kem)
		}
	}
}

// TestProviderMLDSA checks crypto/mldsa against the NIST ACVP ML-DSA-87
// vectors: key generation from the seed, and signature verification with
// contexts (including the vectors that must fail). The sigGen vectors give
// expanded private keys, which crypto/mldsa cannot load; signing is covered
// by the signed known-answer vector (verification of Java's signatures) and
// round trips.
func TestProviderMLDSA(t *testing.T) {
	var f struct {
		KeyGen []struct {
			Seed string `json:"seed"`
			PK   string `json:"pk"`
		} `json:"keyGen"`
		SigVer []struct {
			TestPassed bool   `json:"testPassed"`
			PK         string `json:"pk"`
			Message    string `json:"message"`
			Context    string `json:"context"`
			Signature  string `json:"signature"`
		} `json:"sigVer"`
	}
	loadJSON(t, filepath.Join(providerVectorsDir, "mldsa87-acvp.json"), &f)
	for _, k := range f.KeyGen {
		sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), unhex(t, k.Seed))
		if err != nil {
			t.Fatal(err)
		}
		hexEq(t, "pk", sk.PublicKey().Bytes(), k.PK)
	}
	failing := 0
	for i, v := range f.SigVer {
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), unhex(t, v.PK))
		if err != nil {
			t.Fatal(err)
		}
		err = mldsa.Verify(pk, unhex(t, v.Message), unhex(t, v.Signature), &mldsa.Options{Context: string(unhex(t, v.Context))})
		if (err == nil) != v.TestPassed {
			t.Errorf("sigVer %d: verify %v, expected pass %v", i, err, v.TestPassed)
		}
		if !v.TestPassed {
			failing++
		}
	}
	if len(f.KeyGen) != 3 || len(f.SigVer) != 6 || failing == 0 {
		t.Fatalf("unexpected vector counts: %d keyGen, %d sigVer, %d failing", len(f.KeyGen), len(f.SigVer), failing)
	}
}

// TestProviderSymmetric checks HKDF-SHA-384, HMAC-SHA-384 and AES-256-GCM
// against Wycheproof.
func TestProviderSymmetric(t *testing.T) {
	var hk struct {
		Tests []struct {
			IKM, Salt, Info, OKM, Result string
			Size                         int
		} `json:"tests"`
	}
	loadJSON(t, filepath.Join(providerVectorsDir, "wycheproof-hkdf-sha384.json"), &hk)
	for _, c := range hk.Tests {
		okm, err := hkdf.Key(sha512.New384, unhex(t, c.IKM), unhex(t, c.Salt), string(unhex(t, c.Info)), c.Size)
		if c.Result == "valid" {
			if err != nil {
				t.Fatal(err)
			}
			hexEq(t, "okm", okm, c.OKM)
		} else if err == nil && hex.EncodeToString(okm) == c.OKM {
			t.Errorf("HKDF accepted an invalid case (size %d)", c.Size)
		}
	}

	var hm struct {
		Tests []struct {
			Key, Msg, Tag, Result string
			TagSize               int
		} `json:"tests"`
	}
	loadJSON(t, filepath.Join(providerVectorsDir, "wycheproof-hmac-sha384.json"), &hm)
	for _, c := range hm.Tests {
		m := hmac.New(sha512.New384, unhex(t, c.Key))
		m.Write(unhex(t, c.Msg))
		ok := hmac.Equal(m.Sum(nil)[:c.TagSize/8], unhex(t, c.Tag))
		if ok != (c.Result == "valid") {
			t.Errorf("HMAC tag size %d: match %v, result %s", c.TagSize, ok, c.Result)
		}
	}

	var gcm struct {
		Tests []struct {
			Key, IV, AAD, Msg, CT, Tag, Result string
		} `json:"tests"`
	}
	loadJSON(t, filepath.Join(providerVectorsDir, "wycheproof-aes-256-gcm.json"), &gcm)
	for _, c := range gcm.Tests {
		block, err := aes.NewCipher(unhex(t, c.Key))
		if err != nil {
			t.Fatal(err)
		}
		g, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		sealed := append(unhex(t, c.CT), unhex(t, c.Tag)...)
		pt, err := g.Open(nil, unhex(t, c.IV), sealed, unhex(t, c.AAD))
		if c.Result == "valid" {
			if err != nil || !bytes.Equal(pt, unhex(t, c.Msg)) {
				t.Errorf("AES-GCM valid case: %v", err)
			}
			if got := g.Seal(nil, unhex(t, c.IV), unhex(t, c.Msg), unhex(t, c.AAD)); !bytes.Equal(got, sealed) {
				t.Error("AES-GCM seal differs")
			}
		} else if err == nil {
			t.Error("AES-GCM opened an invalid case")
		}
	}
	if len(hk.Tests) != 83 || len(hm.Tests) != 174 || len(gcm.Tests) != 66 {
		t.Fatalf("unexpected Wycheproof counts: %d, %d, %d", len(hk.Tests), len(hm.Tests), len(gcm.Tests))
	}
}
