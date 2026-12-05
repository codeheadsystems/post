// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package hpkepsk

// Run: go test -run '^$' -fuzz '^FuzzOpenPSK$' -fuzztime 3m ./internal/hpkepsk

import (
	"bytes"
	"sync"
	"testing"
)

var openFuzz struct {
	once                               sync.Once
	sk                                 *PrivateKey
	enc, ct, info, psk, pskID, aad, pt []byte
}

func openFuzzSetup(t testing.TB) {
	openFuzz.once.Do(func() {
		var f struct{ Vectors []crossVector }
		load(t, "hpke-psk-cross-check.json", &f)
		for _, v := range f.Vectors {
			if v.KEMID != KEMID {
				continue
			}
			sk, err := NewPrivateKey(unhex(t, v.SKRm))
			if err != nil {
				t.Fatal(err)
			}
			openFuzz.sk = sk
			openFuzz.enc = unhex(t, v.Enc)
			openFuzz.ct = unhex(t, v.CT)
			openFuzz.info = unhex(t, v.Info)
			openFuzz.psk = unhex(t, v.PSK)
			openFuzz.pskID = unhex(t, v.PSKID)
			openFuzz.aad = unhex(t, v.AAD)
			openFuzz.pt = unhex(t, v.PT)
		}
		if openFuzz.sk == nil {
			t.Fatal("no 0x0051 cross-check vector")
		}
	})
}

// FuzzOpenPSK opens fuzzed (enc, ciphertext) pairs under a fixed W-0x0002
// key and PSK: either a mutation of a real pair (XOR into it) or raw bytes.
// Findings: a panic, or a successful open of anything but the real pair.
func FuzzOpenPSK(f *testing.F) {
	openFuzzSetup(f)
	f.Add([]byte{0})
	f.Add([]byte{1})
	f.Add(append([]byte{1}, make([]byte, EncSize)...))
	f.Add(append(append([]byte{0}, openFuzz.enc...), openFuzz.ct...))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 1 {
			return
		}
		var enc, ct []byte
		if data[0]&1 == 1 {
			// Mutate the real pair.
			pair := append(bytes.Clone(openFuzz.enc), openFuzz.ct...)
			for i := 1; i < len(data) && i-1 < len(pair); i++ {
				pair[i-1] ^= data[i]
			}
			enc, ct = pair[:EncSize], pair[EncSize:]
		} else {
			rest := data[1:]
			n := min(len(rest), EncSize)
			enc, ct = rest[:n], rest[n:]
		}
		c, err := SetupPSKR(enc, openFuzz.sk, openFuzz.info, openFuzz.psk, openFuzz.pskID)
		if err != nil {
			return
		}
		pt, err := c.Open(openFuzz.aad, ct)
		if err != nil {
			return
		}
		if !bytes.Equal(enc, openFuzz.enc) || !bytes.Equal(ct, openFuzz.ct) || !bytes.Equal(pt, openFuzz.pt) {
			t.Fatalf("opened a pair other than the real one")
		}
	})
}
