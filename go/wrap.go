// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/wolpert/post/go/internal/hpkepsk"
)

// hooks are the test-only settings of ADR 0023 and ADR 0033. They live in
// unexported fields that only _test.go files of this package can set, so no
// production build can select deterministic randomness or a test-only suite.
type hooks struct {
	// random supplies object_id and then the DEK. Nil means crypto/rand.
	random io.Reader
	// ikmE supplies each W-0x0002 stanza's encapsulation randomness, and
	// mlkemDerand the derandomized ML-KEM it needs (crypto/mlkem/mlkemtest).
	// Both nil means randomized encapsulation.
	ikmE        func() ([]byte, error)
	mlkemDerand hpkepsk.MLKEMEncapsulateDerand
	// allowTestOnly lets writers use test-only and experimental suites.
	allowTestOnly bool
	// extensions are raw content-header extensions to write.
	extensions []extension
}

func (h *hooks) randomReader() io.Reader {
	if h != nil && h.random != nil {
		return h.random
	}
	return rand.Reader
}

func (h *hooks) testOnlyAllowed() bool { return h != nil && h.allowTestOnly }

// checkWritable applies the writer rule of spec section 7.1: writers produce
// only Active suites, and test-only or experimental suites only in tests.
func checkWritable(id uint16, state SuiteState, testOnly bool, h *hooks, what fmt.Stringer) error {
	if state != StateActive {
		return fmt.Errorf("post: %v is %v; writers produce only Active suites", what, state)
	}
	if (testOnly || isExperimentalID(id)) && !h.testOnlyAllowed() {
		return fmt.Errorf("post: %v is test only", what)
	}
	return nil
}

// recipient is a resolved recipient of a writer.
type recipient struct {
	key *RecipientPublicKey
	psk *PreSharedKey
}

// checkRecipientIDs checks the shape of a recipient list: 1 to 64 distinct
// key IDs.
func checkRecipientIDs(ids []KeyID) ([]KeyID, error) {
	if len(ids) < 1 || len(ids) > maxRecipients {
		return nil, errors.New("post: an object has 1 to 64 recipients")
	}
	out := slices.Clone(ids)
	slices.SortFunc(out, compareKeyIDs)
	for i, id := range out {
		if id.IsZero() {
			return nil, errors.New("post: zero recipient key ID")
		}
		if i > 0 && out[i-1] == id {
			return nil, errors.New("post: duplicate recipient key ID")
		}
	}
	return out, nil
}

// resolveRecipients resolves sorted recipient key IDs and checks the writer
// rules, including one security class per object.
func resolveRecipients(p KeyProvider, ids []KeyID, h *hooks) ([]recipient, error) {
	out := make([]recipient, 0, len(ids))
	class := 0
	for _, id := range ids {
		k, err := p.RecipientPublicKey(id)
		if err != nil || k == nil {
			return nil, fmt.Errorf("post: the key provider has no public key for %v", id)
		}
		if k.KeyID() != id {
			return nil, fmt.Errorf("post: the key provider returned a key with another key ID for %v", id)
		}
		s := k.Suite()
		if err := checkWritable(s.id, s.state, s.testOnly, h, s); err != nil {
			return nil, err
		}
		if class != 0 && class != s.securityClass {
			return nil, errors.New("post: every recipient of an object must have the same security class")
		}
		class = s.securityClass
		r := recipient{key: k}
		if s.psk {
			psk, err := p.PreSharedKey(id)
			if err != nil || !psk.usable() {
				return nil, fmt.Errorf("post: the key provider has no PSK for %v", id)
			}
			r.psk = psk
		}
		out = append(out, r)
	}
	return out, nil
}

// resolveSigner resolves a signing key and checks that its suite may be
// written.
func resolveSigner(p KeyProvider, id KeyID, h *hooks) (*SignerPrivateKey, error) {
	k, err := p.SignerPrivateKey(id)
	if err != nil || k == nil || k.public == nil || k.key == nil {
		return nil, fmt.Errorf("post: the key provider has no signing key for %v", id)
	}
	if k.KeyID() != id {
		return nil, fmt.Errorf("post: the key provider returned a signing key with another key ID for %v", id)
	}
	s := k.Suite()
	if err := checkWritable(s.id, s.state, s.testOnly, h, s); err != nil {
		return nil, err
	}
	return k, nil
}

// sealStanzas seals the DEK to each recipient (spec section 6.4), in the
// order given (key ID order).
func sealStanzas(recipients []recipient, dek, info []byte, h *hooks) ([]stanza, error) {
	out := make([]stanza, 0, len(recipients))
	for _, r := range recipients {
		s := r.key.suite
		keyID := r.key.keyID
		aad := stanzaAAD(s.id, []byte(keyID.b))
		var enc, sealed []byte
		if s.psk {
			var ctx *hpkepsk.Context
			var err error
			if h != nil && h.ikmE != nil && h.mlkemDerand != nil {
				ikmE, ierr := h.ikmE()
				if ierr != nil {
					return nil, ierr
				}
				enc, ctx, err = hpkepsk.SetupPSKSDerand(r.key.pskKey, info, r.psk.b, []byte(keyID.b), ikmE, h.mlkemDerand)
			} else {
				enc, ctx, err = hpkepsk.SetupPSKS(r.key.pskKey, info, r.psk.b, []byte(keyID.b))
			}
			if err != nil {
				return nil, errors.New("post: sealing a stanza failed")
			}
			sealed, err = ctx.Seal(aad, dek)
			ctx.Clear()
			if err != nil {
				return nil, errors.New("post: sealing a stanza failed")
			}
		} else {
			_, kdf, aead, err := hpkeSuite(s)
			if err != nil {
				return nil, err
			}
			var sender *hpke.Sender
			enc, sender, err = hpke.NewSender(r.key.hpkeKey, kdf, aead, info)
			if err != nil {
				return nil, errors.New("post: sealing a stanza failed")
			}
			if sealed, err = sender.Seal(aad, dek); err != nil {
				return nil, errors.New("post: sealing a stanza failed")
			}
		}
		if len(enc) != s.encLength || len(sealed) != s.sealedDEKLength {
			return nil, errors.New("post: the HPKE provider returned unexpected lengths")
		}
		out = append(out, stanza{suite: s, keyID: keyID, enc: enc, sealed: sealed})
	}
	return out, nil
}

// openStanza opens one stanza with a held private key (and PSK). It returns
// nil on any failure.
func openStanza(st stanza, k *RecipientPrivateKey, psk *PreSharedKey, info []byte) (dek []byte) {
	defer func() {
		if recover() != nil {
			dek = nil
		}
	}()
	aad := stanzaAAD(st.suite.id, []byte(st.keyID.b))
	if st.suite.psk {
		if k.pskKey == nil || !psk.usable() {
			return nil
		}
		ctx, err := hpkepsk.SetupPSKR(st.enc, k.pskKey, info, psk.b, []byte(st.keyID.b))
		if err != nil {
			return nil
		}
		defer ctx.Clear()
		d, err := ctx.Open(aad, st.sealed)
		if err != nil {
			return nil
		}
		return d
	}
	if k.hpkeKey == nil {
		return nil
	}
	_, kdf, aead, err := hpkeSuite(st.suite)
	if err != nil {
		return nil
	}
	r, err := hpke.NewRecipient(st.enc, k.hpkeKey, kdf, aead, info)
	if err != nil {
		return nil
	}
	d, err := r.Open(aad, st.sealed)
	if err != nil {
		return nil
	}
	return d
}
