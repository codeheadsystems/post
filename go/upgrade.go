// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"io"
)

// Upgrader upgrades objects (spec section 12). This version implements
// re-wrap: new recipient stanzas, a new header MAC and, optionally, a new
// signature, with the preamble, the content header (including unknown
// non-critical extensions) and every body chunk copied byte for byte. Header
// transform and re-encrypt follow in a later phase.
//
// The source is read with the source policy (by default
// UpgradeSourcePolicy) and fully authenticated while it is copied, including
// its signature when the key provider holds the verification key. Re-signing
// attests to the body as read: to require that a signed source's signature
// verifies before re-signing, use a source policy that requires signatures.
type Upgrader struct {
	keys         KeyProvider
	sourcePolicy Policy
	hooks        *hooks
}

// NewUpgrader returns an Upgrader that takes keys from keys and reads sources
// under UpgradeSourcePolicy.
func NewUpgrader(keys KeyProvider) *Upgrader {
	return &Upgrader{keys: keys, sourcePolicy: UpgradeSourcePolicy()}
}

// WithSourcePolicy returns a copy of u that reads sources under p.
func (u *Upgrader) WithSourcePolicy(p Policy) *Upgrader {
	c := *u
	c.sourcePolicy = p
	return &c
}

// Rewrap re-wraps the object in src to the recipients with these key IDs and
// writes it to dst. If signer is not the zero KeyID, the output is signed
// with that key; otherwise it is unsigned. Any signature on the source is
// replaced or dropped, because the header changes.
//
// Errors reading the source are ErrFormat, ErrPolicy, ErrKeyUnavailable or
// ErrAuthentication (or src's own I/O error); errors in the new recipients or
// signer are configuration errors. If Rewrap fails after it has started
// writing, the output is incomplete and must be discarded.
func (u *Upgrader) Rewrap(dst io.Writer, src io.Reader, recipients []KeyID, signer KeyID) error {
	ids, err := checkRecipientIDs(recipients)
	if err != nil {
		return err
	}
	resolved, err := resolveRecipients(u.keys, ids, u.hooks)
	if err != nil {
		return err
	}
	var signKey *SignerPrivateKey
	if !signer.IsZero() {
		if signKey, err = resolveSigner(u.keys, signer, u.hooks); err != nil {
			return err
		}
	}

	r, err := openObject(src, u.keys, u.sourcePolicy)
	if err != nil {
		return err
	}
	defer r.close()
	old := r.h
	cs := old.content
	stanzas, err := sealStanzas(resolved, r.dek, stanzaInfo(r.hOC), u.hooks)
	if err != nil {
		return err
	}
	// The preamble and content header are copied byte for byte.
	head := append([]byte(nil), old.raw[:old.contentHeaderEnd]...)
	var sigSuite *SignatureSuite
	var signerID KeyID
	if signKey != nil {
		sigSuite, signerID = signKey.Suite(), signKey.KeyID()
	}
	head = appendRecipientsAndSignature(head, stanzas, sigSuite, signerID)
	kHdr := headerKey(r.dek, old.objectID, old.format.major, cs.headerMACLength)
	header := append(head, headerMAC(kHdr, head)...)
	clear0(kHdr)
	if len(header) > maxHeaderLength {
		return errors.New("post: the header exceeds 262144 bytes")
	}
	if _, err := dst.Write(header); err != nil {
		return err
	}

	bodyHash := sha512.New384()
	for {
		pt, wire, final, err := r.next()
		if err != nil {
			return err
		}
		clear(pt)
		if _, err := dst.Write(wire); err != nil {
			return err
		}
		bodyHash.Write(wire)
		if final {
			break
		}
	}
	if signKey != nil {
		hh := sha512.Sum384(header)
		msg := append(hh[:], bodyHash.Sum(nil)...)
		sig, err := signKey.key.Sign(nil, msg, &mldsa.Options{Context: signatureContext(old.format.major)})
		if err != nil || len(sig) != sigSuite.signatureLength {
			return errors.New("post: signing failed")
		}
		if _, err := dst.Write(sig); err != nil {
			return err
		}
	}
	return nil
}

// RewrapBytes re-wraps an object held in memory.
func (u *Upgrader) RewrapBytes(object []byte, recipients []KeyID, signer KeyID) ([]byte, error) {
	var out bytes.Buffer
	if err := u.Rewrap(&out, bytes.NewReader(object), recipients, signer); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
