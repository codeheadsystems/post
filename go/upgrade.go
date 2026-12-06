// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
)

// Upgrader upgrades objects with the three operations of spec section 12:
//
//   - Rewrap: new recipient stanzas, a new header MAC and, optionally, a new
//     signature; the preamble, the content header and every body chunk are
//     copied byte for byte.
//   - Transform: another format version (section 12.3); the content header,
//     the stanzas and every body chunk are copied byte for byte, the header
//     MAC and any signature are made for the target version.
//   - Reencrypt: a new object with a fresh DEK and object_id (section 12.4),
//     written exactly as an Encryptor writes one.
//
// The source is read with the source policy (by default UpgradeSourcePolicy)
// and fully authenticated as it is copied, including its signature when the
// key provider holds the verification key. A new signature attests to the
// content, so if the source declares a signature that the key provider cannot
// verify (its verification key is not held), an operation with a new signer
// fails with ErrResignUnverified before writing anything, unless the Upgrader
// was made with WithResigningUnverified (spec section 12.2, ADR 0043).
// Dropping such a signature (no new signer) is allowed. To require every
// source's signature to verify, use a source policy that requires signatures.
//
// If an operation fails after it has started writing, the output is
// incomplete (it never contains a final chunk that verifies) and must be
// discarded. Errors reading the source are ErrFormat, ErrPolicy,
// ErrKeyUnavailable or ErrAuthentication (or src's own I/O error); errors in
// the target (recipients, format version, signer, writer rules) are
// configuration errors.
type Upgrader struct {
	keys                     KeyProvider
	sourcePolicy             Policy
	hooks                    *hooks
	allowResigningUnverified bool
}

// ErrResignUnverified is returned when an upgrade would put a new signature
// on a source whose declared signature cannot be verified with the key
// provider's keys. It is a usage error, not one of the four error types.
var ErrResignUnverified = errors.New("post: the source is signed and its signature cannot be verified with " +
	"the key provider's keys; re-signing it needs WithResigningUnverified")

// NewUpgrader returns an Upgrader that takes keys from keys and reads sources
// under UpgradeSourcePolicy.
func NewUpgrader(keys KeyProvider) *Upgrader {
	return &Upgrader{keys: keys, sourcePolicy: UpgradeSourcePolicy()}
}

// WithResigningUnverified returns a copy of u that may put a new signature on
// a source whose declared signature it cannot verify (spec section 12.2,
// ADR 0043). Without it, such an upgrade fails with ErrResignUnverified: the
// new signature would vouch for content nobody checked.
func (u *Upgrader) WithResigningUnverified() *Upgrader {
	c := *u
	c.allowResigningUnverified = true
	return &c
}

// checkResigning refuses a new signature over an unverifiable source
// signature, before anything is written.
func (u *Upgrader) checkResigning(r *objectReader, resigning bool) error {
	if resigning && r.h.sigSuite != nil && r.verifyKey == nil && !u.allowResigningUnverified {
		return ErrResignUnverified
	}
	return nil
}

// WithSourcePolicy returns a copy of u that reads sources under p.
func (u *Upgrader) WithSourcePolicy(p Policy) *Upgrader {
	c := *u
	c.sourcePolicy = p
	return &c
}

// resolveOptionalSigner resolves the signer, or returns nil for the zero
// KeyID.
func (u *Upgrader) resolveOptionalSigner(signer KeyID) (*SignerPrivateKey, error) {
	if signer.IsZero() {
		return nil, nil
	}
	return resolveSigner(u.keys, signer, u.hooks)
}

// copyBody copies every authenticated chunk of r to dst byte for byte and
// returns the SHA-384 of the body. It erases each chunk's plaintext.
func copyBody(dst io.Writer, r *objectReader) (hash.Hash, error) {
	bodyHash := sha512.New384()
	for {
		pt, wire, final, err := r.next()
		if err != nil {
			return nil, err
		}
		clear(pt)
		if _, err := dst.Write(wire); err != nil {
			return nil, err
		}
		bodyHash.Write(wire)
		if final {
			return bodyHash, nil
		}
	}
}

// writeFooter signs SHA-384(header) || SHA-384(body) with the context of the
// format version and writes the signature (spec section 6.7).
func writeFooter(dst io.Writer, key *SignerPrivateKey, header []byte, bodyHash hash.Hash, major uint16) error {
	hh := sha512.Sum384(header)
	msg := append(hh[:], bodyHash.Sum(nil)...)
	sig, err := key.key.Sign(nil, msg, &mldsa.Options{Context: signatureContext(major)})
	if err != nil || len(sig) != key.Suite().signatureLength {
		return errors.New("post: signing failed")
	}
	_, err = dst.Write(sig)
	return err
}

// finishHeader appends the header MAC (with K_hdr for major) to head and
// checks the header size limit.
func finishHeader(head, dek, objectID []byte, major uint16, cs *ContentSuite) ([]byte, error) {
	kHdr := headerKey(dek, objectID, major, cs.headerMACLength)
	header := append(head, headerMAC(kHdr, head)...)
	clear0(kHdr)
	if len(header) > maxHeaderLength {
		return nil, errors.New("post: the header exceeds 262144 bytes")
	}
	return header, nil
}

// Rewrap re-wraps the object in src to the recipients with these key IDs and
// writes it to dst (spec section 12.2). If signer is not the zero KeyID, the
// output is signed with that key; otherwise it is unsigned. Any signature on
// the source is replaced or dropped, because the header changes. The format
// version is kept.
func (u *Upgrader) Rewrap(dst io.Writer, src io.Reader, recipients []KeyID, signer KeyID) error {
	ids, err := checkRecipientIDs(recipients)
	if err != nil {
		return err
	}
	resolved, err := resolveRecipients(u.keys, ids, u.hooks)
	if err != nil {
		return err
	}
	signKey, err := u.resolveOptionalSigner(signer)
	if err != nil {
		return err
	}

	r, err := openObject(src, u.keys, u.sourcePolicy)
	if err != nil {
		return err
	}
	defer r.close()
	if err := u.checkResigning(r, signKey != nil); err != nil {
		return err
	}
	old := r.h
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
	header, err := finishHeader(head, r.dek, old.objectID, old.format.major, old.content)
	if err != nil {
		return err
	}
	if _, err := dst.Write(header); err != nil {
		return err
	}
	bodyHash, err := copyBody(dst, r)
	if err != nil {
		return err
	}
	if signKey != nil {
		return writeFooter(dst, signKey, header, bodyHash, old.format.major)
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

// Transform moves the object in src to the target format version and writes
// it to dst (spec section 12.3, ADR 0040). It needs only the DEK, which one
// recipient key provides. The content header (with every extension), the
// stanzas and every body chunk are copied byte for byte; the header MAC is
// made with K_hdr for the target version. If signer is not the zero KeyID,
// the output is signed with that key and the target version's signature
// context; otherwise it is unsigned.
//
// The writer rules apply to the target version and the signer only; the
// source's wrap suites and content suite are kept whatever their state. The
// target must differ from the source's version. Format 1 is test-only until
// 1.0 (ADR 0039), so production upgraders refuse it as a target.
func (u *Upgrader) Transform(dst io.Writer, src io.Reader, target *FormatVersion, signer KeyID) error {
	if err := checkFormatWritable(target, u.hooks); err != nil {
		return err
	}
	signKey, err := u.resolveOptionalSigner(signer)
	if err != nil {
		return err
	}

	r, err := openObject(src, u.keys, u.sourcePolicy)
	if err != nil {
		return err
	}
	defer r.close()
	old := r.h
	if old.format == target {
		return fmt.Errorf("post: the object is already in %v", target)
	}
	if err := u.checkResigning(r, signKey != nil); err != nil {
		return err
	}
	// preamble' || content header || stanzas (copied byte for byte) || sig_decl'.
	head := make([]byte, 0, old.macOffset+64)
	head = append(head, magic0, magic1, magic2, magic3)
	head = binary.BigEndian.AppendUint16(head, target.major)
	head = append(head, old.raw[preambleLength:old.recipientsEnd]...)
	var sigSuite *SignatureSuite
	var signerID KeyID
	if signKey != nil {
		sigSuite, signerID = signKey.Suite(), signKey.KeyID()
	}
	head = appendSignatureDeclaration(head, sigSuite, signerID)
	header, err := finishHeader(head, r.dek, old.objectID, target.major, old.content)
	if err != nil {
		return err
	}
	if _, err := dst.Write(header); err != nil {
		return err
	}
	bodyHash, err := copyBody(dst, r)
	if err != nil {
		return err
	}
	if signKey != nil {
		return writeFooter(dst, signKey, header, bodyHash, target.major)
	}
	return nil
}

// TransformBytes transforms an object held in memory.
func (u *Upgrader) TransformBytes(object []byte, target *FormatVersion, signer KeyID) ([]byte, error) {
	var out bytes.Buffer
	if err := u.Transform(&out, bytes.NewReader(object), target, signer); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Reencrypt reads the object in src and writes it to dst as a new object with
// a fresh DEK and object_id (spec section 12.4, ADR 0040), for the recipients
// with these key IDs. The options are those of NewEncryptor: WithSigner,
// WithContentSuite, WithChunkSizeExp and WithFormatVersion; every writer rule
// applies. The source's extensions (registered and unknown non-critical) are
// copied into the new content header as raw entries, in order.
//
// The plaintext flows chunk by chunk from the source, each chunk only after
// its tag has verified. The new object's final chunk (and its signature) is
// written only after the source's final chunk and any verifiable signature
// have verified; if the source fails, the output has no final chunk and no
// reader accepts it.
func (u *Upgrader) Reencrypt(dst io.Writer, src io.Reader, recipients []KeyID, opts ...EncryptOption) error {
	e, err := NewEncryptor(u.keys, recipients, opts...)
	if err != nil {
		return err
	}
	e.hooks = mergeHooks(u.hooks, e.hooks)

	r, err := openObject(src, u.keys, u.sourcePolicy)
	if err != nil {
		return err
	}
	defer r.close()
	if err := u.checkResigning(r, !e.signer.IsZero()); err != nil {
		return err
	}
	e.extensions = make([]extension, 0, len(r.h.extensions))
	for _, x := range r.h.extensions {
		e.extensions = append(e.extensions, extension{number: x.number, critical: x.critical, value: bytes.Clone(x.value)})
	}
	wc, err := e.Encrypt(dst)
	if err != nil {
		return err
	}
	w := wc.(*bodyWriter)
	for {
		pt, _, final, err := r.next()
		if err != nil {
			w.abort(err)
			return err
		}
		_, werr := w.Write(pt)
		clear(pt)
		if werr != nil {
			w.abort(werr)
			return werr
		}
		if final {
			break
		}
	}
	return w.Close()
}

// ReencryptBytes re-encrypts an object held in memory.
func (u *Upgrader) ReencryptBytes(object []byte, recipients []KeyID, opts ...EncryptOption) ([]byte, error) {
	var out bytes.Buffer
	if err := u.Reencrypt(&out, bytes.NewReader(object), recipients, opts...); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// mergeHooks combines an upgrader's hooks with an encryptor's: the
// encryptor's settings win, and the permission switches are combined.
func mergeHooks(up, enc *hooks) *hooks {
	switch {
	case up == nil:
		return enc
	case enc == nil:
		return up
	}
	m := *enc
	m.allowTestOnly = m.allowTestOnly || up.allowTestOnly
	m.allowTestOnlyFormats = m.allowTestOnlyFormats || up.allowTestOnlyFormats
	m.allowAnyState = m.allowAnyState || up.allowAnyState
	if m.random == nil {
		m.random = up.random
	}
	if m.ikmE == nil && m.mlkemDerand == nil {
		m.ikmE, m.mlkemDerand = up.ikmE, up.mlkemDerand
	}
	return &m
}
