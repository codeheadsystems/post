// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bytes"
	"crypto/cipher"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"io"
)

// Encryptor writes post objects (spec section 7.1). It is safe for
// concurrent use; each Encrypt call writes one object with a fresh DEK and
// object_id.
type Encryptor struct {
	keys         KeyProvider
	recipients   []KeyID // sorted
	format       *FormatVersion
	content      *ContentSuite
	chunkSizeExp int
	signer       KeyID
	extensions   []extension // raw extensions to write (re-encrypt copies the source's)
	hooks        *hooks
}

// EncryptOption configures an Encryptor.
type EncryptOption func(*Encryptor) error

// WithChunkSizeExp sets the chunk size to 2^exp bytes of plaintext (12 to 20
// for C-0x0001; the default is 16, 64 KiB).
func WithChunkSizeExp(exp int) EncryptOption {
	return func(e *Encryptor) error {
		e.chunkSizeExp = exp
		return nil
	}
}

// WithContentSuite sets the content suite (default: the registry's default).
func WithContentSuite(s *ContentSuite) EncryptOption {
	return func(e *Encryptor) error {
		e.content = s
		return nil
	}
}

// WithFormatVersion sets the format version to write (default: the registry's
// default, format 0). The writer rules apply (spec section 7.1): format 1 is
// test-only until 1.0 (ADR 0039), so production writers refuse it.
func WithFormatVersion(f *FormatVersion) EncryptOption {
	return func(e *Encryptor) error {
		e.format = f
		return nil
	}
}

// WithSigner signs every object with the signing key that the key provider
// holds for id (spec section 10).
func WithSigner(id KeyID) EncryptOption {
	return func(e *Encryptor) error {
		if id.IsZero() {
			return errors.New("post: zero signer key ID")
		}
		e.signer = id
		return nil
	}
}

// withHooks sets the test-only hooks (ADR 0023). Only tests can call it.
func withHooks(h *hooks) EncryptOption {
	return func(e *Encryptor) error {
		e.hooks = h
		return nil
	}
}

// NewEncryptor returns an Encryptor for the recipients with these key IDs,
// whose public keys (and PSKs, for PSK suites) the key provider holds.
func NewEncryptor(keys KeyProvider, recipients []KeyID, opts ...EncryptOption) (*Encryptor, error) {
	ids, err := checkRecipientIDs(recipients)
	if err != nil {
		return nil, err
	}
	e := &Encryptor{keys: keys, recipients: ids, format: defaultFormatVersion(), content: defaultContentSuite()}
	e.chunkSizeExp = e.content.chunkSizeExpDefault
	for _, o := range opts {
		if err := o(e); err != nil {
			return nil, err
		}
	}
	if !slicesContainsContent(e.content) {
		return nil, errors.New("post: not a registered content suite")
	}
	if !implementsContentSuite(e.content.id) {
		return nil, fmt.Errorf("post: %v is not supported by this library", e.content)
	}
	if !isRegisteredFormat(e.format) {
		return nil, errors.New("post: not a registered format version")
	}
	if e.chunkSizeExp < e.content.chunkSizeExpMin || e.chunkSizeExp > e.content.chunkSizeExpMax {
		return nil, fmt.Errorf("post: %v allows chunk size exponents %d to %d", e.content,
			e.content.chunkSizeExpMin, e.content.chunkSizeExpMax)
	}
	return e, nil
}

func slicesContainsContent(s *ContentSuite) bool {
	for _, c := range contentSuites {
		if c == s {
			return true
		}
	}
	return false
}

// written is what Encrypt prepared: the header, and the keys to write the body.
type written struct {
	header []byte
	aead   cipher.AEAD
	hOC    []byte
	signer *SignerPrivateKey
}

// prepare resolves the keys, draws object_id and the DEK, seals the stanzas
// and builds the header.
func (e *Encryptor) prepare() (*written, error) {
	cs := e.content
	if err := checkFormatWritable(e.format, e.hooks); err != nil {
		return nil, err
	}
	if err := checkWritable(cs.id, cs.state, cs.testOnly, e.hooks, cs); err != nil {
		return nil, err
	}
	recipients, err := resolveRecipients(e.keys, e.recipients, e.hooks)
	if err != nil {
		return nil, err
	}
	var signer *SignerPrivateKey
	if !e.signer.IsZero() {
		if signer, err = resolveSigner(e.keys, e.signer, e.hooks); err != nil {
			return nil, err
		}
	}

	rnd := e.hooks.randomReader()
	objectID := make([]byte, objectIDLength)
	if _, err := io.ReadFull(rnd, objectID); err != nil {
		return nil, errors.New("post: the random source failed")
	}
	dek := make([]byte, cs.dekLength)
	defer clear0(dek)
	if _, err := io.ReadFull(rnd, dek); err != nil {
		return nil, errors.New("post: the random source failed")
	}

	h := &header{format: e.format, content: cs, objectID: objectID, chunkSizeExp: uint8(e.chunkSizeExp)}
	h.extensions = e.extensions
	if h.extensions == nil && e.hooks != nil {
		h.extensions = e.hooks.extensions
	}
	hOC := objectContextHash(objectContext(cs.id, objectID, h.chunkSizeExp))
	if h.stanzas, err = sealStanzas(recipients, dek, stanzaInfo(hOC), e.hooks); err != nil {
		return nil, err
	}
	if signer != nil {
		h.sigSuite, h.signerKeyID = signer.Suite(), signer.KeyID()
	}
	head := encodeHead(h)
	kHdr := headerKey(dek, objectID, e.format.major, cs.headerMACLength)
	header := append(head, headerMAC(kHdr, head)...)
	clear0(kHdr)
	if len(header) > maxHeaderLength {
		return nil, errors.New("post: the header exceeds 262144 bytes")
	}
	kBody := bodyKey(dek, objectID, cs.id, cs.bodyKeyLength)
	aead := newBodyAEAD(kBody)
	clear0(kBody)
	return &written{header: header, aead: aead, hOC: hOC, signer: signer}, nil
}

// Encrypt starts a new object: it writes the header to dst and returns a
// writer for the plaintext. Close the writer to write the final chunk and
// any signature; it does not close dst. If any write fails, the output is
// incomplete and must be discarded.
func (e *Encryptor) Encrypt(dst io.Writer) (io.WriteCloser, error) {
	w, err := e.prepare()
	if err != nil {
		return nil, err
	}
	if _, err := dst.Write(w.header); err != nil {
		return nil, err
	}
	bw := &bodyWriter{dst: dst, aead: w.aead, hOC: w.hOC, chunkSize: 1 << e.chunkSizeExp,
		maxChunks: e.content.maxChunks, header: w.header, signer: w.signer, major: e.format.major}
	if w.signer != nil {
		bw.bodyHash = sha512.New384()
	}
	bw.buf = make([]byte, 0, bw.chunkSize)
	return bw, nil
}

// EncryptBytes encrypts a plaintext held in memory.
func (e *Encryptor) EncryptBytes(plaintext []byte) ([]byte, error) {
	var out bytes.Buffer
	w, err := e.Encrypt(&out)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// bodyWriter encrypts the body chunk by chunk (spec section 7.1). A full
// chunk is written as non-final only once more plaintext follows.
type bodyWriter struct {
	dst       io.Writer
	aead      cipher.AEAD
	hOC       []byte
	chunkSize int
	maxChunks uint64
	index     uint64
	buf       []byte
	out       []byte
	header    []byte
	signer    *SignerPrivateKey
	major     uint16 // format_major, for the signature context
	bodyHash  hash.Hash
	closed    bool
	err       error
}

func (w *bodyWriter) emit(final bool) error {
	if w.index >= w.maxChunks {
		return errors.New("post: the plaintext exceeds the chunk limit")
	}
	w.out = w.aead.Seal(w.out[:0], chunkNonce(w.index, final), w.buf, w.hOC)
	if _, err := w.dst.Write(w.out); err != nil {
		return err
	}
	if w.bodyHash != nil {
		w.bodyHash.Write(w.out)
	}
	clear(w.buf)
	w.buf = w.buf[:0]
	w.index++
	return nil
}

// Write encrypts plaintext.
func (w *bodyWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if w.closed {
		return 0, errors.New("post: write after close")
	}
	n := 0
	for len(p) > 0 {
		if len(w.buf) == w.chunkSize {
			if err := w.emit(false); err != nil {
				w.err = err
				return n, err
			}
		}
		k := min(w.chunkSize-len(w.buf), len(p))
		w.buf = append(w.buf, p[:k]...)
		p = p[k:]
		n += k
	}
	return n, nil
}

// abort erases the buffered plaintext and fails the writer for good, so that
// no final chunk is ever written (re-encrypt after a source failure).
func (w *bodyWriter) abort(err error) {
	clear(w.buf)
	w.buf = w.buf[:0]
	if w.err == nil {
		w.err = err
	}
}

// Close writes the final chunk and, for a signed object, the signature.
func (w *bodyWriter) Close() error {
	if w.err != nil {
		return w.err
	}
	if w.closed {
		return nil
	}
	w.closed = true
	if err := w.emit(true); err != nil {
		w.err = err
		return err
	}
	if w.signer != nil {
		hh := sha512.Sum384(w.header)
		msg := append(hh[:], w.bodyHash.Sum(nil)...)
		sig, err := w.signer.key.Sign(nil, msg, &mldsa.Options{Context: signatureContext(w.major)})
		if err != nil {
			w.err = errors.New("post: signing failed")
			return w.err
		}
		if len(sig) != w.signer.Suite().signatureLength {
			w.err = errors.New("post: the signature provider returned an unexpected length")
			return w.err
		}
		if _, err := w.dst.Write(sig); err != nil {
			w.err = err
			return err
		}
	}
	return nil
}
