// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bytes"
	"errors"
	"io"
)

// Decryptor reads post objects (spec section 7.2). It is safe for
// concurrent use; each Decrypt call reads one object.
type Decryptor struct {
	keys   KeyProvider
	policy Policy
}

// NewDecryptor returns a Decryptor that takes keys from keys and applies
// DefaultPolicy.
func NewDecryptor(keys KeyProvider) *Decryptor {
	return &Decryptor{keys: keys, policy: DefaultPolicy()}
}

// WithPolicy returns a copy of d that applies p.
func (d *Decryptor) WithPolicy(p Policy) *Decryptor {
	c := *d
	c.policy = p
	return &c
}

// Decrypt reads and authenticates the header of the object in src and
// returns a Reader for its plaintext. Header-level failures (format, policy,
// no usable key, a stanza or header MAC that does not authenticate, a missing
// verification key under a policy that requires signatures) are returned
// here; body failures are returned by Reader.Read.
//
// Every failure is ErrFormat, ErrPolicy, ErrKeyUnavailable or
// ErrAuthentication, except that an error from src itself is returned
// unchanged, and Reader.Read returns ErrClosed when called after Close (a
// usage error that says nothing about the object).
func (d *Decryptor) Decrypt(src io.Reader) (*Reader, error) {
	or, err := openObject(src, d.keys, d.policy)
	if err != nil {
		return nil, err
	}
	return &Reader{or: or, info: newHeaderInfo(or.h)}, nil
}

// DecryptBytes decrypts a whole object held in memory. It returns the
// plaintext only if the whole object, including any verified signature,
// authenticates; on any failure it returns nil and erases what it had read.
func (d *Decryptor) DecryptBytes(object []byte) ([]byte, error) {
	r, err := d.Decrypt(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	pt, err := io.ReadAll(r)
	if err != nil {
		clear(pt)
		return nil, err
	}
	return pt, nil
}

// Reader returns the plaintext of one object. It never returns plaintext from
// a chunk whose tag has not verified, and it returns io.EOF only after the
// final chunk and, if the reader verifies it, the signature have verified.
// Plaintext returned before io.EOF may be a prefix of the object's plaintext
// and is not yet authenticated by the signer; act on complete or signed
// content only after io.EOF.
type Reader struct {
	or       *objectReader
	info     *HeaderInfo
	pt       []byte
	complete bool
	closed   bool
	err      error
}

// Read implements io.Reader.
func (r *Reader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, ErrClosed
	}
	for len(r.pt) == 0 {
		if r.complete {
			return 0, io.EOF
		}
		if r.err != nil {
			return 0, r.err
		}
		pt, _, final, err := r.or.next()
		if err != nil {
			r.err = err
			return 0, err
		}
		r.pt = pt
		if final {
			r.complete = true
			r.or.close()
		}
	}
	n := copy(p, r.pt)
	r.pt = r.pt[n:]
	return n, nil
}

// Complete reports whether the final chunk, and any signature the reader
// verifies, have verified: the whole plaintext is authentic.
func (r *Reader) Complete() bool { return r.complete }

// VerifiedSigner returns the key ID of the signer whose signature verified,
// once Complete is true. It reports false for unsigned objects and for
// signed objects whose verification key the key provider does not hold.
func (r *Reader) VerifiedSigner() (KeyID, bool) {
	if !r.complete || r.or.verified.IsZero() {
		return KeyID{}, false
	}
	return r.or.verified, true
}

// Header returns what the (authenticated) header says.
func (r *Reader) Header() *HeaderInfo { return r.info }

// Close erases the reader's keys and buffered plaintext. It does not close
// the source. Read returns ErrClosed afterwards, even if the object was
// complete, so that a closed reader never looks like a fully read one.
func (r *Reader) Close() error {
	clear(r.or.pt)
	clear(r.pt)
	r.pt = nil
	r.or.close()
	r.closed = true
	return nil
}

// ErrClosed is returned by Reader.Read after Close. It is a usage error, not
// one of the four error types: it says nothing about the object.
var ErrClosed = errors.New("post: read after close")
