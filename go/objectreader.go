// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bufio"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"hash"
	"io"
)

// objectReader implements decryption (spec section 7.2): it parses and
// authenticates the header, recovers the DEK, and then returns the body one
// authenticated chunk at a time. It is shared by Decryptor and Upgrader.
type objectReader struct {
	src *bufio.Reader
	h   *header

	dek  []byte // kept for re-wrap; erased by close
	aead cipher.AEAD
	hOC  []byte

	chunkSize int
	tagLen    int
	footerLen int
	maxChunks uint64
	index     uint64

	verifyKey *SignerPublicKey // nil: the signature is not verified
	bodyHash  hash.Hash        // SHA-384 of the body, when verifying
	verified  KeyID

	buf     []byte // read-ahead buffer, capacity chunkSize + tag + footer + 1
	n       int    // valid bytes in buf
	pending int    // bytes of the last returned chunk, dropped by the next call
	eof     bool
	pt      []byte // plaintext of the last chunk (reused)

	done bool
	err  error // sticky
}

// publicError maps an internal error to what the API returns: one of the four
// errors, or the underlying reader's own I/O error unchanged.
func publicError(err error) error {
	var io errIO
	if errors.As(err, &io) {
		return io.err
	}
	if KindOf(err) != 0 {
		return err
	}
	return ErrFormat // unreachable: every internal failure is one of the above
}

// openObject parses the header, applies the policy, finds the DEK and
// prepares body decryption. Every error is one of the four errors or an I/O
// error of src.
func openObject(src io.Reader, keys KeyProvider, policy Policy) (*objectReader, error) {
	br, ok := src.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(src, 16*1024)
	}
	h, err := parseHeader(br)
	if err != nil {
		return nil, publicError(err)
	}
	if err := policy.check(h); err != nil {
		return nil, err
	}

	cs := h.content
	hOC := objectContextHash(objectContext(cs.id, h.objectID, h.chunkSizeExp))
	info := stanzaInfo(hOC)
	head := h.raw[:h.macOffset]

	var dek []byte
	tried := false
	for _, st := range h.stanzas {
		k := readerRecipientKey(keys, st.keyID, st.suite)
		if k == nil {
			continue
		}
		var psk *PreSharedKey
		if st.suite.psk {
			if psk = readerPSK(keys, st.keyID); psk == nil {
				continue
			}
		}
		tried = true
		d := openStanza(st, k, psk, info)
		if len(d) != cs.dekLength {
			clear0(d)
			continue
		}
		kHdr := headerKey(d, h.objectID, h.format.major, cs.headerMACLength)
		ok := hmac.Equal(headerMAC(kHdr, head), h.mac)
		clear0(kHdr)
		if ok {
			dek = d
			break
		}
		clear0(d)
	}
	if dek == nil {
		if tried {
			return nil, ErrAuthentication
		}
		return nil, ErrKeyUnavailable
	}

	r := &objectReader{src: br, h: h, dek: dek, hOC: hOC, tagLen: cs.tagLength, maxChunks: cs.maxChunks}
	if h.sigSuite != nil {
		r.footerLen = h.sigSuite.signatureLength
		if k := readerSignerKey(keys, h.signerKeyID, h.sigSuite); k != nil {
			r.verifyKey = k
			r.bodyHash = sha512.New384()
		} else if policy.requireSignature {
			r.close()
			return nil, ErrKeyUnavailable
		}
	}
	kBody := bodyKey(dek, h.objectID, cs.id, cs.bodyKeyLength)
	r.aead = newBodyAEAD(kBody)
	clear0(kBody)
	r.chunkSize = 1 << h.chunkSizeExp
	r.buf = make([]byte, r.chunkSize+r.tagLen+r.footerLen+1)
	return r, nil
}

// fill reads until at least need bytes are buffered or the input ends.
func (r *objectReader) fill(need int) error {
	for r.n < need && !r.eof {
		m, err := r.src.Read(r.buf[r.n:need])
		r.n += m
		if err == io.EOF {
			r.eof = true
		} else if err != nil {
			return errIO{err}
		}
	}
	return nil
}

func (r *objectReader) fail(err error) error {
	r.err = publicError(err)
	r.close()
	return r.err
}

// next decrypts the next chunk. It returns the chunk's plaintext and its wire
// bytes (both valid until the next call) and whether it was the final chunk;
// io.EOF after the final chunk. The final chunk is returned only after the
// signature, if verified, has verified.
func (r *objectReader) next() (pt, wire []byte, final bool, err error) {
	if r.err != nil {
		return nil, nil, false, r.err
	}
	if r.done {
		return nil, nil, false, io.EOF
	}
	if r.pending > 0 {
		// Drop the last chunk. What follows it is at most footer + 1 bytes,
		// because fill stops at a full chunk + footer + 1.
		r.n = copy(r.buf, r.buf[r.pending:r.n])
		r.pending = 0
	}
	full := r.chunkSize + r.tagLen
	if err := r.fill(full + r.footerLen + 1); err != nil {
		return nil, nil, false, r.fail(err)
	}
	var chunk, footer []byte
	if r.n > full+r.footerLen {
		chunk = r.buf[:full]
	} else {
		final = true
		if r.n < r.footerLen+r.tagLen {
			return nil, nil, false, r.fail(ErrAuthentication) // truncated
		}
		chunk = r.buf[:r.n-r.footerLen]
		footer = r.buf[r.n-r.footerLen : r.n]
		if r.index > 0 && len(chunk) == r.tagLen {
			return nil, nil, false, r.fail(ErrAuthentication) // empty final chunk after others
		}
	}
	if r.index >= r.maxChunks {
		return nil, nil, false, r.fail(ErrAuthentication)
	}
	r.pt, err = r.aead.Open(r.pt[:0], chunkNonce(r.index, final), chunk, r.hOC)
	if err != nil {
		return nil, nil, false, r.fail(ErrAuthentication)
	}
	if r.bodyHash != nil {
		r.bodyHash.Write(chunk)
	}
	if final {
		if r.verifyKey != nil {
			hh := sha512.Sum384(r.h.raw)
			msg := append(hh[:], r.bodyHash.Sum(nil)...)
			opts := &mldsa.Options{Context: signatureContext(r.h.format.major)}
			if mldsa.Verify(r.verifyKey.key, msg, footer, opts) != nil {
				clear(r.pt)
				return nil, nil, false, r.fail(ErrAuthentication)
			}
			r.verified = r.verifyKey.keyID
		}
		r.done = true
		return r.pt, chunk, true, nil
	}
	r.pending = full
	r.index++
	return r.pt, chunk, false, nil
}

// close erases the DEK. The AES-GCM key schedule inside r.aead cannot be
// erased in Go.
func (r *objectReader) close() {
	clear0(r.dek)
	r.dek = nil
}
