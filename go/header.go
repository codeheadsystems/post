// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"encoding/binary"
	"errors"
	"io"
)

// extension is one content-header extension (spec section 5.4, ADR 0030).
type extension struct {
	number   uint16
	critical bool
	value    []byte
}

// stanza seals the DEK to one recipient (spec section 5.5).
type stanza struct {
	suite  *WrapSuite
	keyID  KeyID
	enc    []byte
	sealed []byte
}

// header is a parsed header. raw holds every header byte exactly as read
// (magic through header MAC): MACs and signatures are computed over raw,
// never over a re-encoding.
type header struct {
	raw              []byte
	format           *FormatVersion
	content          *ContentSuite
	objectID         []byte
	chunkSizeExp     uint8
	extensions       []extension
	contentHeaderEnd int // offset just after the extensions
	stanzas          []stanza
	recipientsEnd    int             // offset of the signature declaration
	sigSuite         *SignatureSuite // nil: unsigned
	signerKeyID      KeyID
	macOffset        int
	mac              []byte
}

// errIO marks an error from the underlying reader (not an object failure);
// it carries the original error, which is returned unchanged.
type errIO struct{ err error }

func (e errIO) Error() string { return e.err.Error() }

// headerReader reads header fields, keeps the raw bytes, and enforces the
// header size limit before reading (spec section 5.10).
type headerReader struct {
	r   io.Reader
	raw []byte
}

func (h *headerReader) read(n int) ([]byte, error) {
	if len(h.raw)+n > maxHeaderLength {
		return nil, ErrFormat
	}
	start := len(h.raw)
	h.raw = append(h.raw, make([]byte, n)...)
	if _, err := io.ReadFull(h.r, h.raw[start:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrFormat // a header that ends before its MAC
		}
		return nil, errIO{err}
	}
	return h.raw[start:], nil
}

func (h *headerReader) u8() (uint8, error) {
	b, err := h.read(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (h *headerReader) u16() (uint16, error) {
	b, err := h.read(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

// keyID reads key_id_length (1 to 255) and the key ID.
func (h *headerReader) keyID() (KeyID, error) {
	n, err := h.u8()
	if err != nil {
		return KeyID{}, err
	}
	if n == 0 {
		return KeyID{}, ErrFormat
	}
	b, err := h.read(int(n))
	if err != nil {
		return KeyID{}, err
	}
	return KeyID{string(b)}, nil
}

// parseHeader reads and strictly validates a header (spec sections 5.3 to
// 5.11). It returns ErrFormat for any malformed header and errIO for an
// error from r itself. It reads exactly the header's bytes from r.
func parseHeader(r io.Reader) (*header, error) {
	hr := &headerReader{r: r, raw: make([]byte, 0, 4096)}
	h := &header{}

	// Preamble.
	m, err := hr.read(4)
	if err != nil {
		return nil, err
	}
	if m[0] != magic0 || m[1] != magic1 || m[2] != magic2 || m[3] != magic3 {
		return nil, ErrFormat
	}
	major, err := hr.u16()
	if err != nil {
		return nil, err
	}
	fv, ok := FormatVersionByMajor(major)
	if !ok {
		return nil, ErrFormat // a format version this library does not implement
	}
	h.format = fv

	// Content header.
	csID, err := hr.u16()
	if err != nil {
		return nil, err
	}
	cs, ok := ContentSuiteByID(csID)
	if !ok {
		return nil, ErrFormat
	}
	h.content = cs
	oid, err := hr.read(objectIDLength)
	if err != nil {
		return nil, err
	}
	h.objectID = oid
	if h.chunkSizeExp, err = hr.u8(); err != nil {
		return nil, err
	}
	if int(h.chunkSizeExp) < cs.chunkSizeExpMin || int(h.chunkSizeExp) > cs.chunkSizeExpMax {
		return nil, ErrFormat
	}
	extCount, err := hr.u8()
	if err != nil {
		return nil, err
	}
	if extCount > maxExtensions {
		return nil, ErrFormat
	}
	var last uint16
	for range extCount {
		typ, err := hr.u16()
		if err != nil {
			return nil, err
		}
		number, critical := typ&0x7fff, typ&0x8000 != 0
		if number == 0 || number <= last {
			return nil, ErrFormat // reserved, duplicate or out of order
		}
		last = number
		if regCritical, registered := registeredExtensionCriticality(number); registered {
			if regCritical != critical {
				return nil, ErrFormat
			}
		} else if critical {
			return nil, ErrFormat // unknown critical extension
		}
		length, err := hr.u16()
		if err != nil {
			return nil, err
		}
		if length > maxExtensionLength {
			return nil, ErrFormat
		}
		value, err := hr.read(int(length))
		if err != nil {
			return nil, err
		}
		h.extensions = append(h.extensions, extension{number: number, critical: critical, value: value})
	}
	h.contentHeaderEnd = len(hr.raw)

	// Recipients.
	count, err := hr.u8()
	if err != nil {
		return nil, err
	}
	if count < 1 || count > maxRecipients {
		return nil, ErrFormat
	}
	for i := range int(count) {
		wID, err := hr.u16()
		if err != nil {
			return nil, err
		}
		suite, ok := WrapSuiteByID(wID)
		if !ok {
			return nil, ErrFormat // an unknown wrap suite rejects the whole object (ADR 0029)
		}
		id, err := hr.keyID()
		if err != nil {
			return nil, err
		}
		if i > 0 && compareKeyIDs(h.stanzas[i-1].keyID, id) >= 0 {
			return nil, ErrFormat // duplicate or out of order
		}
		encLen, err := hr.u16()
		if err != nil {
			return nil, err
		}
		if int(encLen) != suite.encLength {
			return nil, ErrFormat
		}
		enc, err := hr.read(int(encLen))
		if err != nil {
			return nil, err
		}
		sealedLen, err := hr.u16()
		if err != nil {
			return nil, err
		}
		if int(sealedLen) != suite.sealedDEKLength {
			return nil, ErrFormat
		}
		sealed, err := hr.read(int(sealedLen))
		if err != nil {
			return nil, err
		}
		h.stanzas = append(h.stanzas, stanza{suite: suite, keyID: id, enc: enc, sealed: sealed})
	}

	// Signature declaration.
	h.recipientsEnd = len(hr.raw)
	sigID, err := hr.u16()
	if err != nil {
		return nil, err
	}
	if sigID != 0 {
		suite, ok := SignatureSuiteByID(sigID)
		if !ok {
			return nil, ErrFormat
		}
		h.sigSuite = suite
		if h.signerKeyID, err = hr.keyID(); err != nil {
			return nil, err
		}
	}

	// Header MAC.
	h.macOffset = len(hr.raw)
	if h.mac, err = hr.read(cs.headerMACLength); err != nil {
		return nil, err
	}

	// Earlier field slices may point into an older backing array of raw (if
	// append moved it); they still hold the bytes as read.
	h.raw = hr.raw
	return h, nil
}

// encodeHeader encodes the header's fields (spec section 5.2), with h.mac as
// the MAC. For a parsed header it must give exactly h.raw; the fuzz test
// checks that (spec section 5.11: one valid encoding per header).
func encodeHeader(h *header) []byte {
	b := encodeHead(h)
	return append(b, h.mac...)
}

// encodeHead encodes everything the header MAC covers.
func encodeHead(h *header) []byte {
	b := make([]byte, 0, 4096)
	b = append(b, magic0, magic1, magic2, magic3)
	b = binary.BigEndian.AppendUint16(b, h.format.major)
	b = binary.BigEndian.AppendUint16(b, h.content.id)
	b = append(b, h.objectID...)
	b = append(b, h.chunkSizeExp, byte(len(h.extensions)))
	for _, e := range h.extensions {
		t := e.number
		if e.critical {
			t |= 0x8000
		}
		b = binary.BigEndian.AppendUint16(b, t)
		b = binary.BigEndian.AppendUint16(b, uint16(len(e.value)))
		b = append(b, e.value...)
	}
	return appendRecipientsAndSignature(b, h.stanzas, h.sigSuite, h.signerKeyID)
}

// appendRecipientsAndSignature appends the recipients and the signature
// declaration.
func appendRecipientsAndSignature(b []byte, stanzas []stanza, sig *SignatureSuite, signer KeyID) []byte {
	b = append(b, byte(len(stanzas)))
	for _, s := range stanzas {
		b = binary.BigEndian.AppendUint16(b, s.suite.id)
		b = append(b, byte(len(s.keyID.b)))
		b = append(b, s.keyID.b...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(s.enc)))
		b = append(b, s.enc...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(s.sealed)))
		b = append(b, s.sealed...)
	}
	return appendSignatureDeclaration(b, sig, signer)
}

// appendSignatureDeclaration appends the signature declaration (spec section
// 5.6): sig_suite_id 0 for an unsigned object.
func appendSignatureDeclaration(b []byte, sig *SignatureSuite, signer KeyID) []byte {
	if sig == nil {
		return binary.BigEndian.AppendUint16(b, 0)
	}
	b = binary.BigEndian.AppendUint16(b, sig.id)
	b = append(b, byte(len(signer.b)))
	return append(b, signer.b...)
}
