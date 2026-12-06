// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bytes"
	"io"
)

// HeaderInfo describes a header (spec section 7.3). From Inspect, nothing in
// it is authenticated.
type HeaderInfo struct {
	FormatMajor    uint16
	Format         *FormatVersion // the registered format version of FormatMajor
	ContentSuite   *ContentSuite
	ObjectID       []byte
	ChunkSizeExp   int
	Extensions     []ExtensionInfo
	Recipients     []RecipientInfo
	SignatureSuite *SignatureSuite // nil for an unsigned object
	SignerKeyID    KeyID           // zero for an unsigned object
	HeaderLength   int             // magic through header MAC
}

// ExtensionInfo describes one content-header extension.
type ExtensionInfo struct {
	Number   uint16
	Critical bool
	Length   int
}

// RecipientInfo describes one stanza.
type RecipientInfo struct {
	WrapSuite *WrapSuite
	KeyID     KeyID
}

func newHeaderInfo(h *header) *HeaderInfo {
	info := &HeaderInfo{
		FormatMajor:    h.format.major,
		Format:         h.format,
		ContentSuite:   h.content,
		ObjectID:       bytes.Clone(h.objectID),
		ChunkSizeExp:   int(h.chunkSizeExp),
		SignatureSuite: h.sigSuite,
		SignerKeyID:    h.signerKeyID,
		HeaderLength:   len(h.raw),
	}
	for _, e := range h.extensions {
		info.Extensions = append(info.Extensions, ExtensionInfo{Number: e.number, Critical: e.critical, Length: len(e.value)})
	}
	for _, s := range h.stanzas {
		info.Recipients = append(info.Recipients, RecipientInfo{WrapSuite: s.suite, KeyID: s.keyID})
	}
	return info
}

// Inspect parses a header without keys and without policy (spec section 7.3).
// It rejects whatever a reader's parser rejects, with ErrFormat; an error
// from src itself is returned unchanged. It reads only the header's bytes.
func Inspect(src io.Reader) (*HeaderInfo, error) {
	h, err := parseHeader(src)
	if err != nil {
		return nil, publicError(err)
	}
	return newHeaderInfo(h), nil
}

// InspectBytes inspects the header at the start of an object held in memory.
func InspectBytes(object []byte) (*HeaderInfo, error) {
	return Inspect(bytes.NewReader(object))
}
