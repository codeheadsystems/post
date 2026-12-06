// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"strconv"
)

// Wire constants (spec section 5).
const (
	magic0, magic1, magic2, magic3 = 0xc0, 0x70, 0x6f, 0x0a

	objectIDLength     = 32
	maxExtensions      = 32
	maxExtensionLength = 4096
	maxRecipients      = 64
	maxKeyIDLength     = 255
	maxHeaderLength    = 262144
	minPSKLength       = 32
	maxPSKIDLength     = 255
	preambleLength     = 6
	nonceLength        = 12
)

// Key-schedule labels (spec section 6.1).
const (
	labelStanza = "post/stanza"
	labelBody   = "post/body"
	labelKeyID  = "post/key-id"
)

// headerLabel returns "post/<major>/header" (spec section 6.1); the version
// is the only difference between format versions (spec section 5.12).
func headerLabel(major uint16) string {
	return "post/" + strconv.Itoa(int(major)) + "/header"
}

// signatureContext returns "post/<major>/signature", the ML-DSA context.
func signatureContext(major uint16) string {
	return "post/" + strconv.Itoa(int(major)) + "/signature"
}

// objectContext returns OC = u16(content_suite_id) || object_id || u8(chunk_size_exp).
func objectContext(contentSuiteID uint16, objectID []byte, chunkSizeExp uint8) []byte {
	oc := make([]byte, 0, 2+len(objectID)+1)
	oc = binary.BigEndian.AppendUint16(oc, contentSuiteID)
	oc = append(oc, objectID...)
	return append(oc, chunkSizeExp)
}

// objectContextHash returns H_OC = SHA-384(OC).
func objectContextHash(oc []byte) []byte {
	h := sha512.Sum384(oc)
	return h[:]
}

// stanzaInfo returns the HPKE info "post/stanza" || H_OC.
func stanzaInfo(hOC []byte) []byte {
	return append([]byte(labelStanza), hOC...)
}

// stanzaAAD returns the HPKE aad u16(wrap_suite_id) || key_id.
func stanzaAAD(wrapSuiteID uint16, keyID []byte) []byte {
	aad := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(keyID)), wrapSuiteID)
	return append(aad, keyID...)
}

// headerKey returns K_hdr = HKDF-SHA-384(salt = object_id, IKM = DEK, info = "post/<major>/header", L).
func headerKey(dek, objectID []byte, major uint16, length int) []byte {
	k, err := hkdf.Key(sha512.New384, dek, objectID, headerLabel(major), length)
	if err != nil {
		panic("post: HKDF-SHA-384 failed: " + err.Error()) // only for lengths over 255*48
	}
	return k
}

// bodyKey returns K_body = HKDF-SHA-384(salt = object_id, IKM = DEK, info = "post/body" || u16(content_suite_id), L).
func bodyKey(dek, objectID []byte, contentSuiteID uint16, length int) []byte {
	info := binary.BigEndian.AppendUint16([]byte(labelBody), contentSuiteID)
	k, err := hkdf.Key(sha512.New384, dek, objectID, string(info), length)
	if err != nil {
		panic("post: HKDF-SHA-384 failed: " + err.Error())
	}
	return k
}

// headerMAC returns HMAC-SHA-384(K_hdr, data).
func headerMAC(kHdr, data []byte) []byte {
	m := hmac.New(sha512.New384, kHdr)
	m.Write(data)
	return m.Sum(nil)
}

// chunkNonce returns u88(i) || u8(final).
func chunkNonce(i uint64, final bool) []byte {
	n := make([]byte, nonceLength)
	binary.BigEndian.PutUint64(n[3:11], i)
	if final {
		n[11] = 1
	}
	return n
}

// newBodyAEAD returns the AES-256-GCM AEAD for K_body.
func newBodyAEAD(kBody []byte) cipher.AEAD {
	block, err := aes.NewCipher(kBody)
	if err != nil {
		panic("post: AES key setup failed: " + err.Error())
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		panic("post: GCM setup failed: " + err.Error())
	}
	return g
}

// clear0 erases a secret the library owns. Go cannot guarantee that no copy
// remains elsewhere (spec section 6.8: "where the platform allows").
func clear0(b []byte) {
	clear(b)
}
