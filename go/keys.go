// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import (
	"bytes"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/codeheadsystems/post/go/internal/hpkepsk"
)

// KeyID identifies a recipient or signer key (spec section 8.2). On the wire
// a key ID is 1 to 255 bytes; key IDs computed by this library are 32 bytes.
// The zero KeyID means "no key". KeyIDs are comparable with ==.
type KeyID struct{ b string }

// NewKeyID returns the key ID with the given bytes (1 to 255 bytes).
func NewKeyID(b []byte) (KeyID, error) {
	if len(b) < 1 || len(b) > maxKeyIDLength {
		return KeyID{}, errors.New("post: a key ID has 1 to 255 bytes")
	}
	return KeyID{string(b)}, nil
}

// ParseKeyID returns the key ID written in hex.
func ParseKeyID(s string) (KeyID, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return KeyID{}, errors.New("post: a key ID in hex has an even number of hex digits")
	}
	return NewKeyID(b)
}

// Bytes returns a copy of the key ID's bytes.
func (k KeyID) Bytes() []byte { return []byte(k.b) }

// IsZero reports whether k is the zero KeyID.
func (k KeyID) IsZero() bool { return k.b == "" }

// String returns the key ID in lower-case hex.
func (k KeyID) String() string { return hex.EncodeToString([]byte(k.b)) }

// compareKeyIDs orders key IDs as unsigned byte strings, a proper prefix
// first (spec section 5.5).
func compareKeyIDs(a, b KeyID) int { return bytes.Compare([]byte(a.b), []byte(b.b)) }

const (
	keyKindRecipient = 0x01
	keyKindSigner    = 0x02
)

// computeKeyID is spec section 8.2.
func computeKeyID(kind byte, suiteID uint16, publicKey, pskIdentifier []byte) KeyID {
	h := sha512.New384()
	h.Write([]byte(labelKeyID))
	h.Write([]byte{kind})
	h.Write(binary.BigEndian.AppendUint16(nil, suiteID))
	h.Write(binary.BigEndian.AppendUint16(nil, uint16(len(publicKey))))
	h.Write(publicKey)
	h.Write([]byte{byte(len(pskIdentifier))})
	h.Write(pskIdentifier)
	return KeyID{string(h.Sum(nil)[:32])}
}

func isRegisteredWrapSuite(s *WrapSuite) bool { return s != nil && slices.Contains(wrapSuites, s) }
func isRegisteredSignatureSuite(s *SignatureSuite) bool {
	return s != nil && slices.Contains(signatureSuites, s)
}

// hpkeSuite returns crypto/hpke's KEM, KDF and AEAD for a base-mode suite.
func hpkeSuite(s *WrapSuite) (hpke.KEM, hpke.KDF, hpke.AEAD, error) {
	kem, err := hpke.NewKEM(s.kem)
	if err != nil {
		return nil, nil, nil, err
	}
	kdf, err := hpke.NewKDF(s.kdf)
	if err != nil {
		return nil, nil, nil, err
	}
	aead, err := hpke.NewAEAD(s.aead)
	if err != nil {
		return nil, nil, nil, err
	}
	return kem, kdf, aead, nil
}

// isPSKSuite reports whether s is implemented by internal/hpkepsk (ADR 0026).
func isPSKSuite(s *WrapSuite) bool {
	return s.psk && s.kem == hpkepsk.KEMID && s.kdf == hpkepsk.KDFID && s.aead == hpkepsk.AEADID
}

func checkPSKIdentifier(s *WrapSuite, pskIdentifier []byte) error {
	if s.psk {
		if !isPSKSuite(s) {
			return fmt.Errorf("post: %v is not supported by this library", s)
		}
		if len(pskIdentifier) < 1 || len(pskIdentifier) > maxPSKIDLength {
			return errors.New("post: a PSK identifier has 1 to 255 bytes")
		}
	} else if len(pskIdentifier) != 0 {
		return errors.New("post: only PSK suites have a PSK identifier")
	}
	return nil
}

// RecipientPublicKey is a recipient's public key for one wrap suite, with its
// PSK identifier for PSK suites (spec section 8).
type RecipientPublicKey struct {
	suite         *WrapSuite
	encoded       []byte
	pskIdentifier []byte
	keyID         KeyID
	hpkeKey       hpke.PublicKey     // base-mode suites
	pskKey        *hpkepsk.PublicKey // W-0x0002
}

// NewRecipientPublicKey decodes and validates a recipient public key with
// HPKE DeserializePublicKey (spec section 8.1). pskIdentifier is required for
// PSK suites (1 to 255 bytes) and must be empty otherwise.
func NewRecipientPublicKey(suite *WrapSuite, encoded, pskIdentifier []byte) (*RecipientPublicKey, error) {
	if !isRegisteredWrapSuite(suite) {
		return nil, errors.New("post: not a registered wrap suite")
	}
	if !implementsWrapSuite(suite.id) {
		return nil, fmt.Errorf("post: %v is not supported by this library", suite)
	}
	if err := checkPSKIdentifier(suite, pskIdentifier); err != nil {
		return nil, err
	}
	if len(encoded) != suite.publicKeyLength {
		return nil, fmt.Errorf("post: a %v public key has %d bytes", suite, suite.publicKeyLength)
	}
	k := &RecipientPublicKey{suite: suite, encoded: bytes.Clone(encoded), pskIdentifier: bytes.Clone(pskIdentifier)}
	if suite.psk {
		pk, err := hpkepsk.NewPublicKey(encoded)
		if err != nil {
			return nil, errors.New("post: invalid public key")
		}
		k.pskKey = pk
	} else {
		kem, _, _, err := hpkeSuite(suite)
		if err != nil {
			return nil, fmt.Errorf("post: %v is not supported by this library", suite)
		}
		pk, err := kem.NewPublicKey(encoded)
		if err != nil {
			return nil, errors.New("post: invalid public key")
		}
		k.hpkeKey = pk
	}
	k.keyID = computeKeyID(keyKindRecipient, suite.id, k.encoded, k.pskIdentifier)
	return k, nil
}

// Suite returns the key's wrap suite.
func (k *RecipientPublicKey) Suite() *WrapSuite { return k.suite }

// Encoded returns a copy of the encoded public key.
func (k *RecipientPublicKey) Encoded() []byte { return bytes.Clone(k.encoded) }

// PSKIdentifier returns a copy of the PSK identifier (empty for base suites).
func (k *RecipientPublicKey) PSKIdentifier() []byte { return bytes.Clone(k.pskIdentifier) }

// KeyID returns the key's key ID (spec section 8.2).
func (k *RecipientPublicKey) KeyID() KeyID { return k.keyID }

// RecipientPrivateKey is a recipient's private key, rebuilt from its seed.
type RecipientPrivateKey struct {
	public  *RecipientPublicKey
	hpkeKey hpke.PrivateKey
	pskKey  *hpkepsk.PrivateKey
}

// NewRecipientPrivateKey rebuilds a recipient key pair from its private key
// seed (spec section 8.1: 32 bytes for W-0x0001, W-0x0002 and W-0x8001, the
// 64-byte (d, z) for W-0x0003). The library does not keep the seed; the
// caller should erase its copy. Go cannot erase the copies kept inside the
// standard library's key objects.
func NewRecipientPrivateKey(suite *WrapSuite, seed, pskIdentifier []byte) (*RecipientPrivateKey, error) {
	if !isRegisteredWrapSuite(suite) {
		return nil, errors.New("post: not a registered wrap suite")
	}
	if !implementsWrapSuite(suite.id) {
		return nil, fmt.Errorf("post: %v is not supported by this library", suite)
	}
	if err := checkPSKIdentifier(suite, pskIdentifier); err != nil {
		return nil, err
	}
	if len(seed) != suite.privateKeyLength {
		return nil, fmt.Errorf("post: a %v private key has %d bytes", suite, suite.privateKeyLength)
	}
	k := &RecipientPrivateKey{}
	var encoded []byte
	if suite.psk {
		sk, err := hpkepsk.NewPrivateKey(seed)
		if err != nil {
			return nil, errors.New("post: invalid private key")
		}
		k.pskKey = sk
		encoded = sk.PublicKey().Bytes()
	} else {
		kem, _, _, err := hpkeSuite(suite)
		if err != nil {
			return nil, fmt.Errorf("post: %v is not supported by this library", suite)
		}
		sk, err := kem.NewPrivateKey(seed)
		if err != nil {
			return nil, errors.New("post: invalid private key")
		}
		k.hpkeKey = sk
		encoded = sk.PublicKey().Bytes()
	}
	pub, err := NewRecipientPublicKey(suite, encoded, pskIdentifier)
	if err != nil {
		return nil, err
	}
	k.public = pub
	return k, nil
}

// PublicKey returns the matching public key.
func (k *RecipientPrivateKey) PublicKey() *RecipientPublicKey { return k.public }

// Suite returns the key's wrap suite.
func (k *RecipientPrivateKey) Suite() *WrapSuite { return k.public.suite }

// KeyID returns the key's key ID.
func (k *RecipientPrivateKey) KeyID() KeyID { return k.public.keyID }

// PreSharedKey is the PSK of a PSK-suite recipient (spec section 8.3): at
// least 32 bytes, and it should be 48 or more.
type PreSharedKey struct{ b []byte }

// NewPreSharedKey copies a PSK of at least 32 bytes.
func NewPreSharedKey(psk []byte) (*PreSharedKey, error) {
	if len(psk) < minPSKLength {
		return nil, errors.New("post: a PSK has at least 32 bytes")
	}
	return &PreSharedKey{bytes.Clone(psk)}, nil
}

// Clear erases the PSK. A cleared PSK cannot be used.
func (p *PreSharedKey) Clear() {
	clear(p.b)
	p.b = nil
}

func (p *PreSharedKey) usable() bool { return p != nil && len(p.b) >= minPSKLength }

// SignerPublicKey is a sender's verification key (spec section 8.1).
type SignerPublicKey struct {
	suite   *SignatureSuite
	encoded []byte
	keyID   KeyID
	key     *mldsa.PublicKey
}

func mldsaParams(suite *SignatureSuite) (mldsa.Parameters, error) {
	if suite.algorithm == "ML-DSA-87" {
		return mldsa.MLDSA87(), nil
	}
	return mldsa.Parameters{}, fmt.Errorf("post: %v is not supported by this library", suite)
}

// NewSignerPublicKey decodes a verification key.
func NewSignerPublicKey(suite *SignatureSuite, encoded []byte) (*SignerPublicKey, error) {
	if !isRegisteredSignatureSuite(suite) {
		return nil, errors.New("post: not a registered signature suite")
	}
	if !implementsSignatureSuite(suite.id) {
		return nil, fmt.Errorf("post: %v is not supported by this library", suite)
	}
	params, err := mldsaParams(suite)
	if err != nil {
		return nil, err
	}
	if len(encoded) != suite.publicKeyLength {
		return nil, fmt.Errorf("post: a %v public key has %d bytes", suite, suite.publicKeyLength)
	}
	pk, err := mldsa.NewPublicKey(params, encoded)
	if err != nil {
		return nil, errors.New("post: invalid public key")
	}
	return &SignerPublicKey{suite: suite, encoded: bytes.Clone(encoded), key: pk,
		keyID: computeKeyID(keyKindSigner, suite.id, encoded, nil)}, nil
}

// Suite returns the key's signature suite.
func (k *SignerPublicKey) Suite() *SignatureSuite { return k.suite }

// Encoded returns a copy of the encoded verification key.
func (k *SignerPublicKey) Encoded() []byte { return bytes.Clone(k.encoded) }

// KeyID returns the key's key ID.
func (k *SignerPublicKey) KeyID() KeyID { return k.keyID }

// SignerPrivateKey is a sender's signing key, rebuilt from its 32-byte seed.
type SignerPrivateKey struct {
	public *SignerPublicKey
	key    *mldsa.PrivateKey
}

// NewSignerPrivateKey rebuilds a signing key from its seed (xi of FIPS 204).
func NewSignerPrivateKey(suite *SignatureSuite, seed []byte) (*SignerPrivateKey, error) {
	if !isRegisteredSignatureSuite(suite) {
		return nil, errors.New("post: not a registered signature suite")
	}
	if !implementsSignatureSuite(suite.id) {
		return nil, fmt.Errorf("post: %v is not supported by this library", suite)
	}
	params, err := mldsaParams(suite)
	if err != nil {
		return nil, err
	}
	if len(seed) != suite.privateKeyLength {
		return nil, fmt.Errorf("post: a %v private key has %d bytes", suite, suite.privateKeyLength)
	}
	sk, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, errors.New("post: invalid private key")
	}
	pub, err := NewSignerPublicKey(suite, sk.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	return &SignerPrivateKey{public: pub, key: sk}, nil
}

// PublicKey returns the matching verification key.
func (k *SignerPrivateKey) PublicKey() *SignerPublicKey { return k.public }

// Suite returns the key's signature suite.
func (k *SignerPrivateKey) Suite() *SignatureSuite { return k.public.suite }

// KeyID returns the key's key ID.
func (k *SignerPrivateKey) KeyID() KeyID { return k.public.keyID }
