// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import "bytes"

// Reading keys from JWKs and JWK Sets as spec sections 8.4 and 8.5 map them
// (ADR 0048). Every failure is ErrFormat, whichever rule failed.

// jwkExpect says whether a JWK must, may or must not carry its private key.
type jwkExpect uint8

const (
	jwkPublic jwkExpect = iota + 1
	jwkPrivate
	jwkEither
)

const wrapAlgPrefix = "post-W-0x"

// jwkKey is one key read from a JWK: exactly one field is set.
type jwkKey struct {
	recipientPublic  *RecipientPublicKey
	recipientPrivate *RecipientPrivateKey
	signerPublic     *SignerPublicKey
	signerPrivate    *SignerPrivateKey
	// leftOut is the key ID of a well-formed JWK of a signature suite this
	// library does not implement. It gives no key: a set skips it, and a JWK
	// read alone is rejected (ADR 0061).
	leftOut KeyID
}

func (k jwkKey) keyID() KeyID {
	switch {
	case k.recipientPublic != nil:
		return k.recipientPublic.KeyID()
	case k.recipientPrivate != nil:
		return k.recipientPrivate.KeyID()
	case k.signerPublic != nil:
		return k.signerPublic.KeyID()
	case !k.leftOut.IsZero():
		return k.leftOut
	}
	return k.signerPrivate.KeyID()
}

// ParseRecipientPublicKeyJWK reads a public JWK of a wrap suite (spec
// sections 8.4 and 8.5). A JWK with a "priv" member is rejected. Every
// failure is ErrFormat.
func ParseRecipientPublicKeyJWK(data []byte) (*RecipientPublicKey, error) {
	k, err := readJWK(data, jwkPublic)
	if err != nil || k.recipientPublic == nil {
		return nil, ErrFormat
	}
	return k.recipientPublic, nil
}

// ParseRecipientPrivateKeyJWK reads a private JWK of a wrap suite: its seed
// must give the JWK's public key and key ID. Every failure is ErrFormat. The
// caller should erase data afterwards.
func ParseRecipientPrivateKeyJWK(data []byte) (*RecipientPrivateKey, error) {
	k, err := readJWK(data, jwkPrivate)
	if err != nil || k.recipientPrivate == nil {
		return nil, ErrFormat
	}
	return k.recipientPrivate, nil
}

// ParseSignerPublicKeyJWK reads a public JWK of a signature suite. A JWK with
// a "priv" member is rejected. Every failure is ErrFormat.
func ParseSignerPublicKeyJWK(data []byte) (*SignerPublicKey, error) {
	k, err := readJWK(data, jwkPublic)
	if err != nil || k.signerPublic == nil {
		return nil, ErrFormat
	}
	return k.signerPublic, nil
}

// ParseSignerPrivateKeyJWK reads a private JWK of a signature suite: its seed
// must give the JWK's public key and key ID. Every failure is ErrFormat. The
// caller should erase data afterwards.
func ParseSignerPrivateKeyJWK(data []byte) (*SignerPrivateKey, error) {
	k, err := readJWK(data, jwkPrivate)
	if err != nil || k.signerPrivate == nil {
		return nil, ErrFormat
	}
	return k.signerPrivate, nil
}

// JWKSet holds the keys of a JWK Set (RFC 7517 section 5), each list in set
// order.
type JWKSet struct {
	// RecipientPublicKeys are the recipient keys of JWKs without "priv".
	RecipientPublicKeys []*RecipientPublicKey
	// RecipientPrivateKeys are the recipient keys of JWKs with "priv".
	RecipientPrivateKeys []*RecipientPrivateKey
	// SignerPublicKeys are the signer keys of JWKs without "priv".
	SignerPublicKeys []*SignerPublicKey
	// SignerPrivateKeys are the signer keys of JWKs with "priv".
	SignerPrivateKeys []*SignerPrivateKey
}

// ParseJWKSet reads a JWK Set whose JWKs may be public or private. One bad
// JWK, or a key ID that appears twice, rejects the whole set; a well-formed
// JWK of a wrap suite this library does not know (ADR 0053) or of a registered
// signature suite it does not implement (ADR 0061) is skipped. Every failure
// is ErrFormat. The caller should erase data afterwards if it holds private
// keys.
func ParseJWKSet(data []byte) (*JWKSet, error) { return readJWKSet(data, jwkEither) }

// ParsePublicJWKSet reads a JWK Set of public keys only, such as one fetched
// from a JWKS server: a JWK with "priv" rejects the set. Every failure is
// ErrFormat.
func ParsePublicJWKSet(data []byte) (*JWKSet, error) { return readJWKSet(data, jwkPublic) }

// AddTo adds every key of the set to p and returns p.
func (s *JWKSet) AddTo(p *LocalKeyProvider) *LocalKeyProvider {
	for _, k := range s.RecipientPublicKeys {
		p.AddRecipientPublicKey(k)
	}
	for _, k := range s.RecipientPrivateKeys {
		p.AddRecipientPrivateKey(k)
	}
	for _, k := range s.SignerPublicKeys {
		p.AddSignerPublicKey(k)
	}
	for _, k := range s.SignerPrivateKeys {
		p.AddSignerPrivateKey(k)
	}
	return p
}

func readJWK(data []byte, expect jwkExpect) (jwkKey, error) {
	p := &jsonParser{in: data}
	defer p.erase()
	v, ok := p.parse()
	if !ok {
		return jwkKey{}, ErrFormat
	}
	return jwkFromValue(v, expect)
}

func readJWKSet(data []byte, expect jwkExpect) (*JWKSet, error) {
	p := &jsonParser{in: data}
	defer p.erase()
	v, ok := p.parse()
	if !ok || v.kind != jsonObject {
		return nil, ErrFormat
	}
	keys := v.member("keys")
	if keys == nil || keys.kind != jsonArray {
		return nil, ErrFormat
	}
	set := &JWKSet{}
	seen := map[KeyID]struct{}{}
	for _, item := range keys.items {
		// A JWK of a wrap suite this library does not know is skipped, but
		// its kid still takes part in the duplicate check (ADR 0053).
		skippedID, skipped, err := jwkUnknownSuiteKeyID(item, expect)
		if err != nil {
			return nil, ErrFormat
		}
		if skipped {
			if _, dup := seen[skippedID]; dup {
				return nil, ErrFormat
			}
			seen[skippedID] = struct{}{}
			continue
		}
		k, err := jwkFromValue(item, expect)
		if err != nil {
			return nil, ErrFormat
		}
		id := k.keyID()
		if _, dup := seen[id]; dup {
			return nil, ErrFormat
		}
		seen[id] = struct{}{}
		switch {
		case !k.leftOut.IsZero(): // skipped, after every check but the seed's
		case k.recipientPublic != nil:
			set.RecipientPublicKeys = append(set.RecipientPublicKeys, k.recipientPublic)
		case k.recipientPrivate != nil:
			set.RecipientPrivateKeys = append(set.RecipientPrivateKeys, k.recipientPrivate)
		case k.signerPublic != nil:
			set.SignerPublicKeys = append(set.SignerPublicKeys, k.signerPublic)
		default:
			set.SignerPrivateKeys = append(set.SignerPrivateKeys, k.signerPrivate)
		}
	}
	return set, nil
}

// jwkString returns a member that must be a string if present: its bytes,
// whether it is present, and false in ok if it is present but not a string.
func jwkString(jwk *jsonValue, name string) (value []byte, present, ok bool) {
	m := jwk.member(name)
	if m == nil {
		return nil, false, true
	}
	if m.kind != jsonString {
		return nil, true, false
	}
	return m.str, true, true
}

// jwkWrapSuite parses "post-W-0x" and exactly four lower-case hex digits
// naming a registered wrap suite.
func jwkWrapSuite(alg string) *WrapSuite {
	id, ok := jwkWrapSuiteID(alg)
	if !ok {
		return nil
	}
	s, ok := WrapSuiteByID(id)
	if !ok {
		return nil
	}
	return s
}

// jwkWrapSuiteID parses "post-W-0x" and exactly four lower-case hex digits.
func jwkWrapSuiteID(alg string) (uint16, bool) {
	if len(alg) != len(wrapAlgPrefix)+4 || alg[:len(wrapAlgPrefix)] != wrapAlgPrefix {
		return 0, false
	}
	var id uint16
	for _, c := range []byte(alg[len(wrapAlgPrefix):]) {
		switch {
		case c >= '0' && c <= '9':
			id = id<<4 | uint16(c-'0')
		case c >= 'a' && c <= 'f':
			id = id<<4 | uint16(c-'a'+10)
		default:
			return 0, false
		}
	}
	return id, true
}

// jwkUnknownSuiteKeyID reports whether a member of a JWK Set is skipped
// (ADR 0053): an object with "kty" "AKP" and an "alg" of the post wrap
// suite shape naming a suite ID that is not reserved and not registered in
// this library. For such a JWK it checks the rules of spec section 8.5 that
// do not depend on the suite and returns its kid; for any other JWK it
// returns skipped false, and jwkFromValue reads or rejects it.
func jwkUnknownSuiteKeyID(jwk *jsonValue, expect jwkExpect) (id KeyID, skipped bool, err error) {
	if jwk.kind != jsonObject {
		return KeyID{}, false, nil
	}
	kty, hasKty, ok1 := jwkString(jwk, "kty")
	alg, hasAlg, ok2 := jwkString(jwk, "alg")
	if !ok1 || !ok2 || !hasKty || !hasAlg || string(kty) != "AKP" {
		return KeyID{}, false, nil
	}
	suiteID, ok := jwkWrapSuiteID(string(alg))
	if !ok || suiteID == 0 {
		return KeyID{}, false, nil
	}
	if _, known := WrapSuiteByID(suiteID); known {
		return KeyID{}, false, nil
	}
	fail := func() (KeyID, bool, error) { return KeyID{}, true, ErrFormat }
	use, hasUse, ok := jwkString(jwk, "use")
	if !ok || hasUse && string(use) != "enc" {
		return fail()
	}
	pubText, hasPub, ok := jwkString(jwk, "pub")
	if !ok || !hasPub {
		return fail()
	}
	if _, ok := base64URLDecode(pubText); !ok {
		return fail()
	}
	kidText, hasKid, ok := jwkString(jwk, "kid")
	if !ok || !hasKid {
		return fail()
	}
	kid, ok := base64URLDecode(kidText)
	if !ok {
		return fail()
	}
	id, err = NewKeyID(kid)
	if err != nil {
		return fail()
	}
	pskIDText, hasPSKID, ok := jwkString(jwk, "post_psk_id")
	if !ok {
		return fail()
	}
	if hasPSKID {
		pskID, ok := base64URLDecode(pskIDText)
		if !ok || len(pskID) < 1 || len(pskID) > maxPSKIDLength {
			return fail()
		}
	}
	privText, hasPriv, ok := jwkString(jwk, "priv")
	if !ok || hasPriv && expect == jwkPublic {
		return fail()
	}
	if hasPriv {
		seed, ok := base64URLDecode(privText)
		if !ok {
			return fail()
		}
		clear(seed)
	}
	return id, true, nil
}

// jwkSignatureSuite: a signature suite's JWK "alg" is its registry name
// ("ML-DSA-87", RFC 9964).
func jwkSignatureSuite(alg string) *SignatureSuite {
	for _, s := range signatureSuites {
		if s.name == alg {
			return s
		}
	}
	return nil
}

func jwkFromValue(jwk *jsonValue, expect jwkExpect) (jwkKey, error) {
	fail := func() (jwkKey, error) { return jwkKey{}, ErrFormat }
	if jwk.kind != jsonObject {
		return fail()
	}
	required := func(name string) ([]byte, bool) {
		v, present, ok := jwkString(jwk, name)
		return v, present && ok
	}
	kty, ok := required("kty")
	if !ok || string(kty) != "AKP" {
		return fail()
	}
	alg, ok := required("alg")
	if !ok {
		return fail()
	}
	wrap := jwkWrapSuite(string(alg))
	var sig *SignatureSuite
	if wrap == nil {
		if sig = jwkSignatureSuite(string(alg)); sig == nil {
			return fail()
		}
	}
	wantUse := "sig"
	if wrap != nil {
		wantUse = "enc"
	}
	use, hasUse, ok := jwkString(jwk, "use")
	if !ok || hasUse && string(use) != wantUse {
		return fail()
	}
	pubText, ok := required("pub")
	if !ok {
		return fail()
	}
	pub, ok := base64URLDecode(pubText)
	if !ok {
		return fail()
	}
	kidText, ok := required("kid")
	if !ok {
		return fail()
	}
	kid, ok := base64URLDecode(kidText)
	if !ok {
		return fail()
	}
	psk := wrap != nil && wrap.psk
	pskIDText, hasPSKID, ok := jwkString(jwk, "post_psk_id")
	if !ok || psk != hasPSKID {
		return fail()
	}
	var pskID []byte
	if psk {
		if pskID, ok = base64URLDecode(pskIDText); !ok {
			return fail()
		}
	}
	privText, hasPriv, ok := jwkString(jwk, "priv")
	if !ok || hasPriv && expect == jwkPublic || !hasPriv && expect == jwkPrivate {
		return fail()
	}
	var seed []byte
	if hasPriv {
		if seed, ok = base64URLDecode(privText); !ok {
			return fail()
		}
		defer clear(seed)
	}

	if wrap != nil {
		pk, err := NewRecipientPublicKey(wrap, pub, pskID)
		if err != nil || !bytes.Equal(pk.KeyID().Bytes(), kid) {
			return fail()
		}
		if !hasPriv {
			return jwkKey{recipientPublic: pk}, nil
		}
		sk, err := NewRecipientPrivateKey(wrap, seed, pskID)
		if err != nil || !bytes.Equal(sk.PublicKey().encoded, pub) {
			return fail()
		}
		return jwkKey{recipientPrivate: sk}, nil
	}
	if !implementsSignatureSuite(sig.id) {
		id := computeKeyID(keyKindSigner, sig.id, pub, nil)
		if len(pub) != sig.publicKeyLength || !bytes.Equal(id.Bytes(), kid) ||
			hasPriv && len(seed) != sig.privateKeyLength {
			return fail()
		}
		return jwkKey{leftOut: id}, nil
	}
	pk, err := NewSignerPublicKey(sig, pub)
	if err != nil || !bytes.Equal(pk.KeyID().Bytes(), kid) {
		return fail()
	}
	if !hasPriv {
		return jwkKey{signerPublic: pk}, nil
	}
	sk, err := NewSignerPrivateKey(sig, seed)
	if err != nil || !bytes.Equal(sk.PublicKey().encoded, pub) {
		return fail()
	}
	return jwkKey{signerPrivate: sk}, nil
}

// base64URLDecode decodes base64url without padding (RFC 4648 section 5)
// strictly: only the 64 alphabet characters, no padding, and the unused low
// bits of the last character zero, so every byte string has one encoding.
// encoding/base64 is not used: it skips line breaks.
func base64URLDecode(text []byte) ([]byte, bool) {
	if len(text)%4 == 1 {
		return nil, false
	}
	out := make([]byte, 0, len(text)*3/4)
	var acc uint32
	bits := 0
	for _, c := range text {
		var v byte
		switch {
		case c >= 'A' && c <= 'Z':
			v = c - 'A'
		case c >= 'a' && c <= 'z':
			v = c - 'a' + 26
		case c >= '0' && c <= '9':
			v = c - '0' + 52
		case c == '-':
			v = 62
		case c == '_':
			v = 63
		default:
			clear(out[:cap(out)])
			return nil, false
		}
		acc = acc<<6 | uint32(v)
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
			acc &= 1<<bits - 1
		}
	}
	if acc != 0 {
		clear(out[:cap(out)])
		return nil, false
	}
	return out, true
}
