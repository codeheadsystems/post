// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

// Package hpkepsk implements HPKE (RFC 9180) in PSK mode with the
// MLKEM1024-P384 KEM (0x0051) of draft-ietf-hpke-pq-05, HKDF-SHA384 (0x0002)
// and AES-256-GCM (0x0002): post's wrap suite W-0x0002 (ADR 0026).
//
// Go's crypto/hpke supports this KEM in base mode only (still so in Go 1.27.4;
// the package came from golang/go#75300 without PSK mode) and
// does not expose its KEM or key schedule, so this package builds the suite
// from standard-library primitives: crypto/mlkem, crypto/ecdh (P-384),
// crypto/sha3, crypto/hkdf, crypto/sha512, crypto/aes and crypto/cipher. It
// follows draft-irtf-cfrg-concrete-hybrid-kems-03 (the CG framework with the
// C2PRI combiner, as profiled by draft-ietf-hpke-pq-05) and RFC 9180 section
// 5.1 exactly, and is acceptable only while it reproduces the draft-05
// vectors, the RFC 9180 PSK key schedules, the PSK cross-check and post's
// W-0x0002 vectors byte for byte. Delete it when the standard library ships
// PSK mode for this KEM.
package hpkepsk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
)

// Identifiers and sizes of the suite.
const (
	KEMID  = 0x0051 // MLKEM1024-P384
	KDFID  = 0x0002 // HKDF-SHA384
	AEADID = 0x0002 // AES-256-GCM

	ModeBase = 0x00
	ModePSK  = 0x01

	SeedSize         = 32                               // Nsk: the private key is a 32-byte seed
	PublicKeySize    = pqPublicKeySize + p384PointSize  // Npk = 1665
	EncSize          = pqCiphertextSize + p384PointSize // Nenc = 1665
	SharedSecretSize = 32                               // Nsecret
	IKMESize         = 32 + p384ScalarSize              // derandomized encapsulation randomness
	pqPublicKeySize  = mlkem.EncapsulationKeySize1024   // 1568
	pqCiphertextSize = mlkem.CiphertextSize1024         // 1568
	p384ScalarSize   = 48                               // Group_T.Nscalar and Nseed
	p384PointSize    = 97                               // Group_T.Nelem (uncompressed point)
	expandedSeedSize = mlkem.SeedSize + p384ScalarSize  // PRG output: KEM_PQ.Nseed + Group_T.Nseed
	kemLabel         = "MLKEM1024-P384"                 // the C2PRI combiner label
	nk, nn           = 32, 12                           // AES-256-GCM key and nonce
	maxSeq           = ^uint64(0)                       // RFC 9180: the sequence number must not wrap
	tagSize          = 16                               // AES-GCM tag
)

var errKEM = errors.New("hpkepsk: KEM failure")

// PrivateKey is an MLKEM1024-P384 decapsulation key.
type PrivateKey struct {
	pq *mlkem.DecapsulationKey1024
	t  *ecdh.PrivateKey
}

// PublicKey is an MLKEM1024-P384 encapsulation key.
type PublicKey struct {
	pq *mlkem.EncapsulationKey1024
	t  *ecdh.PublicKey
}

// randomScalarP384 is RandomScalar of draft-irtf-cfrg-concrete-hybrid-kems-03
// section 3.1.1 for P-384, where Nseed = Nscalar = 48: one candidate,
// rejected (an error) if it is zero or not below the group order.
// ecdh.P384().NewPrivateKey performs exactly that check.
func randomScalarP384(seed []byte) (*ecdh.PrivateKey, error) {
	if len(seed) != p384ScalarSize {
		return nil, errKEM
	}
	k, err := ecdh.P384().NewPrivateKey(seed)
	if err != nil {
		return nil, errKEM // "Rejection sampling failed"
	}
	return k, nil
}

// NewPrivateKey expands a 32-byte seed into a key pair
// (DeserializePrivateKey; expandDecapsKey of the CG framework): SHAKE256 of
// the seed gives 64 bytes of ML-KEM-1024 seed (d, z) and then 48 bytes for
// the P-384 scalar.
func NewPrivateKey(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, errKEM
	}
	expanded := make([]byte, expandedSeedSize)
	defer clear(expanded)
	s := sha3.NewSHAKE256()
	s.Write(seed)
	s.Read(expanded)
	pq, err := mlkem.NewDecapsulationKey1024(expanded[:mlkem.SeedSize])
	if err != nil {
		return nil, errKEM
	}
	t, err := randomScalarP384(expanded[mlkem.SeedSize:])
	if err != nil {
		return nil, err
	}
	return &PrivateKey{pq: pq, t: t}, nil
}

// PublicKey returns the encapsulation key.
func (k *PrivateKey) PublicKey() *PublicKey {
	return &PublicKey{pq: k.pq.EncapsulationKey(), t: k.t.PublicKey()}
}

// NewPublicKey decodes and validates an encapsulation key
// (DeserializePublicKey): the ML-KEM-1024 key with FIPS 203's modulus check,
// then an uncompressed P-384 point, checked to be on the curve.
func NewPublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, errKEM
	}
	pq, err := mlkem.NewEncapsulationKey1024(b[:pqPublicKeySize])
	if err != nil {
		return nil, errKEM
	}
	t, err := ecdh.P384().NewPublicKey(b[pqPublicKeySize:])
	if err != nil {
		return nil, errKEM
	}
	return &PublicKey{pq: pq, t: t}, nil
}

// Bytes returns the encoded encapsulation key (SerializePublicKey): ek_PQ || ek_T.
func (pk *PublicKey) Bytes() []byte {
	return append(pk.pq.Bytes(), pk.t.Bytes()...)
}

// combine is the C2PRI combiner: SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label).
func combine(ssPQ, ssT, ctT, ekT []byte) []byte {
	h := sha3.New256()
	h.Write(ssPQ)
	h.Write(ssT)
	h.Write(ctT)
	h.Write(ekT)
	h.Write([]byte(kemLabel))
	return h.Sum(nil)
}

// encap completes an encapsulation from the ML-KEM part and the ephemeral
// P-384 scalar.
func encap(pk *PublicKey, ssPQ, ctPQ []byte, skE *ecdh.PrivateKey) (ss, enc []byte, err error) {
	ssT, err := skE.ECDH(pk.t)
	if err != nil {
		return nil, nil, errKEM
	}
	defer clear(ssT)
	ctT := skE.PublicKey().Bytes()
	ss = combine(ssPQ, ssT, ctT, pk.t.Bytes())
	enc = append(append(make([]byte, 0, EncSize), ctPQ...), ctT...)
	return ss, enc, nil
}

// Encap is the randomized Encap: ML-KEM-1024 encapsulation and an ephemeral
// P-384 key from the system's secure random source.
func Encap(pk *PublicKey) (ss, enc []byte, err error) {
	ssPQ, ctPQ := pk.pq.Encapsulate()
	defer clear(ssPQ)
	skE, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, errKEM
	}
	return encap(pk, ssPQ, ctPQ, skE)
}

// MLKEMEncapsulateDerand is a derandomized ML-KEM-1024 encapsulation
// (ML-KEM.Encaps_internal), such as crypto/mlkem/mlkemtest.Encapsulate1024.
// Only tests supply one.
type MLKEMEncapsulateDerand func(ek *mlkem.EncapsulationKey1024, m []byte) (ss, ct []byte, err error)

// EncapDerand is the derandomized Encap used by known-answer tests: ikmE is
// the 32-byte ML-KEM randomness m followed by the 48-byte seed of the
// ephemeral P-384 scalar (draft-ietf-hpke-pq-05 Appendix A). The ML-KEM part
// comes from the caller, because the standard library offers derandomized
// ML-KEM only in crypto/mlkem/mlkemtest.
func EncapDerand(pk *PublicKey, ikmE []byte, mlkemEncaps MLKEMEncapsulateDerand) (ss, enc []byte, err error) {
	if len(ikmE) != IKMESize || mlkemEncaps == nil {
		return nil, nil, errKEM
	}
	ssPQ, ctPQ, err := mlkemEncaps(pk.pq, ikmE[:32])
	if err != nil || len(ctPQ) != pqCiphertextSize {
		return nil, nil, errKEM
	}
	defer clear(ssPQ)
	skE, err := randomScalarP384(ikmE[32:])
	if err != nil {
		return nil, nil, err
	}
	return encap(pk, ssPQ, ctPQ, skE)
}

// Decap recovers the shared secret from enc = ct_PQ || ct_T. The P-384 part
// must be a valid uncompressed point.
func (k *PrivateKey) Decap(enc []byte) ([]byte, error) {
	if len(enc) != EncSize {
		return nil, errKEM
	}
	ctPQ, ctT := enc[:pqCiphertextSize], enc[pqCiphertextSize:]
	ssPQ, err := k.pq.Decapsulate(ctPQ)
	if err != nil {
		return nil, errKEM
	}
	defer clear(ssPQ)
	pub, err := ecdh.P384().NewPublicKey(ctT)
	if err != nil {
		return nil, errKEM
	}
	ssT, err := k.t.ECDH(pub)
	if err != nil {
		return nil, errKEM
	}
	defer clear(ssT)
	return combine(ssPQ, ssT, ctT, k.t.PublicKey().Bytes()), nil
}

// ScheduleParams names an HPKE ciphersuite with a two-stage HKDF KDF, for
// KeySchedule. Production uses W0002Params; tests also use the RFC 9180
// suites.
type ScheduleParams struct {
	Hash                 func() hash.Hash
	KEMID, KDFID, AEADID uint16
	Nk, Nn               int
}

// W0002Params is the ciphersuite of W-0x0002: KEM 0x0051, HKDF-SHA384, AES-256-GCM.
var W0002Params = ScheduleParams{Hash: sha512.New384, KEMID: KEMID, KDFID: KDFID, AEADID: AEADID, Nk: nk, Nn: nn}

func (p ScheduleParams) suiteID() []byte {
	s := []byte("HPKE")
	s = binary.BigEndian.AppendUint16(s, p.KEMID)
	s = binary.BigEndian.AppendUint16(s, p.KDFID)
	return binary.BigEndian.AppendUint16(s, p.AEADID)
}

// labeledExtract is RFC 9180 LabeledExtract(salt, label, ikm).
func (p ScheduleParams) labeledExtract(salt []byte, label string, ikm []byte) ([]byte, error) {
	labeled := append([]byte("HPKE-v1"), p.suiteID()...)
	labeled = append(labeled, label...)
	labeled = append(labeled, ikm...)
	defer clear(labeled)
	return hkdf.Extract(p.Hash, labeled, salt)
}

// labeledExpand is RFC 9180 LabeledExpand(prk, label, info, L).
func (p ScheduleParams) labeledExpand(prk []byte, label string, info []byte, length int) ([]byte, error) {
	if length < 0 || length > 0xffff {
		return nil, errors.New("hpkepsk: bad length")
	}
	labeled := binary.BigEndian.AppendUint16(nil, uint16(length))
	labeled = append(labeled, "HPKE-v1"...)
	labeled = append(labeled, p.suiteID()...)
	labeled = append(labeled, label...)
	labeled = append(labeled, info...)
	return hkdf.Expand(p.Hash, prk, string(labeled), length)
}

// KeySchedule is RFC 9180 section 5.1 KeySchedule<ROLE>() up to the AEAD
// key, the base nonce and the exporter secret, including VerifyPSKInputs.
func KeySchedule(p ScheduleParams, mode byte, sharedSecret, info, psk, pskID []byte) (key, baseNonce, exporterSecret []byte, err error) {
	switch mode {
	case ModeBase:
		if len(psk) != 0 || len(pskID) != 0 {
			return nil, nil, nil, errors.New("hpkepsk: PSK input in base mode")
		}
	case ModePSK:
		if len(psk) == 0 || len(pskID) == 0 {
			return nil, nil, nil, errors.New("hpkepsk: missing PSK input")
		}
	default:
		return nil, nil, nil, errors.New("hpkepsk: unsupported mode")
	}
	pskIDHash, err := p.labeledExtract(nil, "psk_id_hash", pskID)
	if err != nil {
		return nil, nil, nil, err
	}
	infoHash, err := p.labeledExtract(nil, "info_hash", info)
	if err != nil {
		return nil, nil, nil, err
	}
	ksContext := append(append([]byte{mode}, pskIDHash...), infoHash...)
	secret, err := p.labeledExtract(sharedSecret, "secret", psk)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(secret)
	if key, err = p.labeledExpand(secret, "key", ksContext, p.Nk); err != nil {
		return nil, nil, nil, err
	}
	if baseNonce, err = p.labeledExpand(secret, "base_nonce", ksContext, p.Nn); err != nil {
		return nil, nil, nil, err
	}
	if exporterSecret, err = p.labeledExpand(secret, "exp", ksContext, p.Hash().Size()); err != nil {
		return nil, nil, nil, err
	}
	return key, baseNonce, exporterSecret, nil
}

// Export is RFC 9180 Context.Export: LabeledExpand(exporter_secret, "sec", exporter_context, L).
func Export(p ScheduleParams, exporterSecret, exporterContext []byte, length int) ([]byte, error) {
	return p.labeledExpand(exporterSecret, "sec", exporterContext, length)
}

// Context is an HPKE encryption context of W-0x0002 (one direction).
type Context struct {
	aead           cipher.AEAD
	baseNonce      []byte
	seq            uint64
	exporterSecret []byte
}

func newContext(sharedSecret, info, psk, pskID []byte) (*Context, error) {
	key, baseNonce, exp, err := KeySchedule(W0002Params, ModePSK, sharedSecret, info, psk, pskID)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Context{aead: a, baseNonce: baseNonce, exporterSecret: exp}, nil
}

// SetupPSKS is RFC 9180 SetupPSKS with randomized encapsulation.
func SetupPSKS(pk *PublicKey, info, psk, pskID []byte) (enc []byte, c *Context, err error) {
	ss, enc, err := Encap(pk)
	if err != nil {
		return nil, nil, err
	}
	defer clear(ss)
	c, err = newContext(ss, info, psk, pskID)
	if err != nil {
		return nil, nil, err
	}
	return enc, c, nil
}

// SetupPSKSDerand is SetupPSKS with derandomized encapsulation, for
// known-answer tests only (see EncapDerand).
func SetupPSKSDerand(pk *PublicKey, info, psk, pskID, ikmE []byte, mlkemEncaps MLKEMEncapsulateDerand) (enc []byte, c *Context, err error) {
	ss, enc, err := EncapDerand(pk, ikmE, mlkemEncaps)
	if err != nil {
		return nil, nil, err
	}
	defer clear(ss)
	c, err = newContext(ss, info, psk, pskID)
	if err != nil {
		return nil, nil, err
	}
	return enc, c, nil
}

// SetupPSKR is RFC 9180 SetupPSKR.
func SetupPSKR(enc []byte, sk *PrivateKey, info, psk, pskID []byte) (*Context, error) {
	ss, err := sk.Decap(enc)
	if err != nil {
		return nil, err
	}
	defer clear(ss)
	return newContext(ss, info, psk, pskID)
}

func (c *Context) nonce() []byte {
	n := make([]byte, nn)
	binary.BigEndian.PutUint64(n[nn-8:], c.seq)
	for i := range n {
		n[i] ^= c.baseNonce[i]
	}
	return n
}

// Seal encrypts the next message (RFC 9180 ContextS.Seal).
func (c *Context) Seal(aad, pt []byte) ([]byte, error) {
	if c.seq == maxSeq {
		return nil, errors.New("hpkepsk: message limit reached")
	}
	ct := c.aead.Seal(nil, c.nonce(), pt, aad)
	c.seq++
	return ct, nil
}

// Open decrypts the next message (RFC 9180 ContextR.Open).
func (c *Context) Open(aad, ct []byte) ([]byte, error) {
	if c.seq == maxSeq || len(ct) < tagSize {
		return nil, errors.New("hpkepsk: open failed")
	}
	pt, err := c.aead.Open(nil, c.nonce(), ct, aad)
	if err != nil {
		return nil, errors.New("hpkepsk: open failed")
	}
	c.seq++
	return pt, nil
}

// Export is RFC 9180 Context.Export.
func (c *Context) Export(exporterContext []byte, length int) ([]byte, error) {
	return Export(W0002Params, c.exporterSecret, exporterContext, length)
}

// Clear erases the context's exporter secret and base nonce. The AEAD keeps
// its own copy of the key, which Go cannot erase.
func (c *Context) Clear() {
	clear(c.exporterSecret)
	clear(c.baseNonce)
}
