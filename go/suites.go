// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import "fmt"

//go:generate go run ./internal/cmd/genregistry -registry ../registry/post-registry.json -out registry_gen.go

// SuiteState is the lifecycle state of a registered suite or format version
// (spec section 11.3).
type SuiteState uint8

// The lifecycle states.
const (
	StateProposed SuiteState = iota + 1
	StateActive
	StateDeprecated
	StateRetired
	StateWithdrawn
)

func (s SuiteState) String() string {
	switch s {
	case StateProposed:
		return "proposed"
	case StateActive:
		return "active"
	case StateDeprecated:
		return "deprecated"
	case StateRetired:
		return "retired"
	case StateWithdrawn:
		return "withdrawn"
	}
	return fmt.Sprintf("SuiteState(%d)", uint8(s))
}

// isExperimentalID reports whether a suite ID is in the experimental range
// 0x8000 to 0xfeff (spec section 11.1).
func isExperimentalID(id uint16) bool {
	return id >= 0x8000 && id <= 0xfeff
}

// FormatVersion is a registered format_major value (spec section 5.12, ADR
// 0039). Format versions have a lifecycle like suites. The values are
// generated from the registry.
type FormatVersion struct {
	major     uint16
	isDefault bool
	testOnly  bool
	state     SuiteState
}

// Major returns the format_major value.
func (f *FormatVersion) Major() uint16 { return f.major }

// IsDefault reports whether writers produce this format version by default.
func (f *FormatVersion) IsDefault() bool { return f.isDefault }

// IsTestOnly reports whether the format version may only be written by test
// builds (format 1 until 1.0, ADR 0039).
func (f *FormatVersion) IsTestOnly() bool { return f.testOnly }

// State returns the format version's lifecycle state.
func (f *FormatVersion) State() SuiteState { return f.state }

func (f *FormatVersion) String() string { return fmt.Sprintf("format %d", f.major) }

// FormatVersionByMajor returns the registered format version with this
// format_major.
func FormatVersionByMajor(major uint16) (*FormatVersion, bool) {
	for _, f := range formatVersions {
		if f.major == major {
			return f, true
		}
	}
	return nil, false
}

// isRegisteredFormat reports whether f is one of the registry's format
// versions (not nil, and not a zero FormatVersion made outside the registry).
func isRegisteredFormat(f *FormatVersion) bool {
	if f == nil {
		return false
	}
	r, ok := FormatVersionByMajor(f.major)
	return ok && r == f
}

// FormatVersions returns every registered format version, in registry order.
func FormatVersions() []*FormatVersion { return append([]*FormatVersion(nil), formatVersions...) }

// defaultFormatVersion returns the format version writers produce by default.
func defaultFormatVersion() *FormatVersion {
	for _, f := range formatVersions {
		if f.isDefault {
			return f
		}
	}
	panic("post: the registry has no default format version")
}

// WrapSuite is a registered wrap suite: how the DEK is sealed to one
// recipient (spec section 6.4). The values are generated from the registry.
type WrapSuite struct {
	id               uint16
	name             string
	kem, kdf, aead   uint16
	psk              bool
	encLength        int
	publicKeyLength  int
	privateKeyLength int
	sealedDEKLength  int
	securityClass    int
	isDefault        bool
	testOnly         bool
	state            SuiteState
}

// ID returns the suite's 16-bit identifier.
func (s *WrapSuite) ID() uint16 { return s.id }

// Name returns the suite's registry name.
func (s *WrapSuite) Name() string { return s.name }

// HPKE returns the HPKE KEM, KDF and AEAD identifiers.
func (s *WrapSuite) HPKE() (kem, kdf, aead uint16) { return s.kem, s.kdf, s.aead }

// UsesPSK reports whether the suite uses HPKE PSK mode.
func (s *WrapSuite) UsesPSK() bool { return s.psk }

// EncLength returns the length of the KEM encapsulation (Nenc).
func (s *WrapSuite) EncLength() int { return s.encLength }

// PublicKeyLength returns the length of an encoded recipient public key.
func (s *WrapSuite) PublicKeyLength() int { return s.publicKeyLength }

// PrivateKeyLength returns the length of a recipient private key seed.
func (s *WrapSuite) PrivateKeyLength() int { return s.privateKeyLength }

// SealedDEKLength returns the length of a sealed DEK.
func (s *WrapSuite) SealedDEKLength() int { return s.sealedDEKLength }

// SecurityClass returns the NIST post-quantum security category (1, 3 or 5).
func (s *WrapSuite) SecurityClass() int { return s.securityClass }

// IsDefault reports whether this is the default wrap suite.
func (s *WrapSuite) IsDefault() bool { return s.isDefault }

// IsTestOnly reports whether the suite may only be written by test builds.
func (s *WrapSuite) IsTestOnly() bool { return s.testOnly }

// State returns the suite's lifecycle state.
func (s *WrapSuite) State() SuiteState { return s.state }

func (s *WrapSuite) String() string { return fmt.Sprintf("W-0x%04x %s", s.id, s.name) }

// ContentSuite is a registered content suite: the body cipher, its framing
// and the header MAC (spec sections 6.5 and 6.6).
type ContentSuite struct {
	id                  uint16
	name                string
	dekLength           int
	headerMACLength     int
	bodyKeyLength       int
	nonceLength         int
	tagLength           int
	chunkSizeExpMin     int
	chunkSizeExpMax     int
	chunkSizeExpDefault int
	maxChunks           uint64
	securityClass       int
	isDefault           bool
	testOnly            bool
	state               SuiteState
}

// ID returns the suite's 16-bit identifier.
func (s *ContentSuite) ID() uint16 { return s.id }

// Name returns the suite's registry name.
func (s *ContentSuite) Name() string { return s.name }

// DEKLength returns the length of the data encryption key.
func (s *ContentSuite) DEKLength() int { return s.dekLength }

// HeaderMACLength returns the length of the header MAC (Nmac).
func (s *ContentSuite) HeaderMACLength() int { return s.headerMACLength }

// TagLength returns the length of a chunk's authentication tag.
func (s *ContentSuite) TagLength() int { return s.tagLength }

// ChunkSizeExpRange returns the smallest, largest and default chunk size exponents.
func (s *ContentSuite) ChunkSizeExpRange() (minExp, maxExp, defaultExp int) {
	return s.chunkSizeExpMin, s.chunkSizeExpMax, s.chunkSizeExpDefault
}

// MaxChunks returns the largest number of chunks in one object.
func (s *ContentSuite) MaxChunks() uint64 { return s.maxChunks }

// SecurityClass returns the NIST post-quantum security category (1, 3 or 5).
func (s *ContentSuite) SecurityClass() int { return s.securityClass }

// IsDefault reports whether this is the default content suite.
func (s *ContentSuite) IsDefault() bool { return s.isDefault }

// IsTestOnly reports whether the suite may only be written by test builds.
func (s *ContentSuite) IsTestOnly() bool { return s.testOnly }

// State returns the suite's lifecycle state.
func (s *ContentSuite) State() SuiteState { return s.state }

func (s *ContentSuite) String() string { return fmt.Sprintf("C-0x%04x %s", s.id, s.name) }

// SignatureSuite is a registered signature suite (spec section 6.7).
type SignatureSuite struct {
	id               uint16
	name             string
	algorithm        string
	publicKeyLength  int
	privateKeyLength int
	signatureLength  int
	securityClass    int
	isDefault        bool
	testOnly         bool
	state            SuiteState
}

// ID returns the suite's 16-bit identifier.
func (s *SignatureSuite) ID() uint16 { return s.id }

// Name returns the suite's registry name.
func (s *SignatureSuite) Name() string { return s.name }

// PublicKeyLength returns the length of an encoded verification key.
func (s *SignatureSuite) PublicKeyLength() int { return s.publicKeyLength }

// PrivateKeyLength returns the length of a signing key seed.
func (s *SignatureSuite) PrivateKeyLength() int { return s.privateKeyLength }

// SignatureLength returns the length of a signature (the footer).
func (s *SignatureSuite) SignatureLength() int { return s.signatureLength }

// SecurityClass returns the NIST post-quantum security category (1, 3 or 5).
func (s *SignatureSuite) SecurityClass() int { return s.securityClass }

// IsDefault reports whether this is the default signature suite.
func (s *SignatureSuite) IsDefault() bool { return s.isDefault }

// IsTestOnly reports whether the suite may only be written by test builds.
func (s *SignatureSuite) IsTestOnly() bool { return s.testOnly }

// State returns the suite's lifecycle state.
func (s *SignatureSuite) State() SuiteState { return s.state }

func (s *SignatureSuite) String() string { return fmt.Sprintf("S-0x%04x %s", s.id, s.name) }

// WrapSuiteByID returns the registered wrap suite with the given ID.
func WrapSuiteByID(id uint16) (*WrapSuite, bool) {
	for _, s := range wrapSuites {
		if s.id == id {
			return s, true
		}
	}
	return nil, false
}

// ContentSuiteByID returns the registered content suite with the given ID.
func ContentSuiteByID(id uint16) (*ContentSuite, bool) {
	for _, s := range contentSuites {
		if s.id == id {
			return s, true
		}
	}
	return nil, false
}

// SignatureSuiteByID returns the registered signature suite with the given ID.
func SignatureSuiteByID(id uint16) (*SignatureSuite, bool) {
	for _, s := range signatureSuites {
		if s.id == id {
			return s, true
		}
	}
	return nil, false
}

// The suites this library implements (ADR 0061). These lists are written by
// hand, unlike the registry snapshot: a suite that a regenerated registry adds
// is refused, whatever its state, until someone implements it and adds it
// here. The library neither reads nor writes any other suite, and accepts no
// key of one.

func implementsWrapSuite(id uint16) bool {
	switch id {
	case WrapMLKEM1024P384Base.id, WrapMLKEM1024P384PSK.id, WrapMLKEM1024Base.id, WrapTestMLKEM768P256Base.id:
		return true
	}
	return false
}

func implementsContentSuite(id uint16) bool { return id == ContentAES256GCMStream.id }

func implementsSignatureSuite(id uint16) bool { return id == SignatureMLDSA87.id }

// WrapSuites returns every registered wrap suite, in registry order, including
// any that this library does not implement.
func WrapSuites() []*WrapSuite { return append([]*WrapSuite(nil), wrapSuites...) }

// ContentSuites returns every registered content suite, in registry order,
// including any that this library does not implement.
func ContentSuites() []*ContentSuite { return append([]*ContentSuite(nil), contentSuites...) }

// SignatureSuites returns every registered signature suite, in registry order,
// including those that this library does not implement (S-0x0002).
func SignatureSuites() []*SignatureSuite { return append([]*SignatureSuite(nil), signatureSuites...) }

// defaultContentSuite returns the registry's default content suite.
func defaultContentSuite() *ContentSuite {
	for _, s := range contentSuites {
		if s.isDefault {
			return s
		}
	}
	panic("post: the registry has no default content suite")
}

// registeredExtensionCriticality returns the registered criticality of an
// extension number, and whether it is registered (ADR 0030).
func registeredExtensionCriticality(number uint16) (critical, registered bool) {
	critical, registered = registeredExtensions[number]
	return critical, registered
}
