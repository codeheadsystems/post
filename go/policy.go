// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import "slices"

// Policy decides which well-formed objects a reader accepts (spec section
// 11.3). A Policy is a value; the With methods return modified copies. Start
// from DefaultPolicy or another preset: the zero Policy accepts nothing.
//
// Every policy refuses an object that uses a suite this library does not
// implement (S-0x0002), whatever the suite's state and the policy's settings
// (ADR 0061).
//
// Every policy enforces that all stanzas have the same security class, that
// the format version passes the state check, that the content suite, every
// wrap suite and any signature suite pass the state, experimental-range,
// minimum-class and allowed-set checks, and that a required signature is
// present. Policies can narrow the limits of spec
// section 5.10 but not widen them.
type Policy struct {
	states            uint8 // bit (1 << state)
	allowExperimental bool
	minClass          int
	wrap              []uint16 // nil: every registered wrap suite
	content           []uint16 // nil: every registered content suite
	signature         []uint16 // nil: every registered signature suite
	requireSignature  bool
	maxChunkSizeExp   int
	maxRecipients     int
}

func stateBits(states ...SuiteState) uint8 {
	var b uint8
	for _, s := range states {
		b |= 1 << s
	}
	return b
}

// DefaultPolicy accepts Active and Deprecated suites of security class 5 and
// Active and Deprecated format versions, no experimental IDs, and does not
// require a signature (ADR 0032).
func DefaultPolicy() Policy {
	return Policy{
		states:          stateBits(StateActive, StateDeprecated),
		minClass:        5,
		maxChunkSizeExp: 255,
		maxRecipients:   maxRecipients,
	}
}

// StrictPolicy is DefaultPolicy with Active suites only.
func StrictPolicy() Policy {
	return DefaultPolicy().WithAllowedStates(StateActive)
}

// CNSAPolicy is the CNSA 2.0 profile: W-0x0003, C-0x0001 and S-0x0001 only
// (ADR 0008).
func CNSAPolicy() Policy {
	return DefaultPolicy().
		WithWrapSuites(WrapMLKEM1024Base).
		WithContentSuites(ContentAES256GCMStream).
		WithSignatureSuites(SignatureMLDSA87)
}

// UpgradeSourcePolicy is the upgrade tool's source policy: every implemented suite
// and format version in a released state (Active, Deprecated, Retired,
// Withdrawn; not Proposed), experimental IDs included, any security class.
func UpgradeSourcePolicy() Policy {
	return DefaultPolicy().
		WithAllowedStates(StateActive, StateDeprecated, StateRetired, StateWithdrawn).
		WithExperimental(true).
		WithMinimumSecurityClass(1)
}

// PolicyByName returns one of the named policies of spec section 15.2:
// "default", "allow-experimental", "require-signature" or "upgrade-source".
func PolicyByName(name string) (Policy, bool) {
	switch name {
	case "default":
		return DefaultPolicy(), true
	case "allow-experimental":
		return DefaultPolicy().WithExperimental(true).WithMinimumSecurityClass(3), true
	case "require-signature":
		return DefaultPolicy().WithRequireSignature(true), true
	case "upgrade-source":
		return UpgradeSourcePolicy(), true
	}
	return Policy{}, false
}

// WithAllowedStates returns p accepting suites and format versions in exactly
// these states.
func (p Policy) WithAllowedStates(states ...SuiteState) Policy {
	p.states = stateBits(states...)
	return p
}

// WithExperimental returns p accepting (or refusing) experimental suite IDs.
func (p Policy) WithExperimental(allow bool) Policy {
	p.allowExperimental = allow
	return p
}

// WithMinimumSecurityClass returns p requiring at least this security class
// for every suite.
func (p Policy) WithMinimumSecurityClass(class int) Policy {
	p.minClass = class
	return p
}

func ids[S interface{ ID() uint16 }](suites []S) []uint16 {
	out := make([]uint16, 0, len(suites))
	for _, s := range suites {
		out = append(out, s.ID())
	}
	return out
}

// WithWrapSuites returns p accepting only these wrap suites.
func (p Policy) WithWrapSuites(suites ...*WrapSuite) Policy {
	p.wrap = ids(suites)
	return p
}

// WithContentSuites returns p accepting only these content suites.
func (p Policy) WithContentSuites(suites ...*ContentSuite) Policy {
	p.content = ids(suites)
	return p
}

// WithSignatureSuites returns p accepting only these signature suites. Naming a
// suite that this library does not implement does not make it accepted.
func (p Policy) WithSignatureSuites(suites ...*SignatureSuite) Policy {
	p.signature = ids(suites)
	return p
}

// WithRequireSignature returns p requiring (or not) a signed object with a
// verified signature.
func (p Policy) WithRequireSignature(require bool) Policy {
	p.requireSignature = require
	return p
}

// WithMaxChunkSizeExp returns p refusing chunk size exponents above exp. It
// can only narrow the format's limit.
func (p Policy) WithMaxChunkSizeExp(exp int) Policy {
	p.maxChunkSizeExp = min(exp, p.maxChunkSizeExp)
	return p
}

// WithMaxRecipients returns p refusing objects with more than max stanzas. It
// can only narrow the format's limit of 64.
func (p Policy) WithMaxRecipients(max int) Policy {
	p.maxRecipients = min(max, p.maxRecipients, maxRecipients)
	return p
}

// RequiresSignature reports whether p requires a verified signature.
func (p Policy) RequiresSignature() bool { return p.requireSignature }

func (p Policy) suiteOK(id uint16, state SuiteState, class int, allowed []uint16) bool {
	if allowed != nil && !slices.Contains(allowed, id) {
		return false
	}
	if p.states&(1<<state) == 0 {
		return false
	}
	if isExperimentalID(id) && !p.allowExperimental {
		return false
	}
	return class >= p.minClass
}

// implementsSuites reports whether this library implements every suite of h.
func implementsSuites(h *header) bool {
	for _, s := range h.stanzas {
		if !implementsWrapSuite(s.suite.id) {
			return false
		}
	}
	return implementsContentSuite(h.content.id) &&
		(h.sigSuite == nil || implementsSignatureSuite(h.sigSuite.id))
}

// check returns ErrPolicy if p refuses the (well-formed) header.
func (p Policy) check(h *header) error {
	// First, and independent of p and of the registry's states: a signature of
	// a suite this library cannot verify must not pass as one whose key is
	// merely not held (ADR 0061).
	if !implementsSuites(h) {
		return ErrPolicy
	}
	if p.states&(1<<h.format.state) == 0 {
		return ErrPolicy // the format version's state (spec section 11.3)
	}
	cs := h.content
	if !p.suiteOK(cs.id, cs.state, cs.securityClass, p.content) {
		return ErrPolicy
	}
	if int(h.chunkSizeExp) > p.maxChunkSizeExp || len(h.stanzas) > p.maxRecipients {
		return ErrPolicy
	}
	class := 0
	for _, s := range h.stanzas {
		w := s.suite
		if !p.suiteOK(w.id, w.state, w.securityClass, p.wrap) {
			return ErrPolicy
		}
		if class != 0 && class != w.securityClass {
			return ErrPolicy // every stanza must have the same security class
		}
		class = w.securityClass
	}
	if h.sigSuite != nil {
		s := h.sigSuite
		if !p.suiteOK(s.id, s.state, s.securityClass, p.signature) {
			return ErrPolicy
		}
	} else if p.requireSignature {
		return ErrPolicy
	}
	return nil
}
