// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import "errors"

// ErrorKind is one of the four error types of spec section 7.4 (ADR 0031).
type ErrorKind uint8

// The four error types.
const (
	// KindFormat: the object violates the wire format (spec section 5).
	KindFormat ErrorKind = iota + 1
	// KindPolicy: the object is well formed, but the reader's policy refuses it.
	KindPolicy
	// KindKeyUnavailable: the key provider holds no usable key for the object.
	KindKeyUnavailable
	// KindAuthentication: a stanza, the header MAC, a chunk or the signature
	// failed to authenticate, or the body is truncated or extended.
	KindAuthentication
)

// String returns the error type's name as used in the vectors: "format",
// "policy", "key-unavailable" or "authentication".
func (k ErrorKind) String() string {
	switch k {
	case KindFormat:
		return "format"
	case KindPolicy:
		return "policy"
	case KindKeyUnavailable:
		return "key-unavailable"
	case KindAuthentication:
		return "authentication"
	}
	return "unknown"
}

// Error is the only error type the library returns for an object it cannot
// read. It carries a fixed message and no cause, so it reveals nothing about
// which check failed (spec section 7.4).
type Error struct {
	kind ErrorKind
	msg  string
}

func (e *Error) Error() string { return e.msg }

// Kind returns the error type.
func (e *Error) Kind() ErrorKind { return e.kind }

// The four errors. Compare with errors.Is; the library returns these values
// themselves, never wrapped.
var (
	ErrFormat         error = &Error{KindFormat, "post: not a valid post object"}
	ErrPolicy         error = &Error{KindPolicy, "post: refused by policy"}
	ErrKeyUnavailable error = &Error{KindKeyUnavailable, "post: no usable key"}
	ErrAuthentication error = &Error{KindAuthentication, "post: authentication failed"}
)

// KindOf returns the error type of err, or 0 if err is not one of the four
// errors.
func KindOf(err error) ErrorKind {
	var e *Error
	if errors.As(err, &e) {
		return e.kind
	}
	return 0
}

// ErrKeyNotHeld is what a KeyProvider returns when it does not hold a key.
// Readers treat every provider error, and a nil key, as "not held".
var ErrKeyNotHeld = errors.New("post: key not held")
