// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import "unicode/utf8"

// A strict JSON reader for JWKs and JWK Sets (spec section 8.5, ADR 0049):
// RFC 8259 grammar with the I-JSON rules of RFC 7493 (UTF-8 only, no
// duplicate member names, no lone surrogates), no byte order mark, nothing
// after the value, at most maxJWKInputLength bytes and at most maxJWKDepth
// nested arrays and objects. encoding/json is not used: it keeps the last of
// two duplicate members, matches field names case-insensitively and replaces
// invalid UTF-8.

const (
	// maxJWKInputLength is the largest JWK or JWK Set accepted, in bytes.
	maxJWKInputLength = 1 << 20
	// maxJWKDepth is the most arrays and objects that may be open at once.
	maxJWKDepth = 32
)

type jsonKind uint8

const (
	jsonObject jsonKind = iota + 1
	jsonArray
	jsonString
	jsonAtom // a number or a literal; JWK members never need their value
)

type jsonMember struct {
	name  string
	value *jsonValue
}

type jsonValue struct {
	kind    jsonKind
	str     []byte // jsonString: the UTF-8 bytes, erased by jsonParser.erase
	members []jsonMember
	items   []*jsonValue
}

// member returns the member called name, or nil.
func (v *jsonValue) member(name string) *jsonValue {
	for _, m := range v.members {
		if m.name == name {
			return m.value
		}
	}
	return nil
}

type jsonParser struct {
	in      []byte
	pos     int
	depth   int
	strings [][]byte
}

// parseJSON parses the whole input as one JSON value. The caller must call
// erase on the parser when done with the value, also after an error.
func (p *jsonParser) parse() (*jsonValue, bool) {
	if len(p.in) > maxJWKInputLength {
		return nil, false
	}
	p.skipWhitespace()
	v, ok := p.value()
	if !ok {
		return nil, false
	}
	p.skipWhitespace()
	return v, p.pos == len(p.in)
}

// erase zeroes every string the parser produced.
func (p *jsonParser) erase() {
	for _, s := range p.strings {
		clear(s)
	}
	p.strings = nil
}

func (p *jsonParser) skipWhitespace() {
	for p.pos < len(p.in) {
		switch p.in[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) peek(c byte) bool { return p.pos < len(p.in) && p.in[p.pos] == c }

func (p *jsonParser) expect(c byte) bool {
	if !p.peek(c) {
		return false
	}
	p.pos++
	return true
}

func (p *jsonParser) value() (*jsonValue, bool) {
	if p.pos >= len(p.in) {
		return nil, false
	}
	switch p.in[p.pos] {
	case '{':
		return p.object()
	case '[':
		return p.array()
	case '"':
		s, ok := p.string()
		return &jsonValue{kind: jsonString, str: s}, ok
	case 't':
		return p.literal("true")
	case 'f':
		return p.literal("false")
	case 'n':
		return p.literal("null")
	}
	return p.number()
}

func (p *jsonParser) open() bool {
	p.depth++
	if p.depth > maxJWKDepth {
		return false
	}
	p.pos++
	p.skipWhitespace()
	return true
}

func (p *jsonParser) object() (*jsonValue, bool) {
	if !p.open() {
		return nil, false
	}
	v := &jsonValue{kind: jsonObject}
	if p.expect('}') {
		p.depth--
		return v, true
	}
	seen := map[string]struct{}{}
	for {
		if !p.peek('"') {
			return nil, false
		}
		name, ok := p.string()
		if !ok {
			return nil, false
		}
		key := string(name)
		if _, dup := seen[key]; dup {
			return nil, false
		}
		seen[key] = struct{}{}
		p.skipWhitespace()
		if !p.expect(':') {
			return nil, false
		}
		p.skipWhitespace()
		m, ok := p.value()
		if !ok {
			return nil, false
		}
		v.members = append(v.members, jsonMember{name: key, value: m})
		p.skipWhitespace()
		if p.expect(',') {
			p.skipWhitespace()
			continue
		}
		if !p.expect('}') {
			return nil, false
		}
		p.depth--
		return v, true
	}
}

func (p *jsonParser) array() (*jsonValue, bool) {
	if !p.open() {
		return nil, false
	}
	v := &jsonValue{kind: jsonArray}
	if p.expect(']') {
		p.depth--
		return v, true
	}
	for {
		item, ok := p.value()
		if !ok {
			return nil, false
		}
		v.items = append(v.items, item)
		p.skipWhitespace()
		if p.expect(',') {
			p.skipWhitespace()
			continue
		}
		if !p.expect(']') {
			return nil, false
		}
		p.depth--
		return v, true
	}
}

func (p *jsonParser) literal(word string) (*jsonValue, bool) {
	if len(p.in)-p.pos < len(word) || string(p.in[p.pos:p.pos+len(word)]) != word {
		return nil, false
	}
	p.pos += len(word)
	return &jsonValue{kind: jsonAtom}, true
}

func (p *jsonParser) digits() int {
	start := p.pos
	for p.pos < len(p.in) && p.in[p.pos] >= '0' && p.in[p.pos] <= '9' {
		p.pos++
	}
	return p.pos - start
}

func (p *jsonParser) number() (*jsonValue, bool) {
	p.expect('-')
	switch {
	case p.expect('0'):
	case p.pos < len(p.in) && p.in[p.pos] >= '1' && p.in[p.pos] <= '9':
		p.digits()
	default:
		return nil, false
	}
	if p.expect('.') && p.digits() == 0 {
		return nil, false
	}
	if p.expect('e') || p.expect('E') {
		if !p.expect('+') {
			p.expect('-')
		}
		if p.digits() == 0 {
			return nil, false
		}
	}
	return &jsonValue{kind: jsonAtom}, true
}

// string reads a string starting at its opening quote and returns its UTF-8
// bytes. The decoded form is never longer than the raw form, so one buffer of
// the raw length suffices.
func (p *jsonParser) string() ([]byte, bool) {
	p.pos++
	end := p.pos
	for {
		if end >= len(p.in) {
			return nil, false
		}
		if p.in[end] == '"' {
			break
		}
		if p.in[end] == '\\' {
			end += 2
		} else {
			end++
		}
	}
	buf := make([]byte, 0, end-p.pos)
	p.strings = append(p.strings, buf[:cap(buf)])
	for p.pos < end {
		b := p.in[p.pos]
		switch {
		case b == '\\':
			var ok bool
			if buf, ok = p.escape(buf); !ok {
				return nil, false
			}
		case b < 0x20:
			return nil, false
		case b < utf8.RuneSelf:
			buf = append(buf, b)
			p.pos++
		default:
			r, size := utf8.DecodeRune(p.in[p.pos:end])
			if r == utf8.RuneError && size <= 1 {
				return nil, false // not well-formed UTF-8 (RFC 3629)
			}
			buf = append(buf, p.in[p.pos:p.pos+size]...)
			p.pos += size
		}
	}
	p.pos++ // the closing quote
	return buf, true
}

func (p *jsonParser) escape(buf []byte) ([]byte, bool) {
	if p.pos+1 >= len(p.in) {
		return nil, false
	}
	var c byte
	switch p.in[p.pos+1] {
	case '"':
		c = '"'
	case '\\':
		c = '\\'
	case '/':
		c = '/'
	case 'b':
		c = '\b'
	case 'f':
		c = '\f'
	case 'n':
		c = '\n'
	case 'r':
		c = '\r'
	case 't':
		c = '\t'
	case 'u':
		cp, ok := p.hex4(p.pos + 2)
		if !ok {
			return nil, false
		}
		p.pos += 6
		if cp >= 0xdc00 && cp <= 0xdfff {
			return nil, false // a lone low surrogate
		}
		if cp >= 0xd800 && cp <= 0xdbff {
			if p.pos+1 >= len(p.in) || p.in[p.pos] != '\\' || p.in[p.pos+1] != 'u' {
				return nil, false // a lone high surrogate
			}
			low, ok := p.hex4(p.pos + 2)
			if !ok || low < 0xdc00 || low > 0xdfff {
				return nil, false
			}
			p.pos += 6
			cp = 0x10000 + (cp-0xd800)<<10 + (low - 0xdc00)
		}
		return utf8.AppendRune(buf, rune(cp)), true
	default:
		return nil, false
	}
	p.pos += 2
	return append(buf, c), true
}

func (p *jsonParser) hex4(at int) (int, bool) {
	if at+4 > len(p.in) {
		return 0, false
	}
	v := 0
	for _, c := range p.in[at : at+4] {
		var d byte
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, false
		}
		v = v<<4 | int(d)
	}
	return v, true
}
