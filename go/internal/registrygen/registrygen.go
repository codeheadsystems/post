// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

// Package registrygen generates the Go registry constants of package post
// from registry/post-registry.json (ADR 0019, ADR 0033). The output is
// committed, because `go get` cannot run generators; a test in package post
// fails if the committed file differs from a fresh generation.
//
// Besides decoding, it checks what the JSON Schema cannot: unique IDs,
// majors and names per kind, exactly one default per kind (and a default
// format version that writers may produce), a history that ends in the
// current state, and ordered chunk size exponents.
package registrygen

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/format"
	"regexp"
	"strconv"
	"strings"
)

type historyEntry struct {
	State string `json:"state"`
}

type common struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	SecurityClass int            `json:"security_class"`
	Default       bool           `json:"default"`
	TestOnly      bool           `json:"test_only"`
	State         string         `json:"state"`
	History       []historyEntry `json:"history"`
	Notes         string         `json:"notes"`
}

type wrapSuite struct {
	common
	HPKE struct {
		KEM  string `json:"kem"`
		KDF  string `json:"kdf"`
		AEAD string `json:"aead"`
		Mode string `json:"mode"`
	} `json:"hpke"`
	EncLength        int `json:"enc_length"`
	PublicKeyLength  int `json:"public_key_length"`
	PrivateKeyLength int `json:"private_key_length"`
	SealedDEKLength  int `json:"sealed_dek_length"`
}

type contentSuite struct {
	common
	DEKLength           int    `json:"dek_length"`
	KDF                 string `json:"kdf"`
	HeaderMAC           string `json:"header_mac"`
	HeaderMACLength     int    `json:"header_mac_length"`
	AEAD                string `json:"aead"`
	BodyKeyLength       int    `json:"body_key_length"`
	NonceLength         int    `json:"nonce_length"`
	TagLength           int    `json:"tag_length"`
	ChunkSizeExpMin     int    `json:"chunk_size_exp_min"`
	ChunkSizeExpMax     int    `json:"chunk_size_exp_max"`
	ChunkSizeExpDefault int    `json:"chunk_size_exp_default"`
	MaxChunks           uint64 `json:"max_chunks"`
}

type signatureSuite struct {
	common
	Algorithm        string `json:"algorithm"`
	PublicKeyLength  int    `json:"public_key_length"`
	PrivateKeyLength int    `json:"private_key_length"`
	SignatureLength  int    `json:"signature_length"`
}

type formatVersion struct {
	Major    int            `json:"major"`
	Default  bool           `json:"default"`
	TestOnly bool           `json:"test_only"`
	State    string         `json:"state"`
	History  []historyEntry `json:"history"`
	Notes    string         `json:"notes"`
}

type extension struct {
	Number   string         `json:"number"`
	Name     string         `json:"name"`
	Critical bool           `json:"critical"`
	State    string         `json:"state"`
	History  []historyEntry `json:"history"`
}

type registry struct {
	Registry        string           `json:"registry"`
	RegistryVersion string           `json:"registry_version"`
	SpecVersion     string           `json:"spec_version"`
	FormatVersions  []formatVersion  `json:"format_versions"`
	WrapSuites      []wrapSuite      `json:"wrap_suites"`
	ContentSuites   []contentSuite   `json:"content_suites"`
	SignatureSuites []signatureSuite `json:"signature_suites"`
	Extensions      []extension      `json:"extensions"`
}

var (
	id16Pattern    = regexp.MustCompile(`^0x[0-9a-f]{4}$`)
	namePattern    = regexp.MustCompile(`^[A-Z0-9][A-Za-z0-9-]*$`)
	semverPattern  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	specVerPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
	states         = map[string]string{
		"proposed":   "StateProposed",
		"active":     "StateActive",
		"deprecated": "StateDeprecated",
		"retired":    "StateRetired",
		"withdrawn":  "StateWithdrawn",
	}
)

func hex16(value, what string) (uint16, error) {
	if !id16Pattern.MatchString(value) {
		return 0, fmt.Errorf("%s must be 0x followed by four lower-case hex digits: %q", what, value)
	}
	v, err := strconv.ParseUint(value[2:], 16, 16)
	if err != nil {
		return 0, err
	}
	if v == 0 {
		return 0, fmt.Errorf("%s 0x0000 is reserved", what)
	}
	return uint16(v), nil
}

// identifier turns a registry name such as "MLKEM1024-P384-BASE" into a Go
// identifier part such as "MLKEM1024P384Base": purely alphabetic parts of
// more than three letters are title-cased, every other part is kept.
func identifier(name string) (string, error) {
	if !namePattern.MatchString(name) {
		return "", fmt.Errorf("bad registry name %q", name)
	}
	var sb strings.Builder
	for _, part := range strings.Split(name, "-") {
		if part == "" {
			return "", fmt.Errorf("bad registry name %q", name)
		}
		alpha := strings.IndexFunc(part, func(r rune) bool { return r < 'A' || r > 'Z' }) < 0
		if alpha && len(part) > 3 {
			sb.WriteString(part[:1] + strings.ToLower(part[1:]))
		} else {
			sb.WriteString(part)
		}
	}
	return sb.String(), nil
}

func (c *common) check(kind string, ids map[uint16]bool, names map[string]bool) (uint16, string, error) {
	id, err := hex16(c.ID, kind+" suite id")
	if err != nil {
		return 0, "", err
	}
	if ids[id] {
		return 0, "", fmt.Errorf("duplicate %s suite id 0x%04x", kind, id)
	}
	ids[id] = true
	if names[c.Name] {
		return 0, "", fmt.Errorf("duplicate %s suite name %s", kind, c.Name)
	}
	names[c.Name] = true
	state, ok := states[c.State]
	if !ok {
		return 0, "", fmt.Errorf("bad state %q for %s", c.State, c.Name)
	}
	if len(c.History) == 0 || c.History[len(c.History)-1].State != c.State {
		return 0, "", fmt.Errorf("the last history entry must match the current state for %s", c.Name)
	}
	if c.SecurityClass != 1 && c.SecurityClass != 3 && c.SecurityClass != 5 {
		return 0, "", fmt.Errorf("bad security class %d for %s", c.SecurityClass, c.Name)
	}
	return id, state, nil
}

func oneDefault(kind string, defaults int) error {
	if defaults != 1 {
		return fmt.Errorf("exactly one default %s suite is required, found %d", kind, defaults)
	}
	return nil
}

// comment turns free text into a Go comment continuation.
func comment(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

// Generate returns the gofmt-formatted Go source of registry_gen.go for the
// registry JSON document, or an error if the registry is inconsistent.
func Generate(registryJSON []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(registryJSON))
	var r registry
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("decoding the registry: %w", err)
	}
	if r.Registry != "post" {
		return nil, fmt.Errorf("not a post registry: %q", r.Registry)
	}
	if !semverPattern.MatchString(r.RegistryVersion) || !specVerPattern.MatchString(r.SpecVersion) {
		return nil, fmt.Errorf("bad registry or spec version")
	}

	var b strings.Builder
	// REUSE-IgnoreStart
	b.WriteString("// SPDX-FileCopyrightText: 2026 The post authors\n")
	b.WriteString("// SPDX-License-Identifier: MIT\n\n")
	// REUSE-IgnoreEnd
	b.WriteString("// Code generated by internal/cmd/genregistry from registry/post-registry.json. DO NOT EDIT.\n\n")
	b.WriteString("package post\n\n")
	b.WriteString("// The registry snapshot and specification version this library implements.\n")
	b.WriteString("const (\n")
	fmt.Fprintf(&b, "\t// RegistryVersion is the version of registry/post-registry.json this library was generated from.\n")
	fmt.Fprintf(&b, "\tRegistryVersion = %q\n", r.RegistryVersion)
	fmt.Fprintf(&b, "\t// SpecVersion is the specification version this library implements.\n")
	fmt.Fprintf(&b, "\tSpecVersion = %q\n", r.SpecVersion)
	b.WriteString(")\n\n")

	// Format versions (ADR 0039).
	majors := map[int]bool{}
	defaults := 0
	var vars, list []string
	for _, f := range r.FormatVersions {
		if f.Major < 0 || f.Major > 0xffff || majors[f.Major] {
			return nil, fmt.Errorf("bad or duplicate format version %d", f.Major)
		}
		majors[f.Major] = true
		state, ok := states[f.State]
		if !ok {
			return nil, fmt.Errorf("bad state %q for format version %d", f.State, f.Major)
		}
		if len(f.History) == 0 || f.History[len(f.History)-1].State != f.State {
			return nil, fmt.Errorf("the last history entry must match the current state for format version %d", f.Major)
		}
		if f.Default {
			defaults++
			if f.State != "active" || f.TestOnly {
				return nil, fmt.Errorf("the default format version %d must be active and not test-only", f.Major)
			}
		}
		v := fmt.Sprintf("Format%d", f.Major)
		vars = append(vars, fmt.Sprintf("\t// %s is format_major %d. %s\n"+
			"\t%s = &FormatVersion{major: %d, isDefault: %t, testOnly: %t, state: %s}\n",
			v, f.Major, comment(f.Notes), v, f.Major, f.Default, f.TestOnly, state))
		list = append(list, v)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("the registry has no format versions")
	}
	if defaults != 1 {
		return nil, fmt.Errorf("exactly one default format version is required, found %d", defaults)
	}
	b.WriteString("// The registered format versions (spec section 5.12).\nvar (\n" + strings.Join(vars, "") + ")\n\n")
	b.WriteString("var formatVersions = []*FormatVersion{" + strings.Join(list, ", ") + "}\n\n")

	// Wrap suites.
	ids, names := map[uint16]bool{}, map[string]bool{}
	defaults = 0
	vars, list = nil, nil
	for i := range r.WrapSuites {
		w := &r.WrapSuites[i]
		id, state, err := w.check("wrap", ids, names)
		if err != nil {
			return nil, err
		}
		ident, err := identifier(w.Name)
		if err != nil {
			return nil, err
		}
		kem, err := hex16(w.HPKE.KEM, "HPKE KEM")
		if err != nil {
			return nil, err
		}
		kdf, err := hex16(w.HPKE.KDF, "HPKE KDF")
		if err != nil {
			return nil, err
		}
		aead, err := hex16(w.HPKE.AEAD, "HPKE AEAD")
		if err != nil {
			return nil, err
		}
		if w.HPKE.Mode != "base" && w.HPKE.Mode != "psk" {
			return nil, fmt.Errorf("bad HPKE mode %q for %s", w.HPKE.Mode, w.Name)
		}
		if w.Default {
			defaults++
		}
		v := "Wrap" + ident
		vars = append(vars, fmt.Sprintf("\t// %s is W-0x%04x %s. %s\n"+
			"\t%s = &WrapSuite{id: 0x%04x, name: %q, kem: 0x%04x, kdf: 0x%04x, aead: 0x%04x, psk: %t, "+
			"encLength: %d, publicKeyLength: %d, privateKeyLength: %d, sealedDEKLength: %d, "+
			"securityClass: %d, isDefault: %t, testOnly: %t, state: %s}\n",
			v, id, w.Name, comment(w.Notes),
			v, id, w.Name, kem, kdf, aead, w.HPKE.Mode == "psk",
			w.EncLength, w.PublicKeyLength, w.PrivateKeyLength, w.SealedDEKLength,
			w.SecurityClass, w.Default, w.TestOnly, state))
		list = append(list, v)
	}
	if err := oneDefault("wrap", defaults); err != nil {
		return nil, err
	}
	b.WriteString("// The registered wrap suites.\nvar (\n" + strings.Join(vars, "") + ")\n\n")
	b.WriteString("var wrapSuites = []*WrapSuite{" + strings.Join(list, ", ") + "}\n\n")

	// Content suites.
	ids, names = map[uint16]bool{}, map[string]bool{}
	defaults = 0
	vars, list = nil, nil
	for i := range r.ContentSuites {
		c := &r.ContentSuites[i]
		id, state, err := c.check("content", ids, names)
		if err != nil {
			return nil, err
		}
		ident, err := identifier(c.Name)
		if err != nil {
			return nil, err
		}
		if c.ChunkSizeExpMin > c.ChunkSizeExpDefault || c.ChunkSizeExpDefault > c.ChunkSizeExpMax {
			return nil, fmt.Errorf("chunk size exponents out of order for %s", c.Name)
		}
		if c.Default {
			defaults++
		}
		v := "Content" + ident
		vars = append(vars, fmt.Sprintf("\t// %s is C-0x%04x %s. %s\n"+
			"\t%s = &ContentSuite{id: 0x%04x, name: %q, dekLength: %d, headerMACLength: %d, bodyKeyLength: %d, "+
			"nonceLength: %d, tagLength: %d, chunkSizeExpMin: %d, chunkSizeExpMax: %d, chunkSizeExpDefault: %d, "+
			"maxChunks: %d, securityClass: %d, isDefault: %t, testOnly: %t, state: %s}\n",
			v, id, c.Name, comment(c.Notes),
			v, id, c.Name, c.DEKLength, c.HeaderMACLength, c.BodyKeyLength,
			c.NonceLength, c.TagLength, c.ChunkSizeExpMin, c.ChunkSizeExpMax, c.ChunkSizeExpDefault,
			c.MaxChunks, c.SecurityClass, c.Default, c.TestOnly, state))
		list = append(list, v)
	}
	if err := oneDefault("content", defaults); err != nil {
		return nil, err
	}
	b.WriteString("// The registered content suites.\nvar (\n" + strings.Join(vars, "") + ")\n\n")
	b.WriteString("var contentSuites = []*ContentSuite{" + strings.Join(list, ", ") + "}\n\n")

	// Signature suites.
	ids, names = map[uint16]bool{}, map[string]bool{}
	defaults = 0
	vars, list = nil, nil
	for i := range r.SignatureSuites {
		s := &r.SignatureSuites[i]
		id, state, err := s.check("signature", ids, names)
		if err != nil {
			return nil, err
		}
		ident, err := identifier(s.Name)
		if err != nil {
			return nil, err
		}
		if s.Default {
			defaults++
		}
		v := "Signature" + ident
		vars = append(vars, fmt.Sprintf("\t// %s is S-0x%04x %s. %s\n"+
			"\t%s = &SignatureSuite{id: 0x%04x, name: %q, algorithm: %q, publicKeyLength: %d, privateKeyLength: %d, "+
			"signatureLength: %d, securityClass: %d, isDefault: %t, testOnly: %t, state: %s}\n",
			v, id, s.Name, comment(s.Notes),
			v, id, s.Name, s.Algorithm, s.PublicKeyLength, s.PrivateKeyLength,
			s.SignatureLength, s.SecurityClass, s.Default, s.TestOnly, state))
		list = append(list, v)
	}
	if err := oneDefault("signature", defaults); err != nil {
		return nil, err
	}
	b.WriteString("// The registered signature suites.\nvar (\n" + strings.Join(vars, "") + ")\n\n")
	b.WriteString("var signatureSuites = []*SignatureSuite{" + strings.Join(list, ", ") + "}\n\n")

	// Extensions.
	numbers := map[uint16]bool{}
	var ext []string
	for _, e := range r.Extensions {
		n, err := hex16(e.Number, "extension number")
		if err != nil {
			return nil, err
		}
		if n > 0x7fff || numbers[n] {
			return nil, fmt.Errorf("bad or duplicate extension number 0x%04x", n)
		}
		numbers[n] = true
		if _, ok := states[e.State]; !ok || len(e.History) == 0 || e.History[len(e.History)-1].State != e.State {
			return nil, fmt.Errorf("bad state or history for extension %s", e.Name)
		}
		ext = append(ext, fmt.Sprintf("\t0x%04x: %t, // %s\n", n, e.Critical, e.Name))
	}
	b.WriteString("// registeredExtensions maps each registered extension number to its criticality (ADR 0030).\n")
	b.WriteString("var registeredExtensions = map[uint16]bool{\n" + strings.Join(ext, "") + "}\n")

	return format.Source([]byte(b.String()))
}
