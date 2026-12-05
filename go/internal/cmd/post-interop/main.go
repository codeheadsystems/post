// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

// Command post-interop is the Go side of the cross-language interop matrix
// (ADR 0035, tools/interop/README.md). It uses the public API of package post
// with production randomness and the test keys of vectors/keys.json; it is
// internal to the module and never part of the published library.
//
//	post-interop encrypt --keys K --cases C --out DIR
//	post-interop rewrap  --keys K --cases C --in DIR --out DIR
//	post-interop decrypt --keys K --cases C --set encrypt|rewrap --in DIR
//
// Every command prints one JSON line per case, {"name":...,"result":...}, and
// exits with status 0 if every result is "ok", 1 otherwise, 2 on a usage
// error.
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	post "github.com/wolpert/post/go"
)

type keyEntry struct {
	Name           string `json:"name"`
	WrapSuite      string `json:"wrap_suite"`
	SignatureSuite string `json:"signature_suite"`
	PrivateSeed    string `json:"private_seed"`
	PSKIdentifier  string `json:"psk_identifier"`
	PSK            string `json:"psk"`
	signer         bool
}

type encryptCase struct {
	Name            string   `json:"name"`
	Recipients      []string `json:"recipients"`
	Signer          *string  `json:"signer"`
	ChunkSizeExp    int      `json:"chunk_size_exp"`
	PlaintextLength int      `json:"plaintext_length"`
	DecryptWith     []string `json:"decrypt_with"`
	Policy          string   `json:"policy"`
}

type rewrapCase struct {
	Name              string   `json:"name"`
	Source            string   `json:"source"`
	SourceDecryptWith []string `json:"source_decrypt_with"`
	SourcePolicy      string   `json:"source_policy"`
	NewRecipients     []string `json:"new_recipients"`
	Signer            *string  `json:"signer"`
	DecryptWith       []string `json:"decrypt_with"`
	Policy            string   `json:"policy"`
}

type casesFile struct {
	Format  string        `json:"format"`
	Version int           `json:"version"`
	Encrypt []encryptCase `json:"encrypt"`
	Rewrap  []rewrapCase  `json:"rewrap"`
}

type keyring map[string]*keyEntry

func usage() {
	fmt.Fprintln(os.Stderr, "usage: post-interop encrypt|rewrap|decrypt --keys FILE --cases FILE [--in DIR] [--out DIR] [--set encrypt|rewrap]")
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	if cmd != "encrypt" && cmd != "rewrap" && cmd != "decrypt" {
		usage()
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	keysPath := fs.String("keys", "", "")
	casesPath := fs.String("cases", "", "")
	in := fs.String("in", "", "")
	out := fs.String("out", "", "")
	set := fs.String("set", "", "")
	if err := fs.Parse(os.Args[2:]); err != nil || fs.NArg() != 0 || *keysPath == "" || *casesPath == "" {
		usage()
	}
	keys, err := loadKeys(*keysPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "post-interop:", err)
		os.Exit(2)
	}
	var cases casesFile
	if err := readJSON(*casesPath, &cases); err != nil || cases.Format != "post-interop-cases" {
		fmt.Fprintln(os.Stderr, "post-interop: bad cases file:", err)
		os.Exit(2)
	}
	w := bufio.NewWriter(os.Stdout)
	var ok bool
	switch cmd {
	case "encrypt":
		if *out == "" {
			usage()
		}
		ok = encryptAll(w, keys, cases, *out)
	case "rewrap":
		if *in == "" || *out == "" {
			usage()
		}
		ok = rewrapAll(w, keys, cases, *in, *out)
	case "decrypt":
		if *in == "" || (*set != "encrypt" && *set != "rewrap") {
			usage()
		}
		ok = decryptAll(w, keys, cases, *set, *in)
	}
	w.Flush()
	if !ok {
		os.Exit(1)
	}
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func loadKeys(path string) (keyring, error) {
	var f struct {
		Recipients []*keyEntry `json:"recipients"`
		Signers    []*keyEntry `json:"signers"`
	}
	if err := readJSON(path, &f); err != nil {
		return nil, err
	}
	k := keyring{}
	for _, e := range f.Recipients {
		k[e.Name] = e
	}
	for _, e := range f.Signers {
		e.signer = true
		k[e.Name] = e
	}
	return k, nil
}

func id16(s string) (uint16, error) {
	if len(s) != 6 || s[:2] != "0x" {
		return 0, fmt.Errorf("bad suite id %q", s)
	}
	v, err := strconv.ParseUint(s[2:], 16, 16)
	return uint16(v), err
}

// provider returns a key provider holding the named keys, and their key IDs.
func (k keyring) provider(names ...string) (*post.LocalKeyProvider, map[string]post.KeyID, error) {
	p := post.NewLocalKeyProvider()
	ids := map[string]post.KeyID{}
	for _, n := range names {
		e, ok := k[n]
		if !ok {
			return nil, nil, fmt.Errorf("no key named %s", n)
		}
		seed, err := hex.DecodeString(e.PrivateSeed)
		if err != nil {
			return nil, nil, err
		}
		if e.signer {
			id, err := id16(e.SignatureSuite)
			if err != nil {
				return nil, nil, err
			}
			suite, ok := post.SignatureSuiteByID(id)
			if !ok {
				return nil, nil, fmt.Errorf("unknown signature suite %s", e.SignatureSuite)
			}
			sk, err := post.NewSignerPrivateKey(suite, seed)
			if err != nil {
				return nil, nil, err
			}
			p.AddSignerPrivateKey(sk)
			ids[n] = sk.KeyID()
			continue
		}
		id, err := id16(e.WrapSuite)
		if err != nil {
			return nil, nil, err
		}
		suite, ok := post.WrapSuiteByID(id)
		if !ok {
			return nil, nil, fmt.Errorf("unknown wrap suite %s", e.WrapSuite)
		}
		var pskID []byte
		if suite.UsesPSK() {
			if pskID, err = hex.DecodeString(e.PSKIdentifier); err != nil {
				return nil, nil, err
			}
		}
		sk, err := post.NewRecipientPrivateKey(suite, seed, pskID)
		if err != nil {
			return nil, nil, err
		}
		p.AddRecipientPrivateKey(sk)
		if e.PSK != "" {
			b, err := hex.DecodeString(e.PSK)
			if err != nil {
				return nil, nil, err
			}
			psk, err := post.NewPreSharedKey(b)
			if err != nil {
				return nil, nil, err
			}
			p.AddPreSharedKey(sk.KeyID(), psk)
		}
		ids[n] = sk.KeyID()
	}
	return p, ids, nil
}

// plaintext returns byte i = i mod 251.
func plaintext(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func result(w io.Writer, name, r string) {
	line, _ := json.Marshal(struct {
		Name   string `json:"name"`
		Result string `json:"result"`
	}{name, r})
	fmt.Fprintf(w, "%s\n", line)
}

// errorResult names a failure as the interop contract does.
func errorResult(err error) string {
	if k := post.KindOf(err); k != 0 {
		return k.String()
	}
	return "error"
}

func names(ids map[string]post.KeyID, list []string) []post.KeyID {
	out := make([]post.KeyID, 0, len(list))
	for _, n := range list {
		out = append(out, ids[n])
	}
	return out
}

func encryptAll(w io.Writer, keys keyring, cases casesFile, outDir string) bool {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "post-interop:", err)
		return false
	}
	allOK := true
	for _, c := range cases.Encrypt {
		r := encryptOne(keys, c, outDir)
		allOK = allOK && r == "ok"
		result(w, c.Name, r)
	}
	return allOK
}

func encryptOne(keys keyring, c encryptCase, outDir string) string {
	held := append([]string{}, c.Recipients...)
	if c.Signer != nil {
		held = append(held, *c.Signer)
	}
	p, ids, err := keys.provider(held...)
	if err != nil {
		return "error"
	}
	opts := []post.EncryptOption{post.WithChunkSizeExp(c.ChunkSizeExp)}
	if c.Signer != nil {
		opts = append(opts, post.WithSigner(ids[*c.Signer]))
	}
	e, err := post.NewEncryptor(p, names(ids, c.Recipients), opts...)
	if err != nil {
		return errorResult(err)
	}
	f, err := os.Create(filepath.Join(outDir, c.Name+".post"))
	if err != nil {
		return "error"
	}
	defer f.Close()
	bw := bufio.NewWriter(f)
	enc, err := e.Encrypt(bw)
	if err != nil {
		return errorResult(err)
	}
	if _, err := enc.Write(plaintext(c.PlaintextLength)); err != nil {
		return errorResult(err)
	}
	if err := enc.Close(); err != nil {
		return errorResult(err)
	}
	if err := bw.Flush(); err != nil {
		return "error"
	}
	return "ok"
}

func rewrapAll(w io.Writer, keys keyring, cases casesFile, inDir, outDir string) bool {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "post-interop:", err)
		return false
	}
	allOK := true
	for _, c := range cases.Rewrap {
		r := rewrapOne(keys, c, inDir, outDir)
		allOK = allOK && r == "ok"
		result(w, c.Name, r)
	}
	return allOK
}

func rewrapOne(keys keyring, c rewrapCase, inDir, outDir string) string {
	src, err := os.Open(filepath.Join(inDir, c.Source+".post"))
	if errors.Is(err, os.ErrNotExist) {
		return "missing"
	} else if err != nil {
		return "error"
	}
	defer src.Close()
	held := append(append([]string{}, c.SourceDecryptWith...), c.NewRecipients...)
	if c.Signer != nil {
		held = append(held, *c.Signer)
	}
	p, ids, err := keys.provider(held...)
	if err != nil {
		return "error"
	}
	policy, ok := post.PolicyByName(c.SourcePolicy)
	if !ok {
		return "error"
	}
	var signer post.KeyID
	if c.Signer != nil {
		signer = ids[*c.Signer]
	}
	var out bytes.Buffer
	if err := post.NewUpgrader(p).WithSourcePolicy(policy).Rewrap(&out, bufio.NewReader(src), names(ids, c.NewRecipients), signer); err != nil {
		return errorResult(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, c.Name+".post"), out.Bytes(), 0o644); err != nil {
		return "error"
	}
	return "ok"
}

func decryptAll(w io.Writer, keys keyring, cases casesFile, set, inDir string) bool {
	lengths := map[string]int{}
	for _, c := range cases.Encrypt {
		lengths[c.Name] = c.PlaintextLength
	}
	type item struct {
		name, policy string
		decryptWith  []string
		signer       *string
		length       int
	}
	var items []item
	if set == "encrypt" {
		for _, c := range cases.Encrypt {
			items = append(items, item{c.Name, c.Policy, c.DecryptWith, c.Signer, c.PlaintextLength})
		}
	} else {
		for _, c := range cases.Rewrap {
			items = append(items, item{c.Name, c.Policy, c.DecryptWith, c.Signer, lengths[c.Source]})
		}
	}
	allOK := true
	for _, it := range items {
		r := decryptOne(keys, it.name, it.policy, it.decryptWith, it.signer, it.length, inDir)
		allOK = allOK && r == "ok"
		result(w, it.name, r)
	}
	return allOK
}

func decryptOne(keys keyring, name, policyName string, decryptWith []string, signer *string, length int, inDir string) string {
	f, err := os.Open(filepath.Join(inDir, name+".post"))
	if errors.Is(err, os.ErrNotExist) {
		return "missing"
	} else if err != nil {
		return "error"
	}
	defer f.Close()
	p, _, err := keys.provider(decryptWith...)
	if err != nil {
		return "error"
	}
	policy, ok := post.PolicyByName(policyName)
	if !ok {
		return "error"
	}
	r, err := post.NewDecryptor(p).WithPolicy(policy).Decrypt(bufio.NewReader(f))
	if err != nil {
		return errorResult(err)
	}
	defer r.Close()
	pt, err := io.ReadAll(r)
	if err != nil {
		return errorResult(err)
	}
	if !r.Complete() || !bytes.Equal(pt, plaintext(length)) {
		return "mismatch"
	}
	if signer != nil {
		_, sids, err := keys.provider(*signer)
		if err != nil {
			return "error"
		}
		if got, ok := r.VerifiedSigner(); !ok || got != sids[*signer] {
			return "signer-mismatch"
		}
	}
	return "ok"
}
