// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post_test

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"strings"

	post "github.com/codeheadsystems/post/go"
)

// A new recipient key from a random seed, then an object encrypted to it and
// decrypted again, as bytes and as a stream.
func Example() {
	suite := post.WrapMLKEM1024P384Base
	seed := make([]byte, suite.PrivateKeyLength())
	if _, err := rand.Read(seed); err != nil {
		panic(err)
	}
	alice, err := post.NewRecipientPrivateKey(suite, seed, nil)
	if err != nil {
		panic(err)
	}
	keys := post.NewLocalKeyProvider().AddRecipientPrivateKey(alice)
	enc, err := post.NewEncryptor(keys, []post.KeyID{alice.KeyID()})
	if err != nil {
		panic(err)
	}
	dec := post.NewDecryptor(keys)

	object, err := enc.EncryptBytes([]byte("hello"))
	if err != nil {
		panic(err)
	}
	plaintext, err := dec.DecryptBytes(object)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plaintext))

	// Streaming. Close writes the final chunk: without it the object never
	// decrypts.
	var stored bytes.Buffer
	w, err := enc.Encrypt(&stored)
	if err != nil {
		panic(err)
	}
	if _, err := io.Copy(w, strings.NewReader("streamed")); err != nil {
		panic(err)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}

	// Each chunk is authenticated before Read returns it, but the object is
	// complete only when Read returns io.EOF (io.Copy then returns nil). On
	// any error, discard what was read.
	r, err := dec.Decrypt(&stored)
	if err != nil {
		panic(err)
	}
	var out bytes.Buffer
	if _, err := io.Copy(&out, r); err != nil {
		panic(err)
	}
	fmt.Println(out.String(), r.Complete())
	// Output:
	// hello
	// streamed true
}
