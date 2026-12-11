<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# post-envelope

The Rust library for **post**, a post-quantum envelope encryption format:
specification v0.2, `format_major = 0`, registry 0.2.0.

> **Pre-1.0.** The format may still change before 1.0 (ADR 0044). Do not
> protect real data with it.

A fresh data encryption key (DEK) encrypts the content in authenticated
AES-256-GCM chunks; the DEK is sealed to each recipient with HPKE and a
post-quantum or hybrid KEM (MLKEM1024-P384, ML-KEM-1024, or MLKEM1024-P384
in PSK mode); an HMAC-SHA-384 header MAC commits the object to one DEK; an
optional ML-DSA-87 signature covers the header and the body.

```rust
use post_envelope::*;

let alice = RecipientPrivateKey::generate(WrapSuite::Mlkem1024P384Base).unwrap();
let mut keys = LocalKeyProvider::new();
keys.add_recipient_private_key(alice.clone());

let object = Encryptor::builder()
    .recipient(alice.key_id().clone())
    .build(&keys)
    .unwrap()
    .encrypt(b"hello")
    .unwrap();
assert_eq!(Decryptor::new(&keys).decrypt(&object).unwrap(), b"hello");
```

The specification, the registry, the shared test vectors and the decision
records are in the [post repository](https://github.com/codeheadsystems/post). This
crate passes every shared vector and rebuilds every known-answer and upgrade
vector byte for byte.

License: MIT.
