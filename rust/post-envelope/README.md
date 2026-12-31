<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# post-envelope

The Rust library for **post**, a post-quantum envelope encryption format:
specification v0.3, `format_major = 0`, registry 0.3.0.

> **Pre-1.0.** The format may still change before 1.0 (ADR 0044). Do not
> protect real data with it.

A fresh data encryption key (DEK) encrypts the content in authenticated
AES-256-GCM chunks; the DEK is sealed to each recipient with HPKE and a
post-quantum or hybrid KEM (MLKEM1024-P384, ML-KEM-1024, or MLKEM1024-P384
in PSK mode); an HMAC-SHA-384 header MAC commits the object to one DEK; an
optional signature covers the header and the body.

> **Signatures.** ML-DSA-87 is the recommended suite. SLH-DSA-SHAKE-256s is for
> long-lived archives: signing takes about a second and a signature is 29,792
> bytes. The `slh-dsa` crate behind it (0.2.0) has had no independent audit and
> makes no constant-time claim, so do not sign with it where an attacker can
> measure timing.

```sh
cargo add post-envelope@0.2.0
```

Rust 1.88 or newer. The `post` command (`keygen`, `encrypt`, `decrypt`,
`inspect`, `upgrade`) is the crate
[`post-cli`](https://crates.io/crates/post-cli):
`cargo install --locked post-cli`.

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

Streaming, with a signature. `finish` writes the final chunk and the
signature: an object whose writer was dropped without it never decrypts.

```rust
use post_envelope::*;
use std::io::{Read, Write};

let alice = RecipientPrivateKey::generate(WrapSuite::Mlkem1024P384Base).unwrap();
let signer = SignerPrivateKey::generate(SignatureSuite::MlDsa87).unwrap();
let mut keys = LocalKeyProvider::new();
keys.add_recipient_private_key(alice.clone());
keys.add_signer_private_key(signer.clone());

let encryptor = Encryptor::builder()
    .recipient(alice.key_id().clone())
    .signer(signer.key_id().clone())
    .build(&keys)
    .unwrap();
let mut writer = encryptor.writer(Vec::new()).unwrap();
writer.write_all(b"streamed").unwrap();
let object = writer.finish().unwrap();

let mut reader = Decryptor::new(&keys).reader(object.as_slice()).unwrap();
let mut plaintext = Vec::new();
reader.read_to_end(&mut plaintext).unwrap(); // Err on any tampering
assert!(reader.is_complete());
assert_eq!(plaintext, b"streamed");
```

**Streaming decryption:** each chunk is authenticated before the reader
returns its plaintext, but the object is complete and authentic only when the
reader returns `Ok(0)` without an error first (`is_complete()` reports it).
Until then, do not act on the plaintext; on any error, discard what was read.

Every read failure is one of four `Error` values: `Format`, `Policy`,
`KeyUnavailable` or `Authentication`. `Decryptor::decrypt` returns it
directly; the streaming reader returns it inside an `io::Error`, which
`Error::from_io` recovers. Writer misconfiguration is a `ConfigError`.

This crate does not read JWKs yet (the `post` command and the Java and Go
libraries do): keep keys by their seeds and load them with
`RecipientPrivateKey::from_seed` and `SignerPrivateKey::from_seed`.

The specification, the registry, the shared test vectors and the decision
records are in the [post repository](https://github.com/codeheadsystems/post). This
crate passes every shared vector and rebuilds every known-answer and upgrade
vector byte for byte.

License: MIT.
