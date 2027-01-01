<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# post for Java

The Java library for post, and the reference implementation: specification
0.3, registry snapshot 0.3.0. Pre-1.0: do not protect real data with it. It
reads format versions 0 and 1 and writes 0; format 1 is a test-only preview
of 1.0 (ADR 0039).

```kotlin
implementation("com.codeheadsystems:post:0.2.0")
```

Maven: `com.codeheadsystems:post:0.2.0`. It needs Java 21 or newer, and
brings Bouncy Castle (`bcprov-jdk18on`, pinned to an exact version, ADR 0022)
with it. The javadoc is on [javadoc.io](https://javadoc.io/doc/com.codeheadsystems/post).

```java
import com.codeheadsystems.post.*;

RecipientPrivateKey alice = RecipientPrivateKey.generate(WrapSuite.MLKEM1024_P384_BASE);
LocalKeyProvider keys = LocalKeyProvider.builder().recipientPrivateKey(alice).build();
Encryptor encryptor = Encryptor.builder(keys).recipients(List.of(alice.keyId())).build();

byte[] object = encryptor.encrypt("hello".getBytes(StandardCharsets.UTF_8));
byte[] plaintext = Decryptor.builder(keys).build().decrypt(object);

// Streaming: close() writes the final chunk (and the signature).
try (EncryptingOutputStream out = encryptor.encrypt(Files.newOutputStream(path))) {
    try {
        source.transferTo(out);
    } catch (IOException | RuntimeException | Error e) {
        out.abort(); // the plaintext is not complete: see below
        throw e;
    }
}
try (DecryptingInputStream in = Decryptor.builder(keys).build().decrypt(Files.newInputStream(path))) {
    in.transferTo(sink); // throws on tampering; in.isComplete() after the end
}
```


Every read failure is a `PostFormatException`, `PostPolicyException`,
`PostKeyUnavailableException` or `PostAuthenticationException`, all
subclasses of the checked `PostException` (an `IOException`). Signing:
`SignerPrivateKey.generate(SignatureSuite.ML_DSA_87)`, added to the key
provider with `signerPrivateKey`, then `Encryptor.Builder.signer(keyId)`.
`SignatureSuite.SLH_DSA_SHAKE_256S` is for long-lived archives: signing takes
over a second, a signature is 29,792 bytes, and Go readers refuse the object.
Keys from JWKs: `RecipientPrivateKey.fromJwk(json)`, or
`JwkSet.parse(json).addTo(LocalKeyProvider.builder())`. Upgrades:
`Upgrader.builder(keys).build().rewrap(object, recipients, signerOrNull)`.

**Streaming encryption:** `close()` completes the object, and Java calls it
even when the body of the try fails. Without `abort()`, a source that fails
partway leaves a valid (and signed) object that holds only part of the
plaintext. Call `abort()` inside the body, as above: Java closes the stream
before it runs the `catch` blocks of the try-with-resources statement itself.
After `abort()`, `close()` only closes the file; discard what was written.

**Streaming decryption:** each chunk is authenticated before `read` returns
its plaintext, but the object is complete and authentic only when `read`
returns -1 without an exception (`DecryptingInputStream.isComplete()`
reports it). Until then, do not act on the plaintext; after any exception,
discard what was read. An `EncryptingOutputStream` that is aborted or never
closed leaves an object with no final chunk, which never decrypts.

## Building

```sh
cd java
./gradlew build                     # generate registry code, compile, all tests, jar checks
./gradlew :post:test                # tests only (vectors, provider conformance, round trips)
./gradlew :post:fuzz -PfuzzSeconds=600   # Jazzer on the header parser
```

The registry constants (`WrapSuite`, `ContentSuite`, `SignatureSuite`, ...)
are generated from `registry/post-registry.json` at build time. Gradle
verifies every dependency it downloads (ADR 0038). See
[`CLAUDE.md`](../CLAUDE.md#build-and-test) for every command, and
[`CONTRIBUTING.md`](../CONTRIBUTING.md) before sending a change.
