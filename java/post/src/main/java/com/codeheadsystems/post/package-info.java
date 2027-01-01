// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

/**
 * post: a post-quantum envelope encryption format.
 *
 * <p><strong>Pre-1.0: do not protect real data with it.</strong> The format may
 * still change before 1.0. The specification, the registry and the shared test
 * vectors are in the <a href="https://github.com/codeheadsystems/post">post
 * repository</a>. Maven coordinates: {@code com.codeheadsystems:post}.
 *
 * <p>A fresh data encryption key encrypts the content in authenticated chunks;
 * the key is sealed to each recipient with HPKE and a post-quantum or hybrid
 * KEM; an optional signature authenticates the sender: ML-DSA-87, or
 * SLH-DSA-SHAKE-256s for long-lived archives.
 *
 * <pre>{@code
 * RecipientPrivateKey alice = RecipientPrivateKey.generate(WrapSuite.MLKEM1024_P384_BASE);
 * LocalKeyProvider keys = LocalKeyProvider.builder().recipientPrivateKey(alice).build();
 * Encryptor encryptor = Encryptor.builder(keys).recipients(List.of(alice.keyId())).build();
 *
 * byte[] object = encryptor.encrypt(plaintext);
 * byte[] back = Decryptor.builder(keys).build().decrypt(object);
 *
 * // Streaming: close() writes the final chunk (and the signature).
 * try (EncryptingOutputStream out = encryptor.encrypt(Files.newOutputStream(path))) {
 *     try {
 *         source.transferTo(out);
 *     } catch (IOException | RuntimeException | Error e) {
 *         out.abort(); // the plaintext is not complete: see below
 *         throw e;
 *     }
 * }
 * try (DecryptingInputStream in = Decryptor.builder(keys).build().decrypt(Files.newInputStream(path))) {
 *     in.transferTo(sink);
 * }
 * }</pre>
 *
 * <p><strong>Streaming encryption:</strong> if the plaintext cannot be read
 * completely, call {@link EncryptingOutputStream#abort()} before the stream is
 * closed. Java closes the stream even when the body of the try fails, and
 * {@code close()} would complete a valid object that holds only part of the
 * plaintext.
 *
 * <p><strong>Streaming decryption:</strong> each chunk is authenticated before
 * its plaintext is released, but the object is complete and authentic only
 * when {@code read} returns -1 without an exception
 * ({@link DecryptingInputStream#isComplete()} reports it). Until then, do not
 * act on the plaintext; after any exception, discard what was read.
 *
 * <p>The API, as in every post library: {@link Encryptor} and {@link Decryptor};
 * {@link KeyProvider} ({@link LocalKeyProvider} holds keys in memory, and
 * {@link JwkSet} and {@code fromJwk} read JWKs); {@link Policy}, which suites
 * a reader accepts; {@link Inspector}, which reads a header without keys; and
 * {@link Upgrader}: re-wrap, header transform and re-encrypt. Signing keys are
 * {@link SignerPrivateKey}, named with {@link Encryptor.Builder#signer}.
 *
 * <p>Every read failure is one of the four subclasses of the checked
 * {@link PostException}: {@link PostFormatException},
 * {@link PostPolicyException}, {@link PostKeyUnavailableException} and
 * {@link PostAuthenticationException}.
 */
package com.codeheadsystems.post;
