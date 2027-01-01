// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * Writes post objects (spec section 7.1). Immutable and thread-safe; each call
 * to {@link #encrypt(OutputStream)} creates a new object with a fresh DEK and
 * object ID.
 *
 * <pre>{@code
 * Encryptor enc = Encryptor.builder(keys).recipients(List.of(aliceKeyId)).build();
 * try (EncryptingOutputStream out = enc.encrypt(Files.newOutputStream(path))) {
 *     try {
 *         source.transferTo(out);
 *     } catch (IOException | RuntimeException | Error e) {
 *         out.abort(); // or close() would complete an object with part of the plaintext
 *         throw e;
 *     }
 * }
 * }</pre>
 */
public final class Encryptor {

    private final KeyProvider keyProvider;
    private final List<KeyId> recipients;
    private final ContentSuite contentSuite;
    private final int chunkSizeExp;
    private final KeyId signer;
    private final FormatVersion format;
    private final RandomSource random;
    private final Writing.Gate gate;
    private final List<Extension> extensions;

    private Encryptor(Builder b) {
        this.keyProvider = b.keyProvider;
        this.recipients = Writing.checkRecipientIds(b.recipients);
        this.contentSuite = b.contentSuite;
        this.chunkSizeExp = b.chunkSizeExp == null ? contentSuite.chunkSizeExpDefault() : b.chunkSizeExp;
        this.signer = b.signer;
        this.format = b.format;
        this.random = b.random;
        this.gate = b.gate;
        this.extensions = List.copyOf(b.extensions);
        Writing.checkWritable(format, gate);
        Writing.checkWritable(SuiteAttributes.of(contentSuite), gate);
        if (chunkSizeExp < contentSuite.chunkSizeExpMin() || chunkSizeExp > contentSuite.chunkSizeExpMax()) {
            throw new IllegalArgumentException("chunk size exponent must be "
                    + contentSuite.chunkSizeExpMin() + " to " + contentSuite.chunkSizeExpMax());
        }
    }

    /** Whether objects from this encryptor are signed. */
    boolean signs() {
        return signer != null;
    }

    public static Builder builder(KeyProvider keyProvider) {
        return new Builder(keyProvider);
    }

    /**
     * Writes the header to {@code sink} and returns a stream for the plaintext.
     * Closing the returned stream writes the final chunk and any signature, and
     * closes {@code sink}. If the plaintext cannot be written completely, call
     * {@link EncryptingOutputStream#abort()} before the stream is closed.
     */
    public EncryptingOutputStream encrypt(OutputStream sink) throws IOException {
        return open(sink, extensions);
    }

    /**
     * Writes a header carrying {@code headerExtensions} (raw entries, in order)
     * and returns the stream for the plaintext. Re-encrypt uses it to carry a
     * source object's extensions (spec section 12.4).
     */
    EncryptingOutputStream open(OutputStream sink, List<Extension> headerExtensions) throws IOException {
        Objects.requireNonNull(sink, "sink");
        List<Writing.Recipient> resolved = Writing.resolveRecipients(keyProvider, recipients, gate);
        SignerPrivateKey signerKey = signer == null ? null : Writing.resolveSigner(keyProvider, signer, gate);

        byte[] objectId = new byte[Wire.OBJECT_ID_LENGTH];
        random.nextBytes(objectId);
        byte[] dek = new byte[contentSuite.dekLength()];
        random.nextBytes(dek);
        byte[] headerKey = null;
        byte[] bodyKey = null;
        try {
            byte[] objectContextHash = KeySchedule.objectContextHash(
                    KeySchedule.objectContext(contentSuite.id(), objectId, chunkSizeExp));
            byte[] info = KeySchedule.stanzaInfo(objectContextHash);
            List<Stanza> stanzas = Writing.sealStanzas(resolved, dek, info, random);

            byte[] macInput = HeaderCodec.macInput(
                    HeaderCodec.preamble(format.major()),
                    HeaderCodec.contentHeader(contentSuite.id(), objectId, chunkSizeExp, headerExtensions),
                    stanzas,
                    signerKey == null ? 0 : signerKey.suite().id(),
                    signerKey == null ? null : signerKey.keyId());
            headerKey = KeySchedule.headerKey(dek, objectId, format.major(), contentSuite.headerMacLength());
            byte[] header = Bytes.concat(macInput,
                    KeySchedule.headerMac(headerKey, macInput, 0, macInput.length));
            if (header.length > Wire.MAX_HEADER_LENGTH) {
                throw new IllegalArgumentException("header exceeds the size limit");
            }
            bodyKey = KeySchedule.bodyKey(dek, objectId, contentSuite.id(), contentSuite.bodyKeyLength());
            ChunkCipher cipher = new ChunkCipher(bodyKey, objectContextHash, contentSuite.tagLength());
            try {
                sink.write(header);
            } catch (IOException | RuntimeException e) {
                cipher.destroy();
                throw e;
            }
            return new EncryptingOutputStream(sink, cipher, 1 << chunkSizeExp, contentSuite.maxChunks(),
                    signerKey,
                    signerKey == null ? null : Wire.signatureContext(format.major()),
                    signerKey == null ? null : KeySchedule.sha384(header),
                    random.secureRandom());
        } finally {
            Bytes.zero(dek);
            Bytes.zero(headerKey);
            Bytes.zero(bodyKey);
        }
    }

    /** Encrypts a whole plaintext in memory. */
    public byte[] encrypt(byte[] plaintext) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(plaintext.length + 8192);
        try (OutputStream s = encrypt(out)) {
            s.write(plaintext);
        }
        return out.toByteArray();
    }

    /** Builds an {@link Encryptor}. */
    public static final class Builder {
        private final KeyProvider keyProvider;
        private Collection<KeyId> recipients = List.of();
        private ContentSuite contentSuite = ContentSuite.AES_256_GCM_STREAM;
        private Integer chunkSizeExp;
        private KeyId signer;
        private FormatVersion format = FormatVersion.defaultVersion();
        private RandomSource random = SystemRandomSource.INSTANCE;
        private Writing.Gate gate = Writing.Gate.PRODUCTION;
        private List<Extension> extensions = List.of();

        private Builder(KeyProvider keyProvider) {
            this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider");
        }

        /** The recipients' key IDs (1 to 64), resolved through the key provider at each encryption. */
        public Builder recipients(Collection<KeyId> keyIds) {
            this.recipients = List.copyOf(keyIds);
            return this;
        }

        public Builder contentSuite(ContentSuite suite) {
            this.contentSuite = Objects.requireNonNull(suite);
            return this;
        }

        /** Chunk size as a power of two (12 to 20; default 16, i.e. 64 KiB). */
        public Builder chunkSizeExp(int exp) {
            this.chunkSizeExp = exp;
            return this;
        }

        /** Sign every object with this signer key ID (optional). */
        public Builder signer(KeyId keyId) {
            this.signer = keyId;
            return this;
        }

        /**
         * The format version to write (default: the registry's default, format
         * 0). The writer rules apply: format 1 is test-only until 1.0 (ADR 0039).
         */
        public Builder formatVersion(FormatVersion version) {
            this.format = Objects.requireNonNull(version);
            return this;
        }

        /** Test hook (ADR 0023): deterministic randomness. Package-private; never public. */
        Builder randomSource(RandomSource source) {
            this.random = Objects.requireNonNull(source);
            return this;
        }

        /**
         * Test hook (ADR 0036, ADR 0039): allow test-only and experimental suites
         * and test-only format versions, still Active. Package-private; never public.
         */
        Builder allowTestOnlySuites(boolean allow) {
            this.gate = allow ? Writing.Gate.TEST_ONLY : Writing.Gate.PRODUCTION;
            return this;
        }

        /**
         * Test hook (ADR 0041): write any registered suite or format version
         * whatever its state, to make vector fixtures. Package-private; never public.
         */
        Builder writeFixtures(boolean allow) {
            this.gate = allow ? Writing.Gate.FIXTURES : Writing.Gate.PRODUCTION;
            return this;
        }

        /** Test hook: raw extensions, written in the order given and not validated. */
        Builder extensions(List<Extension> raw) {
            this.extensions = List.copyOf(raw);
            return this;
        }

        public Encryptor build() {
            return new Encryptor(this);
        }
    }
}
