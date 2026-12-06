// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import org.bouncycastle.crypto.digests.SHA384Digest;

/**
 * Upgrades objects (spec section 12, ADR 0040): re-wrap, header transform and
 * re-encrypt.
 *
 * <p>Every operation reads the source with the source policy (by default
 * {@link Policy#upgradeSource()}) and authenticates it fully while it writes
 * the output: every chunk, and the signature when the key provider holds the
 * verification key. The output's final chunk is written only after the
 * source's final chunk has verified, so if an operation fails, its output is
 * incomplete, no reader accepts it, and it must be discarded.
 *
 * <p>Re-signing attests to the content. If the source declares a signature
 * that the key provider cannot verify (its verification key is not held), an
 * operation with a new signer fails before writing anything, unless
 * {@link Builder#allowResigningUnverified(boolean)} is set (spec section 12.2,
 * ADR 0043). Dropping such a signature (no new signer) is allowed. To require
 * every source's signature to verify, use a source policy with
 * {@link Policy.Builder#requireSignature(boolean)}.
 */
public final class Upgrader {

    private final KeyProvider keyProvider;
    private final Policy sourcePolicy;
    private final RandomSource random;
    private final Writing.Gate gate;
    private final boolean allowResigningUnverified;

    private Upgrader(Builder b) {
        this.keyProvider = b.keyProvider;
        this.sourcePolicy = b.sourcePolicy;
        this.random = b.random;
        this.gate = b.gate;
        this.allowResigningUnverified = b.allowResigningUnverified;
    }

    public static Builder builder(KeyProvider keyProvider) {
        return new Builder(keyProvider);
    }

    // ------------------------------------------------------------------ re-wrap

    /** Re-wraps to new recipients (spec section 12.2); the output is unsigned. */
    public void rewrap(InputStream source, OutputStream sink, Collection<KeyId> recipients) throws IOException {
        rewrap(source, sink, recipients, null);
    }

    /**
     * Re-wraps to new recipients (spec section 12.2) and, if {@code signer} is
     * not null, signs the output with that key. The format version, the content
     * header and the body are kept; any signature on the source is replaced,
     * because the header changes.
     */
    public void rewrap(InputStream source, OutputStream sink, Collection<KeyId> recipients, KeyId signer)
            throws IOException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(sink, "sink");
        List<KeyId> ids = Writing.checkRecipientIds(recipients);
        List<Writing.Recipient> resolved = Writing.resolveRecipients(keyProvider, ids, gate);
        SignerPrivateKey signerKey = signer == null ? null : Writing.resolveSigner(keyProvider, signer, gate);

        ObjectReader reader = open(source);
        byte[] dek = reader.dek();
        byte[] headerKey = null;
        try (reader) {
            checkResigning(reader, signerKey != null);
            Header old = reader.header();
            ContentSuite cs = old.contentSuite();
            byte[] info = KeySchedule.stanzaInfo(KeySchedule.objectContextHash(
                    KeySchedule.objectContext(cs.id(), old.objectId(), old.chunkSizeExp())));
            List<Stanza> stanzas = Writing.sealStanzas(resolved, dek, info, random);
            byte[] macInput = HeaderCodec.macInput(old.preamble(), old.contentHeader(), stanzas,
                    signerKey == null ? 0 : signerKey.suite().id(),
                    signerKey == null ? null : signerKey.keyId());
            headerKey = KeySchedule.headerKey(dek, old.objectId(), old.formatMajor(), cs.headerMacLength());
            byte[] header = finishHeader(macInput, headerKey);
            sink.write(header);
            copyBody(reader, sink, signerKey, header, old.formatMajor());
        } finally {
            Bytes.zero(dek);
            Bytes.zero(headerKey);
        }
    }

    /** Re-wraps an object held in memory. */
    public byte[] rewrap(byte[] object, Collection<KeyId> recipients, KeyId signer) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(object.length + 8192);
        rewrap(new ByteArrayInputStream(object), out, recipients, signer);
        return out.toByteArray();
    }

    // ------------------------------------------------------------------ header transform

    /**
     * Moves an object to another format version (spec section 12.3). The
     * content header and the stanzas are copied byte for byte, the header MAC is
     * recomputed with the target version's K_hdr, and the body is copied byte
     * for byte. If {@code signer} is not null the output is signed with the
     * target version's context; otherwise it is unsigned. The target must
     * differ from the source's version and meet the writer rules.
     */
    public void transform(InputStream source, OutputStream sink, FormatVersion target, KeyId signer)
            throws IOException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(sink, "sink");
        Objects.requireNonNull(target, "target");
        Writing.checkWritable(target, gate);
        SignerPrivateKey signerKey = signer == null ? null : Writing.resolveSigner(keyProvider, signer, gate);

        ObjectReader reader = open(source);
        byte[] dek = reader.dek();
        byte[] headerKey = null;
        try (reader) {
            Header old = reader.header();
            if (old.format() == target) {
                throw new IllegalArgumentException("the object is already in format " + target.major()
                        + "; a header transform needs another version");
            }
            checkResigning(reader, signerKey != null);
            byte[] macInput = Bytes.concat(
                    HeaderCodec.preamble(target.major()),
                    old.contentHeaderAndRecipients(),
                    HeaderCodec.signatureDeclaration(signerKey == null ? 0 : signerKey.suite().id(),
                            signerKey == null ? null : signerKey.keyId()));
            headerKey = KeySchedule.headerKey(dek, old.objectId(), target.major(),
                    old.contentSuite().headerMacLength());
            byte[] header = finishHeader(macInput, headerKey);
            sink.write(header);
            copyBody(reader, sink, signerKey, header, target.major());
        } finally {
            Bytes.zero(dek);
            Bytes.zero(headerKey);
        }
    }

    /** Transforms an object held in memory. */
    public byte[] transform(byte[] object, FormatVersion target, KeyId signer) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(object.length + 8192);
        transform(new ByteArrayInputStream(object), out, target, signer);
        return out.toByteArray();
    }

    // ------------------------------------------------------------------ re-encrypt

    /**
     * Re-encrypts an object (spec section 12.4): the plaintext is read from
     * {@code source} and written as a new object by {@code target}, with a
     * fresh DEK and object ID, under every writer rule, carrying the source's
     * extensions as raw entries in order. {@code target} sets the recipients,
     * content suite, chunk size, format version and signer. The new object's
     * final chunk is written only after the source has fully authenticated.
     * The sink is not closed.
     */
    public void reencrypt(InputStream source, OutputStream sink, Encryptor target) throws IOException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(sink, "sink");
        Objects.requireNonNull(target, "target");
        ObjectReader reader = open(source);
        try (reader) {
            checkResigning(reader, target.signs());
            EncryptingOutputStream out = target.open(new KeepOpen(sink), reader.header().extensions());
            boolean complete = false;
            try {
                ObjectReader.Chunk chunk;
                while ((chunk = reader.next()) != null) {
                    try {
                        out.write(chunk.plaintext());
                    } finally {
                        Bytes.zero(chunk.plaintext());
                    }
                }
                out.close(); // the final chunk and signature, now that the source has authenticated
                complete = true;
            } catch (Fail f) {
                throw f.toPublic();
            } finally {
                if (!complete) {
                    out.abort();
                }
            }
            sink.flush();
        }
    }

    /** Re-encrypts an object held in memory. */
    public byte[] reencrypt(byte[] object, Encryptor target) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(object.length + 8192);
        reencrypt(new ByteArrayInputStream(object), out, target);
        return out.toByteArray();
    }

    // ------------------------------------------------------------------ shared

    /**
     * Refuses to re-sign a source whose declared signature cannot be verified
     * (spec section 12.2, ADR 0043), before anything is written.
     */
    private void checkResigning(ObjectReader reader, boolean resigning) {
        if (resigning && reader.hasUnverifiableSignature() && !allowResigningUnverified) {
            throw new IllegalStateException("the source is signed and its signature cannot be verified with the"
                    + " key provider's keys; re-signing it needs allowResigningUnverified");
        }
    }

    private ObjectReader open(InputStream source) throws IOException {
        try {
            return ObjectReader.open(source, keyProvider, sourcePolicy);
        } catch (Fail f) {
            throw f.toPublic();
        }
    }

    private static byte[] finishHeader(byte[] macInput, byte[] headerKey) {
        byte[] header = Bytes.concat(macInput, KeySchedule.headerMac(headerKey, macInput, 0, macInput.length));
        if (header.length > Wire.MAX_HEADER_LENGTH) {
            throw new IllegalArgumentException("header exceeds the size limit");
        }
        return header;
    }

    /**
     * Copies every authenticated chunk byte for byte. The reader returns the
     * final chunk only after it, and any verifiable signature, have verified,
     * so the output's final chunk follows the source's authentication.
     */
    private void copyBody(ObjectReader reader, OutputStream sink, SignerPrivateKey signerKey, byte[] header,
            int formatMajor) throws IOException {
        SHA384Digest bodyDigest = signerKey == null ? null : new SHA384Digest();
        ObjectReader.Chunk chunk;
        try {
            while ((chunk = reader.next()) != null) {
                Bytes.zero(chunk.plaintext());
                sink.write(chunk.wire());
                if (bodyDigest != null) {
                    bodyDigest.update(chunk.wire(), 0, chunk.wire().length);
                }
            }
        } catch (Fail f) {
            throw f.toPublic();
        }
        if (signerKey != null) {
            byte[] body = new byte[bodyDigest.getDigestSize()];
            bodyDigest.doFinal(body, 0);
            byte[] message = Bytes.concat(KeySchedule.sha384(header), body);
            sink.write(MlDsaOps.sign(signerKey.parameter(), Wire.signatureContext(formatMajor), message,
                    random.secureRandom()));
        }
        sink.flush();
    }

    /** A sink wrapper whose close only flushes: re-encrypt never closes the caller's sink. */
    private static final class KeepOpen extends FilterOutputStream {
        KeepOpen(OutputStream out) {
            super(out);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            out.write(b, off, len);
        }

        @Override
        public void close() throws IOException {
            flush();
        }
    }

    /** Builds an {@link Upgrader}. */
    public static final class Builder {
        private final KeyProvider keyProvider;
        private Policy sourcePolicy = Policy.upgradeSource();
        private RandomSource random = SystemRandomSource.INSTANCE;
        private Writing.Gate gate = Writing.Gate.PRODUCTION;
        private boolean allowResigningUnverified;

        private Builder(KeyProvider keyProvider) {
            this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider");
        }

        /** The policy for reading sources (default: every known suite and format version, in any released state). */
        public Builder sourcePolicy(Policy policy) {
            this.sourcePolicy = Objects.requireNonNull(policy, "policy");
            return this;
        }

        /**
         * Allows a new signature over a source whose declared signature cannot
         * be verified with the key provider's keys (spec section 12.2,
         * ADR 0043). Off by default: the new signature would vouch for content
         * nobody checked.
         */
        public Builder allowResigningUnverified(boolean allow) {
            this.allowResigningUnverified = allow;
            return this;
        }

        /** Test hook (ADR 0023): deterministic randomness. Package-private; never public. */
        Builder randomSource(RandomSource source) {
            this.random = Objects.requireNonNull(source);
            return this;
        }

        /**
         * Test hook (ADR 0036, ADR 0039): allow test-only suites and format
         * versions as targets. Package-private; never public.
         */
        Builder allowTestOnlySuites(boolean allow) {
            this.gate = allow ? Writing.Gate.TEST_ONLY : Writing.Gate.PRODUCTION;
            return this;
        }

        /**
         * Test hook (ADR 0041): any registered suite or format version as a
         * target, whatever its state, for vector fixtures. Package-private; never public.
         */
        Builder writeFixtures(boolean allow) {
            this.gate = allow ? Writing.Gate.FIXTURES : Writing.Gate.PRODUCTION;
            return this;
        }

        public Upgrader build() {
            return new Upgrader(this);
        }
    }
}
