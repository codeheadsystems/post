// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import org.bouncycastle.crypto.digests.SHA384Digest;

/**
 * Upgrades objects (spec section 12). Phase 1 implements re-wrap: new
 * recipient stanzas, a new header MAC and, optionally, a new signature, with
 * the content header (including unknown non-critical extensions) and every
 * body chunk copied byte for byte. Header transform and re-encrypt follow in
 * Phase 3.
 *
 * <p>The source is read with the source policy (by default
 * {@link Policy#upgradeSource()}) and fully authenticated while it is copied,
 * including its signature when the key provider holds the verification key. If
 * re-wrap fails, the output is incomplete and must be discarded.
 *
 * <p>Re-signing attests to the body as read. If the source is signed but the
 * key provider does not hold its verification key, the old signature is not
 * checked; to require it, use a source policy with
 * {@link Policy.Builder#requireSignature(boolean)}.
 */
public final class Upgrader {

    private final KeyProvider keyProvider;
    private final Policy sourcePolicy;
    private final RandomSource random;
    private final boolean allowTestOnly;

    private Upgrader(Builder b) {
        this.keyProvider = b.keyProvider;
        this.sourcePolicy = b.sourcePolicy;
        this.random = b.random;
        this.allowTestOnly = b.allowTestOnly;
    }

    public static Builder builder(KeyProvider keyProvider) {
        return new Builder(keyProvider);
    }

    /** Re-wraps to new recipients; the output is unsigned. */
    public void rewrap(InputStream source, OutputStream sink, Collection<KeyId> recipients) throws IOException {
        rewrap(source, sink, recipients, null);
    }

    /**
     * Re-wraps to new recipients and, if {@code signer} is not null, signs the
     * output with that key. Any signature on the source is replaced: the header
     * changes, so the old signature cannot be kept.
     */
    public void rewrap(InputStream source, OutputStream sink, Collection<KeyId> recipients, KeyId signer)
            throws IOException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(sink, "sink");
        List<KeyId> ids = Writing.checkRecipientIds(recipients);
        List<Writing.Recipient> resolved = Writing.resolveRecipients(keyProvider, ids, allowTestOnly);
        SignerPrivateKey signerKey = signer == null ? null : Writing.resolveSigner(keyProvider, signer, allowTestOnly);

        ObjectReader reader;
        try {
            reader = ObjectReader.open(source, keyProvider, sourcePolicy);
        } catch (Fail f) {
            throw f.toPublic();
        }
        byte[] dek = reader.dek();
        byte[] headerKey = null;
        try (reader) {
            Header old = reader.header();
            ContentSuite cs = old.contentSuite();
            byte[] info = KeySchedule.stanzaInfo(KeySchedule.objectContextHash(
                    KeySchedule.objectContext(cs.id(), old.objectId(), old.chunkSizeExp())));
            List<Stanza> stanzas = Writing.sealStanzas(resolved, dek, info, random);
            byte[] macInput = HeaderCodec.macInput(old.preamble(), old.contentHeader(), stanzas,
                    signerKey == null ? 0 : signerKey.suite().id(),
                    signerKey == null ? null : signerKey.keyId());
            headerKey = KeySchedule.headerKey(dek, old.objectId(), old.formatMajor(), cs.headerMacLength());
            byte[] header = Bytes.concat(macInput, KeySchedule.headerMac(headerKey, macInput, 0, macInput.length));
            if (header.length > Wire.MAX_HEADER_LENGTH) {
                throw new IllegalArgumentException("header exceeds the size limit");
            }
            sink.write(header);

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
                sink.write(MlDsaOps.sign(signerKey.parameter(), Wire.signatureContext(old.formatMajor()), message,
                        random.secureRandom()));
            }
            sink.flush();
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

    /** Builds an {@link Upgrader}. */
    public static final class Builder {
        private final KeyProvider keyProvider;
        private Policy sourcePolicy = Policy.upgradeSource();
        private RandomSource random = SystemRandomSource.INSTANCE;
        private boolean allowTestOnly;

        private Builder(KeyProvider keyProvider) {
            this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider");
        }

        /** The policy for reading sources (default: every known suite, in any state). */
        public Builder sourcePolicy(Policy policy) {
            this.sourcePolicy = Objects.requireNonNull(policy, "policy");
            return this;
        }

        /** Test hook (ADR 0023): deterministic randomness. Package-private; never public. */
        Builder randomSource(RandomSource source) {
            this.random = Objects.requireNonNull(source);
            return this;
        }

        /** Test hook (ADR 0027): allow test-only target suites. Package-private; never public. */
        Builder allowTestOnlySuites(boolean allow) {
            this.allowTestOnly = allow;
            return this;
        }

        public Upgrader build() {
            return new Upgrader(this);
        }
    }
}
