// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.IOException;
import java.io.InputStream;
import java.util.Optional;
import java.util.function.Supplier;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.digests.SHA384Digest;

/**
 * The read pipeline shared by {@link Decryptor} and {@link Upgrader} (spec
 * section 7.2): parse the header, apply policy, unwrap the DEK, verify the
 * header MAC, then authenticate the body chunk by chunk. Internal methods throw
 * {@link Fail}; the public classes convert it at their boundary.
 */
final class ObjectReader implements AutoCloseable {

    /** One authenticated chunk: its wire bytes and its plaintext. */
    record Chunk(byte[] wire, byte[] plaintext, boolean last) {
    }

    private final InputStream in;
    private final Header header;
    private final byte[] dek;
    private final ChunkCipher cipher;
    private final int chunkWireSize;
    private final int footerLength;
    private long maxChunks;
    private final SignerPublicKey verificationKey;
    private final SHA384Digest bodyDigest;
    private final byte[] buffer;
    private int buffered;
    private boolean eof;
    private long index;
    private boolean done;

    private ObjectReader(InputStream in, Header header, byte[] dek, SignerPublicKey verificationKey) {
        this.in = in;
        this.header = header;
        this.dek = dek;
        ContentSuite cs = header.contentSuite();
        byte[] objectContextHash = KeySchedule.objectContextHash(
                KeySchedule.objectContext(cs.id(), header.objectId(), header.chunkSizeExp()));
        byte[] bodyKey = KeySchedule.bodyKey(dek, header.objectId(), cs.id(), cs.bodyKeyLength());
        this.cipher = new ChunkCipher(bodyKey, objectContextHash, cs.tagLength());
        Bytes.zero(bodyKey);
        this.chunkWireSize = (1 << header.chunkSizeExp()) + cs.tagLength();
        this.footerLength = header.signed() ? header.signatureSuite().signatureLength() : 0;
        this.maxChunks = cs.maxChunks();
        this.verificationKey = verificationKey;
        this.bodyDigest = verificationKey == null ? null : new SHA384Digest();
        this.buffer = new byte[chunkWireSize + footerLength + 1];
    }

    /** Parses and authenticates the header and unwraps the DEK. */
    static ObjectReader open(InputStream in, KeyProvider keys, Policy policy) throws IOException {
        Header header = HeaderCodec.parse(in);
        policy.check(header);
        byte[] dek = unwrap(header, keys);
        boolean opened = false;
        try {
            SignerPublicKey verificationKey = null;
            if (header.signed()) {
                Optional<SignerPublicKey> key = lookup(() -> keys.signerPublicKey(header.signerKeyId()))
                        .filter(k -> k.suite() == header.signatureSuite() && k.keyId().equals(header.signerKeyId()));
                if (key.isPresent()) {
                    verificationKey = key.get();
                } else if (policy.requiresSignature()) {
                    throw Fail.keyUnavailable();
                }
            }
            ObjectReader reader = new ObjectReader(in, header, dek, verificationKey);
            opened = true;
            return reader;
        } finally {
            if (!opened) {
                Bytes.zero(dek);
            }
        }
    }

    /**
     * Asks the key provider for a key. Key IDs come from the unauthenticated
     * header, so a provider that throws (an outage, an odd ID, a destroyed key)
     * is treated as not holding the key: its exception never escapes the four
     * error types (ADR 0031).
     */
    private static <T> Optional<T> lookup(Supplier<Optional<T>> query) {
        try {
            Optional<T> result = query.get();
            return result == null ? Optional.empty() : result;
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    /**
     * Tries every stanza whose key the provider holds. The first DEK that also
     * verifies the header MAC wins; the MAC commits the object to one DEK, so
     * any DEK that passes is the DEK.
     */
    private static byte[] unwrap(Header header, KeyProvider keys) {
        ContentSuite cs = header.contentSuite();
        byte[] info = KeySchedule.stanzaInfo(KeySchedule.objectContextHash(
                KeySchedule.objectContext(cs.id(), header.objectId(), header.chunkSizeExp())));
        boolean triedAny = false;
        for (Stanza s : header.stanzas()) {
            WrapSuite suite = WrapSuite.fromId(s.wrapSuiteId()).orElseThrow(Fail::format);
            Optional<RecipientPrivateKey> key = lookup(() -> keys.recipientPrivateKey(s.keyId()))
                    .filter(k -> k.suite() == suite && k.keyId().equals(s.keyId()));
            if (key.isEmpty()) {
                continue;
            }
            byte[] psk = null;
            if (suite.usesPsk()) {
                Optional<byte[]> p = lookup(() -> keys.preSharedKey(s.keyId()).map(PreSharedKey::key));
                if (p.isEmpty()) {
                    continue;
                }
                psk = p.get();
            }
            Optional<AsymmetricCipherKeyPair> expanded = lookup(() -> Optional.of(key.get().keyPair()));
            if (expanded.isEmpty()) {
                Bytes.zero(psk);
                continue; // for example a destroyed key
            }
            triedAny = true;
            AsymmetricCipherKeyPair keyPair = expanded.get();
            byte[] dek = null;
            byte[] headerKey = null;
            try {
                dek = HpkeOps.open(suite, keyPair, s.enc(), info, KeySchedule.stanzaAad(suite.id(), s.keyId()),
                        s.sealedDek(), psk, suite.usesPsk() ? s.keyId().bytes() : null);
                if (dek.length != cs.dekLength()) {
                    throw Fail.authentication();
                }
                headerKey = KeySchedule.headerKey(dek, header.objectId(), header.formatMajor(), cs.headerMacLength());
                byte[] mac = KeySchedule.headerMac(headerKey, header.bytes(), 0, header.macOffset());
                if (Bytes.constantTimeEquals(mac, header.mac())) {
                    byte[] result = dek;
                    dek = null;
                    return result;
                }
            } catch (Fail f) {
                // try the next stanza
            } finally {
                Bytes.zero(dek);
                Bytes.zero(headerKey);
                Bytes.zero(psk);
            }
        }
        throw triedAny ? Fail.authentication() : Fail.keyUnavailable();
    }

    Header header() {
        return header;
    }

    /** A copy of the DEK, for re-wrap. The caller zeroes it. */
    byte[] dek() {
        return dek.clone();
    }

    /** The signer whose signature verified; set only after the last chunk. */
    Optional<KeyId> verifiedSigner() {
        return done && verificationKey != null ? Optional.of(header.signerKeyId()) : Optional.empty();
    }

    /** True if the source declares a signature that this reader cannot verify (its key is not held). */
    boolean hasUnverifiableSignature() {
        return header.signerKeyId() != null && verificationKey == null;
    }

    boolean isDone() {
        return done;
    }

    private void fill() throws IOException {
        while (buffered < buffer.length && !eof) {
            int n = in.read(buffer, buffered, buffer.length - buffered);
            if (n < 0) {
                eof = true;
            } else {
                buffered += n;
            }
        }
    }

    /**
     * Test hook: lowers the chunk limit (spec section 5.8) so that tests reach
     * it with a few chunks instead of 2^32. It can only lower the limit, before
     * any chunk is read. Package-private in a sealed package; never public.
     */
    void maxChunks(long limit) {
        if (limit < 1 || limit > maxChunks || index > 0) {
            throw new IllegalArgumentException("the chunk limit can only be lowered, before the first chunk");
        }
        this.maxChunks = limit;
    }

    /**
     * Returns the next authenticated chunk, or null once the final chunk and any
     * signature have verified. Never returns a chunk whose tag failed.
     */
    Chunk next() throws IOException {
        if (done) {
            return null;
        }
        fill();
        boolean last;
        int length;
        if (buffered > chunkWireSize + footerLength) {
            // More than one full chunk plus the footer remains: this chunk is not the last.
            last = false;
            length = chunkWireSize;
        } else {
            // Everything left is the final chunk followed by the footer.
            last = true;
            length = buffered - footerLength;
            if (length < header.contentSuite().tagLength()) {
                throw Fail.authentication(); // truncated
            }
            if (index > 0 && length == header.contentSuite().tagLength()) {
                throw Fail.authentication(); // only an empty plaintext may end in an empty chunk
            }
        }
        if (index >= maxChunks) {
            throw Fail.authentication();
        }
        byte[] wire = java.util.Arrays.copyOfRange(buffer, 0, length);
        byte[] plaintext = cipher.decrypt(index, last, wire, 0, wire.length);
        if (bodyDigest != null) {
            bodyDigest.update(wire, 0, wire.length);
        }
        index++;
        if (last) {
            byte[] footer = java.util.Arrays.copyOfRange(buffer, length, buffered);
            buffered = 0;
            if (verificationKey != null) {
                byte[] body = new byte[bodyDigest.getDigestSize()];
                bodyDigest.doFinal(body, 0);
                byte[] message = Bytes.concat(KeySchedule.sha384(header.bytes()), body);
                if (!MlDsaOps.verify(verificationKey.parameter(), Wire.signatureContext(header.formatMajor()),
                        message, footer)) {
                    Bytes.zero(plaintext);
                    throw Fail.authentication();
                }
            }
            done = true;
        } else {
            System.arraycopy(buffer, length, buffer, 0, buffered - length);
            buffered -= length;
        }
        return new Chunk(wire, plaintext, last);
    }

    @Override
    public void close() {
        Bytes.zero(dek);
        cipher.destroy();
        java.util.Arrays.fill(buffer, (byte) 0);
    }
}
