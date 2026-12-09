// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.IOException;
import java.io.OutputStream;
import java.security.SecureRandom;
import org.bouncycastle.crypto.digests.SHA384Digest;

/**
 * Chunks and encrypts plaintext after the header has been written (spec
 * section 7.1). A full buffer is emitted as a non-final chunk only when more
 * plaintext arrives, so the last chunk is always flagged final, and an empty
 * plaintext becomes a single empty final chunk. Closing writes the final
 * chunk, then the signature footer if the object is signed, then closes the
 * sink. If anything fails, the output is incomplete and must be discarded.
 */
final class EncryptingOutputStream extends OutputStream {

    private final OutputStream sink;
    private final ChunkCipher cipher;
    private final byte[] buffer;
    private long maxChunks;
    private final SignerPrivateKey signer;
    private final byte[] signatureContext;
    private final byte[] headerDigest;
    private final SecureRandom signingRandom;
    private final SHA384Digest bodyDigest;
    private int length;
    private long index;
    private boolean closed;

    EncryptingOutputStream(OutputStream sink, ChunkCipher cipher, int chunkSize, long maxChunks,
            SignerPrivateKey signer, byte[] signatureContext, byte[] headerDigest, SecureRandom signingRandom) {
        this.sink = sink;
        this.cipher = cipher;
        this.buffer = new byte[chunkSize];
        this.maxChunks = maxChunks;
        this.signer = signer;
        this.signatureContext = signatureContext;
        this.headerDigest = headerDigest;
        this.signingRandom = signingRandom;
        this.bodyDigest = signer == null ? null : new SHA384Digest();
    }

    /**
     * Test hook: lowers the chunk limit (spec section 5.8) so that tests reach
     * it with a few chunks instead of 2^32. It can only lower the limit, before
     * any chunk is written. Package-private in a sealed package; never public.
     */
    EncryptingOutputStream maxChunks(long limit) {
        if (limit < 1 || limit > maxChunks || index > 0) {
            throw new IllegalArgumentException("the chunk limit can only be lowered, before the first chunk");
        }
        this.maxChunks = limit;
        return this;
    }

    @Override
    public void write(int b) throws IOException {
        write(new byte[] {(byte) b}, 0, 1);
    }

    @Override
    public void write(byte[] b, int off, int len) throws IOException {
        java.util.Objects.checkFromIndexSize(off, len, b.length);
        if (closed) {
            throw new IOException("stream closed");
        }
        while (len > 0) {
            if (length == buffer.length) {
                emit(false);
            }
            int n = Math.min(len, buffer.length - length);
            System.arraycopy(b, off, buffer, length, n);
            length += n;
            off += n;
            len -= n;
        }
    }

    private void emit(boolean last) throws IOException {
        if (index >= maxChunks) {
            throw new IOException("post: object too large for one content key");
        }
        byte[] chunk = cipher.encrypt(index, last, buffer, 0, length);
        sink.write(chunk);
        if (bodyDigest != null) {
            bodyDigest.update(chunk, 0, chunk.length);
        }
        index++;
        Bytes.zero(buffer);
        length = 0;
    }

    @Override
    public void flush() throws IOException {
        sink.flush();
    }

    /**
     * Stops without writing the final chunk or a signature, and erases the
     * keys. What was written so far is incomplete, and no reader accepts it.
     * The sink is left open. Re-encrypt calls this when its source fails
     * (spec section 12.4).
     */
    void abort() {
        if (closed) {
            return;
        }
        closed = true;
        cipher.destroy();
        Bytes.zero(buffer);
    }

    @Override
    public void close() throws IOException {
        if (closed) {
            return;
        }
        closed = true;
        try {
            emit(true);
            if (signer != null) {
                byte[] body = new byte[bodyDigest.getDigestSize()];
                bodyDigest.doFinal(body, 0);
                byte[] message = Bytes.concat(headerDigest, body);
                sink.write(MlDsaOps.sign(signer.parameter(), signatureContext, message, signingRandom));
            }
        } finally {
            cipher.destroy();
            Bytes.zero(buffer);
            sink.close();
        }
    }
}
