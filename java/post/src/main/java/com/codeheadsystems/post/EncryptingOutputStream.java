// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.IOException;
import java.io.OutputStream;
import java.security.SecureRandom;
import org.bouncycastle.crypto.digests.SHA384Digest;

/**
 * The plaintext side of a new object, from {@link Encryptor#encrypt(OutputStream)}
 * (spec section 7.1).
 *
 * <p>{@link #close()} completes the object: it writes the final chunk, then
 * the signature if the object is signed, then closes the sink. Call
 * {@link #abort()} first if the plaintext is not complete, for example because
 * reading it failed. Otherwise the object is valid, and signed if it has a
 * signer, but holds only part of the plaintext, and no reader can tell.
 *
 * <p>Call {@code abort()} inside the try-with-resources body. Java closes the
 * stream before it runs the {@code catch} blocks of the same statement, or of
 * one around it, so there it is too late:
 *
 * <pre>{@code
 * try (EncryptingOutputStream out = encryptor.encrypt(Files.newOutputStream(path))) {
 *     try {
 *         source.transferTo(out);
 *     } catch (IOException | RuntimeException | Error e) {
 *         out.abort();
 *         throw e;
 *     }
 * }
 * }</pre>
 *
 * <p>If the sink fails or the object gets too large, the stream cannot
 * complete the object any more: later writes fail, and {@code close()} closes
 * the sink and throws. After any exception the output is incomplete, no reader
 * accepts it, and it must be discarded.
 *
 * <p>Not thread-safe: call every method, {@code abort()} included, from one
 * thread at a time.
 */
public final class EncryptingOutputStream extends OutputStream {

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
    private State state = State.OPEN;

    /** Only an OPEN stream takes plaintext and can complete the object. Leaving OPEN erases the keys. */
    private enum State {
        OPEN,
        /** The sink failed or the chunk limit was reached; close() reports it. */
        FAILED,
        /** The caller gave the object up; close() only closes the sink. */
        ABORTED,
        CLOSED
    }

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

    /** Encrypts one byte; see {@link #write(byte[], int, int)}. */
    @Override
    public void write(int b) throws IOException {
        write(new byte[] {(byte) b}, 0, 1);
    }

    /**
     * Encrypts plaintext. A full chunk is written to the sink only when more
     * plaintext arrives, because the last chunk is flagged as final.
     *
     * @throws IOException if the sink fails or the object gets too large, after
     *     which the object cannot be completed; or if the stream has failed, was
     *     aborted or is closed
     */
    @Override
    public void write(byte[] b, int off, int len) throws IOException {
        java.util.Objects.checkFromIndexSize(off, len, b.length);
        switch (state) {
            case OPEN -> { }
            case FAILED -> throw incomplete();
            case ABORTED -> throw new IOException("stream aborted");
            case CLOSED -> throw new IOException("stream closed");
        }
        while (len > 0) {
            if (length == buffer.length) {
                try {
                    emit(false);
                } catch (IOException | RuntimeException | Error e) {
                    stop(State.FAILED);
                    throw e;
                }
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

    private void stop(State next) {
        state = next;
        cipher.destroy();
        Bytes.zero(buffer);
    }

    private static IOException incomplete() {
        return new IOException("post: an earlier write failed; the object is incomplete");
    }

    /**
     * Flushes the sink. Plaintext that does not fill a chunk stays in this
     * stream. If the sink fails, the object cannot be completed.
     */
    @Override
    public void flush() throws IOException {
        try {
            sink.flush();
        } catch (IOException | RuntimeException | Error e) {
            if (state == State.OPEN) {
                stop(State.FAILED);
            }
            throw e;
        }
    }

    /**
     * Gives the object up: no final chunk and no signature are written, and
     * the keys are erased. What was written so far is incomplete, no reader
     * accepts it, and it must be discarded. Later writes fail.
     *
     * <p>The sink stays open; {@link #close()} then closes it and writes
     * nothing. Does nothing if the stream is already aborted or closed.
     */
    public void abort() {
        if (state == State.OPEN || state == State.FAILED) {
            stop(State.ABORTED);
        }
    }

    /**
     * Completes the object: writes the final chunk and any signature, then
     * closes the sink. After {@link #abort()} it only closes the sink. Does
     * nothing if the stream is already closed.
     *
     * @throws IOException if the object could not be completed, or if an
     *     earlier write or flush failed: the output is incomplete and must be
     *     discarded. The sink is closed in every case.
     */
    @Override
    public void close() throws IOException {
        State ended = state;
        state = State.CLOSED;
        switch (ended) {
            case OPEN -> complete();
            case FAILED -> {
                IOException failure = incomplete();
                try {
                    sink.close();
                } catch (IOException | RuntimeException e) {
                    failure.addSuppressed(e);
                }
                throw failure;
            }
            case ABORTED -> sink.close();
            case CLOSED -> { }
        }
    }

    private void complete() throws IOException {
        try {
            emit(true);
            if (signer != null) {
                byte[] body = new byte[bodyDigest.getDigestSize()];
                bodyDigest.doFinal(body, 0);
                byte[] message = Bytes.concat(headerDigest, body);
                sink.write(SignatureOps.sign(signer, signatureContext, message, signingRandom));
            }
        } finally {
            cipher.destroy();
            Bytes.zero(buffer);
            sink.close();
        }
    }
}
