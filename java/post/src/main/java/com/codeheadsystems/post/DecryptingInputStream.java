// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.IOException;
import java.io.InputStream;
import java.util.Optional;

/**
 * The plaintext of a post object (spec section 7.2). Each chunk is released
 * only after its tag verifies. End of stream (-1) is the success signal: it is
 * returned only after the final chunk and, for signed objects, the signature
 * have verified. Plaintext read before then is authenticated by the header MAC
 * and the chunk tags, but not yet complete and not yet sender-authenticated;
 * callers that need either must wait for end of stream.
 *
 * <p>After any failure every further read throws the same type of exception;
 * this includes an exception from the source, after which the stream does not
 * resume. Closing the stream closes the source.
 */
public final class DecryptingInputStream extends InputStream {

    private final InputStream source;
    private final ObjectReader reader;
    private final HeaderInfo header;
    private byte[] current = new byte[0];
    private int position;
    private boolean finished;
    private Fail failure;
    private boolean inputFailed;
    private boolean closed;

    DecryptingInputStream(InputStream source, ObjectReader reader) {
        this.source = source;
        this.reader = reader;
        this.header = HeaderInfo.of(reader.header());
    }

    /** Test hook: lowers the chunk limit; see {@link ObjectReader#maxChunks(long)}. Never public. */
    DecryptingInputStream maxChunks(long limit) {
        reader.maxChunks(limit);
        return this;
    }

    /** The authenticated header. */
    public HeaderInfo header() {
        return header;
    }

    /** True once end of stream has been reached, meaning every check passed. */
    public boolean isComplete() {
        return finished;
    }

    /**
     * The signer key ID, once the stream is complete and the signature has been
     * verified with a key from the key provider. Empty for unsigned objects and
     * for signed objects whose verification key the provider does not hold.
     */
    public Optional<KeyId> verifiedSigner() {
        return finished ? reader.verifiedSigner() : Optional.empty();
    }

    private boolean advance() throws IOException {
        if (failure != null) {
            throw failure.toPublic();
        }
        if (closed) {
            throw new IOException("stream closed");
        }
        if (inputFailed) {
            throw new IOException("the source failed earlier");
        }
        while (position == current.length) {
            if (finished) {
                return false;
            }
            Bytes.zero(current);
            try {
                ObjectReader.Chunk chunk = reader.next();
                if (chunk == null) {
                    finished = true;
                    return false;
                }
                current = chunk.plaintext();
                position = 0;
            } catch (Fail f) {
                failure = f;
                current = new byte[0];
                position = 0;
                throw f.toPublic();
            } catch (IOException e) {
                // The source's own exception passes through once (spec 7.4);
                // the stream never resumes after it (spec 7.2).
                inputFailed = true;
                current = new byte[0];
                position = 0;
                throw e;
            }
        }
        return true;
    }

    @Override
    public int read() throws IOException {
        if (!advance()) {
            return -1;
        }
        return current[position++] & 0xFF;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
        java.util.Objects.checkFromIndexSize(off, len, b.length);
        if (len == 0) {
            return 0;
        }
        if (!advance()) {
            return -1;
        }
        int n = Math.min(len, current.length - position);
        System.arraycopy(current, position, b, off, n);
        position += n;
        return n;
    }

    @Override
    public int available() {
        return current.length - position;
    }

    @Override
    public void close() throws IOException {
        if (closed) {
            return;
        }
        closed = true;
        Bytes.zero(current);
        reader.close();
        source.close();
    }
}
