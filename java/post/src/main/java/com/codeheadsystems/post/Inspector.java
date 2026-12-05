// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * Reads a header without keys, for inventory and dry runs (spec section 7.3).
 * The header is parsed as strictly as for decryption, but no policy is applied
 * and nothing is authenticated: the result says what the header claims.
 */
public final class Inspector {

    private Inspector() {
    }

    /** Reads the header from the start of {@code in}, leaving the stream at the body. */
    public static HeaderInfo inspect(InputStream in) throws IOException {
        try {
            return HeaderInfo.of(HeaderCodec.parse(in));
        } catch (Fail f) {
            throw f.toPublic();
        }
    }

    /** Reads the header of an object held in memory. */
    public static HeaderInfo inspect(byte[] object) throws IOException {
        return inspect(new ByteArrayInputStream(object));
    }
}
