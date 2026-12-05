// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import javax.security.auth.Destroyable;

/** A pre-shared key for a PSK wrap suite: at least 32 bytes (RFC 9180 section 5.1.2). */
public final class PreSharedKey implements Destroyable {

    private final byte[] key;
    private volatile boolean destroyed;

    private PreSharedKey(byte[] key) {
        this.key = key.clone();
    }

    /** Wraps a PSK of at least 32 bytes. */
    public static PreSharedKey of(byte[] key) {
        if (key == null || key.length < Wire.MIN_PSK_LENGTH) {
            throw new IllegalArgumentException("a PSK must be at least 32 bytes");
        }
        return new PreSharedKey(key);
    }

    byte[] key() {
        if (destroyed) {
            throw new IllegalStateException("key destroyed");
        }
        return key.clone();
    }

    @Override
    public void destroy() {
        Bytes.zero(key);
        destroyed = true;
    }

    @Override
    public boolean isDestroyed() {
        return destroyed;
    }

    @Override
    public String toString() {
        return "PreSharedKey[redacted]";
    }
}
