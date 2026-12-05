// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.GCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

/**
 * AES-256-GCM for body chunks under one object's body key (content suite
 * C-0x0001). Decryption never returns plaintext whose tag has not verified.
 */
final class ChunkCipher {

    private final byte[] bodyKey;
    private final byte[] aad;
    private final int tagLength;

    ChunkCipher(byte[] bodyKey, byte[] aad, int tagLength) {
        this.bodyKey = bodyKey.clone();
        this.aad = aad.clone();
        this.tagLength = tagLength;
    }

    private GCMModeCipher cipher(boolean encrypt, long index, boolean last) {
        GCMModeCipher gcm = GCMBlockCipher.newInstance(AESEngine.newInstance());
        gcm.init(encrypt, new AEADParameters(new KeyParameter(bodyKey), tagLength * 8,
                KeySchedule.chunkNonce(index, last), aad));
        return gcm;
    }

    /** Returns ciphertext || tag for one chunk. */
    byte[] encrypt(long index, boolean last, byte[] plaintext, int offset, int length) {
        GCMModeCipher gcm = cipher(true, index, last);
        byte[] out = new byte[gcm.getOutputSize(length)];
        int n = gcm.processBytes(plaintext, offset, length, out, 0);
        try {
            n += gcm.doFinal(out, n);
        } catch (Exception e) {
            throw new IllegalStateException("AES-GCM encryption failed", e);
        }
        if (n != out.length) {
            throw new IllegalStateException("unexpected AES-GCM output length");
        }
        return out;
    }

    /**
     * Decrypts one chunk (ciphertext || tag). The plaintext is produced into a
     * private buffer and returned only after the tag verifies; on failure the
     * buffer is zeroed and {@link Fail#authentication()} is thrown.
     */
    byte[] decrypt(long index, boolean last, byte[] chunk, int offset, int length) {
        if (length < tagLength) {
            throw Fail.authentication();
        }
        GCMModeCipher gcm = cipher(false, index, last);
        byte[] out = new byte[gcm.getOutputSize(length)];
        try {
            int n = gcm.processBytes(chunk, offset, length, out, 0);
            n += gcm.doFinal(out, n);
            if (n != out.length) {
                throw Fail.authentication();
            }
            return out;
        } catch (Fail f) {
            Bytes.zero(out);
            throw f;
        } catch (Exception e) {
            Bytes.zero(out);
            throw Fail.authentication();
        }
    }

    void destroy() {
        Bytes.zero(bodyKey);
    }
}
