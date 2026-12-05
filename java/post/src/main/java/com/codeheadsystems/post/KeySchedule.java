// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;

/**
 * Every derivation of the key schedule, with its exact label (spec section 6,
 * ADR 0024, ADR 0028). Byte strings are concatenated without separators;
 * integers are big-endian.
 */
final class KeySchedule {

    private KeySchedule() {
    }

    /** OC = u16(content_suite_id) || object_id || u8(chunk_size_exp). */
    static byte[] objectContext(int contentSuiteId, byte[] objectId, int chunkSizeExp) {
        return Bytes.concat(Bytes.u16(contentSuiteId), objectId, new byte[] {(byte) chunkSizeExp});
    }

    /** H_OC = SHA-384(OC); also the chunk AAD. */
    static byte[] objectContextHash(byte[] objectContext) {
        return sha384(objectContext);
    }

    /** Stanza HPKE info = "post/stanza" || H_OC. */
    static byte[] stanzaInfo(byte[] objectContextHash) {
        return Bytes.concat(Wire.LABEL_STANZA, objectContextHash);
    }

    /** Stanza HPKE aad = u16(wrap_suite_id) || key_id. */
    static byte[] stanzaAad(int wrapSuiteId, KeyId keyId) {
        return Bytes.concat(Bytes.u16(wrapSuiteId), keyId.raw());
    }

    /** K_hdr = HKDF-SHA-384(salt = object_id, IKM = DEK, info = "post/<major>/header", L = 48). */
    static byte[] headerKey(byte[] dek, byte[] objectId, int formatMajor, int length) {
        return hkdfSha384(dek, objectId, Wire.headerLabel(formatMajor), length);
    }

    /** K_body = HKDF-SHA-384(salt = object_id, IKM = DEK, info = "post/body" || u16(content_suite_id), L = 32). */
    static byte[] bodyKey(byte[] dek, byte[] objectId, int contentSuiteId, int length) {
        return hkdfSha384(dek, objectId, Bytes.concat(Wire.LABEL_BODY, Bytes.u16(contentSuiteId)), length);
    }

    /** header_mac = HMAC-SHA-384(K_hdr, header bytes before the MAC). */
    static byte[] headerMac(byte[] headerKey, byte[] data, int offset, int length) {
        HMac mac = new HMac(new SHA384Digest());
        mac.init(new KeyParameter(headerKey));
        mac.update(data, offset, length);
        byte[] out = new byte[mac.getMacSize()];
        mac.doFinal(out, 0);
        return out;
    }

    /** nonce_i = u88(i) || u8(final ? 1 : 0). */
    static byte[] chunkNonce(long index, boolean last) {
        byte[] nonce = new byte[12];
        for (int i = 0; i < 8; i++) {
            nonce[10 - i] = (byte) (index >>> (8 * i));
        }
        nonce[11] = (byte) (last ? 1 : 0);
        return nonce;
    }

    /**
     * key_id = SHA-384("post/key-id" || u8(kind) || u16(suite_id) || u16(len(pk)) || pk
     * || u8(len(psk_identifier)) || psk_identifier)[0:32].
     */
    static KeyId keyId(int kind, int suiteId, byte[] publicKey, byte[] pskIdentifier) {
        byte[] digest = sha384(Bytes.concat(
                Wire.LABEL_KEY_ID,
                new byte[] {(byte) kind},
                Bytes.u16(suiteId),
                Bytes.u16(publicKey.length),
                publicKey,
                new byte[] {(byte) pskIdentifier.length},
                pskIdentifier));
        byte[] id = new byte[Wire.KEY_ID_LENGTH];
        System.arraycopy(digest, 0, id, 0, id.length);
        return KeyId.of(id);
    }

    static byte[] sha384(byte[] data) {
        SHA384Digest d = new SHA384Digest();
        d.update(data, 0, data.length);
        byte[] out = new byte[d.getDigestSize()];
        d.doFinal(out, 0);
        return out;
    }

    private static byte[] hkdfSha384(byte[] ikm, byte[] salt, byte[] info, int length) {
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA384Digest());
        hkdf.init(new HKDFParameters(ikm, salt, info));
        byte[] out = new byte[length];
        hkdf.generateBytes(out, 0, length);
        return out;
    }
}
