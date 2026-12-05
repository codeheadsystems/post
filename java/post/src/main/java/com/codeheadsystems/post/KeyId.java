// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.util.Arrays;
import java.util.Base64;

/**
 * A key identifier as carried in stanzas and signature declarations: 1 to 255
 * bytes. Keys created by this library have 32-byte thumbprint IDs (spec
 * section 8). Key IDs are public and linkable (threat model T8).
 */
public final class KeyId implements Comparable<KeyId> {

    private final byte[] bytes;

    private KeyId(byte[] bytes) {
        this.bytes = bytes;
    }

    /** Wraps a key ID. */
    public static KeyId of(byte[] bytes) {
        if (bytes == null || bytes.length < 1 || bytes.length > Wire.MAX_KEY_ID_LENGTH) {
            throw new IllegalArgumentException("a key ID is 1 to 255 bytes");
        }
        return new KeyId(bytes.clone());
    }

    /** Parses a key ID from lower- or upper-case hex. */
    public static KeyId fromHex(String hex) {
        return of(Bytes.unhex(hex));
    }

    /** A copy of the key ID bytes. */
    public byte[] bytes() {
        return bytes.clone();
    }

    int length() {
        return bytes.length;
    }

    byte[] raw() {
        return bytes;
    }

    /** Lower-case hex. */
    public String toHex() {
        return Bytes.hex(bytes);
    }

    /** Unpadded base64url, as used in the JWK {@code kid} member (spec section 8.4). */
    public String toBase64Url() {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** Unsigned lexicographic order, a prefix first: the canonical stanza order (ADR 0029). */
    @Override
    public int compareTo(KeyId other) {
        return Bytes.compareUnsigned(bytes, other.bytes);
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof KeyId k && Arrays.equals(bytes, k.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return "KeyId[" + toHex() + "]";
    }
}
