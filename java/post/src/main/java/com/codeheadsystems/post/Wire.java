// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.nio.charset.StandardCharsets;

/** Wire constants and limits (spec sections 5 and 6, ADR 0018, ADR 0020). */
final class Wire {

    private Wire() {
    }

    /** The magic bytes C0 70 6F 0A (ADR 0018). */
    static final byte[] MAGIC = {(byte) 0xC0, 0x70, 0x6F, 0x0A};

    static final int OBJECT_ID_LENGTH = 32;
    static final int MAX_RECIPIENTS = 64;
    static final int MAX_KEY_ID_LENGTH = 255;
    static final int MAX_EXTENSIONS = 32;
    static final int MAX_EXTENSION_VALUE = 4096;
    static final int MAX_HEADER_LENGTH = 262_144;
    static final int MAX_PSK_IDENTIFIER_LENGTH = 255;
    static final int MIN_PSK_LENGTH = 32;
    static final int KEY_ID_LENGTH = 32;
    static final int CRITICAL_BIT = 0x8000;
    static final int EXTENSION_NUMBER_MASK = 0x7FFF;

    /** Key ID kinds (spec section 8). */
    static final int KEY_ID_KIND_RECIPIENT = 0x01;
    static final int KEY_ID_KIND_SIGNER = 0x02;

    static final byte[] LABEL_STANZA = ascii("post/stanza");
    static final byte[] LABEL_BODY = ascii("post/body");
    static final byte[] LABEL_KEY_ID = ascii("post/key-id");

    /** "post/<major>/header": the K_hdr label of a format version (spec section 6.1). */
    static byte[] headerLabel(int formatMajor) {
        return ascii("post/" + formatMajor + "/header");
    }

    /** "post/<major>/signature": the ML-DSA context of a format version (spec section 6.1). */
    static byte[] signatureContext(int formatMajor) {
        return ascii("post/" + formatMajor + "/signature");
    }

    static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }
}
