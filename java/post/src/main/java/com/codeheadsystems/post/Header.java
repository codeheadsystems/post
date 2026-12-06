// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.util.List;

/**
 * A parsed header. {@code bytes} holds every header byte exactly as read, from
 * the magic through the header MAC; the MAC and the signature are computed over
 * these raw bytes, never over a re-encoding.
 */
record Header(
        FormatVersion format,
        ContentSuite contentSuite,
        byte[] objectId,
        int chunkSizeExp,
        List<Extension> extensions,
        List<Stanza> stanzas,
        SignatureSuite signatureSuite,
        KeyId signerKeyId,
        byte[] mac,
        byte[] bytes,
        int contentHeaderEnd,
        int recipientsEnd,
        int macOffset) {

    static final int CONTENT_HEADER_START = 6;

    int formatMajor() {
        return format.major();
    }

    boolean signed() {
        return signatureSuite != null;
    }

    byte[] preamble() {
        return java.util.Arrays.copyOfRange(bytes, 0, CONTENT_HEADER_START);
    }

    byte[] contentHeader() {
        return java.util.Arrays.copyOfRange(bytes, CONTENT_HEADER_START, contentHeaderEnd);
    }

    /** The content header and the recipient stanzas, exactly as read. */
    byte[] contentHeaderAndRecipients() {
        return java.util.Arrays.copyOfRange(bytes, CONTENT_HEADER_START, recipientsEnd);
    }
}
