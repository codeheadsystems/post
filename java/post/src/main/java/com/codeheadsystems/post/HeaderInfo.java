// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.util.List;
import java.util.Optional;

/**
 * What a header says, read without keys (spec section 7.3). Unknown
 * non-critical extensions are listed by number.
 *
 * @param formatMajor the format version
 * @param contentSuite the content suite
 * @param objectIdHex the object ID in hex
 * @param chunkSizeExp the chunk size exponent
 * @param extensions the extensions, in wire order
 * @param recipients the recipient stanzas, in wire order
 * @param signature the signature declaration, if the object is signed
 * @param headerLength the header length in bytes, from the magic through the header MAC
 */
public record HeaderInfo(
        int formatMajor,
        ContentSuite contentSuite,
        String objectIdHex,
        int chunkSizeExp,
        List<ExtensionInfo> extensions,
        List<RecipientInfo> recipients,
        Optional<SignatureInfo> signature,
        int headerLength) {

    /** One extension. */
    public record ExtensionInfo(int number, boolean critical, int length) {
    }

    /** One recipient stanza. */
    public record RecipientInfo(WrapSuite suite, KeyId keyId) {
    }

    /** The signature declaration. */
    public record SignatureInfo(SignatureSuite suite, KeyId signerKeyId) {
    }

    public HeaderInfo {
        extensions = List.copyOf(extensions);
        recipients = List.copyOf(recipients);
    }

    /** True if any suite in the object is Deprecated (readers accept these with a warning). */
    public boolean usesDeprecatedSuite() {
        return contentSuite.state() == SuiteState.DEPRECATED
                || recipients.stream().anyMatch(r -> r.suite().state() == SuiteState.DEPRECATED)
                || signature.map(s -> s.suite().state() == SuiteState.DEPRECATED).orElse(false);
    }

    static HeaderInfo of(Header h) {
        return new HeaderInfo(
                h.formatMajor(),
                h.contentSuite(),
                Bytes.hex(h.objectId()),
                h.chunkSizeExp(),
                h.extensions().stream().map(e -> new ExtensionInfo(e.number(), e.critical(), e.value().length)).toList(),
                h.stanzas().stream()
                        .map(s -> new RecipientInfo(WrapSuite.fromId(s.wrapSuiteId()).orElseThrow(), s.keyId()))
                        .toList(),
                h.signed() ? Optional.of(new SignatureInfo(h.signatureSuite(), h.signerKeyId())) : Optional.empty(),
                h.bytes().length);
    }
}
