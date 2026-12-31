// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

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

    /**
     * A trial suite the header uses (ADR 0057, ADR 0061), with the registry
     * metadata an operator needs: its tier, lifecycle state, pinned upstream
     * revision and last review date.
     *
     * @param suite the suite reference, for example {@code S-0x0002}
     * @param name the registry name
     * @param tier the tier
     * @param state the lifecycle state
     * @param upstreamRevision the pinned upstream revision
     * @param reviewDate when the registry entry was last reviewed against upstream
     */
    public record TrialSuiteInfo(String suite, String name, SuiteTier tier, SuiteState state, String upstreamRevision,
            String reviewDate) {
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

    /**
     * The trial suites this header uses, in the order content suite, wrap
     * suites (each once, in wire order), signature suite. Empty for objects
     * that use no trial suite: a core suite that has left state Proposed is
     * not one (ADR 0061).
     */
    public List<TrialSuiteInfo> trialSuites() {
        return trialSuites(Stream.of(
                Stream.of(SuiteAttributes.of(contentSuite)),
                recipients.stream().map(RecipientInfo::suite).distinct().map(SuiteAttributes::of),
                signature.stream().map(s -> SuiteAttributes.of(s.suite()))).flatMap(s -> s));
    }

    static List<TrialSuiteInfo> trialSuites(Stream<SuiteAttributes> suites) {
        return suites.filter(SuiteAttributes::isTrial)
                .map(s -> new TrialSuiteInfo(s.reference(), s.name(), s.tier(), s.state(),
                        s.upstreamRevision().orElse(""), s.reviewDate().orElse("")))
                .toList();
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
