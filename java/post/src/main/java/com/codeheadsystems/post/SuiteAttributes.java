// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.util.Optional;

/**
 * What the registry says about one suite of any kind, as the rules that decide
 * who may read and write it see it: {@link Policy}, {@link Writing} and
 * {@link HeaderInfo}. Library code only makes one from a generated constant.
 *
 * @param kind the first letter of the suite reference: W, C or S
 * @param id the registry ID
 * @param name the registry name
 * @param state the lifecycle state
 * @param tier the tier
 * @param securityClass the NIST category
 * @param testOnly whether only test builds may write it
 * @param upstreamRevision provenance: never decides admission (ADR 0061)
 * @param reviewDate provenance: never decides admission (ADR 0061)
 */
record SuiteAttributes(char kind, int id, String name, SuiteState state, SuiteTier tier, int securityClass,
        boolean testOnly, Optional<String> upstreamRevision, Optional<String> reviewDate) {

    static SuiteAttributes of(WrapSuite s) {
        return new SuiteAttributes('W', s.id(), s.registryName(), s.state(), s.tier(),
                s.securityClass(), s.isTestOnly(), s.upstreamRevision(), s.reviewDate());
    }

    static SuiteAttributes of(ContentSuite s) {
        return new SuiteAttributes('C', s.id(), s.registryName(), s.state(), s.tier(),
                s.securityClass(), s.isTestOnly(), s.upstreamRevision(), s.reviewDate());
    }

    static SuiteAttributes of(SignatureSuite s) {
        return new SuiteAttributes('S', s.id(), s.registryName(), s.state(), s.tier(),
                s.securityClass(), s.isTestOnly(), s.upstreamRevision(), s.reviewDate());
    }

    /** The suite reference, for example {@code S-0x0002}. */
    String reference() {
        return String.format("%c-0x%04x", kind, id);
    }

    /**
     * The trial-suite rule (spec section 11.3, ADR 0061): a suite is a trial
     * suite if and only if its tier is not core or its state is Proposed.
     */
    static boolean isTrial(SuiteTier tier, SuiteState state) {
        return tier != SuiteTier.CORE || state == SuiteState.PROPOSED;
    }

    boolean isTrial() {
        return isTrial(tier, state);
    }

    /** Whether the ID is in the experimental range (spec section 11.1). */
    boolean isExperimentalId() {
        return id >= 0x8000 && id <= 0xFEFF;
    }
}
