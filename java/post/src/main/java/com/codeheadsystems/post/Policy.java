// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.util.EnumSet;
import java.util.Set;

/**
 * What a reader accepts (spec section 11.3, ADR 0032). Immutable.
 *
 * <p>Presets: {@link #defaults()}, {@link #strict()}, {@link #cnsa()} and
 * {@link #upgradeSource()}. A policy can narrow the limits of ADR 0020 but
 * never widen them.
 */
public final class Policy {

    private final Set<SuiteState> allowedStates;
    private final boolean allowExperimental;
    private final int minimumSecurityClass;
    private final Set<WrapSuite> wrapSuites;
    private final Set<ContentSuite> contentSuites;
    private final Set<SignatureSuite> signatureSuites;
    private final boolean requireSignature;
    private final int maxChunkSizeExp;
    private final int maxRecipients;

    private Policy(Builder b) {
        this.allowedStates = Set.copyOf(b.allowedStates);
        this.allowExperimental = b.allowExperimental;
        this.minimumSecurityClass = b.minimumSecurityClass;
        this.wrapSuites = Set.copyOf(b.wrapSuites);
        this.contentSuites = Set.copyOf(b.contentSuites);
        this.signatureSuites = Set.copyOf(b.signatureSuites);
        this.requireSignature = b.requireSignature;
        this.maxChunkSizeExp = b.maxChunkSizeExp;
        this.maxRecipients = b.maxRecipients;
    }

    /** Active and Deprecated suites and format versions, class 5, no experimental suites, signatures optional. */
    public static Policy defaults() {
        return builder().build();
    }

    /** As {@link #defaults()}, but Active suites only. */
    public static Policy strict() {
        return builder().allowedStates(EnumSet.of(SuiteState.ACTIVE)).build();
    }

    /** The CNSA 2.0 profile: W-0x0003, C-0x0001 and S-0x0001 only (ADR 0008). */
    public static Policy cnsa() {
        return builder()
                .wrapSuites(EnumSet.of(WrapSuite.MLKEM1024_BASE))
                .contentSuites(EnumSet.of(ContentSuite.AES_256_GCM_STREAM))
                .signatureSuites(EnumSet.of(SignatureSuite.ML_DSA_87))
                .build();
    }

    /**
     * The upgrade tool's source policy: every known suite and format version in
     * any released state (Active, Deprecated, Retired, Withdrawn; not Proposed),
     * experimental suites included, any security class.
     */
    public static Policy upgradeSource() {
        return builder()
                .allowedStates(EnumSet.of(SuiteState.ACTIVE, SuiteState.DEPRECATED, SuiteState.RETIRED,
                        SuiteState.WITHDRAWN))
                .allowExperimental(true)
                .minimumSecurityClass(1)
                .build();
    }

    public static Builder builder() {
        return new Builder();
    }

    /** True if signed objects are required. */
    public boolean requiresSignature() {
        return requireSignature;
    }

    /** Throws {@link Fail#policy()} if this policy refuses the object described by {@code header}. */
    void check(Header header) {
        if (!allowedStates.contains(header.format().state())) {
            throw Fail.policy(); // the format version passes the same state check as a suite (spec 11.3)
        }
        checkSuite(header.contentSuite().id(), header.contentSuite().state(), header.contentSuite().securityClass(),
                contentSuites.contains(header.contentSuite()));
        if (header.chunkSizeExp() > maxChunkSizeExp || header.stanzas().size() > maxRecipients) {
            throw Fail.policy();
        }
        int stanzaClass = -1;
        for (Stanza s : header.stanzas()) {
            WrapSuite w = WrapSuite.fromId(s.wrapSuiteId()).orElseThrow(Fail::format);
            checkSuite(w.id(), w.state(), w.securityClass(), wrapSuites.contains(w));
            if (stanzaClass != -1 && stanzaClass != w.securityClass()) {
                throw Fail.policy(); // every stanza must meet the same security class
            }
            stanzaClass = w.securityClass();
        }
        if (header.signed()) {
            SignatureSuite s = header.signatureSuite();
            checkSuite(s.id(), s.state(), s.securityClass(), signatureSuites.contains(s));
        } else if (requireSignature) {
            throw Fail.policy();
        }
    }

    private void checkSuite(int id, SuiteState state, int securityClass, boolean listed) {
        boolean experimental = id >= 0x8000 && id <= 0xFEFF;
        if (!listed || !allowedStates.contains(state) || (experimental && !allowExperimental)
                || securityClass < minimumSecurityClass) {
            throw Fail.policy();
        }
    }

    /** Builds a {@link Policy}, starting from the defaults. */
    public static final class Builder {
        private Set<SuiteState> allowedStates = EnumSet.of(SuiteState.ACTIVE, SuiteState.DEPRECATED);
        private boolean allowExperimental = false;
        private int minimumSecurityClass = 5;
        private Set<WrapSuite> wrapSuites = EnumSet.allOf(WrapSuite.class);
        private Set<ContentSuite> contentSuites = EnumSet.allOf(ContentSuite.class);
        private Set<SignatureSuite> signatureSuites = EnumSet.allOf(SignatureSuite.class);
        private boolean requireSignature = false;
        private int maxChunkSizeExp = 20;
        private int maxRecipients = Wire.MAX_RECIPIENTS;

        private Builder() {
        }

        /**
         * Lifecycle states to accept, for suites and format versions alike.
         * Retired is the legacy setting; Withdrawn is for the upgrade tool.
         */
        public Builder allowedStates(Set<SuiteState> states) {
            this.allowedStates = copy(states, SuiteState.class);
            return this;
        }

        /** Accept experimental identifiers (0x8000 to 0xFEFF). */
        public Builder allowExperimental(boolean allow) {
            this.allowExperimental = allow;
            return this;
        }

        /** The minimum NIST category for every suite in the object (1, 3 or 5). */
        public Builder minimumSecurityClass(int securityClass) {
            if (securityClass < 1 || securityClass > 5) {
                throw new IllegalArgumentException("security class is 1 to 5");
            }
            this.minimumSecurityClass = securityClass;
            return this;
        }

        public Builder wrapSuites(Set<WrapSuite> suites) {
            this.wrapSuites = copy(suites, WrapSuite.class);
            return this;
        }

        public Builder contentSuites(Set<ContentSuite> suites) {
            this.contentSuites = copy(suites, ContentSuite.class);
            return this;
        }

        public Builder signatureSuites(Set<SignatureSuite> suites) {
            this.signatureSuites = copy(suites, SignatureSuite.class);
            return this;
        }

        /** Require a signature that verifies with a key from the key provider. */
        public Builder requireSignature(boolean require) {
            this.requireSignature = require;
            return this;
        }

        /** Lower the largest accepted chunk size exponent (at most 20). */
        public Builder maxChunkSizeExp(int exp) {
            if (exp > 20) {
                throw new IllegalArgumentException("a policy cannot raise the chunk size limit");
            }
            this.maxChunkSizeExp = exp;
            return this;
        }

        /** Lower the largest accepted number of recipients (at most 64). */
        public Builder maxRecipients(int max) {
            if (max < 1 || max > Wire.MAX_RECIPIENTS) {
                throw new IllegalArgumentException("a policy cannot raise the recipient limit");
            }
            this.maxRecipients = max;
            return this;
        }

        public Policy build() {
            return new Policy(this);
        }

        private static <E extends Enum<E>> Set<E> copy(Set<E> values, Class<E> type) {
            EnumSet<E> copy = EnumSet.noneOf(type);
            copy.addAll(values);
            return copy;
        }
    }
}
