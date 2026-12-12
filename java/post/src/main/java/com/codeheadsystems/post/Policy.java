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
    private final Set<Enum<?>> allowedTrialSuites;
    private final boolean optionalTier;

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
        this.allowedTrialSuites = Set.copyOf(b.allowedTrialSuites);
        this.optionalTier = b.optionalTier;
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
     * experimental suites included, any security class. It admits no trial
     * suite (ADR 0057): add {@link Builder#optionalTier(boolean)} or
     * {@link Builder#allowSuite(SignatureSuite)} for that.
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

    /** A builder that starts from this policy's settings. */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.allowedStates = EnumSet.noneOf(SuiteState.class);
        b.allowedStates.addAll(allowedStates);
        b.allowExperimental = allowExperimental;
        b.minimumSecurityClass = minimumSecurityClass;
        b.wrapSuites = Builder.copy(wrapSuites, WrapSuite.class);
        b.contentSuites = Builder.copy(contentSuites, ContentSuite.class);
        b.signatureSuites = Builder.copy(signatureSuites, SignatureSuite.class);
        b.requireSignature = requireSignature;
        b.maxChunkSizeExp = maxChunkSizeExp;
        b.maxRecipients = maxRecipients;
        b.allowedTrialSuites.addAll(allowedTrialSuites);
        b.optionalTier = optionalTier;
        return b;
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
        ContentSuite c = header.contentSuite();
        checkSuite(c, c.id(), c.state(), c.securityClass(), c.tier(), c.upstreamRevision().isPresent(),
                contentSuites.contains(c));
        if (header.chunkSizeExp() > maxChunkSizeExp || header.stanzas().size() > maxRecipients) {
            throw Fail.policy();
        }
        int stanzaClass = -1;
        for (Stanza s : header.stanzas()) {
            WrapSuite w = WrapSuite.fromId(s.wrapSuiteId()).orElseThrow(Fail::format);
            checkSuite(w, w.id(), w.state(), w.securityClass(), w.tier(), w.upstreamRevision().isPresent(),
                    wrapSuites.contains(w));
            if (stanzaClass != -1 && stanzaClass != w.securityClass()) {
                throw Fail.policy(); // every stanza must meet the same security class
            }
            stanzaClass = w.securityClass();
        }
        if (header.signed()) {
            SignatureSuite s = header.signatureSuite();
            checkSuite(s, s.id(), s.state(), s.securityClass(), s.tier(), s.upstreamRevision().isPresent(),
                    signatureSuites.contains(s));
        } else if (requireSignature) {
            throw Fail.policy();
        }
    }

    /**
     * The state, experimental-range, minimum-class and allowed-set checks
     * (spec 11.3). A trial suite (a tier other than core, or one that records
     * an upstream revision: ADR 0057, ADR 0059) is refused unless this policy
     * names it, or, for the Optional tier, has the tier switch on; once
     * admitted it also passes in state Proposed and in the experimental range.
     * {@code allowExperimental} never admits a trial suite.
     */
    private void checkSuite(Enum<?> suite, int id, SuiteState state, int securityClass, SuiteTier tier,
            boolean recordsUpstream, boolean listed) {
        if (!listed || securityClass < minimumSecurityClass) {
            throw Fail.policy();
        }
        if (tier != SuiteTier.CORE || recordsUpstream) {
            boolean admitted = allowedTrialSuites.contains(suite) || (tier == SuiteTier.OPTIONAL && optionalTier);
            if (!admitted || (state != SuiteState.PROPOSED && !allowedStates.contains(state))) {
                throw Fail.policy();
            }
            return;
        }
        boolean experimental = id >= 0x8000 && id <= 0xFEFF;
        if (!allowedStates.contains(state) || (experimental && !allowExperimental)) {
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
        private final Set<Enum<?>> allowedTrialSuites = new java.util.HashSet<>();
        private boolean optionalTier = false;

        private Builder() {
        }

        /**
         * Admits one trial suite by name (ADR 0057's {@code allowSuites}): the
         * only way to admit an Experimental-tier suite or a Proposed core suite
         * such as S-0x0002. Has no effect on other suites.
         */
        public Builder allowSuite(WrapSuite suite) {
            allowedTrialSuites.add(java.util.Objects.requireNonNull(suite));
            return this;
        }

        /** As {@link #allowSuite(WrapSuite)}, for a content suite. */
        public Builder allowSuite(ContentSuite suite) {
            allowedTrialSuites.add(java.util.Objects.requireNonNull(suite));
            return this;
        }

        /** As {@link #allowSuite(WrapSuite)}, for a signature suite. */
        public Builder allowSuite(SignatureSuite suite) {
            allowedTrialSuites.add(java.util.Objects.requireNonNull(suite));
            return this;
        }

        /**
         * Admits every Optional-tier suite (ADR 0057). Never admits an
         * Experimental-tier suite or a core suite.
         */
        public Builder optionalTier(boolean admit) {
            this.optionalTier = admit;
            return this;
        }

        /**
         * Lifecycle states to accept, for suites and format versions alike.
         * Retired is the legacy setting; Withdrawn is for the upgrade tool.
         */
        public Builder allowedStates(Set<SuiteState> states) {
            this.allowedStates = copy(states, SuiteState.class);
            return this;
        }

        /**
         * Accept experimental identifiers (0x8000 to 0xFEFF) of the core tier,
         * such as W-0x8001. Trial suites need {@link #allowSuite} or
         * {@link #optionalTier} instead (ADR 0057).
         */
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
