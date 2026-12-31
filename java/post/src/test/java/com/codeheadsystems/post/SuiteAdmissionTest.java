// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import static com.codeheadsystems.post.SuiteState.ACTIVE;
import static com.codeheadsystems.post.SuiteState.DEPRECATED;
import static com.codeheadsystems.post.SuiteState.PROPOSED;
import static com.codeheadsystems.post.SuiteState.RETIRED;
import static com.codeheadsystems.post.SuiteState.WITHDRAWN;
import static com.codeheadsystems.post.SuiteTier.CORE;
import static com.codeheadsystems.post.SuiteTier.EXPERIMENTAL;
import static com.codeheadsystems.post.SuiteTier.OPTIONAL;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * Who may read and write a suite (spec sections 7.1 and 11.3, ADR 0057, ADR
 * 0061), on made-up registry attributes: the rules must hold for tiers and
 * states that no registered suite has. Every case runs with and without a
 * recorded upstream revision, which must change nothing.
 */
class SuiteAdmissionTest {

    private static final int STANDARD_ID = 0x0007;
    private static final int EXPERIMENTAL_ID = 0x8107;

    private static final Policy DEFAULT = Policy.defaults();
    private static final Policy STRICT = Policy.strict();
    private static final Policy ALLOW_EXPERIMENTAL = Policy.builder().allowExperimental(true).minimumSecurityClass(3)
            .build();
    private static final Policy OPTIONAL_TIER = Policy.builder().optionalTier(true).build();
    private static final Policy UPGRADE_SOURCE = Policy.upgradeSource();
    private static final Policy UPGRADE_SOURCE_OPTIONAL = UPGRADE_SOURCE.toBuilder().optionalTier(true).build();
    private static final List<Policy> ALL_POLICIES = List.of(DEFAULT, STRICT, ALLOW_EXPERIMENTAL, OPTIONAL_TIER,
            UPGRADE_SOURCE, UPGRADE_SOURCE_OPTIONAL);

    private static SuiteAttributes suite(SuiteTier tier, SuiteState state, int id, int securityClass, boolean testOnly,
            boolean upstream) {
        return new SuiteAttributes('S', id, "MADE-UP", state, tier, securityClass, testOnly,
                upstream ? Optional.of("r1") : Optional.empty(), upstream ? Optional.of("2026-01-01") : Optional.empty());
    }

    private static Set<SuiteState> states(SuiteState... states) {
        EnumSet<SuiteState> set = EnumSet.noneOf(SuiteState.class);
        set.addAll(Arrays.asList(states));
        return set;
    }

    private static boolean admits(Policy policy, SuiteAttributes suite, boolean named, boolean listed) {
        try {
            policy.checkSuite(suite, named, listed);
            return true;
        } catch (Fail e) {
            assertEquals(Fail.Kind.POLICY, e.kind());
            return false;
        }
    }

    /** The policy accepts the suite in exactly the given states, and never when its allowed set omits it. */
    private static void assertReads(Policy policy, SuiteTier tier, int id, boolean named, SuiteState... expected) {
        for (boolean upstream : new boolean[] {false, true}) {
            Set<SuiteState> admitted = EnumSet.noneOf(SuiteState.class);
            for (SuiteState state : SuiteState.values()) {
                SuiteAttributes s = suite(tier, state, id, 5, false, upstream);
                if (admits(policy, s, named, true)) {
                    admitted.add(state);
                }
                assertFalse(admits(policy, s, named, false), "omitted from the allowed set: " + s);
            }
            assertEquals(states(expected), admitted, "tier " + tier + ", named " + named + ", upstream " + upstream);
        }
    }

    @Test
    void coreSuitesFollowTheLifecycleTable() {
        assertReads(DEFAULT, CORE, STANDARD_ID, false, ACTIVE, DEPRECATED);
        assertReads(STRICT, CORE, STANDARD_ID, false, ACTIVE);
        assertReads(ALLOW_EXPERIMENTAL, CORE, STANDARD_ID, false, ACTIVE, DEPRECATED);
        assertReads(OPTIONAL_TIER, CORE, STANDARD_ID, false, ACTIVE, DEPRECATED);
        assertReads(UPGRADE_SOURCE, CORE, STANDARD_ID, false, ACTIVE, DEPRECATED, RETIRED, WITHDRAWN);
        assertReads(UPGRADE_SOURCE_OPTIONAL, CORE, STANDARD_ID, false, ACTIVE, DEPRECATED, RETIRED, WITHDRAWN);
    }

    @Test
    void namingACoreSuiteAdmitsOnlyItsProposedState() {
        assertReads(DEFAULT, CORE, STANDARD_ID, true, PROPOSED, ACTIVE, DEPRECATED);
        assertReads(STRICT, CORE, STANDARD_ID, true, PROPOSED, ACTIVE);
        assertReads(UPGRADE_SOURCE, CORE, STANDARD_ID, true, PROPOSED, ACTIVE, DEPRECATED, RETIRED, WITHDRAWN);
    }

    @Test
    void coreSuitesWithExperimentalIdsNeedTheExperimentalSetting() {
        assertReads(DEFAULT, CORE, EXPERIMENTAL_ID, false);
        assertReads(OPTIONAL_TIER, CORE, EXPERIMENTAL_ID, false);
        assertReads(ALLOW_EXPERIMENTAL, CORE, EXPERIMENTAL_ID, false, ACTIVE, DEPRECATED);
        assertReads(UPGRADE_SOURCE, CORE, EXPERIMENTAL_ID, false, ACTIVE, DEPRECATED, RETIRED, WITHDRAWN);
        // Naming lifts the range check only while the suite is a trial suite.
        assertReads(DEFAULT, CORE, EXPERIMENTAL_ID, true, PROPOSED);
    }

    @Test
    void optionalSuitesNeedTheTierSwitchOrTheirName() {
        for (int id : new int[] {STANDARD_ID, EXPERIMENTAL_ID}) {
            for (Policy p : List.of(DEFAULT, STRICT, ALLOW_EXPERIMENTAL, UPGRADE_SOURCE)) {
                assertReads(p, OPTIONAL, id, false);
            }
            assertReads(OPTIONAL_TIER, OPTIONAL, id, false, PROPOSED, ACTIVE, DEPRECATED);
            assertReads(UPGRADE_SOURCE_OPTIONAL, OPTIONAL, id, false, SuiteState.values());
            assertReads(DEFAULT, OPTIONAL, id, true, PROPOSED, ACTIVE, DEPRECATED);
            assertReads(STRICT, OPTIONAL, id, true, PROPOSED, ACTIVE);
            assertReads(UPGRADE_SOURCE, OPTIONAL, id, true, SuiteState.values());
        }
    }

    @Test
    void experimentalSuitesNeedTheirName() {
        for (int id : new int[] {STANDARD_ID, EXPERIMENTAL_ID}) {
            for (Policy p : ALL_POLICIES) {
                assertReads(p, EXPERIMENTAL, id, false);
            }
            assertReads(DEFAULT, EXPERIMENTAL, id, true, PROPOSED, ACTIVE, DEPRECATED);
            assertReads(STRICT, EXPERIMENTAL, id, true, PROPOSED, ACTIVE);
            assertReads(UPGRADE_SOURCE, EXPERIMENTAL, id, true, SuiteState.values());
        }
    }

    @Test
    void theMinimumClassAppliesToEverySuite() {
        for (SuiteTier tier : SuiteTier.values()) {
            for (SuiteState state : SuiteState.values()) {
                assertFalse(admits(DEFAULT, suite(tier, state, STANDARD_ID, 3, false, true), true, true));
            }
        }
    }

    /** A writer with this gate produces the suite in exactly the given states. */
    private static void assertWrites(Writing.Gate gate, SuiteTier tier, int id, boolean testOnly,
            SuiteState... expected) {
        for (boolean upstream : new boolean[] {false, true}) {
            Set<SuiteState> written = EnumSet.noneOf(SuiteState.class);
            for (SuiteState state : SuiteState.values()) {
                try {
                    Writing.checkWritable(suite(tier, state, id, 5, testOnly, upstream), gate);
                    written.add(state);
                } catch (IllegalArgumentException e) {
                    // refused
                }
            }
            assertEquals(states(expected), written, gate + ", tier " + tier + ", upstream " + upstream);
        }
    }

    @Test
    void productionWritersProduceOnlyActiveCoreSuites() {
        assertWrites(Writing.Gate.PRODUCTION, CORE, STANDARD_ID, false, ACTIVE);
        assertWrites(Writing.Gate.PRODUCTION, CORE, STANDARD_ID, true);
        assertWrites(Writing.Gate.PRODUCTION, CORE, EXPERIMENTAL_ID, false);
        for (SuiteTier tier : List.of(OPTIONAL, EXPERIMENTAL)) {
            assertWrites(Writing.Gate.PRODUCTION, tier, STANDARD_ID, false);
            assertWrites(Writing.Gate.PRODUCTION, tier, EXPERIMENTAL_ID, false);
        }
    }

    @Test
    void testWritersAlsoProduceProposedSuites() {
        for (SuiteTier tier : SuiteTier.values()) {
            for (int id : new int[] {STANDARD_ID, EXPERIMENTAL_ID}) {
                assertWrites(Writing.Gate.TEST_ONLY, tier, id, false, PROPOSED, ACTIVE);
                assertWrites(Writing.Gate.TEST_ONLY, tier, id, true, PROPOSED, ACTIVE);
                assertWrites(Writing.Gate.FIXTURES, tier, id, true, SuiteState.values());
            }
        }
    }

    @Test
    void theInspectorListsOnlyTrialSuites() {
        for (boolean upstream : new boolean[] {false, true}) {
            List<String> listed = new ArrayList<>();
            for (SuiteTier tier : SuiteTier.values()) {
                for (SuiteState state : SuiteState.values()) {
                    HeaderInfo.trialSuites(Stream.of(suite(tier, state, STANDARD_ID, 5, false, upstream)))
                            .forEach(t -> listed.add(t.tier() + " " + t.state()));
                }
            }
            List<String> expected = new ArrayList<>(List.of("CORE PROPOSED"));
            for (SuiteTier tier : List.of(OPTIONAL, EXPERIMENTAL)) {
                for (SuiteState state : SuiteState.values()) {
                    expected.add(tier + " " + state);
                }
            }
            assertEquals(expected, listed, "upstream " + upstream);
        }
    }

    /** The two cases ADR 0061 is about, spelled out. */
    @Test
    void anActiveCoreSuiteWithUpstreamMetadataIsAnOrdinarySuite() {
        SuiteAttributes active = suite(CORE, ACTIVE, STANDARD_ID, 5, false, true);
        DEFAULT.checkSuite(active, false, true);
        Writing.checkWritable(active, Writing.Gate.PRODUCTION);
        SuiteAttributes retired = suite(CORE, RETIRED, STANDARD_ID, 5, false, true);
        assertThrows(Fail.class, () -> DEFAULT.checkSuite(retired, true, true));
        assertThrows(IllegalArgumentException.class, () -> Writing.checkWritable(retired, Writing.Gate.TEST_ONLY));
    }
}
