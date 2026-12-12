// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Writer-side rules shared by {@link Encryptor} and {@link Upgrader} (spec section 7.1). */
final class Writing {

    private Writing() {
    }

    /** A recipient resolved through the key provider. */
    record Recipient(RecipientPublicKey key, PreSharedKey psk) {
    }

    /**
     * How far a writer may go beyond the production rules. Only test code in
     * this package can select anything but {@link #PRODUCTION} (ADR 0023).
     */
    enum Gate {
        /** Production: Active entries that are neither test-only nor experimental (ADR 0036). */
        PRODUCTION,
        /** Test builds: Active entries, test-only and experimental ones included (ADR 0036, ADR 0039). */
        TEST_ONLY,
        /** Vector fixtures: any registered entry, whatever its state (ADR 0041). */
        FIXTURES
    }

    /**
     * The writer rules for a suite (spec section 7.1, ADR 0036). A trial suite
     * (ADR 0057, ADR 0059) is written only by test builds, and may be Proposed.
     */
    static void checkWritable(int id, SuiteState state, boolean testOnly, boolean trial, Gate gate, String name) {
        if (gate == Gate.FIXTURES) {
            return;
        }
        boolean experimental = id >= 0x8000 && id <= 0xFEFF;
        if (state != SuiteState.ACTIVE && !(trial && state == SuiteState.PROPOSED)) {
            throw new IllegalArgumentException(name + " is " + state + "; writers produce only Active suites");
        }
        if ((testOnly || experimental || trial) && gate != Gate.TEST_ONLY) {
            throw new IllegalArgumentException(name + " is test only");
        }
    }

    static boolean isTrial(SuiteTier tier, java.util.Optional<String> upstreamRevision) {
        return tier != SuiteTier.CORE || upstreamRevision.isPresent();
    }

    /** The writer rules for a format version (spec section 7.1, ADR 0039). */
    static void checkWritable(FormatVersion format, Gate gate) {
        if (gate == Gate.FIXTURES) {
            return;
        }
        if (format.state() != SuiteState.ACTIVE) {
            throw new IllegalArgumentException("format " + format.major() + " is " + format.state()
                    + "; writers produce only Active format versions");
        }
        if (format.isTestOnly() && gate != Gate.TEST_ONLY) {
            throw new IllegalArgumentException("format " + format.major() + " is test only");
        }
    }

    /** Checks the recipient list shape; called when a writer is configured. */
    static List<KeyId> checkRecipientIds(Collection<KeyId> ids) {
        List<KeyId> list = List.copyOf(ids);
        if (list.isEmpty() || list.size() > Wire.MAX_RECIPIENTS) {
            throw new IllegalArgumentException("an object has 1 to 64 recipients");
        }
        if (new HashSet<>(list).size() != list.size()) {
            throw new IllegalArgumentException("duplicate recipient key ID");
        }
        return list;
    }

    /** Resolves recipients and checks the writer rules, including one security class per object. */
    static List<Recipient> resolveRecipients(KeyProvider provider, List<KeyId> ids, Gate gate) {
        List<Recipient> out = new ArrayList<>(ids.size());
        Set<Integer> classes = new HashSet<>();
        for (KeyId id : ids) {
            RecipientPublicKey key = provider.recipientPublicKey(id)
                    .orElseThrow(() -> new IllegalStateException("key provider has no public key for " + id));
            if (!key.keyId().equals(id)) {
                throw new IllegalStateException("key provider returned a key with a different key ID for " + id);
            }
            WrapSuite suite = key.suite();
            checkWritable(suite.id(), suite.state(), suite.isTestOnly(), isTrial(suite.tier(), suite.upstreamRevision()), gate,
                suite.registryName());
            classes.add(suite.securityClass());
            PreSharedKey psk = null;
            if (suite.usesPsk()) {
                psk = provider.preSharedKey(id)
                        .orElseThrow(() -> new IllegalStateException("key provider has no PSK for " + id));
            }
            out.add(new Recipient(key, psk));
        }
        if (classes.size() != 1) {
            throw new IllegalArgumentException("every recipient of an object must have the same security class");
        }
        out.sort(Comparator.comparing(r -> r.key().keyId()));
        return out;
    }

    /** Seals the DEK to each recipient, in canonical (key ID) order. */
    static List<Stanza> sealStanzas(List<Recipient> recipients, byte[] dek, byte[] info, RandomSource random) {
        List<Stanza> stanzas = new ArrayList<>(recipients.size());
        for (Recipient r : recipients) {
            WrapSuite suite = r.key().suite();
            KeyId keyId = r.key().keyId();
            byte[] aad = KeySchedule.stanzaAad(suite.id(), keyId);
            byte[] psk = r.psk() == null ? null : r.psk().key();
            byte[] pskId = r.psk() == null ? null : keyId.bytes();
            try {
                HpkeOps.Sealed sealed = HpkeOps.seal(suite, r.key().parameter(), info, aad, dek, psk, pskId, random);
                stanzas.add(new Stanza(suite.id(), keyId, sealed.enc(), sealed.sealedDek()));
            } finally {
                Bytes.zero(psk);
            }
        }
        return stanzas;
    }

    /** Resolves a signing key and checks that its suite may be written. */
    static SignerPrivateKey resolveSigner(KeyProvider provider, KeyId id, Gate gate) {
        SignerPrivateKey key = provider.signerPrivateKey(id)
                .orElseThrow(() -> new IllegalStateException("key provider has no signing key for " + id));
        if (!key.keyId().equals(id)) {
            throw new IllegalStateException("key provider returned a signing key with a different key ID for " + id);
        }
        SignatureSuite suite = key.suite();
        checkWritable(suite.id(), suite.state(), suite.isTestOnly(), isTrial(suite.tier(), suite.upstreamRevision()), gate,
                suite.registryName());
        return key;
    }
}
