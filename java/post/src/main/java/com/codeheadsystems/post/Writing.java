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

    /** Writers produce only Active suites; test-only and experimental suites need the test hook (ADR 0027). */
    static void checkWritable(int id, SuiteState state, boolean testOnly, boolean allowTestOnly, String name) {
        boolean experimental = id >= 0x8000 && id <= 0xFEFF;
        if (state != SuiteState.ACTIVE) {
            throw new IllegalArgumentException(name + " is " + state + "; writers produce only Active suites");
        }
        if ((testOnly || experimental) && !allowTestOnly) {
            throw new IllegalArgumentException(name + " is test only");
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
    static List<Recipient> resolveRecipients(KeyProvider provider, List<KeyId> ids, boolean allowTestOnly) {
        List<Recipient> out = new ArrayList<>(ids.size());
        Set<Integer> classes = new HashSet<>();
        for (KeyId id : ids) {
            RecipientPublicKey key = provider.recipientPublicKey(id)
                    .orElseThrow(() -> new IllegalStateException("key provider has no public key for " + id));
            if (!key.keyId().equals(id)) {
                throw new IllegalStateException("key provider returned a key with a different key ID for " + id);
            }
            WrapSuite suite = key.suite();
            checkWritable(suite.id(), suite.state(), suite.isTestOnly(), allowTestOnly, suite.registryName());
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
    static SignerPrivateKey resolveSigner(KeyProvider provider, KeyId id, boolean allowTestOnly) {
        SignerPrivateKey key = provider.signerPrivateKey(id)
                .orElseThrow(() -> new IllegalStateException("key provider has no signing key for " + id));
        if (!key.keyId().equals(id)) {
            throw new IllegalStateException("key provider returned a signing key with a different key ID for " + id);
        }
        SignatureSuite suite = key.suite();
        checkWritable(suite.id(), suite.state(), suite.isTestOnly(), allowTestOnly, suite.registryName());
        return key;
    }
}
