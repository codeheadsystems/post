// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * Jazzer fuzz target for the JWK and JWK Set readers (spec sections 8.4 and
 * 8.5). Run with
 * {@code ./gradlew :post:fuzz -PfuzzTarget=JwkFuzzTarget -PfuzzSeconds=120}.
 *
 * <p>Findings are any exception other than {@link PostFormatException}, and
 * any violation of these properties:
 * <ul>
 *   <li>a JWK is read as at most one of the four key kinds;</li>
 *   <li>a JWK accepted alone is accepted as the only member of a JWK Set, with
 *       the same key;</li>
 *   <li>a set accepted as public is accepted as mixed, with the same keys, and
 *       a set accepted as mixed with no private key is accepted as public.</li>
 * </ul>
 */
public final class JwkFuzzTarget {

    private JwkFuzzTarget() {
    }

    private interface Read {
        Object run() throws PostFormatException;
    }

    private static Object attempt(Read r) {
        try {
            return r.run();
        } catch (PostFormatException e) {
            return null;
        }
    }

    public static void fuzzerTestOneInput(byte[] data) {
        Object rp = attempt(() -> RecipientPublicKey.fromJwk(data));
        Object rs = attempt(() -> RecipientPrivateKey.fromJwk(data));
        Object sp = attempt(() -> SignerPublicKey.fromJwk(data));
        Object ss = attempt(() -> SignerPrivateKey.fromJwk(data));
        Object single = null;
        int accepted = 0;
        for (Object k : Arrays.asList(rp, rs, sp, ss)) {
            if (k != null) {
                single = k;
                accepted++;
            }
        }
        check(accepted <= 1, "a JWK read as more than one kind of key");
        if (single != null) {
            byte[] wrapped = concat("{\"keys\":[", data, "]}");
            // The set adds two levels of nesting and ten bytes.
            if (wrapped.length <= JwkJson.MAX_INPUT_LENGTH
                    && depth(new JwkJson(data).parse()) + 2 <= JwkJson.MAX_DEPTH) {
                JwkSet set = (JwkSet) attempt(() -> JwkSet.parse(wrapped));
                check(set != null, "a JWK accepted alone is rejected in a set");
                List<KeyId> ids = keyIds(set);
                check(ids.equals(List.of(Jwk.keyId(single))), "a JWK in a set gives another key");
            }
        }

        JwkSet mixed = (JwkSet) attempt(() -> JwkSet.parse(data));
        JwkSet pub = (JwkSet) attempt(() -> JwkSet.parsePublic(data));
        if (pub != null) {
            check(mixed != null && keyIds(mixed).equals(keyIds(pub)), "a public set is rejected as mixed");
        }
        // A skipped JWK (ADR 0053) with priv is rejected by the public reader only.
        if (mixed != null && !anyPriv(new JwkJson(data).parse())) {
            check(pub != null, "a set without private keys is rejected as public");
        }
    }

    /** Whether a parsed set has a JWK with a {@code priv} member, read or skipped. */
    private static boolean anyPriv(Object set) {
        Object keys = ((java.util.Map<?, ?>) set).get("keys");
        return ((List<?>) keys).stream().anyMatch(k -> ((java.util.Map<?, ?>) k).containsKey("priv"));
    }

    /** The most arrays and objects open at once in a parsed value. */
    private static int depth(Object v) {
        int inner = 0;
        if (v instanceof java.util.Map<?, ?> m) {
            for (Object o : m.values()) {
                inner = Math.max(inner, depth(o));
            }
            return inner + 1;
        }
        if (v instanceof List<?> l) {
            for (Object o : l) {
                inner = Math.max(inner, depth(o));
            }
            return inner + 1;
        }
        return 0;
    }

    private static List<KeyId> keyIds(JwkSet s) {
        return java.util.stream.Stream.of(s.recipientPublicKeys(), s.recipientPrivateKeys(), s.signerPublicKeys(),
                s.signerPrivateKeys()).flatMap(List::stream).map(Jwk::keyId).sorted().toList();
    }

    private static byte[] concat(String before, byte[] data, String after) {
        return Bytes.concat(before.getBytes(StandardCharsets.US_ASCII), data, after.getBytes(StandardCharsets.US_ASCII));
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
