// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.security.auth.DestroyFailedException;
import javax.security.auth.Destroyable;

/**
 * Reads keys from JWKs and JWK Sets as spec sections 8.4 and 8.5 map them
 * (ADR 0048). Internal code throws {@link Fail#format()}; the public entry
 * points ({@code fromJwk} on the key classes, {@link JwkSet}) convert it.
 */
final class Jwk {

    /** Whether a JWK must, may or must not carry its private key. */
    enum Expect {
        PUBLIC, PRIVATE, EITHER
    }

    private static final String WRAP_ALG_PREFIX = "post-W-0x";

    private Jwk() {
    }

    /** Reads one JWK that must give a key of {@code type}; any failure is a format error. */
    static <T> T read(byte[] json, Class<T> type, Expect expect) throws PostFormatException {
        JwkJson parser = new JwkJson(json);
        try {
            Object key = readKey(asObject(parser.parse()), expect);
            if (!type.isInstance(key)) {
                destroy(key);
                throw Fail.format();
            }
            return type.cast(key);
        } catch (Fail f) {
            throw new PostFormatException();
        } finally {
            parser.erase();
        }
    }

    /** Reads every JWK of a JWK Set, in order; any failure is a format error. */
    static List<Object> readSet(byte[] json, Expect expect) throws PostFormatException {
        JwkJson parser = new JwkJson(json);
        List<Object> keys = new ArrayList<>();
        try {
            Object members = asObject(parser.parse()).get("keys");
            if (!(members instanceof List<?> list)) {
                throw Fail.format();
            }
            Set<KeyId> seen = new HashSet<>();
            for (Object member : list) {
                Object key = readKey(asObject(member), expect);
                keys.add(key);
                if (!seen.add(keyId(key))) {
                    throw Fail.format();
                }
            }
            return keys;
        } catch (Fail f) {
            for (Object key : keys) {
                destroy(key);
            }
            throw new PostFormatException();
        } finally {
            parser.erase();
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asObject(Object v) {
        if (!(v instanceof Map<?, ?>)) {
            throw Fail.format();
        }
        return (Map<String, Object>) v;
    }

    /**
     * Reads one JWK object: one of {@link RecipientPublicKey},
     * {@link RecipientPrivateKey}, {@link SignerPublicKey} or
     * {@link SignerPrivateKey}.
     */
    static Object readKey(Map<String, Object> jwk, Expect expect) {
        if (!equalsAscii(required(jwk, "kty"), "AKP")) {
            throw Fail.format();
        }
        String alg = new String(required(jwk, "alg"), StandardCharsets.UTF_8);
        WrapSuite wrap = wrapSuite(alg);
        SignatureSuite signature = wrap == null ? signatureSuite(alg) : null;
        if (wrap == null && signature == null) {
            throw Fail.format();
        }
        byte[] use = optional(jwk, "use");
        if (use != null && !equalsAscii(use, wrap != null ? "enc" : "sig")) {
            throw Fail.format();
        }
        byte[] pub = base64Url(required(jwk, "pub"));
        byte[] kid = base64Url(required(jwk, "kid"));
        boolean psk = wrap != null && wrap.usesPsk();
        byte[] pskIdText = optional(jwk, "post_psk_id");
        if (psk != (pskIdText != null)) {
            throw Fail.format();
        }
        byte[] privText = optional(jwk, "priv");
        if (privText != null ? expect == Expect.PUBLIC : expect == Expect.PRIVATE) {
            throw Fail.format();
        }
        try {
            if (wrap != null) {
                byte[] pskId = psk ? base64Url(pskIdText) : null;
                RecipientPublicKey pk = psk ? RecipientPublicKey.ofPsk(wrap, pub, pskId) : RecipientPublicKey.of(wrap, pub);
                checkKid(pk.keyId(), kid);
                if (privText == null) {
                    return pk;
                }
                byte[] seed = base64Url(privText);
                try {
                    RecipientPrivateKey sk = psk ? RecipientPrivateKey.fromSeed(wrap, seed, pskId)
                            : RecipientPrivateKey.fromSeed(wrap, seed);
                    if (!Arrays.equals(sk.publicKey().encoded(), pub)) {
                        sk.destroy();
                        throw Fail.format();
                    }
                    return sk;
                } finally {
                    Bytes.zero(seed);
                }
            }
            SignerPublicKey pk = SignerPublicKey.of(signature, pub);
            checkKid(pk.keyId(), kid);
            if (privText == null) {
                return pk;
            }
            byte[] seed = base64Url(privText);
            try {
                SignerPrivateKey sk = SignerPrivateKey.fromSeed(signature, seed);
                if (!Arrays.equals(sk.publicKey().encoded(), pub)) {
                    sk.destroy();
                    throw Fail.format();
                }
                return sk;
            } finally {
                Bytes.zero(seed);
            }
        } catch (IllegalArgumentException e) {
            throw Fail.format();
        }
    }

    private static void checkKid(KeyId keyId, byte[] kid) {
        if (!Arrays.equals(keyId.raw(), kid)) {
            throw Fail.format();
        }
    }

    /** {@code post-W-0x} and exactly four lower-case hex digits naming a registered wrap suite. */
    private static WrapSuite wrapSuite(String alg) {
        if (alg.length() != WRAP_ALG_PREFIX.length() + 4 || !alg.startsWith(WRAP_ALG_PREFIX)) {
            return null;
        }
        int id = 0;
        for (int i = WRAP_ALG_PREFIX.length(); i < alg.length(); i++) {
            char c = alg.charAt(i);
            int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
            if (d < 0) {
                return null;
            }
            id = (id << 4) | d;
        }
        return WrapSuite.fromId(id).orElse(null);
    }

    /** A signature suite's JWK {@code alg} is its registry name ({@code ML-DSA-87}, RFC 9964). */
    private static SignatureSuite signatureSuite(String alg) {
        for (SignatureSuite s : SignatureSuite.values()) {
            if (s.registryName().equals(alg)) {
                return s;
            }
        }
        return null;
    }

    private static byte[] required(Map<String, Object> jwk, String name) {
        byte[] v = optional(jwk, name);
        if (v == null) {
            throw Fail.format();
        }
        return v;
    }

    /** A member that must be a string if present; {@code null} if absent. */
    private static byte[] optional(Map<String, Object> jwk, String name) {
        if (!jwk.containsKey(name)) {
            return null;
        }
        if (!(jwk.get(name) instanceof byte[] s)) {
            throw Fail.format();
        }
        return s;
    }

    private static boolean equalsAscii(byte[] value, String expected) {
        return Arrays.equals(value, expected.getBytes(StandardCharsets.US_ASCII));
    }

    private static int base64UrlValue(byte c) {
        if (c >= 'A' && c <= 'Z') {
            return c - 'A';
        }
        if (c >= 'a' && c <= 'z') {
            return c - 'a' + 26;
        }
        if (c >= '0' && c <= '9') {
            return c - '0' + 52;
        }
        if (c == '-') {
            return 62;
        }
        if (c == '_') {
            return 63;
        }
        return -1;
    }

    /**
     * Decodes base64url without padding (RFC 4648 section 5) strictly: only
     * the 64 alphabet characters, no padding, and the unused low bits of the
     * last character zero, so every byte string has one encoding.
     */
    static byte[] base64Url(byte[] text) {
        int n = text.length;
        if (n % 4 == 1) {
            throw Fail.format();
        }
        byte[] out = new byte[n * 3 / 4];
        int acc = 0;
        int bits = 0;
        int o = 0;
        try {
            for (byte c : text) {
                int v = base64UrlValue(c);
                if (v < 0) {
                    throw Fail.format();
                }
                acc = (acc << 6) | v;
                bits += 6;
                if (bits >= 8) {
                    bits -= 8;
                    out[o++] = (byte) (acc >> bits);
                    acc &= (1 << bits) - 1;
                }
            }
            if (acc != 0) {
                throw Fail.format();
            }
            return out;
        } catch (Fail f) {
            Bytes.zero(out);
            throw f;
        }
    }

    static KeyId keyId(Object key) {
        return switch (key) {
            case RecipientPublicKey k -> k.keyId();
            case RecipientPrivateKey k -> k.keyId();
            case SignerPublicKey k -> k.keyId();
            case SignerPrivateKey k -> k.keyId();
            default -> throw new IllegalStateException("not a key");
        };
    }

    static void destroy(Object key) {
        if (key instanceof Destroyable d) {
            try {
                d.destroy();
            } catch (DestroyFailedException e) {
                // The key classes erase their seed and do not throw.
            }
        }
    }
}
