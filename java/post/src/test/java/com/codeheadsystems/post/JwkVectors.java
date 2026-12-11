// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Generates {@code vectors/jwk.json} (spec sections 8.4, 8.5 and 15.1): JWKs
 * and JWK Sets of the test keys, valid and invalid, each with how to read it
 * and what it must give. The generator checks every vector against the Java
 * reader as it goes. Each input is also a seed for the JWK fuzz targets.
 */
final class JwkVectors {

    /** How a vector's input is read (spec section 15.1). */
    static final List<String> READ_AS = List.of(
            "recipient-public", "recipient-private", "signer-public", "signer-private", "set-public", "set");

    private static final String RP = "recipient-public";
    private static final String RS = "recipient-private";
    private static final String SP = "signer-public";
    private static final String SS = "signer-private";
    private static final String SET_PUBLIC = "set-public";
    private static final String SET = "set";

    /** A test key as a JWK carries it. */
    private record K(String name, boolean signer, int suiteId, String alg, byte[] pub, byte[] seed, byte[] pskId,
            byte[] kid) {
    }

    private final TestKeys keys;
    private final List<Object> vectors = new ArrayList<>();
    private final Map<String, byte[]> seeds = new LinkedHashMap<>();
    private final Set<String> ids = new HashSet<>();

    JwkVectors(TestKeys keys) {
        this.keys = keys;
    }

    Map<String, byte[]> seeds() {
        return seeds;
    }

    // ------------------------------------------------------------------ JWK text

    /** A JWK or JSON object as a list of raw member texts, so that tests can break it in any way. */
    static final class Doc {
        private final List<String[]> members = new ArrayList<>();

        Doc copy() {
            Doc d = new Doc();
            for (String[] m : members) {
                d.members.add(m.clone());
            }
            return d;
        }

        /** Appends a member with a string value. */
        Doc str(String name, String value) {
            return raw(quote(name), quote(value));
        }

        /** Appends a member from raw JSON texts. */
        Doc raw(String rawName, String rawValue) {
            members.add(new String[] {rawName, rawValue});
            return this;
        }

        /** Replaces the value of a member with a string, or appends it. */
        Doc set(String name, String value) {
            return setRaw(name, quote(value));
        }

        /** Replaces the value of a member with raw JSON, or appends it. */
        Doc setRaw(String name, String rawValue) {
            for (String[] m : members) {
                if (m[0].equals(quote(name))) {
                    m[1] = rawValue;
                    return this;
                }
            }
            return raw(quote(name), rawValue);
        }

        Doc without(String name) {
            members.removeIf(m -> m[0].equals(quote(name)));
            return this;
        }

        Doc reversed() {
            Doc d = copy();
            java.util.Collections.reverse(d.members);
            return d;
        }

        String json() {
            return json("", "");
        }

        /** With {@code before} in front of every member and {@code around} around every colon and comma. */
        String json(String before, String around) {
            StringBuilder sb = new StringBuilder("{");
            for (int i = 0; i < members.size(); i++) {
                if (i > 0) {
                    sb.append(around).append(',');
                }
                sb.append(before).append(members.get(i)[0]).append(around).append(':').append(around)
                        .append(members.get(i)[1]);
            }
            return sb.append(before).append('}').toString();
        }
    }

    static String quote(String s) {
        return "\"" + s + "\"";
    }

    static String b64(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static String set(String... jwks) {
        return "{\"keys\":[" + String.join(",", jwks) + "]}";
    }

    private static String nested(int arrays) {
        return "[".repeat(arrays) + "]".repeat(arrays);
    }

    // ------------------------------------------------------------------ keys

    private K recipient(String name) {
        TestKeys.Recipient r = keys.recipient(name);
        RecipientPrivateKey k = r.key();
        return new K(name, false, k.suite().id(), String.format("post-W-0x%04x", k.suite().id()),
                k.publicKey().encoded(), k.seed(), r.pskIdentifier(), k.keyId().bytes());
    }

    private K signer(String name) {
        SignerPrivateKey k = keys.signer(name).key();
        return new K(name, true, k.suite().id(), k.suite().registryName(), k.publicKey().encoded(), k.seed(), null,
                k.keyId().bytes());
    }

    /** The PSK recipient carol with another PSK identifier (another key ID). */
    private K carolWithPskId(byte[] pskId) {
        K c = recipient("carol-w0002");
        RecipientPrivateKey k = RecipientPrivateKey.fromSeed(WrapSuite.MLKEM1024_P384_PSK, c.seed(), pskId);
        return new K("carol-w0002", false, c.suiteId(), c.alg(), c.pub(), c.seed(), pskId, k.keyId().bytes());
    }

    private static Doc jwk(K k, boolean withPrivate) {
        Doc d = new Doc().str("kty", "AKP").str("alg", k.alg()).str("use", k.signer() ? "sig" : "enc")
                .str("kid", b64(k.kid()));
        if (k.pskId() != null) {
            d.str("post_psk_id", b64(k.pskId()));
        }
        d.str("pub", b64(k.pub()));
        if (withPrivate) {
            d.str("priv", b64(k.seed()));
        }
        return d;
    }

    private static Map<String, Object> expected(K k, boolean withPrivate) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", k.name());
        m.put("kind", k.signer() ? "signer" : "recipient");
        m.put("suite", String.format("0x%04x", k.suiteId()));
        m.put("key_id", Bytes.hex(k.kid()));
        m.put("public_key", Bytes.hex(k.pub()));
        m.put("private_seed", withPrivate ? Bytes.hex(k.seed()) : null);
        m.put("psk_identifier", k.pskId() == null ? null : Bytes.hex(k.pskId()));
        return m;
    }

    private static byte[] recipientKid(int suiteId, byte[] pub, byte[] pskId) {
        return KeySchedule.keyId(Wire.KEY_ID_KIND_RECIPIENT, suiteId, pub, pskId).bytes();
    }

    // ------------------------------------------------------------------ vectors

    private void valid(String id, String description, String readAs, String input, List<Map<String, Object>> expect) {
        add(id, description, readAs, input.getBytes(StandardCharsets.UTF_8), expect);
    }

    private void invalid(String id, String description, String readAs, String input) {
        invalid(id, description, readAs, input.getBytes(StandardCharsets.UTF_8));
    }

    private void invalid(String id, String description, String readAs, byte[] input) {
        add(id, description, readAs, input, null, null);
    }

    private void add(String id, String description, String readAs, byte[] input, List<Map<String, Object>> expect) {
        add(id, description, readAs, input, null, expect);
    }

    /**
     * Adds a vector. If {@code paddedTo} is not null, the input read is
     * {@code input} followed by spaces up to {@code paddedTo} bytes (spec
     * section 15.1), so that inputs at the size limit need not be written out.
     */
    private void add(String id, String description, String readAs, byte[] input, Integer paddedTo,
            List<Map<String, Object>> expect) {
        if (!ids.add(id) || !READ_AS.contains(readAs)) {
            throw new IllegalStateException(id);
        }
        int got;
        try {
            got = read(readAs, padded(input, paddedTo)).size();
        } catch (PostFormatException e) {
            got = -1;
        }
        int want = expect == null ? -1 : expect.size();
        if (got != want) {
            throw new IllegalStateException(id + ": the Java reader gives " + got + " keys, the vector " + want);
        }
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("id", id);
        v.put("description", description);
        v.put("read_as", readAs);
        v.put("input", Bytes.hex(input));
        v.put("input_padded_to", paddedTo);
        v.put("expected_error", expect == null ? "format" : null);
        v.put("keys", expect);
        vectors.add(v);
        if (paddedTo == null) {
            seeds.put(id, input); // a padded input is too big for a fuzz seed
        }
    }

    /** {@code input} followed by spaces up to {@code paddedTo} bytes, or {@code input} if that is null. */
    static byte[] padded(byte[] input, Integer paddedTo) {
        if (paddedTo == null) {
            return input;
        }
        if (paddedTo < input.length) {
            throw new IllegalArgumentException("input_padded_to is shorter than the input");
        }
        byte[] out = Arrays.copyOf(input, paddedTo);
        Arrays.fill(out, input.length, paddedTo, (byte) ' ');
        return out;
    }

    /** Reads {@code input} the way {@code readAs} names, giving every key read. */
    static List<Object> read(String readAs, byte[] input) throws PostFormatException {
        return switch (readAs) {
            case "recipient-public" -> List.of(RecipientPublicKey.fromJwk(input));
            case "recipient-private" -> List.of(RecipientPrivateKey.fromJwk(input));
            case "signer-public" -> List.of(SignerPublicKey.fromJwk(input));
            case "signer-private" -> List.of(SignerPrivateKey.fromJwk(input));
            case "set-public" -> all(JwkSet.parsePublic(input));
            case "set" -> all(JwkSet.parse(input));
            default -> throw new IllegalArgumentException(readAs);
        };
    }

    private static List<Object> all(JwkSet s) {
        List<Object> out = new ArrayList<>();
        out.addAll(s.recipientPublicKeys());
        out.addAll(s.recipientPrivateKeys());
        out.addAll(s.signerPublicKeys());
        out.addAll(s.signerPrivateKeys());
        return out;
    }

    List<Object> generate() {
        K alice = recipient("alice-w0001");
        K bob = recipient("bob-w0001");
        K carol = recipient("carol-w0002");
        K dave = recipient("dave-w0003");
        K erin = recipient("erin-w8001");
        K sam = signer("sam-s0001");

        validKeys(alice, bob, carol, dave, erin, sam);
        validSets(alice, bob, carol, dave, erin, sam);
        badKty(alice);
        badAlg(alice, sam);
        badUse(alice, sam);
        badPub(alice, dave, sam);
        badPriv(alice, bob, carol, dave, sam);
        badKid(alice, bob, carol, sam);
        badPskId(alice, carol, sam);
        wrongKind(alice, sam);
        duplicates(alice, bob);
        badJson(alice);
        badSets(alice, sam);
        unknownSuites(alice, bob, sam);
        return vectors;
    }

    private void validKeys(K alice, K bob, K carol, K dave, K erin, K sam) {
        for (K k : List.of(alice, carol, dave, erin, sam)) {
            String tag = k.signer() ? "s" + String.format("%04x", k.suiteId()) : "w" + String.format("%04x", k.suiteId());
            String what = k.signer() ? "S-0x" : "W-0x";
            String note = k.suiteId() == 0x8001 && !k.signer()
                    ? " W-0x8001 is Withdrawn; readers still read its keys, and policy applies when decrypting." : "";
            valid("jwk-" + tag + "-public", "Public JWK of " + k.name() + " (" + what
                    + String.format("%04x", k.suiteId()) + ")." + note,
                    k.signer() ? SP : RP, jwk(k, false).json(), List.of(expected(k, false)));
            valid("jwk-" + tag + "-private", "Private JWK of " + k.name() + " (" + what
                    + String.format("%04x", k.suiteId()) + ")." + note,
                    k.signer() ? SS : RS, jwk(k, true).json(), List.of(expected(k, true)));
        }
        valid("jwk-no-use", "`use` is optional.", RP, jwk(alice, false).without("use").json(),
                List.of(expected(alice, false)));
        valid("jwk-s0001-no-use", "`use` is optional for signer keys too.", SS, jwk(sam, true).without("use").json(),
                List.of(expected(sam, true)));
        valid("jwk-member-order", "Members in another order.", RS, jwk(alice, true).reversed().json(),
                List.of(expected(alice, true)));
        valid("jwk-whitespace", "Whitespace (space, tab, CR, LF) around every token.", RP,
                "\r\n " + jwk(alice, false).json("\n\t", " \r\n") + " \n", List.of(expected(alice, false)));
        valid("jwk-unknown-members", "Members the reader does not know are ignored (RFC 7517 section 4), whatever"
                + " their type, including names that differ from known ones only in case.", RP,
                jwk(alice, false)
                        .str("x5t", "abc").raw("\"key_ops\"", "[\"encrypt\"]").raw("\"ext\"", "true")
                        .raw("\"n\"", "null").raw("\"exp\"", "-1.5e+10").raw("\"z\"", "0")
                        .raw("\"frac\"", "0.25E-3").raw("\"nested\"", "{\"a\":[1,{\"b\":false}],\"c\":{},\"d\":[]}")
                        .str("KTY", "RSA").str("Pub", "x").str("d", "AAAA").json(),
                List.of(expected(alice, false)));
        String pubText = b64(alice.pub());
        valid("jwk-escapes", "Escapes are decoded before members are compared: escaped names and values, a"
                + " surrogate pair, every short escape and raw UTF-8 in an unknown member.", RP,
                new Doc().raw("\"k\\u0074y\"", "\"\\u0041KP\"").raw("\"alg\"", "\"post\\u002dW-0x0001\"")
                        .raw("\"use\"", "\"en\\u0063\"").str("kid", b64(alice.kid()))
                        .raw("\"pub\"", "\"\\u00" + Integer.toHexString(pubText.charAt(0)) + pubText.substring(1) + "\"")
                        .raw("\"x\"", "\"\\ud83d\\ude00 \\\" \\\\ \\/ \\b \\f \\n \\r \\t \u00e9\u20ac\ud83d\ude00\"")
                        .json(),
                List.of(expected(alice, false)));
        valid("jwk-depth-32", "32 arrays and objects open at once: the limit.", RP,
                jwk(alice, false).raw("\"x\"", nested(31)).json(), List.of(expected(alice, false)));
        K one = carolWithPskId(new byte[] {'x'});
        valid("jwk-w0002-psk-id-1", "A 1-byte PSK identifier, the shortest.", RS, jwk(one, true).json(),
                List.of(expected(one, true)));
        byte[] long255 = new byte[255];
        Arrays.fill(long255, (byte) 0xa5);
        K longest = carolWithPskId(long255);
        valid("jwk-w0002-psk-id-255", "A 255-byte PSK identifier, the longest.", RP, jwk(longest, false).json(),
                List.of(expected(longest, false)));
    }

    private void validSets(K alice, K bob, K carol, K dave, K erin, K sam) {
        List<K> all = List.of(alice, bob, carol, dave, erin, sam);
        String[] pubs = all.stream().map(k -> jwk(k, false).json()).toArray(String[]::new);
        List<Map<String, Object>> pubKeys = all.stream().map(k -> expected(k, false)).toList();
        valid("jwks-public", "A JWK Set of public keys of every suite.", SET_PUBLIC, set(pubs), pubKeys);
        valid("jwks-public-read-as-set", "Public keys are also accepted where private keys are allowed.", SET,
                set(pubs), pubKeys);
        valid("jwks-mixed", "A JWK Set of private and public keys.", SET,
                set(jwk(alice, true).json(), jwk(bob, false).json(), jwk(carol, true).json(), jwk(dave, false).json(),
                        jwk(erin, true).json(), jwk(sam, true).json()),
                List.of(expected(alice, true), expected(bob, false), expected(carol, true), expected(dave, false),
                        expected(erin, true), expected(sam, true)));
        valid("jwks-empty", "An empty JWK Set.", SET_PUBLIC, "{\"keys\":[]}", List.of());
        valid("jwks-unknown-members", "Unknown members of the set are ignored.", SET_PUBLIC,
                "{ \"issuer\": \"x\", \"keys\": [ " + jwk(alice, false).json() + " ], \"n\": [1, 2] }",
                List.of(expected(alice, false)));
        valid("jwks-depth-32", "32 arrays and objects open at once inside a set: the limit.", SET_PUBLIC,
                set(jwk(alice, false).raw("\"x\"", nested(29)).json()), List.of(expected(alice, false)));
    }

    private void badKty(K alice) {
        Doc a = jwk(alice, false);
        invalid("kty-missing", "No `kty`.", RP, a.copy().without("kty").json());
        invalid("kty-okp", "`kty` is \"OKP\".", RP, a.copy().set("kty", "OKP").json());
        invalid("kty-lower-case", "`kty` is \"akp\": values are case-sensitive.", RP, a.copy().set("kty", "akp").json());
        invalid("kty-number", "`kty` is a number.", RP, a.copy().setRaw("kty", "1").json());
        invalid("kty-null", "`kty` is null.", RP, a.copy().setRaw("kty", "null").json());
    }

    private void badAlg(K alice, K sam) {
        Doc a = jwk(alice, false);
        Doc s = jwk(sam, false);
        invalid("alg-missing", "No `alg`.", RP, a.copy().without("alg").json());
        invalid("alg-unregistered", "A wrap suite ID that is not registered.", RP,
                a.copy().set("alg", "post-W-0x0099").json());
        invalid("alg-short-hex", "The suite ID with fewer than four hex digits.", RP,
                a.copy().set("alg", "post-W-0x1").json());
        invalid("alg-long-hex", "The suite ID with five hex digits.", RP, a.copy().set("alg", "post-W-0x00001").json());
        invalid("alg-upper-case-x", "\"0X\" instead of \"0x\".", RP, a.copy().set("alg", "post-W-0X0001").json());
        invalid("alg-upper-case-prefix", "\"POST\" instead of \"post\".", RP,
                a.copy().set("alg", "POST-W-0x0001").json());
        invalid("alg-content-suite", "A content suite is not a key algorithm.", RP,
                a.copy().set("alg", "post-C-0x0001").json());
        invalid("alg-signature-suite-id", "Signer keys use \"ML-DSA-87\", not a post-style name.", SP,
                s.copy().set("alg", "post-S-0x0001").json());
        invalid("alg-other-ml-dsa", "ML-DSA-65 is not a registered signature suite.", SP,
                s.copy().set("alg", "ML-DSA-65").json());
        invalid("alg-trailing-space", "\"ML-DSA-87 \" with a trailing space.", SP,
                s.copy().set("alg", "ML-DSA-87 ").json());
        invalid("alg-number", "`alg` is a number.", RP, a.copy().setRaw("alg", "1").json());
        invalid("alg-wrong-suite-length", "A W-0x0001 key labelled W-0x0003: the public key has the wrong length.",
                RP, a.copy().set("alg", "post-W-0x0003").json());
        invalid("alg-psk-suite-without-psk-id", "A W-0x0001 key labelled W-0x0002, without `post_psk_id`.", RP,
                a.copy().set("alg", "post-W-0x0002").json());
        invalid("alg-psk-suite-kid-mismatch", "A W-0x0001 key labelled W-0x0002 with a `post_psk_id`: the `kid`"
                + " no longer matches, as the suite ID is part of the key ID.", RP,
                a.copy().set("alg", "post-W-0x0002").set("post_psk_id", b64("test-psk/carol".getBytes(
                        StandardCharsets.US_ASCII))).json());
    }

    private void badUse(K alice, K sam) {
        Doc a = jwk(alice, false);
        invalid("use-sig-on-recipient", "`use` \"sig\" on a recipient key.", RP, a.copy().set("use", "sig").json());
        invalid("use-enc-on-signer", "`use` \"enc\" on a signer key.", SP, jwk(sam, false).set("use", "enc").json());
        invalid("use-empty", "`use` is empty.", RP, a.copy().set("use", "").json());
        invalid("use-upper-case", "`use` is \"ENC\".", RP, a.copy().set("use", "ENC").json());
        invalid("use-number", "`use` is a number.", RP, a.copy().setRaw("use", "1").json());
        invalid("use-null", "`use` is null: a known member must be a string when present.", RP,
                a.copy().setRaw("use", "null").json());
    }

    private void badPub(K alice, K dave, K sam) {
        Doc a = jwk(alice, false);
        String pub = b64(alice.pub());
        invalid("pub-missing", "No `pub`.", RP, a.copy().without("pub").json());
        invalid("pub-null", "`pub` is null.", RP, a.copy().setRaw("pub", "null").json());
        byte[] empty = new byte[0];
        invalid("pub-empty", "`pub` is empty; the `kid` is computed over the empty key.", RP,
                withRecipientPub(a, 1, empty).json());
        invalid("pub-short", "The W-0x0001 public key one byte short; the `kid` is computed over these bytes.", RP,
                withRecipientPub(a, 1, Arrays.copyOf(alice.pub(), alice.pub().length - 1)).json());
        invalid("pub-long", "The W-0x0001 public key one byte long; the `kid` is computed over these bytes.", RP,
                withRecipientPub(a, 1, Arrays.copyOf(alice.pub(), alice.pub().length + 1)).json());
        invalid("pub-w0003-short", "The W-0x0003 public key one byte short; the `kid` is computed over these"
                + " bytes.", RP, withRecipientPub(jwk(dave, false), 3, Arrays.copyOf(dave.pub(), dave.pub().length - 1))
                        .json());
        invalid("pub-s0001-short", "The ML-DSA-87 public key one byte short; the `kid` is computed over these"
                + " bytes.", SP, withSignerPub(jwk(sam, false), Arrays.copyOf(sam.pub(), sam.pub().length - 1)).json());
        invalid("pub-s0001-long", "The ML-DSA-87 public key one byte long; the `kid` is computed over these bytes.",
                SP, withSignerPub(jwk(sam, false), Arrays.copyOf(sam.pub(), sam.pub().length + 1)).json());
        String davePub = b64(dave.pub());
        invalid("pub-padded", "The W-0x0003 public key (1568 bytes) with its base64 padding \"=\".", RP,
                jwk(dave, false).set("pub", davePub + "=").json());
        invalid("pub-standard-alphabet", "The public key in the standard base64 alphabet (\"+\" and \"/\").", RP,
                a.copy().set("pub", Base64.getEncoder().withoutPadding().encodeToString(alice.pub())).json());
        invalid("pub-plus", "A \"+\" in the public key.", RP, a.copy().set("pub", "+" + pub.substring(1)).json());
        invalid("pub-escaped-newline", "A line break (written as the escape \\n) inside the public key.", RP,
                a.copy().set("pub", pub.substring(0, 76) + "\\n" + pub.substring(76)).json());
        invalid("pub-space", "A space inside the public key.", RP,
                a.copy().set("pub", pub.substring(0, 76) + " " + pub.substring(76)).json());
        invalid("pub-impossible-length", "One base64 character too many: a length that no byte string has.", RP,
                a.copy().set("pub", pub + "A").json());
        invalid("pub-nonzero-unused-bits", "The W-0x0003 public key with a non-zero unused bit in its last"
                + " character.", RP, jwk(dave, false).set("pub", withUnusedBit(davePub)).json());

        byte[] badDave = dave.pub().clone();
        breakFirstMlKemCoefficient(badDave);
        invalid("pub-w0003-modulus", "An ML-KEM-1024 public key with a coefficient of 4095, above q; the `kid`"
                + " is computed over these bytes.", RP,
                jwk(dave, false).set("pub", b64(badDave)).set("kid", b64(recipientKid(3, badDave, new byte[0])))
                        .json());
        byte[] badAlice = alice.pub().clone();
        breakFirstMlKemCoefficient(badAlice);
        invalid("pub-w0001-mlkem-modulus", "An MLKEM1024-P384 public key whose ML-KEM part has a coefficient of"
                + " 4095; the `kid` is computed over these bytes.", RP,
                a.copy().set("pub", b64(badAlice)).set("kid", b64(recipientKid(1, badAlice, new byte[0]))).json());
        byte[] offCurve = alice.pub().clone();
        offCurve[offCurve.length - 1] ^= 1;
        invalid("pub-w0001-p384-off-curve", "An MLKEM1024-P384 public key whose P-384 point is not on the curve;"
                + " the `kid` is computed over these bytes.", RP,
                a.copy().set("pub", b64(offCurve)).set("kid", b64(recipientKid(1, offCurve, new byte[0]))).json());
    }

    /** A copy of a base-suite recipient JWK with {@code pub} and the `kid` computed over it. */
    private static Doc withRecipientPub(Doc d, int suiteId, byte[] pub) {
        return d.copy().set("pub", b64(pub)).set("kid", b64(recipientKid(suiteId, pub, new byte[0])));
    }

    /** A copy of a signer JWK with {@code pub} and the `kid` computed over it. */
    private static Doc withSignerPub(Doc d, byte[] pub) {
        return d.copy().set("pub", b64(pub))
                .set("kid", b64(KeySchedule.keyId(Wire.KEY_ID_KIND_SIGNER, 1, pub, new byte[0]).bytes()));
    }

    /** Sets the first 12-bit coefficient of an ML-KEM encapsulation key to 4095. */
    private static void breakFirstMlKemCoefficient(byte[] ek) {
        ek[0] = (byte) 0xff;
        ek[1] |= 0x0f;
    }

    /** Sets the lowest unused bit of the last character of an unpadded base64url text. */
    private static String withUnusedBit(String text) {
        if (text.length() % 4 == 0) {
            throw new IllegalArgumentException("no unused bits");
        }
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        int v = alphabet.indexOf(text.charAt(text.length() - 1)) | 1;
        return text.substring(0, text.length() - 1) + alphabet.charAt(v);
    }

    private void badPriv(K alice, K bob, K carol, K dave, K sam) {
        invalid("priv-in-public-recipient", "A private recipient JWK read as a public key.", RP,
                jwk(alice, true).json());
        invalid("priv-in-public-signer", "A private signer JWK read as a public key.", SP, jwk(sam, true).json());
        invalid("priv-empty-in-public", "An empty `priv` in a JWK read as a public key.", RP,
                jwk(alice, false).str("priv", "").json());
        invalid("priv-null-in-public", "`priv` is null in a JWK read as a public key.", RP,
                jwk(alice, false).raw("\"priv\"", "null").json());
        invalid("priv-null", "`priv` is null in a JWK read as a private key.", RS,
                jwk(alice, false).raw("\"priv\"", "null").json());
        invalid("priv-missing-recipient", "A public recipient JWK read as a private key.", RS,
                jwk(alice, false).json());
        invalid("priv-missing-signer", "A public signer JWK read as a private key.", SS, jwk(sam, false).json());
        Doc a = jwk(alice, true);
        invalid("priv-short", "A 31-byte seed for W-0x0001.", RS,
                a.copy().set("priv", b64(Arrays.copyOf(alice.seed(), 31))).json());
        invalid("priv-long", "A 33-byte seed for W-0x0001.", RS,
                a.copy().set("priv", b64(Arrays.copyOf(alice.seed(), 33))).json());
        invalid("priv-w0001-64", "A 64-byte seed for W-0x0001, whose seed has 32 bytes.", RS,
                a.copy().set("priv", b64(Arrays.copyOf(alice.seed(), 64))).json());
        invalid("priv-w0003-32", "A 32-byte seed for W-0x0003, whose seed (d, z) has 64 bytes.", RS,
                jwk(dave, true).set("priv", b64(Arrays.copyOf(dave.seed(), 32))).json());
        invalid("priv-s0001-short", "A 31-byte ML-DSA-87 seed.", SS,
                jwk(sam, true).set("priv", b64(Arrays.copyOf(sam.seed(), 31))).json());
        invalid("priv-s0001-long", "A 33-byte ML-DSA-87 seed.", SS,
                jwk(sam, true).set("priv", b64(Arrays.copyOf(sam.seed(), 33))).json());
        invalid("priv-padded", "The 32-byte seed with its base64 padding \"=\".", RS,
                a.copy().set("priv", b64(alice.seed()) + "=").json());
        invalid("priv-mismatch-w0001", "alice's public key and `kid` with bob's seed.", RS,
                a.copy().set("priv", b64(bob.seed())).json());
        invalid("priv-mismatch-w0002", "carol's public key and `kid` with alice's seed.", RS,
                jwk(carol, true).set("priv", b64(alice.seed())).json());
        byte[] otherDave = dave.seed().clone();
        otherDave[0] ^= 1;
        invalid("priv-mismatch-w0003", "dave's public key and `kid` with a different seed.", RS,
                jwk(dave, true).set("priv", b64(otherDave)).json());
        byte[] otherSam = sam.seed().clone();
        otherSam[0] ^= 1;
        invalid("priv-mismatch-s0001", "sam's public key and `kid` with a different seed.", SS,
                jwk(sam, true).set("priv", b64(otherSam)).json());
    }

    private void badKid(K alice, K bob, K carol, K sam) {
        Doc a = jwk(alice, false);
        String kid = b64(alice.kid());
        invalid("kid-missing", "No `kid`.", RP, a.copy().without("kid").json());
        invalid("kid-null", "`kid` is null.", RP, a.copy().setRaw("kid", "null").json());
        invalid("kid-other-key", "bob's `kid` on alice's key.", RP, a.copy().set("kid", b64(bob.kid())).json());
        invalid("kid-other-key-private", "bob's `kid` on alice's private key.", RS,
                jwk(alice, true).set("kid", b64(bob.kid())).json());
        invalid("kid-truncated", "The first 16 bytes of the key ID.", RP,
                a.copy().set("kid", b64(Arrays.copyOf(alice.kid(), 16))).json());
        invalid("kid-hex", "The key ID in hex rather than base64url.", RP,
                a.copy().set("kid", Bytes.hex(alice.kid())).json());
        invalid("kid-padded", "The key ID with its base64 padding \"=\".", RP, a.copy().set("kid", kid + "=").json());
        invalid("kid-nonzero-unused-bits", "The key ID with a non-zero unused bit in its last character.", RP,
                a.copy().set("kid", withUnusedBit(kid)).json());
        invalid("kid-w0002-without-psk-id", "carol's `kid` computed without her PSK identifier.", RP,
                jwk(carol, false).set("kid", b64(recipientKid(2, carol.pub(), new byte[0]))).json());
        invalid("kid-w0002-other-psk-id", "carol's `kid` with another PSK identifier in `post_psk_id`.", RP,
                jwk(carol, false).set("post_psk_id", b64("test-psk/other".getBytes(StandardCharsets.US_ASCII)))
                        .json());
        invalid("kid-signer-as-recipient-kind", "sam's `kid` computed with the recipient kind byte.", SP,
                jwk(sam, false).set("kid", b64(recipientKid(1, sam.pub(), new byte[0]))).json());
        invalid("kid-thumbprint-style", "A `kid` that is a SHA-256 over the public key, not the post key ID.", RP,
                a.copy().set("kid", b64(sha256(alice.pub()))).json());
    }

    private static byte[] sha256(byte[] b) {
        org.bouncycastle.crypto.digests.SHA256Digest d = new org.bouncycastle.crypto.digests.SHA256Digest();
        d.update(b, 0, b.length);
        byte[] out = new byte[32];
        d.doFinal(out, 0);
        return out;
    }

    private void badPskId(K alice, K carol, K sam) {
        Doc c = jwk(carol, false);
        invalid("psk-id-missing", "A W-0x0002 key without `post_psk_id`.", RP, c.copy().without("post_psk_id").json());
        invalid("psk-id-null", "`post_psk_id` is null on a W-0x0002 key.", RP,
                c.copy().setRaw("post_psk_id", "null").json());
        invalid("psk-id-empty", "An empty `post_psk_id`: identifiers have 1 to 255 bytes. The `kid` is computed"
                + " with the empty identifier.", RP, c.copy().set("post_psk_id", "")
                        .set("kid", b64(recipientKid(2, carol.pub(), new byte[0]))).json());
        byte[] tooLong = new byte[256];
        Arrays.fill(tooLong, (byte) 0xa5);
        invalid("psk-id-256", "A 256-byte `post_psk_id`: identifiers have 1 to 255 bytes. The `kid` is computed"
                + " with this identifier and its length byte taken modulo 256.", RP,
                c.copy().set("post_psk_id", b64(tooLong)).set("kid", b64(recipientKid(2, carol.pub(), tooLong)))
                        .json());
        invalid("psk-id-padded", "`post_psk_id` with base64 padding.", RP,
                c.copy().set("post_psk_id", b64(carol.pskId()) + "=").json());
        invalid("psk-id-on-base-suite", "`post_psk_id` on a W-0x0001 key.", RP,
                jwk(alice, false).str("post_psk_id", b64(new byte[] {'x'})).json());
        invalid("psk-id-null-on-base-suite", "`post_psk_id` is null on a W-0x0001 key: a known member must be a"
                + " string when present.", RP, jwk(alice, false).raw("\"post_psk_id\"", "null").json());
        invalid("psk-id-on-signer", "`post_psk_id` on a signer key.", SP,
                jwk(sam, false).str("post_psk_id", b64(new byte[] {'x'})).json());
    }

    private void wrongKind(K alice, K sam) {
        invalid("kind-signer-read-as-recipient", "A signer JWK read as a recipient key.", RP, jwk(sam, false).json());
        invalid("kind-recipient-read-as-signer", "A recipient JWK read as a signer key.", SP,
                jwk(alice, false).json());
        invalid("kind-signer-private-read-as-recipient", "A private signer JWK read as a private recipient key.", RS,
                jwk(sam, true).json());
        invalid("kind-recipient-private-read-as-signer", "A private recipient JWK read as a private signer key.", SS,
                jwk(alice, true).json());
    }

    private void duplicates(K alice, K bob) {
        Doc a = jwk(alice, false);
        invalid("dup-kty", "`kty` twice with the same value.", RP, a.copy().str("kty", "AKP").json());
        invalid("dup-pub-last-valid", "`pub` twice: bob's first, then alice's (a reader that keeps the last value"
                + " would accept).", RP,
                new Doc().str("pub", b64(bob.pub())).str("kty", "AKP").str("alg", alice.alg())
                        .str("kid", b64(alice.kid())).str("pub", b64(alice.pub())).json());
        invalid("dup-pub-first-valid", "`pub` twice: alice's first, then bob's (a reader that keeps the first"
                + " value would accept).", RP, a.copy().str("pub", b64(bob.pub())).json());
        invalid("dup-kid", "`kid` twice with the same value.", RP, a.copy().str("kid", b64(alice.kid())).json());
        invalid("dup-escaped-name", "`kid` and `k\\u0069d`: the same name once escapes are decoded.", RP,
                a.copy().raw("\"k\\u0069d\"", quote(b64(alice.kid()))).json());
        invalid("dup-priv", "`priv` twice with the same value.", RS,
                jwk(alice, true).str("priv", b64(alice.seed())).json());
        invalid("dup-astral-name", "An unknown member named U+1F600 twice: once as raw UTF-8, once as the"
                + " escaped surrogate pair \\ud83d\\ude00.", RP,
                a.copy().raw(quote("\ud83d\ude00"), "1").raw(quote("\\ud83d\\ude00"), "1").json());
        invalid("dup-unknown-member", "An unknown member twice.", RP, a.copy().raw("\"x\"", "1").raw("\"x\"", "1")
                .json());
        invalid("dup-in-nested-object", "A duplicate name inside an unknown member's object.", RP,
                a.copy().raw("\"x\"", "{\"a\":1,\"a\":1}").json());
        invalid("dup-keys-in-set", "`keys` twice in a JWK Set.", SET_PUBLIC,
                "{\"keys\":[" + a.json() + "],\"keys\":[" + a.json() + "]}");
        invalid("dup-kid-in-set", "The same public JWK twice in a JWK Set.", SET_PUBLIC, set(a.json(), a.json()));
        invalid("dup-public-and-private-in-set", "alice's public and private JWKs in one JWK Set.", SET,
                set(a.json(), jwk(alice, true).json()));
    }

    private void badJson(K alice) {
        String a = jwk(alice, false).json();
        String body = a.substring(1, a.length() - 1); // the members, without braces
        invalid("json-trailing-data", "A second JSON value after the JWK.", RP, a + " {}");
        invalid("json-trailing-nul", "A NUL byte after the JWK.", RP, a + "\u0000");
        invalid("json-trailing-comma-object", "A comma after the last member.", RP, "{" + body + ",}");
        invalid("json-trailing-comma-array", "A comma after the last JWK of a set.", SET_PUBLIC,
                "{\"keys\":[" + a + ",]}");
        invalid("json-leading-comma", "A comma before the first member.", RP, "{," + body + "}");
        invalid("json-missing-comma", "No comma between two members.", RP,
                "{\"kty\":\"AKP\" " + body.substring(body.indexOf(',') + 1) + "}");
        invalid("json-missing-colon", "No colon after a member name.", RP, "{\"x\" 1," + body + "}");
        invalid("json-bom", "A UTF-8 byte order mark before the JWK.", RP,
                Bytes.concat(new byte[] {(byte) 0xef, (byte) 0xbb, (byte) 0xbf}, a.getBytes(StandardCharsets.UTF_8)));
        invalid("json-utf8-overlong", "An overlong UTF-8 sequence (C0 80) in an unknown member.", RP,
                withRawBytes(body, 0xc0, 0x80));
        invalid("json-utf8-surrogate", "A surrogate code point encoded in UTF-8 (ED A0 80).", RP,
                withRawBytes(body, 0xed, 0xa0, 0x80));
        invalid("json-utf8-truncated", "A truncated UTF-8 sequence (E2 82).", RP, withRawBytes(body, 0xe2, 0x82));
        invalid("json-utf8-above-max", "A UTF-8 sequence above U+10FFFF (F4 90 80 80).", RP,
                withRawBytes(body, 0xf4, 0x90, 0x80, 0x80));
        invalid("json-latin1", "A Latin-1 byte (E9) that is not UTF-8.", RP, withRawBytes(body, 0xe9));
        invalid("json-lone-high-surrogate", "The escape \\ud800 without a low surrogate.", RP,
                "{\"x\":\"\\ud800\"," + body + "}");
        invalid("json-lone-low-surrogate", "The escape \\udc00 alone.", RP, "{\"x\":\"\\udc00\"," + body + "}");
        invalid("json-high-surrogate-then-other", "\\ud800 followed by \\u0041.", RP,
                "{\"x\":\"\\ud800\\u0041\"," + body + "}");
        invalid("json-single-quotes", "A member name in single quotes.", RP, "{'x':1," + body + "}");
        invalid("json-block-comment", "A /* */ comment.", RP, "{/* c */" + body + "}");
        invalid("json-line-comment", "A // comment.", RP, "{" + body + "// c\n}");
        invalid("json-unquoted-name", "An unquoted member name.", RP, "{x:1," + body + "}");
        invalid("json-nan", "NaN is not JSON.", RP, "{\"x\":NaN," + body + "}");
        invalid("json-infinity", "Infinity is not JSON.", RP, "{\"x\":Infinity," + body + "}");
        invalid("json-leading-zero", "A number with a leading zero.", RP, "{\"x\":01," + body + "}");
        invalid("json-plus-sign", "A number with a plus sign.", RP, "{\"x\":+1," + body + "}");
        invalid("json-leading-dot", "A number starting with a dot.", RP, "{\"x\":.5," + body + "}");
        invalid("json-trailing-dot", "A number ending with a dot.", RP, "{\"x\":1.," + body + "}");
        invalid("json-empty-exponent", "A number with an empty exponent.", RP, "{\"x\":1e," + body + "}");
        invalid("json-hex-number", "A hexadecimal number.", RP, "{\"x\":0x10," + body + "}");
        invalid("json-minus-only", "A lone minus sign.", RP, "{\"x\":-," + body + "}");
        invalid("json-raw-tab-in-string", "A raw tab inside a string.", RP, "{\"x\":\"a\tb\"," + body + "}");
        invalid("json-raw-newline-in-string", "A raw line feed inside a string.", RP, "{\"x\":\"a\nb\"," + body + "}");
        invalid("json-bad-escape", "The escape \\x41.", RP, "{\"x\":\"\\x41\"," + body + "}");
        invalid("json-short-unicode-escape", "The escape \\u12 with two hex digits.", RP,
                "{\"x\":\"\\u12\"," + body + "}");
        invalid("json-upper-case-literal", "TRUE is not a JSON literal.", RP, "{\"x\":TRUE," + body + "}");
        invalid("json-truncated-literal", "tru is not a JSON literal.", RP, "{\"x\":tru," + body + "}");
        invalid("json-vertical-tab", "A vertical tab is not JSON whitespace.", RP, "{\u000b" + body + "}");
        invalid("json-nbsp", "A no-break space (C2 A0) is not JSON whitespace.", RP, "{\u00a0" + body + "}");
        invalid("json-unterminated-string", "The input ends inside a string.", RP,
                a.substring(0, a.length() - 10));
        invalid("json-unterminated-object", "The input ends before the closing brace.", RP,
                a.substring(0, a.length() - 1));
        invalid("json-top-level-array", "A JWK inside an array.", RP, "[" + a + "]");
        invalid("json-top-level-string", "A JSON string.", RP, "\"AKP\"");
        invalid("json-empty", "No input.", RP, "");
        invalid("json-whitespace-only", "Only whitespace.", RP, " \n");
        invalid("json-depth-33", "33 arrays and objects open at once: over the limit.", RP,
                jwk(alice, false).raw("\"x\"", nested(32)).json());
        byte[] aliceBytes = a.getBytes(StandardCharsets.UTF_8);
        add("json-1mib", "alice's public JWK followed by spaces up to 1 MiB (1048576 bytes): the size limit.", RP,
                aliceBytes, JwkJson.MAX_INPUT_LENGTH, List.of(expected(alice, false)));
        add("json-over-1mib", "alice's public JWK followed by spaces up to 1048577 bytes: one byte over the size"
                + " limit.", RP, aliceBytes, JwkJson.MAX_INPUT_LENGTH + 1, null);
    }

    /** A public JWK of a wrap suite no reader knows: the private-use ID 0xff01, alice's public key bytes. */
    private static Doc unknownSuite(K alice) {
        return new Doc().str("kty", "AKP").str("alg", "post-W-0xff01").str("use", "enc")
                .str("kid", b64(recipientKid(0xff01, alice.pub(), new byte[0]))).str("pub", b64(alice.pub()));
    }

    /** JWK Sets with JWKs of unknown wrap suites, which are skipped if well-formed (ADR 0053). */
    private void unknownSuites(K alice, K bob, K sam) {
        String a = jwk(alice, false).json();
        String s = jwk(sam, false).json();
        Doc u = unknownSuite(alice);
        valid("jwks-unknown-suite-skipped", "A JWK of the unknown wrap suite 0xff01 between alice's and sam's is"
                + " skipped.", SET_PUBLIC, set(a, u.json(), s), List.of(expected(alice, false), expected(sam, false)));
        valid("jwks-unknown-suite-only", "A set whose only JWK is of an unknown wrap suite is read as an empty set.",
                SET_PUBLIC, set(u.json()), List.of());
        valid("jwks-unknown-suite-standard-range", "A JWK of the unregistered standard-range wrap suite 0x0099 is"
                + " skipped.", SET_PUBLIC, set(a, u.copy().set("alg", "post-W-0x0099").json()),
                List.of(expected(alice, false)));
        valid("jwks-unknown-suite-private", "A private JWK of an unknown wrap suite in a set read as key material.",
                SET, set(u.copy().str("priv", b64(alice.seed())).json(), jwk(bob, true).json()),
                List.of(expected(bob, true)));
        byte[] otherKid = new byte[32];
        Arrays.fill(otherKid, (byte) 0x5c);
        valid("jwks-unknown-suite-unchecked", "What depends on the suite is not checked in a skipped JWK: a 3-byte"
                + " `pub`, a `kid` that is not its key ID, a `post_psk_id`, no `use`, and unknown members.",
                SET_PUBLIC, set(u.copy().without("use").set("pub", b64(new byte[] {1, 2, 3})).set("kid", b64(otherKid))
                        .str("post_psk_id", b64(new byte[] {'x'})).raw("\"x\"", "[null]").json(), a),
                List.of(expected(alice, false)));

        invalid("jwk-unknown-suite-alone", "A JWK of an unknown wrap suite read as a single key.", RP, u.json());
        invalid("jwks-unknown-suite-dup-kid", "A skipped JWK with alice's `kid` next to alice's JWK.", SET_PUBLIC,
                set(a, u.copy().set("kid", b64(alice.kid())).json()));
        invalid("jwks-unknown-suite-dup-kid-skipped", "Two skipped JWKs with the same `kid`.", SET_PUBLIC,
                set(u.json(), u.copy().set("alg", "post-W-0xff02").json()));
        invalid("jwks-unknown-suite-upper-hex", "`post-W-0xFF01`: upper-case hex is not the post `alg` shape.",
                SET_PUBLIC, set(a, u.copy().set("alg", "post-W-0xFF01").json()));
        invalid("jwks-unknown-suite-reserved", "`post-W-0x0000`: the reserved ID is never a suite.", SET_PUBLIC,
                set(a, u.copy().set("alg", "post-W-0x0000").json()));
        invalid("jwks-unknown-suite-other-shape", "`post-W-0x0ff01`: five hex digits.", SET_PUBLIC,
                set(a, u.copy().set("alg", "post-W-0x0ff01").json()));
        invalid("jwks-unknown-suite-kty", "A skipped JWK's `kty` must be \"AKP\".", SET_PUBLIC,
                set(a, u.copy().set("kty", "OKP").json()));
        invalid("jwks-unknown-suite-use-sig", "A skipped JWK's `use` must be \"enc\" when present.", SET_PUBLIC,
                set(a, u.copy().set("use", "sig").json()));
        invalid("jwks-unknown-suite-use-null", "A skipped JWK's known members must be strings when present.",
                SET_PUBLIC, set(a, u.copy().setRaw("use", "null").json()));
        invalid("jwks-unknown-suite-pub-missing", "A skipped JWK without `pub`.", SET_PUBLIC,
                set(a, u.copy().without("pub").json()));
        invalid("jwks-unknown-suite-kid-missing", "A skipped JWK without `kid`.", SET_PUBLIC,
                set(a, u.copy().without("kid").json()));
        invalid("jwks-unknown-suite-pub-padded", "A skipped JWK's `pub` with base64 padding.", SET_PUBLIC,
                set(a, u.copy().set("pub", b64(new byte[] {1}) + "==").json()));
        invalid("jwks-unknown-suite-kid-empty", "A skipped JWK's `kid` is empty: key IDs have 1 to 255 bytes.",
                SET_PUBLIC, set(a, u.copy().set("kid", "").json()));
        invalid("jwks-unknown-suite-kid-256", "A skipped JWK's `kid` has 256 bytes: key IDs have 1 to 255 bytes.",
                SET_PUBLIC, set(a, u.copy().set("kid", b64(new byte[256])).json()));
        invalid("jwks-unknown-suite-psk-id-empty", "A skipped JWK's `post_psk_id` is empty.", SET_PUBLIC,
                set(a, u.copy().str("post_psk_id", "").json()));
        invalid("jwks-unknown-suite-psk-id-256", "A skipped JWK's `post_psk_id` has 256 bytes.", SET_PUBLIC,
                set(a, u.copy().str("post_psk_id", b64(new byte[256])).json()));
        invalid("jwks-unknown-suite-priv-in-public", "A private JWK of an unknown wrap suite in a set read as"
                + " public keys.", SET_PUBLIC, set(a, u.copy().str("priv", b64(alice.seed())).json()));
        invalid("jwks-unknown-suite-priv-bad-base64", "A skipped JWK's `priv` in the standard base64 alphabet.", SET,
                set(a, u.copy().str("priv", "ab+/").json()));
    }

    /** The JWK with an unknown member first whose string value is the given raw bytes. */
    private static byte[] withRawBytes(String body, int... raw) {
        byte[] r = new byte[raw.length];
        for (int i = 0; i < raw.length; i++) {
            r[i] = (byte) raw[i];
        }
        return Bytes.concat("{\"x\":\"".getBytes(StandardCharsets.US_ASCII), r,
                ("\"," + body + "}").getBytes(StandardCharsets.US_ASCII));
    }

    private void badSets(K alice, K sam) {
        String a = jwk(alice, false).json();
        invalid("jwks-missing-keys", "No `keys` member.", SET_PUBLIC, "{\"x\":[" + a + "]}");
        invalid("jwks-keys-object", "`keys` is an object.", SET_PUBLIC, "{\"keys\":" + a + "}");
        invalid("jwks-keys-null", "`keys` is null.", SET_PUBLIC, "{\"keys\":null}");
        invalid("jwks-keys-string", "`keys` is a string.", SET_PUBLIC, "{\"keys\":\"x\"}");
        invalid("jwks-member-string", "A member of `keys` is a string.", SET_PUBLIC, set(a, "\"x\""));
        invalid("jwks-member-array", "A member of `keys` is an array.", SET_PUBLIC, set("[" + a + "]"));
        invalid("jwks-one-bad-jwk", "One JWK with an unknown signature `alg` rejects the whole set (only unknown"
                + " wrap suites are skipped).", SET_PUBLIC, set(a, jwk(sam, false).set("alg", "ML-DSA-65").json()));
        invalid("jwks-one-other-kty", "A JWK of another key type rejects the whole set.", SET_PUBLIC,
                set(a, "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AA\",\"y\":\"AA\"}"));
        invalid("jwks-private-in-public-set", "A private JWK in a set read as public keys.", SET_PUBLIC,
                set(a, jwk(sam, true).json()));
        invalid("jwks-top-level-array", "An array of JWKs rather than a JWK Set.", SET_PUBLIC, "[" + a + "]");
        invalid("jwks-single-jwk", "A single JWK read as a JWK Set.", SET_PUBLIC, a);
        invalid("jwks-read-as-jwk", "A JWK Set read as a single JWK.", RP, set(a));
        invalid("jwks-depth-33", "33 arrays and objects open at once inside a set: over the limit.", SET_PUBLIC,
                set(jwk(alice, false).raw("\"x\"", nested(30)).json()));
    }
}
