// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.codeheadsystems.post.tools.json.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/** The JWK reader against the shared vectors (vectors/jwk.json), and its limits. */
class JwkTest {

    @TestFactory
    Stream<DynamicTest> sharedVectors() throws IOException {
        Map<String, Object> file = VectorTest.load("jwk.json");
        assertEquals("post-jwk", Json.string(file, "format"));
        assertEquals(RegistryInfo.SPEC_VERSION, Json.string(file, "spec_version"));
        List<DynamicTest> tests = new ArrayList<>();
        for (Map<String, Object> v : VectorTest.vectors("jwk.json")) {
            tests.add(DynamicTest.dynamicTest(Json.string(v, "id"), () -> check(v)));
        }
        return tests.stream();
    }

    private static void check(Map<String, Object> v) throws IOException {
        String readAs = Json.string(v, "read_as");
        Integer paddedTo = v.get("input_padded_to") == null ? null : (int) Json.integer(v, "input_padded_to");
        byte[] input = JwkVectors.padded(VectorTest.hex(v, "input"), paddedTo);
        Object error = v.get("expected_error");
        if (error != null) {
            PostException e = assertThrows(PostException.class, () -> read(readAs, input));
            assertEquals(error, e.vectorName());
            return;
        }
        List<Map<String, Object>> got = new ArrayList<>();
        for (Object key : read(readAs, input)) {
            got.add(describe(key));
        }
        List<Map<String, Object>> want = new ArrayList<>();
        for (Object o : Json.array(v, "keys")) {
            Map<String, Object> k = new LinkedHashMap<>(Json.asObject(o));
            k.remove("name");
            want.add(k);
        }
        // A set's keys come back grouped by type; compare them by key ID.
        got.sort((a, b) -> ((String) a.get("key_id")).compareTo((String) b.get("key_id")));
        want.sort((a, b) -> ((String) a.get("key_id")).compareTo((String) b.get("key_id")));
        assertEquals(want, got);
    }

    /** Reads as the vector says, checking that single JWKs give the type asked for. */
    private static List<Object> read(String readAs, byte[] input) throws PostFormatException {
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

    private static Map<String, Object> describe(Object key) {
        Map<String, Object> m = new LinkedHashMap<>();
        RecipientPublicKey rp = key instanceof RecipientPrivateKey k ? k.publicKey()
                : key instanceof RecipientPublicKey k ? k : null;
        SignerPublicKey sp = key instanceof SignerPrivateKey k ? k.publicKey()
                : key instanceof SignerPublicKey k ? k : null;
        m.put("kind", rp != null ? "recipient" : "signer");
        m.put("suite", String.format("0x%04x", rp != null ? rp.suite().id() : sp.suite().id()));
        m.put("key_id", (rp != null ? rp.keyId() : sp.keyId()).toHex());
        m.put("public_key", Bytes.hex(rp != null ? rp.encoded() : sp.encoded()));
        m.put("private_seed", key instanceof RecipientPrivateKey k ? Bytes.hex(k.seed())
                : key instanceof SignerPrivateKey k ? Bytes.hex(k.seed()) : null);
        m.put("psk_identifier", rp != null && rp.suite().usesPsk() ? Bytes.hex(rp.pskIdentifier()) : null);
        return m;
    }

    // ------------------------------------------------------------------ limits and API

    private static final TestKeys KEYS = new TestKeys();

    private static byte[] aliceJwk() {
        RecipientPrivateKey k = KEYS.recipient("alice-w0001").key();
        return ("{\"kty\":\"AKP\",\"alg\":\"post-W-0x0001\",\"kid\":\"" + k.keyId().toBase64Url() + "\",\"pub\":\""
                + JwkVectors.b64(k.publicKey().encoded()) + "\"}").getBytes(StandardCharsets.US_ASCII);
    }

    /** {@code jwk} followed by spaces up to {@code length} bytes. */
    private static byte[] padded(byte[] jwk, int length) {
        byte[] out = Arrays.copyOf(jwk, length);
        Arrays.fill(out, jwk.length, length, (byte) ' ');
        return out;
    }

    @Test
    void inputAtTheSizeLimitIsRead() throws IOException {
        RecipientPublicKey k = RecipientPublicKey.fromJwk(padded(aliceJwk(), JwkJson.MAX_INPUT_LENGTH));
        assertEquals(KEYS.recipient("alice-w0001").key().keyId(), k.keyId());
    }

    @Test
    void inputOverTheSizeLimitIsRejected() {
        assertThrows(PostFormatException.class,
                () -> RecipientPublicKey.fromJwk(padded(aliceJwk(), JwkJson.MAX_INPUT_LENGTH + 1)));
        byte[] set = ("{\"keys\":[" + new String(aliceJwk(), StandardCharsets.US_ASCII) + "]}")
                .getBytes(StandardCharsets.US_ASCII);
        assertThrows(PostFormatException.class, () -> JwkSet.parsePublic(padded(set, JwkJson.MAX_INPUT_LENGTH + 1)));
    }

    @Test
    void everyFailureHasTheSameMessageAndNoCause() {
        byte[] good = aliceJwk();
        List<byte[]> bad = List.of(new byte[0], "{}".getBytes(StandardCharsets.US_ASCII),
                Arrays.copyOf(good, good.length - 1), padded(good, JwkJson.MAX_INPUT_LENGTH + 1));
        String message = null;
        for (byte[] b : bad) {
            PostFormatException e = assertThrows(PostFormatException.class, () -> RecipientPublicKey.fromJwk(b));
            assertNull(e.getCause());
            if (message == null) {
                message = e.getMessage();
            }
            assertEquals(message, e.getMessage());
        }
    }

    @Test
    void parserErasesTheStringsItRead() {
        byte[] seed = KEYS.recipient("alice-w0001").key().seed();
        String text = "{\"priv\":\"" + JwkVectors.b64(seed) + "\"}";
        JwkJson parser = new JwkJson(text.getBytes(StandardCharsets.US_ASCII));
        @SuppressWarnings("unchecked")
        byte[] priv = (byte[]) ((Map<String, Object>) parser.parse()).get("priv");
        assertFalse(isZero(priv));
        parser.erase();
        assertTrue(isZero(priv));
    }

    private static boolean isZero(byte[] b) {
        for (byte x : b) {
            if (x != 0) {
                return false;
            }
        }
        return true;
    }

    @Test
    void setKeysGoIntoALocalKeyProvider() throws IOException {
        TestKeys.Recipient alice = KEYS.recipient("alice-w0001");
        SignerPrivateKey sam = KEYS.signer("sam-s0001").key();
        String set = "{\"keys\":[" + new String(aliceJwk(), StandardCharsets.US_ASCII) + ",{\"kty\":\"AKP\","
                + "\"alg\":\"ML-DSA-87\",\"kid\":\"" + sam.keyId().toBase64Url() + "\",\"pub\":\""
                + JwkVectors.b64(sam.publicKey().encoded()) + "\",\"priv\":\"" + JwkVectors.b64(sam.seed())
                + "\"}]}";
        JwkSet s = JwkSet.parse(set.getBytes(StandardCharsets.US_ASCII));
        LocalKeyProvider p = s.addTo(LocalKeyProvider.builder()).build();
        assertTrue(p.recipientPublicKey(alice.key().keyId()).isPresent());
        assertTrue(p.recipientPrivateKey(alice.key().keyId()).isEmpty());
        assertArrayEquals(sam.seed(), p.signerPrivateKey(sam.keyId()).orElseThrow().seed());
        assertTrue(p.signerPublicKey(sam.keyId()).isPresent());
        assertThrows(PostFormatException.class, () -> JwkSet.parsePublic(set.getBytes(StandardCharsets.US_ASCII)));
    }
}
