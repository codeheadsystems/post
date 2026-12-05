// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.codeheadsystems.post.tools.json.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/**
 * Loads every shared vector (spec section 15) and checks the Java library
 * against it. Keys are rebuilt from vectors/keys.json, as another language
 * would, rather than from the generator's code.
 */
class VectorTest {

    static final Path DIR = Path.of(System.getProperty("post.vectors.dir", "../../vectors"));

    static Map<String, Object> load(String name) throws IOException {
        return Json.asObject(Json.parse(Files.readString(DIR.resolve(name), StandardCharsets.UTF_8)));
    }

    static List<Map<String, Object>> vectors(String file) throws IOException {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object o : Json.array(load(file), "vectors")) {
            out.add(Json.asObject(o));
        }
        return out;
    }

    static byte[] hex(Map<String, Object> m, String key) {
        return Bytes.unhex(Json.string(m, key));
    }

    @SuppressWarnings("unchecked")
    static List<String> names(Map<String, Object> m, String key) {
        return (List<String>) (List<?>) Json.array(m, key);
    }

    // ------------------------------------------------------------------ keys.json

    record FileKey(String name, Map<String, Object> entry, boolean signer) {
    }

    static final Map<String, FileKey> KEYS = new HashMap<>();

    static {
        try {
            Map<String, Object> f = load("keys.json");
            for (Object o : Json.array(f, "recipients")) {
                Map<String, Object> e = Json.asObject(o);
                KEYS.put(Json.string(e, "name"), new FileKey(Json.string(e, "name"), e, false));
            }
            for (Object o : Json.array(f, "signers")) {
                Map<String, Object> e = Json.asObject(o);
                KEYS.put(Json.string(e, "name"), new FileKey(Json.string(e, "name"), e, true));
            }
        } catch (IOException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    static int id(Map<String, Object> e, String key) {
        return Integer.parseInt(Json.string(e, key).substring(2), 16);
    }

    static RecipientPrivateKey recipient(String name) {
        Map<String, Object> e = KEYS.get(name).entry();
        WrapSuite suite = WrapSuite.fromId(id(e, "wrap_suite")).orElseThrow();
        byte[] seed = hex(e, "private_seed");
        return suite.usesPsk() ? RecipientPrivateKey.fromSeed(suite, seed, hex(e, "psk_identifier"))
                : RecipientPrivateKey.fromSeed(suite, seed);
    }

    static SignerPrivateKey signer(String name) {
        Map<String, Object> e = KEYS.get(name).entry();
        return SignerPrivateKey.fromSeed(SignatureSuite.fromId(id(e, "signature_suite")).orElseThrow(),
                hex(e, "private_seed"));
    }

    static LocalKeyProvider provider(List<String> names) {
        LocalKeyProvider.Builder b = LocalKeyProvider.builder();
        for (String n : names) {
            FileKey k = KEYS.get(n);
            if (k.signer()) {
                b.signerPrivateKey(signer(n));
            } else {
                RecipientPrivateKey r = recipient(n);
                b.recipientPrivateKey(r);
                if (k.entry().get("psk") != null) {
                    b.preSharedKey(r.keyId(), PreSharedKey.of(hex(k.entry(), "psk")));
                }
            }
        }
        return b.build();
    }

    static KeyId keyId(String name) {
        return KEYS.get(name).signer() ? signer(name).keyId() : recipient(name).keyId();
    }

    @Test
    void keysFileIsConsistent() {
        for (FileKey k : KEYS.values()) {
            if (k.signer()) {
                SignerPrivateKey s = signer(k.name());
                assertEquals(Json.string(k.entry(), "public_key"), Bytes.hex(s.publicKey().encoded()), k.name());
                assertEquals(Json.string(k.entry(), "key_id"), s.keyId().toHex(), k.name());
            } else {
                RecipientPrivateKey r = recipient(k.name());
                assertEquals(Json.string(k.entry(), "public_key"), Bytes.hex(r.publicKey().encoded()), k.name());
                assertEquals(Json.string(k.entry(), "key_id"), r.keyId().toHex(), k.name());
            }
        }
    }

    // ------------------------------------------------------------------ known-answer

    @TestFactory
    Stream<DynamicTest> knownAnswerVectors() throws IOException {
        return vectors("kat.json").stream().map(v -> DynamicTest.dynamicTest(Json.string(v, "id"), () -> kat(v)));
    }

    @SuppressWarnings("unchecked")
    static void kat(Map<String, Object> v) throws IOException {
        byte[] object = hex(v, "object");
        byte[] pt = hex(v, "plaintext");
        Policy policy = VectorGenerator.policy(Json.string(v, "policy"));

        // Decrypt.
        try (DecryptingInputStream in = Decryptor.builder(provider(names(v, "decrypt_with"))).policy(policy).build()
                .decrypt(new java.io.ByteArrayInputStream(object))) {
            assertArrayEquals(pt, in.readAllBytes());
            assertTrue(in.isComplete());
            if (v.get("signer") != null) {
                assertEquals(keyId(Json.string(v, "signer")), in.verifiedSigner().orElseThrow());
            }
        }

        // The same through a source that returns only a few bytes per read.
        try (DecryptingInputStream in = Decryptor.builder(provider(names(v, "decrypt_with"))).policy(policy).build()
                .decrypt(new TrickleInputStream(object))) {
            assertArrayEquals(pt, in.readAllBytes());
        }

        // Re-encrypt from the recorded inputs: byte for byte.
        Map<String, Object> inputs = Json.object(v, "inputs");
        List<byte[]> bytes = new ArrayList<>(List.of(hex(inputs, "object_id"), hex(inputs, "dek")));
        if (inputs.get("signature_rnd") != null) {
            bytes.add(hex(inputs, "signature_rnd"));
        }
        List<byte[]> ikme = new ArrayList<>();
        for (Object o : Json.array(inputs, "stanza_ikme")) {
            ikme.add(Bytes.unhex((String) o));
        }
        List<String> writerKeys = new ArrayList<>(names(v, "recipients"));
        if (v.get("signer") != null) {
            writerKeys.add(Json.string(v, "signer"));
        }
        List<Extension> extensions = new ArrayList<>();
        for (Object o : Json.array(v, "extensions")) {
            Map<String, Object> e = Json.asObject(o);
            extensions.add(new Extension((int) Json.integer(e, "number"), Json.bool(e, "critical"), hex(e, "value")));
        }
        Encryptor.Builder b = Encryptor.builder(provider(writerKeys))
                .recipients(names(v, "recipients").stream().map(VectorTest::keyId).toList())
                .chunkSizeExp((int) Json.integer(v, "chunk_size_exp"))
                .extensions(extensions)
                .allowTestOnlySuites(true)
                .randomSource(ScriptedRandomSource.replaying(bytes, ikme));
        if (v.get("signer") != null) {
            b.signer(keyId(Json.string(v, "signer")));
        }
        assertArrayEquals(object, b.build().encrypt(pt), "re-encryption from the recorded inputs");

        // Intermediate values of spec section 6.
        Map<String, Object> im = Json.object(v, "intermediates");
        byte[] objectId = hex(inputs, "object_id");
        byte[] dek = hex(inputs, "dek");
        HeaderInfo info = Inspector.inspect(object);
        byte[] oc = KeySchedule.objectContext(info.contentSuite().id(), objectId, info.chunkSizeExp());
        assertEquals(Json.string(im, "object_context"), Bytes.hex(oc));
        assertEquals(Json.string(im, "object_context_hash"), Bytes.hex(KeySchedule.objectContextHash(oc)));
        assertEquals(Json.string(im, "stanza_info"), Bytes.hex(KeySchedule.stanzaInfo(KeySchedule.objectContextHash(oc))));
        assertEquals(Json.string(im, "k_hdr"), Bytes.hex(KeySchedule.headerKey(dek, objectId, 0, 48)));
        assertEquals(Json.string(im, "k_body"), Bytes.hex(KeySchedule.bodyKey(dek, objectId, info.contentSuite().id(), 32)));
        assertEquals(Json.integer(im, "header_length"), info.headerLength());
        assertEquals(Json.string(im, "header_mac"),
                Bytes.hex(java.util.Arrays.copyOfRange(object, info.headerLength() - 48, info.headerLength())));
        assertEquals(Json.integer(v, "chunk_size_exp"), info.chunkSizeExp());
    }

    // ------------------------------------------------------------------ negative

    @TestFactory
    Stream<DynamicTest> negativeVectors() throws IOException {
        return vectors("negative.json").stream().map(v -> DynamicTest.dynamicTest(Json.string(v, "id"), () -> {
            Decryptor d = Decryptor.builder(provider(names(v, "decrypt_with")))
                    .policy(VectorGenerator.policy(Json.string(v, "policy"))).build();
            PostException e = assertThrows(PostException.class, () -> d.decrypt(hex(v, "object")));
            assertEquals(Json.string(v, "expected_error"), e.vectorName());
            assertEquals(null, e.getCause());
            // The same through a source that returns only a few bytes per read.
            PostException t = assertThrows(PostException.class, () -> {
                try (DecryptingInputStream in = d.decrypt(new TrickleInputStream(hex(v, "object")))) {
                    in.readAllBytes();
                }
            });
            assertEquals(Json.string(v, "expected_error"), t.vectorName());
        }));
    }

    // ------------------------------------------------------------------ upgrade

    @TestFactory
    Stream<DynamicTest> upgradeVectors() throws IOException {
        return vectors("upgrade.json").stream().map(v -> DynamicTest.dynamicTest(Json.string(v, "id"), () -> {
            byte[] pt = hex(v, "plaintext");
            byte[] source = hex(v, "source");
            byte[] expected = hex(v, "expected");
            List<String> decryptWith = names(v, "decrypt_with");
            List<String> newRecipients = names(v, "new_recipients");
            String signer = (String) v.get("signer");

            assertArrayEquals(pt, Decryptor.builder(provider(decryptWith))
                    .policy(VectorGenerator.policy(Json.string(v, "source_policy"))).build().decrypt(source));
            List<String> readers = new ArrayList<>(List.of(newRecipients.get(0)));
            if (signer != null) {
                readers.add(signer);
            }
            assertArrayEquals(pt, Decryptor.builder(provider(readers))
                    .policy(VectorGenerator.policy(Json.string(v, "expected_policy"))).build().decrypt(expected));

            Map<String, Object> inputs = Json.object(v, "inputs");
            List<byte[]> ikme = new ArrayList<>();
            for (Object o : Json.array(inputs, "stanza_ikme")) {
                ikme.add(Bytes.unhex((String) o));
            }
            List<byte[]> bytes = inputs.get("signature_rnd") == null ? List.of() : List.of(hex(inputs, "signature_rnd"));
            List<String> all = new ArrayList<>(decryptWith);
            all.addAll(newRecipients);
            if (signer != null && !all.contains(signer)) {
                all.add(signer);
            }
            byte[] rewrapped = Upgrader.builder(provider(all))
                    .sourcePolicy(VectorGenerator.policy(Json.string(v, "source_policy")))
                    .randomSource(ScriptedRandomSource.replaying(bytes, ikme)).build()
                    .rewrap(source, newRecipients.stream().map(VectorTest::keyId).toList(),
                            signer == null ? null : keyId(signer));
            assertArrayEquals(expected, rewrapped, "re-wrap from the recorded inputs");

            // The content header and the body are unchanged.
            HeaderInfo before = Inspector.inspect(source);
            HeaderInfo after = Inspector.inspect(expected);
            assertEquals(before.objectIdHex(), after.objectIdHex());
            assertEquals(before.extensions(), after.extensions());
            assertFalse(after.recipients().isEmpty());
            int sourceFooter = before.signature().map(x -> x.suite().signatureLength()).orElse(0);
            int expectedFooter = after.signature().map(x -> x.suite().signatureLength()).orElse(0);
            assertArrayEquals(
                    java.util.Arrays.copyOfRange(source, before.headerLength(), source.length - sourceFooter),
                    java.util.Arrays.copyOfRange(expected, after.headerLength(), expected.length - expectedFooter),
                    "body copied byte for byte");
        }));
    }
}
