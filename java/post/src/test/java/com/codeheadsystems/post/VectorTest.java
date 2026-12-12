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

    static final KeysFile KEYS;

    static {
        try {
            KEYS = KeysFile.load(DIR.resolve("keys.json"), DIR.resolve("trial/keys.json"));
        } catch (IOException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    static RecipientPrivateKey recipient(String name) {
        return KEYS.recipient(name);
    }

    static SignerPrivateKey signer(String name) {
        return KEYS.signer(name);
    }

    static LocalKeyProvider provider(List<String> names) {
        return KEYS.provider(names);
    }

    static KeyId keyId(String name) {
        return KEYS.keyId(name);
    }

    @Test
    void keysFileIsConsistent() {
        for (KeysFile.Entry k : KEYS.entries()) {
            if (k.signer()) {
                SignerPrivateKey s = signer(k.name());
                assertEquals(Json.string(k.fields(), "public_key"), Bytes.hex(s.publicKey().encoded()), k.name());
                assertEquals(Json.string(k.fields(), "key_id"), s.keyId().toHex(), k.name());
            } else {
                RecipientPrivateKey r = recipient(k.name());
                assertEquals(Json.string(k.fields(), "public_key"), Bytes.hex(r.publicKey().encoded()), k.name());
                assertEquals(Json.string(k.fields(), "key_id"), r.keyId().toHex(), k.name());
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
        FormatVersion format = FormatVersion.fromMajor((int) Json.integer(v, "format_major")).orElseThrow();
        Encryptor.Builder b = Encryptor.builder(provider(writerKeys))
                .recipients(names(v, "recipients").stream().map(VectorTest::keyId).toList())
                .chunkSizeExp((int) Json.integer(v, "chunk_size_exp"))
                .formatVersion(format)
                .extensions(extensions)
                .writeFixtures(true)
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
        assertEquals(format.major(), info.formatMajor());
        assertEquals(Json.string(im, "k_hdr"), Bytes.hex(KeySchedule.headerKey(dek, objectId, format.major(), 48)));
        assertEquals(Json.string(im, "k_body"), Bytes.hex(KeySchedule.bodyKey(dek, objectId, info.contentSuite().id(), 32)));
        assertEquals(Json.integer(im, "header_length"), info.headerLength());
        assertEquals(Json.string(im, "header_mac"),
                Bytes.hex(java.util.Arrays.copyOfRange(object, info.headerLength() - 48, info.headerLength())));
        assertEquals(Json.integer(v, "chunk_size_exp"), info.chunkSizeExp());
    }

    // ------------------------------------------------------------------ negative

    @TestFactory
    Stream<DynamicTest> negativeVectors() throws IOException {
        return vectors("negative.json").stream()
                .map(v -> DynamicTest.dynamicTest(Json.string(v, "id"), () -> negative(v)));
    }

    static void negative(Map<String, Object> v) {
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
    }

    // ------------------------------------------------------------------ trial suites (spec 15.3)

    /** Every file in vectors/trial/ except keys.json: known-answer, negative and upgrade vectors of one trial suite. */
    @TestFactory
    Stream<DynamicTest> trialVectors() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        try (Stream<Path> files = Files.list(DIR.resolve("trial"))) {
            for (Path f : files.sorted().filter(f -> !f.getFileName().toString().equals("keys.json")).toList()) {
                Map<String, Object> file = load("trial/" + f.getFileName());
                assertEquals("post-trial", Json.string(file, "format"));
                for (Object o : Json.array(file, "kat")) {
                    Map<String, Object> v = Json.asObject(o);
                    tests.add(DynamicTest.dynamicTest(Json.string(v, "id"), () -> {
                        kat(v);
                        // The Inspector reports the trial suite with its tier, state and pinned revision.
                        HeaderInfo info = Inspector.inspect(hex(v, "object"));
                        HeaderInfo.TrialSuiteInfo t = info.trialSuites().stream()
                                .filter(x -> x.suite().equals(Json.string(file, "suite"))).findFirst().orElseThrow();
                        assertFalse(t.upstreamRevision().isEmpty());
                        assertFalse(t.reviewDate().isEmpty());
                    }));
                }
                for (Object o : Json.array(file, "negative")) {
                    Map<String, Object> v = Json.asObject(o);
                    tests.add(DynamicTest.dynamicTest(Json.string(v, "id"), () -> negative(v)));
                }
                for (Object o : Json.array(file, "upgrade")) {
                    Map<String, Object> v = Json.asObject(o);
                    tests.add(DynamicTest.dynamicTest(Json.string(v, "id"), () -> upgrade(v)));
                }
            }
        }
        assertFalse(tests.isEmpty());
        return tests.stream();
    }

    // ------------------------------------------------------------------ upgrade

    @TestFactory
    Stream<DynamicTest> upgradeVectors() throws IOException {
        return vectors("upgrade.json").stream().map(v -> DynamicTest.dynamicTest(Json.string(v, "id"), () -> upgrade(v)));
    }

    static List<byte[]> ikme(Map<String, Object> inputs) {
        List<byte[]> ikme = new ArrayList<>();
        if (inputs.get("stanza_ikme") != null) {
            for (Object o : Json.array(inputs, "stanza_ikme")) {
                ikme.add(Bytes.unhex((String) o));
            }
        }
        return ikme;
    }

    static void upgrade(Map<String, Object> v) throws IOException {
        byte[] pt = hex(v, "plaintext");
        byte[] source = hex(v, "source");
        byte[] expected = hex(v, "expected");
        String operation = Json.string(v, "operation");
        List<String> decryptWith = names(v, "decrypt_with");
        String signer = (String) v.get("signer");

        // Both objects read back (spec section 15.1).
        assertArrayEquals(pt, Decryptor.builder(provider(decryptWith))
                .policy(VectorGenerator.policy(Json.string(v, "source_policy"))).build().decrypt(source));
        assertArrayEquals(pt, Decryptor.builder(provider(names(v, "expected_with")))
                .policy(VectorGenerator.policy(Json.string(v, "expected_policy"))).build().decrypt(expected));

        // Rebuild expected byte for byte from the recorded inputs.
        Map<String, Object> inputs = Json.object(v, "inputs");
        List<String> all = new ArrayList<>(decryptWith);
        if (v.get("new_recipients") != null) {
            for (String r : names(v, "new_recipients")) {
                if (!all.contains(r)) {
                    all.add(r);
                }
            }
        }
        if (signer != null && !all.contains(signer)) {
            all.add(signer);
        }
        KeyId signerId = signer == null ? null : keyId(signer);
        Upgrader.Builder up = Upgrader.builder(provider(all))
                .sourcePolicy(VectorGenerator.policy(Json.string(v, "source_policy")));
        byte[] rebuilt;
        switch (operation) {
            case "rewrap" -> {
                List<byte[]> bytes = inputs.get("signature_rnd") == null ? List.of() : List.of(hex(inputs, "signature_rnd"));
                rebuilt = up.randomSource(ScriptedRandomSource.replaying(bytes, ikme(inputs))).build()
                        .rewrap(source, names(v, "new_recipients").stream().map(VectorTest::keyId).toList(), signerId);
            }
            case "transform" -> {
                List<byte[]> bytes = inputs.get("signature_rnd") == null ? List.of() : List.of(hex(inputs, "signature_rnd"));
                FormatVersion target = FormatVersion.fromMajor((int) Json.integer(v, "target_format_major")).orElseThrow();
                rebuilt = up.randomSource(ScriptedRandomSource.replaying(bytes, List.of())).allowTestOnlySuites(true)
                        .build().transform(source, target, signerId);
            }
            case "reencrypt" -> {
                List<byte[]> bytes = new ArrayList<>(List.of(hex(inputs, "object_id"), hex(inputs, "dek")));
                if (inputs.get("signature_rnd") != null) {
                    bytes.add(hex(inputs, "signature_rnd"));
                }
                Encryptor.Builder target = Encryptor.builder(provider(all))
                        .recipients(names(v, "new_recipients").stream().map(VectorTest::keyId).toList())
                        .contentSuite(ContentSuite.fromId(id(v, "content_suite")).orElseThrow())
                        .chunkSizeExp((int) Json.integer(v, "chunk_size_exp"))
                        .formatVersion(FormatVersion.fromMajor((int) Json.integer(v, "target_format_major")).orElseThrow())
                        .allowTestOnlySuites(true)
                        .randomSource(ScriptedRandomSource.replaying(bytes, ikme(inputs)));
                if (signerId != null) {
                    target.signer(signerId);
                }
                rebuilt = up.build().reencrypt(source, target.build());
            }
            default -> throw new IllegalArgumentException("unknown operation " + operation);
        }
        assertArrayEquals(expected, rebuilt, operation + " from the recorded inputs");

        HeaderInfo before = Inspector.inspect(source);
        HeaderInfo after = Inspector.inspect(expected);
        assertEquals(before.extensions(), after.extensions(), "extensions are kept");
        int sourceFooter = before.signature().map(x -> x.suite().signatureLength()).orElse(0);
        int expectedFooter = after.signature().map(x -> x.suite().signatureLength()).orElse(0);
        byte[] bodyBefore = java.util.Arrays.copyOfRange(source, before.headerLength(), source.length - sourceFooter);
        byte[] bodyAfter = java.util.Arrays.copyOfRange(expected, after.headerLength(), expected.length - expectedFooter);
        switch (operation) {
            case "rewrap" -> {
                assertEquals(before.objectIdHex(), after.objectIdHex());
                assertEquals(before.formatMajor(), after.formatMajor());
                assertArrayEquals(bodyBefore, bodyAfter, "body copied byte for byte");
            }
            case "transform" -> {
                assertEquals(before.objectIdHex(), after.objectIdHex());
                assertEquals(Json.integer(v, "target_format_major"), after.formatMajor());
                assertEquals(before.recipients(), after.recipients());
                // Content header and stanzas byte for byte: they end where the signature declaration starts.
                int sourceDecl = before.signature().map(x -> 3 + x.signerKeyId().length()).orElse(2);
                int expectedDecl = after.signature().map(x -> 3 + x.signerKeyId().length()).orElse(2);
                assertArrayEquals(java.util.Arrays.copyOfRange(source, 6, before.headerLength() - 48 - sourceDecl),
                        java.util.Arrays.copyOfRange(expected, 6, after.headerLength() - 48 - expectedDecl));
                assertArrayEquals(bodyBefore, bodyAfter, "body copied byte for byte");
            }
            case "reencrypt" -> {
                assertFalse(before.objectIdHex().equals(after.objectIdHex()), "a new object_id");
                assertEquals(Json.integer(v, "target_format_major"), after.formatMajor());
                assertEquals(Json.integer(v, "chunk_size_exp"), after.chunkSizeExp());
            }
            default -> throw new IllegalArgumentException(operation);
        }
    }

    static int id(Map<String, Object> e, String key) {
        return Integer.parseInt(Json.string(e, key).substring(2), 16);
    }
}
