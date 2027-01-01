// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * S-0x0002 (SLH-DSA-SHAKE-256s) as an Active suite (ADR 0059, ADR 0061): who
 * writes it, which policies admit it, and what the Inspector reports. The
 * vectors in vectors/s-0x0002.json cover the wire; the trial-suite rule, which
 * no longer applies to it, is tested in {@link SuiteAdmissionTest}.
 */
class SlhDsaSuiteTest {

    private static final TestKeys KEYS = new TestKeys();
    private static final byte[] PLAINTEXT = "archive".getBytes(StandardCharsets.UTF_8);
    private static byte[] signed;

    /** Written as an application would: no test-only switch. */
    @BeforeAll
    static void writeOne() throws Exception {
        signed = Encryptor.builder(KEYS.provider(List.of("alice-w0001", "tess-s0002")))
                .recipients(List.of(KEYS.keyId("alice-w0001")))
                .signer(KEYS.keyId("tess-s0002"))
                .build()
                .encrypt(PLAINTEXT);
    }

    private static byte[] read(byte[] object, Policy policy, String... keys) throws Exception {
        return Decryptor.builder(KEYS.provider(List.of(keys))).policy(policy).build().decrypt(object);
    }

    private static void assertVerifies(byte[] object, Policy policy, String recipient, String signer)
            throws Exception {
        try (DecryptingInputStream in = Decryptor.builder(KEYS.provider(List.of(recipient, signer)))
                .policy(policy).build().decrypt(new ByteArrayInputStream(object))) {
            assertArrayEquals(PLAINTEXT, in.readAllBytes());
            assertEquals(KEYS.keyId(signer), in.verifiedSigner().orElseThrow());
        }
    }

    @Test
    void registryEntry() {
        SignatureSuite s = SignatureSuite.SLH_DSA_SHAKE_256S;
        assertEquals(0x0002, s.id());
        assertEquals("SLH-DSA-SHAKE-256s", s.registryName());
        assertEquals(SuiteState.ACTIVE, s.state());
        assertEquals(SuiteTier.CORE, s.tier());
        assertFalse(s.isDefault());
        // Its provenance stays available now that it is no trial suite.
        assertEquals("FIPS 205 (2024-08-13), SLH-DSA-SHAKE-256s, pure, with context",
                s.upstreamRevision().orElseThrow());
        assertEquals(64, s.publicKeyLength());
        assertEquals(96, s.privateKeyLength());
        assertEquals(29792, s.signatureLength());
        assertTrue(SignatureSuite.ML_DSA_87.isDefault());
        assertTrue(SignatureSuite.ML_DSA_87.upstreamRevision().isEmpty());
        assertEquals(SuiteTier.CORE, WrapSuite.MLKEM1024_P384_BASE.tier());
    }

    @Test
    void productionUpgradersSignWithItAndReadIt() throws Exception {
        byte[] plain = Encryptor.builder(KEYS.provider(List.of("alice-w0001")))
                .recipients(List.of(KEYS.keyId("alice-w0001"))).build().encrypt(PLAINTEXT);
        Upgrader up = Upgrader.builder(
                KEYS.provider(List.of("alice-w0001", "bob-w0001", "tess-s0002", "sam-s0001"))).build();
        List<KeyId> bob = List.of(KEYS.keyId("bob-w0001"));
        Policy required = Policy.builder().requireSignature(true).build();
        // A new signature, and a source signature replaced by ML-DSA-87.
        assertVerifies(up.rewrap(plain, bob, KEYS.keyId("tess-s0002")), required, "bob-w0001", "tess-s0002");
        assertVerifies(up.rewrap(signed, bob, KEYS.keyId("sam-s0001")), required, "bob-w0001", "sam-s0001");
    }

    /** Every policy but cnsa admits it, and naming it with {@code allowSuite} changes nothing. */
    @Test
    void everyPolicyButCnsaAdmitsAndVerifiesIt() throws Exception {
        byte[] tampered = signed.clone();
        tampered[tampered.length - 1] ^= 0x01;
        for (Policy base : List.of(Policy.defaults(), Policy.strict(), Policy.upgradeSource(),
                Policy.builder().requireSignature(true).build(),
                Policy.builder().optionalTier(true).build(),
                Policy.builder().allowExperimental(true).minimumSecurityClass(3).build(),
                // Naming another suite does not exclude it.
                Policy.builder().allowSuite(WrapSuite.MLKEM1024_P384_BASE).build())) {
            for (Policy p : List.of(base, named(base))) {
                assertVerifies(signed, p, "alice-w0001", "tess-s0002");
                assertThrows(PostAuthenticationException.class,
                        () -> read(tampered, p, "alice-w0001", "tess-s0002"));
            }
        }
        // These list or accept other suites only, and allowSuite does not lift that.
        for (Policy base : List.of(Policy.cnsa(),
                Policy.builder().signatureSuites(Set.of(SignatureSuite.ML_DSA_87)).build(),
                Policy.builder().allowedStates(Set.of(SuiteState.DEPRECATED)).build())) {
            for (Policy p : List.of(base, named(base))) {
                PostPolicyException e = assertThrows(PostPolicyException.class,
                        () -> read(signed, p, "alice-w0001", "tess-s0002"));
                assertEquals("policy", e.vectorName());
            }
        }
    }

    private static Policy named(Policy base) {
        return base.toBuilder().allowSuite(SignatureSuite.SLH_DSA_SHAKE_256S).build();
    }

    @Test
    void theInspectorDoesNotListItAsATrialSuite() throws Exception {
        HeaderInfo info = Inspector.inspect(signed);
        assertEquals(List.of(), info.trialSuites());
        HeaderInfo.SignatureInfo signature = info.signature().orElseThrow();
        assertEquals(KEYS.keyId("tess-s0002"), signature.signerKeyId());
        assertEquals(SignatureSuite.SLH_DSA_SHAKE_256S, signature.suite());
        assertTrue(signature.suite().upstreamRevision().isPresent());
        assertEquals("2026-12-12", signature.suite().reviewDate().orElseThrow());
    }

    @Test
    void jwksReadLikeMlDsaOnes() throws Exception {
        SignerPrivateKey key = KEYS.signer("tess-s0002").key();
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String pub = b64.encodeToString(key.publicKey().encoded());
        String kid = b64.encodeToString(key.keyId().raw());
        String common = "\"kty\":\"AKP\",\"alg\":\"SLH-DSA-SHAKE-256s\",\"use\":\"sig\",\"pub\":\"" + pub
                + "\",\"kid\":\"" + kid + "\"";
        SignerPublicKey pk = SignerPublicKey.fromJwk(("{" + common + "}").getBytes(StandardCharsets.UTF_8));
        assertArrayEquals(key.publicKey().encoded(), pk.encoded());
        String priv = b64.encodeToString(key.seed());
        SignerPrivateKey sk = SignerPrivateKey.fromJwk(("{" + common + ",\"priv\":\"" + priv + "\"}")
                .getBytes(StandardCharsets.UTF_8));
        assertEquals(key.keyId(), sk.keyId());
        // A seed that derives another public key is rejected.
        byte[] other = key.seed();
        other[0] ^= 0x01;
        String bad = "{" + common + ",\"priv\":\"" + b64.encodeToString(other) + "\"}";
        assertThrows(PostFormatException.class, () -> SignerPrivateKey.fromJwk(bad.getBytes(StandardCharsets.UTF_8)));
    }
}
