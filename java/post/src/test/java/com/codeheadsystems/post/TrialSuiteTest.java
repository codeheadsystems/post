// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The trial-suite rules of ADR 0057 and ADR 0059, shown with S-0x0002
 * (SLH-DSA-SHAKE-256s): who may write it, which policies admit it, and what
 * the Inspector reports. The vectors in vectors/trial/ cover the wire.
 */
class TrialSuiteTest {

    private static final TestKeys KEYS = new TestKeys();
    private static byte[] signed;

    @BeforeAll
    static void writeOne() throws Exception {
        signed = Encryptor.builder(KEYS.provider(List.of("alice-w0001", "tess-s0002")))
                .recipients(List.of(KEYS.keyId("alice-w0001")))
                .signer(KEYS.keyId("tess-s0002"))
                .allowTestOnlySuites(true)
                .build()
                .encrypt("trial".getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] read(Policy policy, String... keys) throws Exception {
        return Decryptor.builder(KEYS.provider(List.of(keys))).policy(policy).build().decrypt(signed);
    }

    @Test
    void registryEntry() {
        SignatureSuite s = SignatureSuite.SLH_DSA_SHAKE_256S;
        assertEquals(0x0002, s.id());
        assertEquals("SLH-DSA-SHAKE-256s", s.registryName());
        assertEquals(SuiteState.PROPOSED, s.state());
        assertEquals(SuiteTier.CORE, s.tier());
        assertTrue(s.upstreamRevision().orElseThrow().startsWith("FIPS 205"));
        assertEquals(64, s.publicKeyLength());
        assertEquals(96, s.privateKeyLength());
        assertEquals(29792, s.signatureLength());
        // Released suites carry no trial metadata.
        assertTrue(SignatureSuite.ML_DSA_87.upstreamRevision().isEmpty());
        assertEquals(SuiteTier.CORE, WrapSuite.MLKEM1024_P384_BASE.tier());
    }

    @Test
    void productionWritersRefuseTheTrialSuite() {
        Encryptor.Builder b = Encryptor.builder(KEYS.provider(List.of("alice-w0001", "tess-s0002")))
                .recipients(List.of(KEYS.keyId("alice-w0001")))
                .signer(KEYS.keyId("tess-s0002"));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> b.build().encrypt(new byte[1]));
        assertTrue(e.getMessage().contains("test only"), e.getMessage());
    }

    @Test
    void productionUpgradersRefuseToSignWithTheTrialSuite() throws Exception {
        byte[] plain = Encryptor.builder(KEYS.provider(List.of("alice-w0001")))
                .recipients(List.of(KEYS.keyId("alice-w0001"))).build().encrypt(new byte[10]);
        Upgrader up = Upgrader.builder(KEYS.provider(List.of("alice-w0001", "bob-w0001", "tess-s0002"))).build();
        assertThrows(IllegalArgumentException.class,
                () -> up.rewrap(plain, List.of(KEYS.keyId("bob-w0001")), KEYS.keyId("tess-s0002")));
    }

    @Test
    void onlyAnAllowListEntryAdmitsIt() throws Exception {
        for (Policy p : List.of(Policy.defaults(), Policy.strict(), Policy.cnsa(), Policy.upgradeSource(),
                Policy.builder().optionalTier(true).build(),
                Policy.builder().allowExperimental(true).minimumSecurityClass(1).build(),
                Policy.upgradeSource().toBuilder().optionalTier(true).build(),
                // Naming another suite admits only that suite.
                Policy.builder().allowSuite(WrapSuite.MLKEM1024_P384_BASE).build())) {
            PostPolicyException e = assertThrows(PostPolicyException.class, () -> read(p, "alice-w0001", "tess-s0002"));
            assertEquals("policy", e.vectorName());
        }
        Policy allow = Policy.builder().allowSuite(SignatureSuite.SLH_DSA_SHAKE_256S).build();
        assertArrayEquals("trial".getBytes(StandardCharsets.UTF_8), read(allow, "alice-w0001", "tess-s0002"));
        // The allowed-set check still applies: the CNSA profile lists only S-0x0001.
        Policy cnsaAllow = Policy.cnsa().toBuilder().allowSuite(SignatureSuite.SLH_DSA_SHAKE_256S).build();
        assertThrows(PostPolicyException.class, () -> read(cnsaAllow, "alice-w0001", "tess-s0002"));
    }

    @Test
    void anAdmittedSignatureIsVerified() throws Exception {
        Policy allow = Policy.builder().allowSuite(SignatureSuite.SLH_DSA_SHAKE_256S).requireSignature(true).build();
        try (DecryptingInputStream in = Decryptor.builder(KEYS.provider(List.of("alice-w0001", "tess-s0002")))
                .policy(allow).build().decrypt(new java.io.ByteArrayInputStream(signed))) {
            in.readAllBytes();
            assertEquals(KEYS.keyId("tess-s0002"), in.verifiedSigner().orElseThrow());
        }
        byte[] tampered = signed.clone();
        tampered[tampered.length - 1] ^= 0x01;
        assertThrows(PostAuthenticationException.class, () -> Decryptor.builder(
                KEYS.provider(List.of("alice-w0001", "tess-s0002"))).policy(allow).build().decrypt(tampered));
    }

    @Test
    void theInspectorReportsTierStateAndRevision() throws Exception {
        HeaderInfo info = Inspector.inspect(signed);
        assertEquals(List.of(new HeaderInfo.TrialSuiteInfo("S-0x0002", "SLH-DSA-SHAKE-256s", SuiteTier.CORE,
                SuiteState.PROPOSED, "FIPS 205 (2024-08-13), SLH-DSA-SHAKE-256s, pure, with context", "2026-12-12")),
                info.trialSuites());
        byte[] plain = Encryptor.builder(KEYS.provider(List.of("alice-w0001")))
                .recipients(List.of(KEYS.keyId("alice-w0001"))).build().encrypt(new byte[1]);
        assertTrue(Inspector.inspect(plain).trialSuites().isEmpty());
    }

    @Test
    void jwksOfTheTrialSuiteReadLikeMlDsaOnes() throws Exception {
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
