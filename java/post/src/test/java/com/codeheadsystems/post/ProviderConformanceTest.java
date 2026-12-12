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
import java.security.SecureRandom;
import java.security.SecureRandomSpi;
import java.util.List;
import java.util.Map;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.crypto.hpke.HPKEContext;
import org.bouncycastle.crypto.hpke.HPKEContextWithEncapsulation;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.GCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.util.Arrays;
import org.junit.jupiter.api.Test;

/**
 * Checks the pinned Bouncy Castle release against upstream vectors (ADR 0022):
 * HPKE with post-quantum KEMs (draft-ietf-hpke-pq-05), the HPKE PSK key
 * schedule (RFC 9180), PSK mode for post's KEMs (three-implementation
 * agreement), ML-DSA-87 (NIST ACVP), and HKDF-SHA-384, HMAC-SHA-384 and
 * AES-256-GCM (Wycheproof). A Bouncy Castle upgrade lands only if this passes.
 */
class ProviderConformanceTest {

    static Map<String, Object> resource(String name) throws IOException {
        Path file = Path.of(System.getProperty("post.provider.vectors.dir"), name);
        return Json.asObject(Json.parse(Files.readString(file, StandardCharsets.UTF_8)));
    }

    static byte[] hex(Map<String, Object> m, String key) {
        Object v = m.get(key);
        return v == null ? new byte[0] : Bytes.unhex((String) v);
    }

    static List<Object> list(Map<String, Object> m, String key) {
        return Json.array(m, key);
    }

    static WrapSuite suiteFor(int kem) {
        return switch (kem) {
            case 0x42 -> WrapSuite.MLKEM1024_BASE;
            case 0x51 -> WrapSuite.MLKEM1024_P384_BASE;
            case 0x50 -> WrapSuite.TEST_MLKEM768_P256_BASE;
            default -> throw new IllegalArgumentException();
        };
    }

    @Test
    void hpkePostQuantumKemsMatchDraft05() throws Exception {
        for (Object o : list(resource("hpke-pq-05.json"), "vectors")) {
            Map<String, Object> t = Json.asObject(o);
            int kem = (int) Json.integer(t, "kem_id");
            HPKE hpke = new HPKE(HPKE.mode_base, (short) kem, (short) Json.integer(t, "kdf_id"),
                    (short) Json.integer(t, "aead_id"));
            AsymmetricCipherKeyPair kp = hpke.deriveKeyPair(hex(t, "ikmR"));
            assertArrayEquals(hex(t, "skRm"), hpke.serializePrivateKey(kp.getPrivate()), "DeriveKeyPair sk " + kem);
            assertArrayEquals(hex(t, "pkRm"), hpke.serializePublicKey(kp.getPublic()), "DeriveKeyPair pk " + kem);
            HPKEContextWithEncapsulation s = hpke.setupBaseS(hpke.deserializePublicKey(hex(t, "pkRm")), hex(t, "info"),
                    hex(t, "ikmE"));
            assertArrayEquals(hex(t, "enc"), s.getEncapsulation(), "EncapDerand " + kem);
            HPKEContext r = hpke.setupBaseR(hex(t, "enc"), hpke.deserializePrivateKey(hex(t, "skRm"), null), hex(t, "info"));
            for (Object e : list(t, "encryptions")) {
                Map<String, Object> enc = Json.asObject(e);
                assertArrayEquals(hex(enc, "ct"), s.seal(hex(enc, "aad"), hex(enc, "pt")), "seal " + kem);
                assertArrayEquals(hex(enc, "pt"), r.open(hex(enc, "aad"), hex(enc, "ct")), "open " + kem);
            }
            for (Object e : list(t, "exports")) {
                Map<String, Object> x = Json.asObject(e);
                assertArrayEquals(hex(x, "exported_value"), r.export(hex(x, "exporter_context"), (int) Json.integer(x, "L")));
            }

            // The library's own wrapper, through its production entry points, gives the same enc and opens the
            // draft's first ciphertext.
            WrapSuite suite = suiteFor(kem);
            Map<String, Object> e0 = Json.asObject(list(t, "encryptions").get(0));
            ScriptedRandomSource rs = ScriptedRandomSource.replaying(List.of(), List.of(hex(t, "ikmE")));
            HpkeOps.Sealed sealed = HpkeOps.seal(suite, HpkeOps.publicKey(suite, hex(t, "pkRm")), hex(t, "info"),
                    hex(e0, "aad"), hex(e0, "pt"), null, null, rs);
            assertArrayEquals(hex(t, "enc"), sealed.enc(), "HpkeOps enc " + kem);
            assertArrayEquals(hex(e0, "ct"), sealed.sealedDek(), "HpkeOps ct " + kem);
            assertArrayEquals(hex(e0, "pt"), HpkeOps.open(suite, HpkeOps.keyPair(suite, hex(t, "skRm")), hex(t, "enc"),
                    hex(t, "info"), hex(e0, "aad"), hex(e0, "ct"), null, null), "HpkeOps open " + kem);
        }
    }

    @Test
    void hpkePskKeyScheduleMatchesRfc9180() throws Exception {
        int count = 0;
        for (Object o : list(resource("rfc9180-psk.json"), "vectors")) {
            Map<String, Object> t = Json.asObject(o);
            HPKE hpke = new HPKE(HPKE.mode_psk, (short) Json.integer(t, "kem_id"), (short) Json.integer(t, "kdf_id"),
                    (short) Json.integer(t, "aead_id"));
            AsymmetricCipherKeyPair kp = hpke.deriveKeyPair(hex(t, "ikmR"));
            assertArrayEquals(hex(t, "pkRm"), hpke.serializePublicKey(kp.getPublic()));
            HPKEContext r = hpke.setupPSKR(hex(t, "enc"), kp, hex(t, "info"), hex(t, "psk"), hex(t, "psk_id"));
            for (Object e : list(t, "encryptions")) {
                Map<String, Object> enc = Json.asObject(e);
                assertArrayEquals(hex(enc, "pt"), r.open(hex(enc, "aad"), hex(enc, "ct")));
            }
            for (Object e : list(t, "exports")) {
                Map<String, Object> x = Json.asObject(e);
                assertArrayEquals(hex(x, "exported_value"), r.export(hex(x, "exporter_context"), (int) Json.integer(x, "L")));
            }
            count++;
        }
        assertTrue(count >= 24, "expected the RFC 9180 PSK vectors");
    }

    @Test
    void hpkePskModeForPostKemsMatchesTheCrossCheck() throws Exception {
        for (Object o : list(resource("hpke-psk-cross-check.json"), "vectors")) {
            Map<String, Object> t = Json.asObject(o);
            int kem = (int) Json.integer(t, "kem_id");
            HPKE hpke = new HPKE(HPKE.mode_psk, (short) kem, (short) 2, (short) 2);
            // Sender, with the encapsulation randomness pinned the way the library's tests pin it.
            ScriptedRandomSource rs = ScriptedRandomSource.replaying(List.of(), List.of(hex(t, "ikmE")));
            HPKEContextWithEncapsulation s = rs.encapsulate(suiteFor(kem),
                    () -> hpke.SetupPSKS(hpke.deserializePublicKey(hex(t, "pkRm")), hex(t, "info"), hex(t, "psk"),
                            hex(t, "psk_id")));
            assertArrayEquals(hex(t, "enc"), s.getEncapsulation());
            assertArrayEquals(hex(t, "ct"), s.seal(hex(t, "aad"), hex(t, "pt")));
            assertArrayEquals(hex(t, "exported_value"), s.export(hex(t, "exporter_context"), 32));
            // Recipient.
            HPKEContext r = hpke.setupPSKR(hex(t, "enc"), hpke.deserializePrivateKey(hex(t, "skRm"), null), hex(t, "info"),
                    hex(t, "psk"), hex(t, "psk_id"));
            assertArrayEquals(hex(t, "pt"), r.open(hex(t, "aad"), hex(t, "ct")));
            // A wrong PSK does not open.
            HPKEContext wrong = hpke.setupPSKR(hex(t, "enc"), hpke.deserializePrivateKey(hex(t, "skRm"), null),
                    hex(t, "info"), new byte[32], hex(t, "psk_id"));
            assertThrows(InvalidCipherTextException.class, () -> wrong.open(hex(t, "aad"), hex(t, "ct")));
        }
    }

    static SecureRandom fixed(byte[] b) {
        return new SecureRandom(new SecureRandomSpi() {
            private static final long serialVersionUID = 1L;
            private int off;

            @Override
            protected void engineSetSeed(byte[] seed) {
            }

            @Override
            protected void engineNextBytes(byte[] out) {
                System.arraycopy(b, off, out, 0, out.length);
                off += out.length;
            }

            @Override
            protected byte[] engineGenerateSeed(int n) {
                throw new UnsupportedOperationException();
            }
        }, null) {
            private static final long serialVersionUID = 1L;
        };
    }

    @Test
    void mlDsa87MatchesAcvp() throws Exception {
        Map<String, Object> f = resource("mldsa87-acvp.json");
        for (Object o : list(f, "keyGen")) {
            Map<String, Object> t = Json.asObject(o);
            MLDSAPrivateKeyParameters sk = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, hex(t, "seed"));
            assertArrayEquals(hex(t, "pk"), sk.getPublicKeyParameters().getEncoded());
            // The library derives the same public key from the seed.
            assertArrayEquals(hex(t, "pk"), SignerPrivateKey.fromSeed(SignatureSuite.ML_DSA_87, hex(t, "seed"))
                    .publicKey().encoded());
        }
        for (Object o : list(f, "sigGen")) {
            Map<String, Object> t = Json.asObject(o);
            MLDSAPrivateKeyParameters sk = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, hex(t, "sk"));
            MLDSASigner s = new MLDSASigner();
            CipherParameters p = Json.bool(t, "deterministic") ? sk : new ParametersWithRandom(sk, fixed(hex(t, "rnd")));
            s.init(true, new ParametersWithContext(p, hex(t, "context")));
            byte[] m = hex(t, "message");
            s.update(m, 0, m.length);
            assertArrayEquals(hex(t, "signature"), s.generateSignature());
        }
        int rejected = 0;
        for (Object o : list(f, "sigVer")) {
            Map<String, Object> t = Json.asObject(o);
            MLDSAPublicKeyParameters pk = new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, hex(t, "pk"));
            boolean ok = SignatureOps.verify(pk, hex(t, "context"), hex(t, "message"), hex(t, "signature"));
            assertEquals(Json.bool(t, "testPassed"), ok);
            if (!ok) {
                rejected++;
            }
        }
        assertTrue(rejected > 0, "the subset must include rejections");
    }

    /**
     * SLH-DSA-SHAKE-256s through the library's own key derivation, signing and
     * verification (ADR 0059): NIST ACVP, pure external interface with a context.
     * The library's 96-byte seed is the first 96 bytes of FIPS 205's private key.
     */
    @Test
    void slhDsaShake256sMatchesAcvp() throws Exception {
        Map<String, Object> f = resource("slhdsa-shake-256s-acvp.json");
        SignatureSuite suite = SignatureSuite.SLH_DSA_SHAKE_256S;
        for (Object o : list(f, "keyGen")) {
            Map<String, Object> t = Json.asObject(o);
            byte[] seed = Arrays.concatenate(hex(t, "skSeed"), hex(t, "skPrf"), hex(t, "pkSeed"));
            SignerPrivateKey key = SignerPrivateKey.fromSeed(suite, seed);
            assertArrayEquals(hex(t, "pk"), key.publicKey().encoded());
            assertArrayEquals(seed, Arrays.copyOf(hex(t, "sk"), 96));
        }
        for (Object o : list(f, "sigGen")) {
            Map<String, Object> t = Json.asObject(o);
            byte[] sk = hex(t, "sk");
            SignerPrivateKey key = SignerPrivateKey.fromSeed(suite, Arrays.copyOf(sk, 96));
            // FIPS 205: the deterministic variant's opt_rand is PK.seed.
            byte[] optRand = Json.bool(t, "deterministic") ? Arrays.copyOfRange(sk, 64, 96)
                    : hex(t, "additionalRandomness");
            byte[] signature = SignatureOps.sign(key, hex(t, "context"), hex(t, "message"), fixed(optRand));
            assertArrayEquals(hex(t, "signature"), signature);
        }
        int rejected = 0;
        int accepted = 0;
        for (Object o : list(f, "sigVer")) {
            Map<String, Object> t = Json.asObject(o);
            SignerPublicKey pk = SignerPublicKey.of(suite, hex(t, "pk"));
            boolean ok = SignatureOps.verify(pk, hex(t, "context"), hex(t, "message"), hex(t, "signature"));
            assertEquals(Json.bool(t, "testPassed"), ok, Json.string(t, "reason"));
            if (ok) {
                accepted++;
            } else {
                rejected++;
            }
        }
        assertTrue(rejected > 0 && accepted > 0, "the subset must include acceptances and rejections");
    }

    @Test
    void hkdfSha384MatchesWycheproof() throws Exception {
        for (Object o : list(resource("wycheproof-hkdf-sha384.json"), "tests")) {
            Map<String, Object> t = Json.asObject(o);
            boolean valid = Json.string(t, "result").equals("valid");
            try {
                HKDFBytesGenerator g = new HKDFBytesGenerator(new SHA384Digest());
                g.init(new HKDFParameters(hex(t, "ikm"), hex(t, "salt"), hex(t, "info")));
                byte[] out = new byte[(int) Json.integer(t, "size")];
                g.generateBytes(out, 0, out.length);
                assertTrue(valid, "tc " + Json.integer(t, "tcId"));
                assertArrayEquals(hex(t, "okm"), out);
            } catch (RuntimeException e) {
                assertFalse(valid, "tc " + Json.integer(t, "tcId"));
            }
        }
    }

    @Test
    void hmacSha384MatchesWycheproof() throws Exception {
        for (Object o : list(resource("wycheproof-hmac-sha384.json"), "tests")) {
            Map<String, Object> t = Json.asObject(o);
            HMac mac = new HMac(new SHA384Digest());
            mac.init(new KeyParameter(hex(t, "key")));
            byte[] msg = hex(t, "msg");
            mac.update(msg, 0, msg.length);
            byte[] full = new byte[mac.getMacSize()];
            mac.doFinal(full, 0);
            byte[] tag = java.util.Arrays.copyOf(full, (int) Json.integer(t, "tagSize") / 8);
            assertEquals(Json.string(t, "result").equals("valid"), Bytes.constantTimeEquals(hex(t, "tag"), tag),
                    "tc " + Json.integer(t, "tcId"));
        }
    }

    @Test
    void aes256GcmMatchesWycheproof() throws Exception {
        for (Object o : list(resource("wycheproof-aes-256-gcm.json"), "tests")) {
            Map<String, Object> t = Json.asObject(o);
            boolean valid = Json.string(t, "result").equals("valid");
            byte[] in = Bytes.concat(hex(t, "ct"), hex(t, "tag"));
            GCMModeCipher c = GCMBlockCipher.newInstance(AESEngine.newInstance());
            c.init(false, new AEADParameters(new KeyParameter(hex(t, "key")), 128, hex(t, "iv"), hex(t, "aad")));
            byte[] out = new byte[c.getOutputSize(in.length)];
            try {
                int n = c.processBytes(in, 0, in.length, out, 0);
                n += c.doFinal(out, n);
                assertTrue(valid, "tc " + Json.integer(t, "tcId"));
                assertArrayEquals(hex(t, "msg"), java.util.Arrays.copyOf(out, n));
            } catch (InvalidCipherTextException e) {
                assertFalse(valid, "tc " + Json.integer(t, "tcId"));
            }
        }
    }
}
