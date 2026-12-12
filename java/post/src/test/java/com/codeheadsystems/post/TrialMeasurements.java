// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Measurements for the optional-suites trial report (not a test): key
 * generation, wrap, unwrap, sign and verify times, and key, stanza, signature
 * and header sizes, for the trial suites against W-0x0001 and S-0x0001. Run on
 * an otherwise idle machine:
 *
 * <pre>
 * cd java &amp;&amp; ./gradlew :post:testClasses
 * java -cp post/build/classes/java/main:post/build/classes/java/test:&lt;bcprov-jdk18on-1.87.jar&gt; \
 *     com.codeheadsystems.post.TrialMeasurements
 * </pre>
 *
 * Times are medians of wall-clock time per operation after a warm-up, in
 * milliseconds, through the library's own code paths on Bouncy Castle 1.87.
 */
public final class TrialMeasurements {

    private static final SecureRandom RANDOM = new SecureRandom();

    private TrialMeasurements() {
    }

    interface Op {
        void run() throws Exception;
    }

    private static double medianMillis(int warmup, int runs, Op op) throws Exception {
        for (int i = 0; i < warmup; i++) {
            op.run();
        }
        double[] t = new double[runs];
        for (int i = 0; i < runs; i++) {
            long start = System.nanoTime();
            op.run();
            t[i] = (System.nanoTime() - start) / 1e6;
        }
        Arrays.sort(t);
        return runs % 2 == 1 ? t[runs / 2] : (t[runs / 2 - 1] + t[runs / 2]) / 2;
    }

    public static void main(String[] args) throws Exception {
        System.out.printf(Locale.ROOT, "java %s, %s %s, %d processors%n", System.getProperty("java.version"),
                System.getProperty("os.name"), System.getProperty("os.arch"), Runtime.getRuntime().availableProcessors());

        // ---- wrap suite W-0x0001 (the baseline; T1 adds no wrap suite)
        WrapSuite w = WrapSuite.MLKEM1024_P384_BASE;
        RecipientPrivateKey rk = RecipientPrivateKey.generate(w);
        byte[] info = KeySchedule.stanzaInfo(new byte[48]);
        byte[] aad = KeySchedule.stanzaAad(w.id(), rk.keyId());
        byte[] dek = new byte[32];
        double wKeygen = medianMillis(20, 101, () -> RecipientPrivateKey.generate(w));
        HpkeOps.Sealed sealed = HpkeOps.seal(w, rk.publicKey().parameter(), info, aad, dek, null, null,
                SystemRandomSource.INSTANCE);
        double wWrap = medianMillis(20, 101, () -> HpkeOps.seal(w, rk.publicKey().parameter(), info, aad, dek, null,
                null, SystemRandomSource.INSTANCE));
        double wUnwrap = medianMillis(20, 101, () -> HpkeOps.open(w, rk.keyPair(), sealed.enc(), info, aad,
                sealed.sealedDek(), null, null));
        System.out.printf(Locale.ROOT, "W-0x%04x %s: keygen %.2f ms, wrap %.2f ms, unwrap %.2f ms; public key %d B,"
                + " private seed %d B, stanza %d B%n", w.id(), w.registryName(), wKeygen, wWrap, wUnwrap,
                w.publicKeyLength(), w.privateKeyLength(), 2 + 1 + 32 + 2 + w.encLength() + 2 + w.sealedDekLength());

        // ---- signature suites
        byte[] message = new byte[96];
        RANDOM.nextBytes(message);
        byte[] ctx = Wire.signatureContext(0);
        for (SignatureSuite s : SignatureSuite.values()) {
            boolean slow = s == SignatureSuite.SLH_DSA_SHAKE_256S;
            SignerPrivateKey sk = SignerPrivateKey.generate(s);
            byte[] sig = SignatureOps.sign(sk, ctx, message, RANDOM);
            double keygen = medianMillis(slow ? 3 : 20, slow ? 21 : 101, () -> SignerPrivateKey.generate(s));
            double sign = medianMillis(slow ? 1 : 20, slow ? 9 : 101, () -> SignatureOps.sign(sk, ctx, message, RANDOM));
            double verify = medianMillis(20, 101, () -> {
                if (!SignatureOps.verify(sk.publicKey(), ctx, message, sig)) {
                    throw new AssertionError("verify");
                }
            });
            System.out.printf(Locale.ROOT, "S-0x%04x %s: keygen (seed to key) %.2f ms, sign %.2f ms, verify %.2f ms;"
                    + " public key %d B, private seed %d B, signature %d B%n", s.id(), s.registryName(), keygen,
                    sign, verify, s.publicKeyLength(), s.privateKeyLength(), sig.length);
        }

        // ---- header and object sizes, 1 and 10 recipients, unsigned and signed with each suite
        List<RecipientPrivateKey> recipients = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            recipients.add(RecipientPrivateKey.generate(w));
        }
        for (int n : new int[] {1, 10}) {
            for (SignatureSuite s : new SignatureSuite[] {null, SignatureSuite.ML_DSA_87,
                    SignatureSuite.SLH_DSA_SHAKE_256S}) {
                LocalKeyProvider.Builder kb = LocalKeyProvider.builder();
                recipients.subList(0, n).forEach(kb::recipientPrivateKey);
                SignerPrivateKey signer = s == null ? null : SignerPrivateKey.generate(s);
                if (signer != null) {
                    kb.signerPrivateKey(signer);
                }
                Encryptor.Builder b = Encryptor.builder(kb.build())
                        .recipients(recipients.subList(0, n).stream().map(RecipientPrivateKey::keyId).toList())
                        .allowTestOnlySuites(true);
                if (signer != null) {
                    b.signer(signer.keyId());
                }
                byte[] object = b.build().encrypt(new byte[0]);
                int header = Inspector.inspect(object).headerLength();
                System.out.printf(Locale.ROOT, "%2d x W-0x0001, %-24s header %6d B, empty object %6d B%n", n,
                        s == null ? "unsigned:" : s.registryName() + ":", header, object.length);
            }
        }
    }
}
