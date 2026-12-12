// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Arrays;
import java.util.List;

/**
 * Jazzer fuzz target for the body reader (spec section 7.2): a fixed, valid
 * header (unsigned, signed with ML-DSA-87, or signed with the trial suite
 * SLH-DSA-SHAKE-256s, read under {@code allow:S-0x0002}) followed by
 * fuzzer-controlled body bytes, either
 * replacing the body or mutating the real one. Run with
 * {@code ./gradlew :post:fuzz -PfuzzTarget=BodyFuzzTarget -PfuzzSeconds=180}.
 *
 * <p>Findings: any exception other than {@link PostAuthenticationException}
 * (the header is valid, so nothing else may fail), and any accepted object
 * whose body differs from the real one (a forgery).
 */
public final class BodyFuzzTarget {

    private static final LocalKeyProvider KEYS;
    private static final int VARIANTS = 3;
    private static final byte[][] HEADERS = new byte[VARIANTS][];
    private static final byte[][] BODIES = new byte[VARIANTS][];
    private static final Policy POLICY = Policy.builder().allowSuite(SignatureSuite.SLH_DSA_SHAKE_256S).build();

    static {
        byte[] seed = new byte[64];
        Arrays.fill(seed, (byte) 0x42);
        byte[] signerSeed = new byte[32];
        Arrays.fill(signerSeed, (byte) 0x24);
        RecipientPrivateKey key = RecipientPrivateKey.fromSeed(WrapSuite.MLKEM1024_BASE, seed);
        SignerPrivateKey signer = SignerPrivateKey.fromSeed(SignatureSuite.ML_DSA_87, signerSeed);
        byte[] slhSeed = new byte[96];
        Arrays.fill(slhSeed, (byte) 0x25);
        SignerPrivateKey slhSigner = SignerPrivateKey.fromSeed(SignatureSuite.SLH_DSA_SHAKE_256S, slhSeed);
        KEYS = LocalKeyProvider.builder().recipientPrivateKey(key).signerPrivateKey(signer)
                .signerPrivateKey(slhSigner).build();
        byte[] plaintext = new byte[2 * 4096 + 100];
        for (int i = 0; i < plaintext.length; i++) {
            plaintext[i] = (byte) i;
        }
        try {
            for (int signed = 0; signed < VARIANTS; signed++) {
                Encryptor.Builder b = Encryptor.builder(KEYS).recipients(List.of(key.keyId())).chunkSizeExp(12);
                if (signed == 1) {
                    b.signer(signer.keyId());
                } else if (signed == 2) {
                    b.signer(slhSigner.keyId()).allowTestOnlySuites(true);
                }
                byte[] object = b.build().encrypt(plaintext);
                int headerLength = Inspector.inspect(object).headerLength();
                HEADERS[signed] = Arrays.copyOf(object, headerLength);
                BODIES[signed] = Arrays.copyOfRange(object, headerLength, object.length);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private BodyFuzzTarget() {
    }

    public static void fuzzerTestOneInput(byte[] data) throws IOException {
        if (data.length < 2) {
            return;
        }
        int variant = (data[0] & 0xff) % VARIANTS;
        byte[] body;
        if (((data[0] & 0xff) / VARIANTS & 1) == 0) {
            body = Arrays.copyOfRange(data, 1, data.length);
        } else {
            // Mutate the real body: resize by a signed delta, then XOR the rest of the input into it.
            byte[] real = BODIES[variant];
            body = Arrays.copyOf(real, Math.max(0, real.length + data[1]));
            for (int i = 2; i < data.length && i - 2 < body.length; i++) {
                body[i - 2] ^= data[i];
            }
        }
        byte[] object = Bytes.concat(HEADERS[variant], body);
        Decryptor decryptor = Decryptor.builder(KEYS).policy(POLICY).build();
        try (DecryptingInputStream in = decryptor.decrypt(new ByteArrayInputStream(object))) {
            in.readAllBytes();
            if (!Arrays.equals(body, BODIES[variant])) {
                throw new AssertionError("accepted a body that differs from the real one");
            }
        } catch (PostAuthenticationException expected) {
            // tampered, truncated or extended bodies must fail authentication
        }
    }
}
