// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RoundTripTest {

    static RecipientPrivateKey hybrid;
    static RecipientPrivateKey hybrid2;
    static RecipientPrivateKey psk;
    static RecipientPrivateKey mlkem;
    static RecipientPrivateKey weak;
    static SignerPrivateKey signer;
    static PreSharedKey pskValue;
    static LocalKeyProvider keys;

    @BeforeAll
    static void keys() {
        hybrid = RecipientPrivateKey.generate(WrapSuite.MLKEM1024_P384_BASE);
        hybrid2 = RecipientPrivateKey.generate(WrapSuite.MLKEM1024_P384_BASE);
        psk = RecipientPrivateKey.generate(WrapSuite.MLKEM1024_P384_PSK, "kms/psk-1".getBytes());
        mlkem = RecipientPrivateKey.generate(WrapSuite.MLKEM1024_BASE);
        weak = RecipientPrivateKey.generate(WrapSuite.TEST_MLKEM768_P256_BASE);
        signer = SignerPrivateKey.generate(SignatureSuite.ML_DSA_87);
        pskValue = PreSharedKey.of(new byte[32]);
        keys = LocalKeyProvider.builder()
                .recipientPrivateKey(hybrid)
                .recipientPrivateKey(hybrid2)
                .recipientPrivateKey(psk)
                .recipientPrivateKey(mlkem)
                .recipientPrivateKey(weak)
                .preSharedKey(psk.keyId(), pskValue)
                .signerPrivateKey(signer)
                .build();
    }

    static byte[] random(int n) {
        byte[] b = new byte[n];
        new Random(n).nextBytes(b);
        return b;
    }

    static byte[] decrypt(byte[] object) throws Exception {
        return Decryptor.builder(keys).build().decrypt(object);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 4095, 4096, 4097, 8192, 8193, 20000})
    void everySuiteRoundTripsAtChunkBoundaries(int size) throws Exception {
        byte[] pt = random(size);
        for (RecipientPrivateKey k : List.of(hybrid, psk, mlkem)) {
            byte[] object = Encryptor.builder(keys).recipients(List.of(k.keyId())).chunkSizeExp(12).build().encrypt(pt);
            assertArrayEquals(pt, decrypt(object), k.suite().registryName());
        }
    }

    @Test
    void defaultChunkSizeAndMultipleRecipients() throws Exception {
        byte[] pt = random(150_000);
        byte[] object = Encryptor.builder(keys).recipients(List.of(hybrid.keyId(), hybrid2.keyId(), mlkem.keyId()))
                .build().encrypt(pt);
        HeaderInfo info = Inspector.inspect(object);
        assertEquals(16, info.chunkSizeExp());
        assertEquals(3, info.recipients().size());
        for (RecipientPrivateKey k : List.of(hybrid, hybrid2, mlkem)) {
            LocalKeyProvider only = LocalKeyProvider.builder().recipientPrivateKey(k).build();
            assertArrayEquals(pt, Decryptor.builder(only).build().decrypt(object));
        }
    }

    @Test
    void signedObjectsVerifyAndReportTheSigner() throws Exception {
        byte[] pt = random(10_000);
        byte[] object = Encryptor.builder(keys).recipients(List.of(hybrid.keyId())).chunkSizeExp(12)
                .signer(signer.keyId()).build().encrypt(pt);
        try (DecryptingInputStream in = Decryptor.builder(keys).policy(Policy.builder().requireSignature(true).build())
                .build().decrypt(new ByteArrayInputStream(object))) {
            assertArrayEquals(pt, in.readAllBytes());
            assertTrue(in.isComplete());
            assertEquals(signer.keyId(), in.verifiedSigner().orElseThrow());
        }
        // Flip a bit in the footer: authentication fails at the end.
        object[object.length - 1] ^= 1;
        assertThrows(PostAuthenticationException.class, () -> decrypt(object));
    }

    @Test
    void streamingWritesAndReadsInOddSizes() throws Exception {
        byte[] pt = random(70_001);
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        try (OutputStream out = Encryptor.builder(keys).recipients(List.of(mlkem.keyId())).chunkSizeExp(12).build()
                .encrypt(sink)) {
            for (int off = 0; off < pt.length; off += 333) {
                out.write(pt, off, Math.min(333, pt.length - off));
            }
        }
        try (DecryptingInputStream in = Decryptor.builder(keys).build()
                .decrypt(new ByteArrayInputStream(sink.toByteArray()))) {
            ByteArrayOutputStream got = new ByteArrayOutputStream();
            byte[] buf = new byte[777];
            int n;
            while ((n = in.read(buf)) != -1) {
                got.write(buf, 0, n);
            }
            assertArrayEquals(pt, got.toByteArray());
        }
    }

    @Test
    void corruptChunkIsNeverReleased() throws Exception {
        byte[] pt = random(3 * 4096 + 10);
        byte[] object = Encryptor.builder(keys).recipients(List.of(hybrid.keyId())).chunkSizeExp(12).build().encrypt(pt);
        int headerLength = Inspector.inspect(object).headerLength();
        object[headerLength + 4096 + 16 + 5] ^= 1; // inside chunk 1
        try (DecryptingInputStream in = Decryptor.builder(keys).build().decrypt(new ByteArrayInputStream(object))) {
            byte[] first = in.readNBytes(4096);
            assertArrayEquals(java.util.Arrays.copyOf(pt, 4096), first);
            assertThrows(PostAuthenticationException.class, in::read);
            assertThrows(PostAuthenticationException.class, in::read); // stays failed
            assertFalse(in.isComplete());
        }
    }

    @Test
    void rewrapChangesOnlyStanzasAndMac() throws Exception {
        byte[] pt = random(9000);
        byte[] source = Encryptor.builder(keys).recipients(List.of(mlkem.keyId())).chunkSizeExp(12).build().encrypt(pt);
        byte[] rewrapped = Upgrader.builder(keys).build().rewrap(source, List.of(hybrid.keyId(), hybrid2.keyId()), null);
        HeaderInfo before = Inspector.inspect(source);
        HeaderInfo after = Inspector.inspect(rewrapped);
        assertEquals(before.objectIdHex(), after.objectIdHex());
        assertEquals(2, after.recipients().size());
        byte[] bodyBefore = java.util.Arrays.copyOfRange(source, before.headerLength(), source.length);
        byte[] bodyAfter = java.util.Arrays.copyOfRange(rewrapped, after.headerLength(), rewrapped.length);
        assertArrayEquals(bodyBefore, bodyAfter);
        LocalKeyProvider onlyHybrid2 = LocalKeyProvider.builder().recipientPrivateKey(hybrid2).build();
        assertArrayEquals(pt, Decryptor.builder(onlyHybrid2).build().decrypt(rewrapped));
    }

    @Test
    void writersRefuseTestOnlyAndMixedClasses() {
        assertThrows(IllegalArgumentException.class,
                () -> Encryptor.builder(keys).recipients(List.of(weak.keyId())).build().encrypt(new byte[1]));
        assertThrows(IllegalArgumentException.class, () -> Encryptor.builder(keys)
                .recipients(List.of(weak.keyId(), hybrid.keyId())).allowTestOnlySuites(true).build().encrypt(new byte[1]));
    }

    @Test
    void readersRefuseExperimentalByDefault() throws Exception {
        byte[] object = Encryptor.builder(keys).recipients(List.of(weak.keyId())).allowTestOnlySuites(true).build()
                .encrypt(new byte[10]);
        assertThrows(PostPolicyException.class, () -> decrypt(object));
        Policy relaxed = Policy.builder().allowExperimental(true).minimumSecurityClass(3).build();
        assertArrayEquals(new byte[10], Decryptor.builder(keys).policy(relaxed).build().decrypt(object));
    }

    @Test
    void missingKeysAndWrongPsk() throws Exception {
        byte[] object = Encryptor.builder(keys).recipients(List.of(psk.keyId())).build().encrypt(new byte[10]);
        LocalKeyProvider noPsk = LocalKeyProvider.builder().recipientPrivateKey(psk).build();
        assertThrows(PostKeyUnavailableException.class, () -> Decryptor.builder(noPsk).build().decrypt(object));
        byte[] other = new byte[32];
        other[0] = 1;
        LocalKeyProvider wrongPsk = LocalKeyProvider.builder().recipientPrivateKey(psk)
                .preSharedKey(psk.keyId(), PreSharedKey.of(other)).build();
        assertThrows(PostAuthenticationException.class, () -> Decryptor.builder(wrongPsk).build().decrypt(object));
        LocalKeyProvider nobody = LocalKeyProvider.builder().recipientPrivateKey(hybrid2).build();
        assertThrows(PostKeyUnavailableException.class, () -> Decryptor.builder(nobody).build().decrypt(object));
    }
}
