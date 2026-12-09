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

    // The chunk limit (spec sections 5.8 and 7.2) is 2^32; a test-only hook
    // lowers it to three chunks so that the overflow branches run.

    @Test
    void writersStopAtTheChunkLimit() throws Exception {
        Encryptor enc = Encryptor.builder(keys).recipients(List.of(mlkem.keyId())).chunkSizeExp(12).build();
        byte[] full = random(3 * 4096);
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        try (OutputStream out = ((EncryptingOutputStream) enc.encrypt(sink)).maxChunks(3)) {
            out.write(full); // three chunks, the last one full and final
        }
        assertArrayEquals(full, decrypt(sink.toByteArray()));

        ByteArrayOutputStream over = new ByteArrayOutputStream();
        OutputStream out = ((EncryptingOutputStream) enc.encrypt(over)).maxChunks(3);
        out.write(random(3 * 4096 + 1));
        java.io.IOException e = assertThrows(java.io.IOException.class, out::close); // a fourth chunk
        assertFalse(e instanceof PostException);
        // No final chunk was written, so no reader accepts the output.
        assertThrows(PostAuthenticationException.class, () -> decrypt(over.toByteArray()));
    }

    @Test
    void readersFailAuthenticationAtTheChunkLimit() throws Exception {
        Encryptor enc = Encryptor.builder(keys).recipients(List.of(mlkem.keyId())).chunkSizeExp(12).build();
        byte[] three = random(3 * 4096);
        try (DecryptingInputStream in = Decryptor.builder(keys).build()
                .decrypt(new ByteArrayInputStream(enc.encrypt(three))).maxChunks(3)) {
            assertArrayEquals(three, in.readAllBytes());
            assertTrue(in.isComplete());
        }

        byte[] four = random(3 * 4096 + 1);
        try (DecryptingInputStream in = Decryptor.builder(keys).build()
                .decrypt(new ByteArrayInputStream(enc.encrypt(four))).maxChunks(3)) {
            // Chunks 0 to 2 verify and are released; chunk index 3 is over the limit.
            assertArrayEquals(java.util.Arrays.copyOf(four, 3 * 4096), in.readNBytes(3 * 4096));
            assertThrows(PostAuthenticationException.class, in::read);
            assertThrows(PostAuthenticationException.class, in::read); // stays failed
            assertFalse(in.isComplete());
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
    void writersRefuseWithdrawnTestOnlyAndMixedClasses() {
        // W-0x8001 is Withdrawn from v0.2 (ADR 0041): refused even with the test-only switch.
        assertThrows(IllegalArgumentException.class,
                () -> Encryptor.builder(keys).recipients(List.of(weak.keyId())).build().encrypt(new byte[1]));
        assertThrows(IllegalArgumentException.class, () -> Encryptor.builder(keys)
                .recipients(List.of(weak.keyId())).allowTestOnlySuites(true).build().encrypt(new byte[1]));
        // The fixture switch writes it, but never mixes security classes.
        assertThrows(IllegalArgumentException.class, () -> Encryptor.builder(keys)
                .recipients(List.of(weak.keyId(), hybrid.keyId())).writeFixtures(true).build().encrypt(new byte[1]));
    }

    @Test
    void readersRefuseTheWithdrawnSuiteExceptForUpgrades() throws Exception {
        byte[] object = Encryptor.builder(keys).recipients(List.of(weak.keyId())).writeFixtures(true).build()
                .encrypt(new byte[10]);
        assertThrows(PostPolicyException.class, () -> decrypt(object));
        Policy relaxed = Policy.builder().allowExperimental(true).minimumSecurityClass(3).build();
        assertThrows(PostPolicyException.class, () -> Decryptor.builder(keys).policy(relaxed).build().decrypt(object));
        assertArrayEquals(new byte[10],
                Decryptor.builder(keys).policy(Policy.upgradeSource()).build().decrypt(object));
    }

    @Test
    void formatOneIsTestOnlyForWritersAndReadByDefault() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> Encryptor.builder(keys).recipients(List.of(hybrid.keyId()))
                .formatVersion(FormatVersion.V1).build());
        byte[] pt = random(5000);
        byte[] object = Encryptor.builder(keys).recipients(List.of(hybrid.keyId())).formatVersion(FormatVersion.V1)
                .allowTestOnlySuites(true).chunkSizeExp(12).signer(signer.keyId()).build().encrypt(pt);
        assertEquals(1, Inspector.inspect(object).formatMajor());
        try (DecryptingInputStream in = Decryptor.builder(keys).policy(Policy.builder().requireSignature(true).build())
                .build().decrypt(new ByteArrayInputStream(object))) {
            assertArrayEquals(pt, in.readAllBytes());
            assertEquals(signer.keyId(), in.verifiedSigner().orElseThrow());
        }
        // A policy that accepts only Deprecated states refuses Active format versions too.
        Policy deprecatedOnly = Policy.builder().allowedStates(java.util.EnumSet.of(SuiteState.DEPRECATED)).build();
        assertThrows(PostPolicyException.class, () -> Decryptor.builder(keys).policy(deprecatedOnly).build()
                .decrypt(object));
    }

    @Test
    void transformMovesTheFormatAndKeepsStanzasAndBody() throws Exception {
        byte[] pt = random(10_000);
        byte[] source = Encryptor.builder(keys).recipients(List.of(hybrid.keyId(), psk.keyId())).chunkSizeExp(12)
                .signer(signer.keyId()).build().encrypt(pt);
        Upgrader up = Upgrader.builder(keys).allowTestOnlySuites(true).build();
        byte[] resigned = up.transform(source, FormatVersion.V1, signer.keyId());
        byte[] unsigned = up.transform(source, FormatVersion.V1, null);
        HeaderInfo before = Inspector.inspect(source);
        for (byte[] t : List.of(resigned, unsigned)) {
            HeaderInfo after = Inspector.inspect(t);
            assertEquals(1, after.formatMajor());
            assertEquals(before.objectIdHex(), after.objectIdHex());
            assertEquals(before.recipients(), after.recipients());
            assertArrayEquals(pt, decrypt(t));
        }
        assertTrue(Inspector.inspect(resigned).signature().isPresent());
        assertFalse(Inspector.inspect(unsigned).signature().isPresent());
        // Content header and stanzas byte for byte; body byte for byte.
        int recipientsEnd = before.headerLength() - 48 - 2 - 1 - 32; // signature declaration of a signed source
        HeaderInfo after = Inspector.inspect(resigned);
        assertArrayEquals(java.util.Arrays.copyOfRange(source, 6, recipientsEnd),
                java.util.Arrays.copyOfRange(resigned, 6, recipientsEnd));
        assertArrayEquals(java.util.Arrays.copyOfRange(source, before.headerLength(), source.length - 4627),
                java.util.Arrays.copyOfRange(resigned, after.headerLength(), resigned.length - 4627));
        // And back to format 0, from the transformed object.
        byte[] back = up.transform(resigned, FormatVersion.V0, null);
        assertEquals(0, Inspector.inspect(back).formatMajor());
        assertArrayEquals(pt, decrypt(back));
    }

    @Test
    void transformRules() throws Exception {
        byte[] source = Encryptor.builder(keys).recipients(List.of(hybrid.keyId())).build().encrypt(new byte[10]);
        // Format 1 is test-only for writers, so production upgraders cannot target it.
        assertThrows(IllegalArgumentException.class,
                () -> Upgrader.builder(keys).build().transform(source, FormatVersion.V1, null));
        // A transform needs another version.
        assertThrows(IllegalArgumentException.class,
                () -> Upgrader.builder(keys).build().transform(source, FormatVersion.V0, null));
        // The source is authenticated with the source policy before anything is written.
        LocalKeyProvider nobody = LocalKeyProvider.builder().recipientPrivateKey(hybrid2).build();
        assertThrows(PostKeyUnavailableException.class, () -> Upgrader.builder(nobody).allowTestOnlySuites(true).build()
                .transform(source, FormatVersion.V1, null));
    }

    @Test
    void reencryptWritesANewObjectAndCarriesExtensions() throws Exception {
        byte[] pt = random(20_000);
        List<Extension> ext = List.of(new Extension(0x7f01, false, "meta".getBytes()));
        byte[] source = Encryptor.builder(keys).recipients(List.of(mlkem.keyId())).chunkSizeExp(12).extensions(ext)
                .build().encrypt(pt);
        Encryptor target = Encryptor.builder(keys).recipients(List.of(hybrid.keyId(), psk.keyId())).chunkSizeExp(14)
                .signer(signer.keyId()).build();
        byte[] out = Upgrader.builder(keys).build().reencrypt(source, target);
        HeaderInfo before = Inspector.inspect(source);
        HeaderInfo after = Inspector.inspect(out);
        assertFalse(before.objectIdHex().equals(after.objectIdHex()));
        assertEquals(14, after.chunkSizeExp());
        assertEquals(before.extensions(), after.extensions());
        assertEquals(2, after.recipients().size());
        LocalKeyProvider onlyPsk = LocalKeyProvider.builder().recipientPrivateKey(psk).preSharedKey(psk.keyId(), pskValue)
                .signerPrivateKey(signer).build();
        try (DecryptingInputStream in = Decryptor.builder(onlyPsk).policy(Policy.builder().requireSignature(true).build())
                .build().decrypt(new ByteArrayInputStream(out))) {
            assertArrayEquals(pt, in.readAllBytes());
        }
    }

    @Test
    void anUpgradeOfAFailingSourceNeverYieldsAReadableObject() throws Exception {
        byte[] pt = random(5 * 4096);
        byte[] source = Encryptor.builder(keys).recipients(List.of(hybrid.keyId())).chunkSizeExp(12)
                .signer(signer.keyId()).build().encrypt(pt);
        int hl = Inspector.inspect(source).headerLength();
        byte[] corrupt = source.clone();
        corrupt[hl + 3 * (4096 + 16) + 7] ^= 1; // inside chunk 3 of 5
        byte[] badSignature = source.clone();
        badSignature[badSignature.length - 1] ^= 1;
        Upgrader up = Upgrader.builder(keys).allowTestOnlySuites(true).build();
        Encryptor target = Encryptor.builder(keys).recipients(List.of(mlkem.keyId())).chunkSizeExp(12).build();
        for (byte[] bad : List.of(corrupt, badSignature)) {
            ByteArrayOutputStream rewrapped = new ByteArrayOutputStream();
            ByteArrayOutputStream transformed = new ByteArrayOutputStream();
            ByteArrayOutputStream reencrypted = new ByteArrayOutputStream();
            assertThrows(PostAuthenticationException.class,
                    () -> up.rewrap(new ByteArrayInputStream(bad), rewrapped, List.of(hybrid2.keyId()), null));
            assertThrows(PostAuthenticationException.class,
                    () -> up.transform(new ByteArrayInputStream(bad), transformed, FormatVersion.V1, null));
            assertThrows(PostAuthenticationException.class,
                    () -> up.reencrypt(new ByteArrayInputStream(bad), reencrypted, target));
            for (ByteArrayOutputStream partial : List.of(rewrapped, transformed, reencrypted)) {
                assertTrue(partial.size() > 0, "something was written before the failure");
                assertThrows(PostException.class, () -> decrypt(partial.toByteArray()));
            }
        }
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

    @Test
    void anExceptionFromTheSourceEndsTheStream() throws Exception {
        byte[] pt = random(5 * 4096);
        byte[] object = Encryptor.builder(keys).recipients(List.of(hybrid.keyId())).chunkSizeExp(12).build().encrypt(pt);
        int failAt = Inspector.inspect(object).headerLength() + 4096 + 16;
        // A source that throws once after the first chunk, then would continue.
        java.io.InputStream throwing = new java.io.InputStream() {
            private int position;
            private boolean thrown;

            @Override
            public int read() throws java.io.IOException {
                byte[] one = new byte[1];
                return read(one, 0, 1) < 0 ? -1 : one[0] & 0xFF;
            }

            @Override
            public int read(byte[] b, int off, int len) throws java.io.IOException {
                if (!thrown && position >= failAt) {
                    thrown = true;
                    throw new java.io.IOException("source failed");
                }
                if (position == object.length) {
                    return -1;
                }
                int n = Math.min(Math.min(len, 1000), object.length - position);
                System.arraycopy(object, position, b, off, n);
                position += n;
                return n;
            }
        };
        try (DecryptingInputStream in = Decryptor.builder(keys).build().decrypt(throwing)) {
            assertArrayEquals(java.util.Arrays.copyOf(pt, 4096), in.readNBytes(4096));
            java.io.IOException first = assertThrows(java.io.IOException.class, () -> in.readNBytes(4096));
            assertEquals("source failed", first.getMessage());
            assertThrows(java.io.IOException.class, in::read); // does not resume
            assertThrows(java.io.IOException.class, in::read);
            assertFalse(in.isComplete());
        }
    }

    @Test
    void upgradesRefuseToReSignAnUnverifiableSignature() throws Exception {
        byte[] pt = random(5000);
        byte[] object = Encryptor.builder(keys).recipients(List.of(hybrid.keyId())).signer(signer.keyId())
                .chunkSizeExp(12).build().encrypt(pt);
        // A provider that holds the recipient key and another signer, but not the source's signer.
        SignerPrivateKey other = SignerPrivateKey.generate(SignatureSuite.ML_DSA_87);
        LocalKeyProvider noSourceSigner = LocalKeyProvider.builder().recipientPrivateKey(hybrid)
                .recipientPrivateKey(hybrid2).signerPrivateKey(other).build();
        Upgrader strict = Upgrader.builder(noSourceSigner).allowTestOnlySuites(true).build();

        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        assertThrows(IllegalStateException.class, () -> strict.rewrap(new ByteArrayInputStream(object), sink,
                List.of(hybrid2.keyId()), other.keyId()));
        assertThrows(IllegalStateException.class, () -> strict.transform(new ByteArrayInputStream(object), sink,
                FormatVersion.V1, other.keyId()));
        Encryptor resigned = Encryptor.builder(noSourceSigner).recipients(List.of(hybrid2.keyId()))
                .signer(other.keyId()).build();
        assertThrows(IllegalStateException.class, () -> strict.reencrypt(new ByteArrayInputStream(object), sink,
                resigned));
        assertEquals(0, sink.size(), "nothing may be written when re-signing is refused");

        // Dropping the unverifiable signature is allowed.
        byte[] dropped = strict.rewrap(object, List.of(hybrid2.keyId()), null);
        assertArrayEquals(pt, Decryptor.builder(noSourceSigner).build().decrypt(dropped));

        // An explicit opt-in allows re-signing.
        byte[] optedIn = Upgrader.builder(noSourceSigner).allowResigningUnverified(true).build()
                .rewrap(object, List.of(hybrid2.keyId()), other.keyId());
        try (DecryptingInputStream in = Decryptor.builder(noSourceSigner)
                .policy(Policy.builder().requireSignature(true).build()).build()
                .decrypt(new ByteArrayInputStream(optedIn))) {
            assertArrayEquals(pt, in.readAllBytes());
            assertEquals(other.keyId(), in.verifiedSigner().orElseThrow());
        }

        // A provider that can verify the source's signature may re-sign without the opt-in.
        LocalKeyProvider withSourceSigner = LocalKeyProvider.builder().recipientPrivateKey(hybrid)
                .recipientPrivateKey(hybrid2).signerPrivateKey(signer).signerPrivateKey(other).build();
        Upgrader.builder(withSourceSigner).build().rewrap(object, List.of(hybrid2.keyId()), other.keyId());
    }
}
