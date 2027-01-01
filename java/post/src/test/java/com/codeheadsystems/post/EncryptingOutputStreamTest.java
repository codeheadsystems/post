// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * How an encrypting stream ends: only a close() after every write succeeded
 * may produce an object that a reader accepts.
 */
class EncryptingOutputStreamTest {

    private static final int CHUNK = 4096;

    private static RecipientPrivateKey recipient;
    private static SignerPrivateKey signer;
    private static LocalKeyProvider keys;

    @BeforeAll
    static void keys() {
        recipient = RecipientPrivateKey.generate(WrapSuite.MLKEM1024_P384_BASE);
        signer = SignerPrivateKey.generate(SignatureSuite.ML_DSA_87);
        keys = LocalKeyProvider.builder().recipientPrivateKey(recipient).signerPrivateKey(signer).build();
    }

    /** Counts closes, and fails every write or flush while {@code failure} is set. */
    private static final class Sink extends ByteArrayOutputStream {
        private int closes;
        private IOException failure;
        private IOException closeFailure;

        @Override
        public void write(byte[] b) throws IOException {
            write(b, 0, b.length);
        }

        // ByteArrayOutputStream.write(byte[], int, int) declares no IOException.
        @Override
        public void write(byte[] b, int off, int len) {
            if (failure != null) {
                sneakyThrow(failure);
            }
            super.write(b, off, len);
        }

        @Override
        public void flush() throws IOException {
            if (failure != null) {
                throw failure;
            }
        }

        @Override
        public void close() throws IOException {
            closes++;
            if (closeFailure != null) {
                throw closeFailure;
            }
        }

        @SuppressWarnings("unchecked")
        private static <E extends Throwable> void sneakyThrow(Throwable t) throws E {
            throw (E) t;
        }
    }

    private static Encryptor encryptor(boolean signed) {
        Encryptor.Builder b = Encryptor.builder(keys).recipients(List.of(recipient.keyId())).chunkSizeExp(12);
        return (signed ? b.signer(signer.keyId()) : b).build();
    }

    private static EncryptingOutputStream open(boolean signed, Sink sink) throws IOException {
        return encryptor(signed).encrypt(sink);
    }

    private static byte[] decrypt(Sink sink) throws IOException {
        return Decryptor.builder(keys).build().decrypt(sink.toByteArray());
    }

    private static void assertNoReaderAccepts(Sink sink) {
        assertThrows(PostAuthenticationException.class, () -> decrypt(sink));
    }

    /** A source that gives {@code length} bytes, then fails. */
    private static InputStream failingSource(int length, IOException failure) {
        return new SequenceInputStream(new ByteArrayInputStream(new byte[length]), new InputStream() {
            @Override
            public int read() throws IOException {
                throw failure;
            }
        });
    }

    /** The idiom in the documentation. */
    private static void encryptFrom(InputStream source, boolean signed, Sink sink) throws IOException {
        try (EncryptingOutputStream out = open(signed, sink)) {
            try {
                source.transferTo(out);
            } catch (IOException | RuntimeException | Error e) {
                out.abort();
                throw e;
            }
        }
    }

    @Test
    void callersCanAbortButNotConstruct() throws Exception {
        assertTrue(Modifier.isPublic(EncryptingOutputStream.class.getModifiers()));
        assertEquals(0, EncryptingOutputStream.class.getConstructors().length);
        assertTrue(Modifier.isPublic(EncryptingOutputStream.class.getDeclaredMethod("abort").getModifiers()));
        assertSame(EncryptingOutputStream.class,
                Encryptor.class.getMethod("encrypt", java.io.OutputStream.class).getReturnType());
    }

    @ParameterizedTest
    @CsvSource({"0, false", "0, true", "100, false", "100, true", "4096, false", "4096, true",
            "10000, false", "10000, true"})
    void aFailedSourceLeavesAnObjectNoReaderAccepts(int length, boolean signed) {
        IOException failure = new IOException("source failed");
        Sink sink = new Sink();

        IOException thrown = assertThrows(IOException.class,
                () -> encryptFrom(failingSource(length, failure), signed, sink));

        assertSame(failure, thrown);
        assertEquals(0, thrown.getSuppressed().length, "closing after abort() must not fail");
        assertEquals(1, sink.closes);
        assertNoReaderAccepts(sink);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aCompleteSourceGivesAnObjectThatDecrypts(boolean signed) throws Exception {
        Sink sink = new Sink();
        encryptFrom(new ByteArrayInputStream(new byte[10_000]), signed, sink);
        assertEquals(1, sink.closes);
        assertArrayEquals(new byte[10_000], decrypt(sink));
    }

    @Test
    void abortWritesNothingAndLeavesTheSinkToClose() throws Exception {
        Sink sink = new Sink();
        EncryptingOutputStream out = open(true, sink);
        out.write(new byte[CHUNK + 1]);
        int written = sink.size();

        out.abort();
        out.abort();
        assertEquals(0, sink.closes, "abort() leaves the sink open");
        assertThrows(IOException.class, () -> out.write(1));
        assertThrows(IOException.class, () -> out.write(new byte[2 * CHUNK]));

        out.close();
        out.close();
        out.abort();
        assertEquals(1, sink.closes);
        assertEquals(written, sink.size());
        assertThrows(IOException.class, () -> out.write(1));
    }

    @Test
    void closingAfterAbortReportsASinkThatFailsToClose() throws Exception {
        Sink sink = new Sink();
        sink.closeFailure = new IOException("close failed");
        EncryptingOutputStream out = open(false, sink);
        out.abort();
        assertSame(sink.closeFailure, assertThrows(IOException.class, out::close));
        out.close();
        assertEquals(1, sink.closes);
    }

    @Test
    void abortAfterCloseChangesNothing() throws Exception {
        Sink sink = new Sink();
        EncryptingOutputStream out = open(true, sink);
        out.write(new byte[CHUNK + 1]);
        out.close();
        byte[] object = sink.toByteArray();

        out.abort();
        out.close();
        assertEquals(1, sink.closes);
        assertArrayEquals(object, sink.toByteArray());
        assertArrayEquals(new byte[CHUNK + 1], decrypt(sink));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aStreamWhoseWriteFailedNeverFinishes(boolean signed) throws Exception {
        Sink sink = new Sink();
        EncryptingOutputStream out = open(signed, sink);
        out.write(new byte[CHUNK + 1]);
        int written = sink.size();
        sink.failure = new IOException("disk full");
        assertSame(sink.failure, assertThrows(IOException.class, () -> out.write(new byte[CHUNK])));

        // The sink works again, and the caller ignored the error.
        sink.failure = null;
        assertThrows(IOException.class, () -> out.write(1));
        IOException incomplete = assertThrows(IOException.class, out::close);

        assertTrue(incomplete.getMessage().contains("incomplete"), incomplete.getMessage());
        assertFalse(incomplete instanceof PostException);
        assertEquals(1, sink.closes);
        assertEquals(written, sink.size());
        assertNoReaderAccepts(sink);
        out.close();
        assertEquals(1, sink.closes);
    }

    @Test
    void aStreamOverTheChunkLimitNeverFinishes() throws Exception {
        Sink sink = new Sink();
        EncryptingOutputStream out = open(false, sink).maxChunks(2);
        out.write(new byte[2 * CHUNK]);
        // The second chunk is written, and the third is over the limit.
        assertThrows(IOException.class, () -> out.write(new byte[CHUNK + 1]));
        int written = sink.size();
        assertThrows(IOException.class, out::close);
        assertEquals(1, sink.closes);
        assertEquals(written, sink.size());
        assertNoReaderAccepts(sink);
    }

    @Test
    void aStreamWhoseFlushFailedNeverFinishes() throws Exception {
        Sink sink = new Sink();
        EncryptingOutputStream out = open(false, sink);
        out.write(new byte[10]);
        int written = sink.size();
        sink.failure = new IOException("disk full");
        assertSame(sink.failure, assertThrows(IOException.class, out::flush));
        sink.failure = null;
        assertThrows(IOException.class, out::close);
        assertEquals(1, sink.closes);
        assertEquals(written, sink.size());
    }

    @Test
    void closingAfterAFailedWriteKeepsBothErrors() throws Exception {
        Sink sink = new Sink();
        EncryptingOutputStream out = open(false, sink);
        sink.failure = new IOException("disk full");
        assertThrows(IOException.class, () -> out.write(new byte[CHUNK + 1]));
        sink.closeFailure = new IOException("close failed");
        IOException incomplete = assertThrows(IOException.class, out::close);
        assertTrue(incomplete.getMessage().contains("incomplete"), incomplete.getMessage());
        assertArrayEquals(new Throwable[] {sink.closeFailure}, incomplete.getSuppressed());
    }

    @Test
    void abortAfterAFailedWriteClosesQuietly() throws Exception {
        Sink sink = new Sink();
        EncryptingOutputStream out = open(true, sink);
        sink.failure = new IOException("disk full");
        assertThrows(IOException.class, () -> out.write(new byte[CHUNK + 1]));
        sink.failure = null;
        int written = sink.size();
        out.abort();
        assertEquals(0, sink.closes);
        out.close();
        assertEquals(1, sink.closes);
        assertEquals(written, sink.size());
    }

    @Test
    void abortAndAFailedWriteEraseTheKey() throws Exception {
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 7);
        byte[] aad = new byte[48];
        byte[] underErasedKey = new ChunkCipher(new byte[32], aad, 16).encrypt(0, false, key, 0, 32);

        ChunkCipher aborted = new ChunkCipher(key, aad, 16);
        new EncryptingOutputStream(new Sink(), aborted, CHUNK, 10, null, null, null, null).abort();
        assertArrayEquals(underErasedKey, aborted.encrypt(0, false, key, 0, 32));

        ChunkCipher failed = new ChunkCipher(key, aad, 16);
        Sink sink = new Sink();
        sink.failure = new IOException("disk full");
        EncryptingOutputStream out = new EncryptingOutputStream(sink, failed, CHUNK, 10, null, null, null, null);
        assertThrows(IOException.class, () -> out.write(new byte[CHUNK + 1]));
        assertArrayEquals(underErasedKey, failed.encrypt(0, false, key, 0, 32));
    }

    @Test
    void reencryptNeverClosesTheSink() throws Exception {
        byte[] source = encryptor(true).encrypt(new byte[3 * CHUNK]);
        Upgrader upgrader = Upgrader.builder(keys).build();

        Sink complete = new Sink();
        upgrader.reencrypt(new ByteArrayInputStream(source), complete, encryptor(true));
        assertEquals(0, complete.closes);
        assertArrayEquals(new byte[3 * CHUNK], decrypt(complete));

        Sink partial = new Sink();
        byte[] corrupt = source.clone();
        corrupt[corrupt.length - 1] ^= 1;
        assertThrows(PostAuthenticationException.class,
                () -> upgrader.reencrypt(new ByteArrayInputStream(corrupt), partial, encryptor(true)));
        assertEquals(0, partial.closes);
        assertNoReaderAccepts(partial);
    }
}
