// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.SecureRandomSpi;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.function.Supplier;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.digests.SHAKEDigest;

/**
 * Test-only deterministic randomness (ADR 0023). In generating mode every
 * value comes from a SHAKE256 stream keyed by a label, and is recorded; in
 * replay mode the values come from a script (a vector's inputs). HPKE
 * encapsulation randomness ({@code ikmE}) is fed to Bouncy Castle by pinning
 * its global random source for the duration of one encapsulation: the
 * {@code ikmE} bytes first, then a filler for EC blinding, which does not
 * change any output. This class lives only in the test source set.
 *
 * <p>The pin is JVM-global and is reset to Bouncy Castle's default afterwards,
 * so tests that use this class must not run in parallel with other tests that
 * use Bouncy Castle randomness. JUnit runs tests sequentially in this build.
 */
final class ScriptedRandomSource implements RandomSource {

    private final SHAKEDigest stream;
    private final Deque<byte[]> scriptedBytes;
    private final Deque<byte[]> scriptedIkme;
    private final List<byte[]> drawnBytes = new ArrayList<>();
    private final List<byte[]> drawnIkme = new ArrayList<>();

    private ScriptedRandomSource(SHAKEDigest stream, List<byte[]> bytes, List<byte[]> ikme) {
        this.stream = stream;
        this.scriptedBytes = bytes == null ? null : new ArrayDeque<>(bytes);
        this.scriptedIkme = ikme == null ? null : new ArrayDeque<>(ikme);
    }

    /** Values derived from SHAKE256("post test randomness" || label). */
    static ScriptedRandomSource generating(String label) {
        SHAKEDigest shake = new SHAKEDigest(256);
        byte[] l = ("post test randomness" + label).getBytes(StandardCharsets.UTF_8);
        shake.update(l, 0, l.length);
        return new ScriptedRandomSource(shake, null, null);
    }

    /** Values taken, in order, from a vector's inputs. */
    static ScriptedRandomSource replaying(List<byte[]> bytes, List<byte[]> ikme) {
        return new ScriptedRandomSource(null, bytes, ikme);
    }

    /** The ikmE length for a KEM: draft-ietf-hpke-pq-05 Appendix A. */
    static int ikmeLength(WrapSuite suite) {
        return switch (suite.hpkeKem()) {
            case 0x0042 -> 32;          // ML-KEM-1024: m
            case 0x0051 -> 32 + 48;     // ML-KEM-1024 m, then the P-384 scalar seed
            case 0x0050 -> 32 + 128;    // ML-KEM-768 m, then the P-256 scalar seed
            default -> throw new IllegalArgumentException("no ikmE length for KEM " + suite.hpkeKem());
        };
    }

    List<byte[]> drawnBytes() {
        return drawnBytes;
    }

    List<byte[]> drawnIkme() {
        return drawnIkme;
    }

    private byte[] next(Deque<byte[]> script, int length) {
        byte[] v;
        if (stream != null) {
            v = new byte[length];
            stream.doOutput(v, 0, length);
        } else {
            if (script.isEmpty()) {
                throw new IllegalStateException("script exhausted");
            }
            v = script.removeFirst();
            if (v.length != length) {
                throw new IllegalStateException("scripted value has length " + v.length + ", wanted " + length);
            }
        }
        return v.clone();
    }

    @Override
    public void nextBytes(byte[] out) {
        byte[] v = next(scriptedBytes, out.length);
        drawnBytes.add(v.clone());
        System.arraycopy(v, 0, out, 0, out.length);
    }

    @Override
    public SecureRandom secureRandom() {
        return new SecureRandom(new SecureRandomSpi() {
            private static final long serialVersionUID = 1L;

            @Override
            protected void engineSetSeed(byte[] seed) {
            }

            @Override
            protected void engineNextBytes(byte[] bytes) {
                nextBytes(bytes);
            }

            @Override
            protected byte[] engineGenerateSeed(int numBytes) {
                throw new UnsupportedOperationException();
            }
        }, null) {
            private static final long serialVersionUID = 1L;
        };
    }

    @Override
    public <T> T encapsulate(WrapSuite suite, Supplier<T> encapsulation) {
        byte[] ikme = next(scriptedIkme, ikmeLength(suite));
        drawnIkme.add(ikme.clone());
        PinnedRandom pinned = new PinnedRandom(ikme);
        CryptoServicesRegistrar.setSecureRandom(pinned);
        try {
            T result = encapsulation.get();
            if (pinned.served != ikme.length || pinned.firstDraw != ikme.length) {
                throw new IllegalStateException("provider read ikmE differently than expected: first draw "
                        + pinned.firstDraw + ", served " + pinned.served + " of " + ikme.length);
            }
            return result;
        } finally {
            CryptoServicesRegistrar.setSecureRandom(null);
        }
    }

    /** Serves ikmE first, then a SHAKE256 filler (for EC blinding) keyed by ikmE. */
    private static final class PinnedRandom extends SecureRandom {
        private static final long serialVersionUID = 1L;
        private final byte[] prefix;
        private final transient SHAKEDigest filler = new SHAKEDigest(256);
        private int served;
        private int firstDraw = -1;

        PinnedRandom(byte[] prefix) {
            super(new SecureRandomSpi() {
                private static final long serialVersionUID = 1L;

                @Override
                protected void engineSetSeed(byte[] seed) {
                }

                @Override
                protected void engineNextBytes(byte[] bytes) {
                    throw new UnsupportedOperationException();
                }

                @Override
                protected byte[] engineGenerateSeed(int numBytes) {
                    throw new UnsupportedOperationException();
                }
            }, null);
            this.prefix = prefix.clone();
            byte[] label = "post test blinding filler".getBytes(StandardCharsets.UTF_8);
            filler.update(label, 0, label.length);
            filler.update(prefix, 0, prefix.length);
        }

        @Override
        public void nextBytes(byte[] out) {
            if (firstDraw < 0) {
                firstDraw = out.length;
            }
            int n = Math.min(out.length, prefix.length - served);
            if (n > 0) {
                System.arraycopy(prefix, served, out, 0, n);
                served += n;
            }
            if (n < out.length) {
                if (n > 0) {
                    throw new IllegalStateException("a provider read straddles ikmE");
                }
                filler.doOutput(out, 0, out.length);
            }
        }
    }
}
