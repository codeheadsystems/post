// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT
//
// Phase 0 provider check; see ../README.md. Scratch code, not part of the library.

import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.hpke.*;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.util.encoders.Hex;

public class KatCheck {
    static int pass = 0, fail = 0;

    static byte[] h(String s) { return s == null || s.equals("-") ? new byte[0] : Hex.decode(s); }

    static void check(String what, boolean ok) {
        if (ok) pass++; else { fail++; System.out.println("FAIL: " + what); }
    }

    /** SecureRandom that serves the given bytes as its first draw, then a SHAKE256 filler (for EC blinding). */
    static final class FixedRandom extends SecureRandom {
        final Spi spi;
        FixedRandom(byte[] bytes) { this(new Spi(bytes)); }
        private FixedRandom(Spi s) { super(s, null); this.spi = s; }
        static final class Spi extends SecureRandomSpi {
            private final byte[] b;
            final List<Integer> draws = new ArrayList<>();
            private final org.bouncycastle.crypto.digests.SHAKEDigest filler = new org.bouncycastle.crypto.digests.SHAKEDigest(256);
            Spi(byte[] b) { this.b = b.clone(); filler.update(new byte[]{1}, 0, 1); }
            protected void engineSetSeed(byte[] seed) { }
            private int off;
            protected void engineNextBytes(byte[] out) {
                draws.add(out.length);
                int n = Math.min(out.length, b.length - off);
                System.arraycopy(b, off, out, 0, n); off += n;
                if (n < out.length) {
                    if (n != 0) throw new IllegalStateException("draw straddles the pinned prefix");
                    filler.doOutput(out, n, out.length - n);
                }
            }
            protected byte[] engineGenerateSeed(int n) { throw new IllegalStateException("no seed"); }
        }
    }

    static boolean isPq(int kem) { return (kem >= 0x40 && kem <= 0x42) || kem == 0x50 || kem == 0x51 || kem == 0x647a; }

    public static void main(String[] args) throws Exception {
        for (String file : args) run(file);
        System.out.println("pass=" + pass + " fail=" + fail);
        if (fail != 0) System.exit(1);
    }

    static void run(String file) throws Exception {
        List<String> lines = Files.readAllLines(Path.of(file));
        Map<String, String> m = new HashMap<>();
        List<String[]> encs = new ArrayList<>(), exps = new ArrayList<>();
        int mode = 0, kem = 0, kdf = 0, aead = 0;
        for (String line : lines) {
            String[] p = line.split(" ");
            switch (p[0]) {
                case "VEC" -> { mode = Integer.parseInt(p[1]); kem = Integer.parseInt(p[2]); kdf = Integer.parseInt(p[3]); aead = Integer.parseInt(p[4]); m.clear(); encs.clear(); exps.clear(); }
                case "ENC" -> encs.add(p);
                case "EXP" -> exps.add(p);
                case "END" -> one(mode, kem, kdf, aead, m, encs, exps);
                default -> m.put(p[0], p[1]);
            }
        }
    }

    static void one(int mode, int kem, int kdf, int aead, Map<String, String> m, List<String[]> encs, List<String[]> exps) throws Exception {
        String id = String.format("mode=%d kem=0x%04x kdf=0x%04x aead=0x%04x", mode, kem, kdf, aead);
        HPKE hpke = new HPKE((byte) mode, (short) kem, (short) kdf, (short) aead);
        byte[] info = h(m.get("info")), ikmE = h(m.get("ikmE")), ikmR = h(m.get("ikmR"));
        byte[] skRm = h(m.get("skRm")), pkRm = h(m.get("pkRm")), enc = h(m.get("enc"));
        byte[] psk = mode == 1 ? h(m.get("psk")) : null, pskId = mode == 1 ? h(m.get("psk_id")) : null;

        AsymmetricCipherKeyPair kpR = hpke.deriveKeyPair(ikmR);
        check(id + " DeriveKeyPair pk", Arrays.equals(pkRm, hpke.serializePublicKey(kpR.getPublic())));
        if (isPq(kem)) {
            check(id + " DeriveKeyPair sk", Arrays.equals(skRm, hpke.serializePrivateKey(kpR.getPrivate())));
            AsymmetricCipherKeyPair kp2 = hpke.deserializePrivateKey(skRm, pkRm);
            check(id + " DeserializePrivateKey", Arrays.equals(pkRm, hpke.serializePublicKey(kp2.getPublic())));
            check(id + " Npk", pkRm.length == hpke.serializePublicKey(kpR.getPublic()).length);
            check(id + " Nenc", enc.length == hpke.getEncSize());
        }

        HPKEContext ctxS = null;
        if (isPq(kem) && mode == 0) {
            AsymmetricKeyParameter pkR = hpke.deserializePublicKey(pkRm);
            HPKEContextWithEncapsulation c = hpke.setupBaseS(pkR, info, ikmE);
            check(id + " EncapDerand enc", Arrays.equals(enc, c.getEncapsulation()));
            ctxS = c;
            // Same encapsulation through the randomized API with the registrar's random pinned to ikmE.
            FixedRandom fr = new FixedRandom(ikmE);
            CryptoServicesRegistrar.setSecureRandom(fr);
            try {
                HPKEContextWithEncapsulation c2 = hpke.setupBaseS(pkR, info);
                check(id + " pinned-random enc == EncapDerand enc", Arrays.equals(enc, c2.getEncapsulation()));
                check(id + " pinned-random first draw is ikmE", fr.spi.off == ikmE.length); System.out.println("  draws(base)=" + fr.spi.draws);
                // PSK mode through the same route: the KEM part must be identical, the context must differ.
                HPKE hpkePsk = new HPKE(HPKE.mode_psk, (short) kem, (short) kdf, (short) aead);
                byte[] tPsk = Hex.decode("0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82");
                byte[] tPskId = "Ennyn Durin aran Moria".getBytes("UTF-8");
                CryptoServicesRegistrar.setSecureRandom(new FixedRandom(ikmE));
                HPKEContextWithEncapsulation p1 = hpkePsk.SetupPSKS(pkR, info, tPsk, tPskId);
                check(id + " PSK pinned-random enc == base enc", Arrays.equals(enc, p1.getEncapsulation()));
                HPKEContext pr = hpkePsk.setupPSKR(p1.getEncapsulation(), kpR, info, tPsk, tPskId);
                byte[] ct = p1.seal(new byte[0], "hello".getBytes());
                check(id + " PSK round trip", Arrays.equals("hello".getBytes(), pr.open(new byte[0], ct)));
                check(id + " PSK ct differs from base", !Arrays.equals(ct, hpke.setupBaseR(enc, kpR, info).seal(new byte[0], "hello".getBytes())));
                try { hpkePsk.setupPSKR(p1.getEncapsulation(), kpR, info, Hex.decode("00".repeat(32)), tPskId).open(new byte[0], ct); check(id + " PSK wrong psk rejected", false); }
                catch (InvalidCipherTextException e) { check(id + " PSK wrong psk rejected", true); }
                if (kem == 0x51) System.out.println("INFO derived PSK-mode ct for 0x0051 (for Phase 2 cross-check): " + Hex.toHexString(ct));
            } finally {
                CryptoServicesRegistrar.setSecureRandom(null);
            }
        }

        HPKEContext ctxR = mode == 0 ? hpke.setupBaseR(enc, kpR, info) : hpke.setupPSKR(enc, kpR, info, psk, pskId);
        long expectSeq = 0;
        if (aead != 0xFFFF) {
            for (String[] e : encs) {
                long seq = Long.parseLong(e[1]);
                if (seq != expectSeq) { check(id + " contiguous seq", false); break; }
                byte[] aad = h(e[2]), pt = h(e[3]), ct = h(e[4]);
                if (ctxS != null) check(id + " seal seq " + seq, Arrays.equals(ct, ctxS.seal(aad, pt)));
                check(id + " open seq " + seq, Arrays.equals(pt, ctxR.open(aad, ct)));
                expectSeq++;
            }
        }
        for (String[] e : exps) {
            byte[] ctx = h(e[1]), val = h(e[3]); int L = Integer.parseInt(e[2]);
            check(id + " export R", Arrays.equals(val, ctxR.export(ctx, L)));
            if (ctxS != null) check(id + " export S", Arrays.equals(val, ctxS.export(ctx, L)));
        }
        System.out.println("done " + id);
    }
}
