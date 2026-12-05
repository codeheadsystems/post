// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT
//
// Phase 0 provider check; see ../README.md. Scratch code, not part of the library.

import java.nio.file.*;
import java.util.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.util.encoders.Hex;

public class SymCheck {
    static byte[] h(String s) { return s.equals("-") ? new byte[0] : Hex.decode(s); }
    public static void main(String[] a) throws Exception {
        int pass = 0, fail = 0;
        for (String line : Files.readAllLines(Path.of(a[0]))) {
            String[] f = line.split(" ");
            boolean valid = f[1].equals("valid"), ok;
            switch (f[0]) {
                case "HKDF" -> {
                    byte[] got;
                    try {
                        HKDFBytesGenerator g = new HKDFBytesGenerator(new SHA384Digest());
                        g.init(new HKDFParameters(h(f[2]), h(f[3]), h(f[4])));
                        got = new byte[Integer.parseInt(f[5])]; g.generateBytes(got, 0, got.length);
                        ok = valid ? Arrays.equals(h(f[6]), got) : false;
                    } catch (RuntimeException e) { ok = !valid; }
                }
                case "HMAC" -> {
                    HMac m = new HMac(new SHA384Digest());
                    m.init(new KeyParameter(h(f[3]))); byte[] msg = h(f[4]); m.update(msg, 0, msg.length);
                    byte[] full = new byte[m.getMacSize()]; m.doFinal(full, 0);
                    byte[] tag = Arrays.copyOf(full, Integer.parseInt(f[2]) / 8);
                    ok = Arrays.equals(h(f[5]), tag) == valid;
                }
                case "GCM" -> {
                    byte[] key = h(f[2]), iv = h(f[3]), aad = h(f[4]), msg = h(f[5]), ct = h(f[6]), tag = h(f[7]);
                    byte[] in = org.bouncycastle.util.Arrays.concatenate(ct, tag);
                    GCMBlockCipher c = (GCMBlockCipher) GCMBlockCipher.newInstance(AESEngine.newInstance());
                    c.init(false, new AEADParameters(new KeyParameter(key), 128, iv, aad));
                    byte[] out = new byte[c.getOutputSize(in.length)];
                    try { int n = c.processBytes(in, 0, in.length, out, 0); n += c.doFinal(out, n); ok = valid && Arrays.equals(msg, Arrays.copyOf(out, n)); }
                    catch (InvalidCipherTextException e) { ok = !valid; }
                    if (valid) {
                        GCMBlockCipher e = (GCMBlockCipher) GCMBlockCipher.newInstance(AESEngine.newInstance());
                        e.init(true, new AEADParameters(new KeyParameter(key), 128, iv, aad));
                        byte[] o2 = new byte[e.getOutputSize(msg.length)];
                        int n = e.processBytes(msg, 0, msg.length, o2, 0); n += e.doFinal(o2, n);
                        ok &= Arrays.equals(in, Arrays.copyOf(o2, n));
                    }
                }
                default -> throw new IllegalStateException();
            }
            if (ok) pass++; else { fail++; System.out.println("FAIL " + line.substring(0, Math.min(90, line.length()))); }
        }
        System.out.println("symmetric pass=" + pass + " fail=" + fail);
    }
}
