// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT
//
// Phase 0 provider check; see ../README.md. Scratch code, not part of the library.

import java.nio.file.*;
import java.security.*;
import java.util.*;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.util.encoders.Hex;

public class MldsaCheck {
    static byte[] h(String s) { return s.equals("-") ? new byte[0] : Hex.decode(s); }
    static SecureRandom fixed(byte[] b) {
        return new SecureRandom(new SecureRandomSpi() {
            int off;
            protected void engineSetSeed(byte[] s) {}
            protected void engineNextBytes(byte[] o) { if (o.length > b.length - off) throw new IllegalStateException(); System.arraycopy(b, off, o, 0, o.length); off += o.length; }
            protected byte[] engineGenerateSeed(int n) { throw new IllegalStateException(); }
        }, null) {};
    }
    public static void main(String[] a) throws Exception {
        MLDSAParameters p = MLDSAParameters.ml_dsa_87;
        int pass = 0, fail = 0, sigVerReject = 0;
        for (String line : Files.readAllLines(Path.of(a[0]))) {
            String[] f = line.split(" ");
            boolean ok;
            switch (f[0]) {
                case "KEYGEN" -> {
                    MLDSAPrivateKeyParameters sk = new MLDSAPrivateKeyParameters(p, h(f[1]));
                    ok = Arrays.equals(h(f[2]), sk.getPublicKeyParameters().getEncoded())
                        && Arrays.equals(h(f[3]), sk.getParametersWithFormat(MLDSAPrivateKeyParameters.EXPANDED_KEY).getEncoded());
                }
                case "SIGGEN" -> {
                    MLDSAPrivateKeyParameters sk = new MLDSAPrivateKeyParameters(p, h(f[2]));
                    MLDSASigner s = new MLDSASigner();
                    org.bouncycastle.crypto.CipherParameters cp = f[1].equals("-") ? sk : new ParametersWithRandom(sk, fixed(h(f[1])));
                    s.init(true, new ParametersWithContext(cp, h(f[4])));
                    byte[] m = h(f[3]); s.update(m, 0, m.length);
                    ok = Arrays.equals(h(f[5]), s.generateSignature());
                }
                case "SIGVER" -> {
                    MLDSASigner s = new MLDSASigner();
                    s.init(false, new ParametersWithContext(new MLDSAPublicKeyParameters(p, h(f[2])), h(f[4])));
                    byte[] m = h(f[3]); s.update(m, 0, m.length);
                    boolean v = s.verifySignature(h(f[5]));
                    ok = v == f[1].equals("1");
                    if (!v) sigVerReject++;
                }
                default -> throw new IllegalStateException(f[0]);
            }
            if (ok) pass++; else { fail++; System.out.println("FAIL " + f[0] + " " + line.substring(0, 60)); }
        }
        System.out.println("ML-DSA-87 pass=" + pass + " fail=" + fail + " (sigVer rejections correctly reported: " + sigVerReject + ")");
    }
}
