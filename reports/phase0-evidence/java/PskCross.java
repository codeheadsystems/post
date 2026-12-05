// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT
//
// Phase 0 provider check; see ../README.md. Scratch code, not part of the library.

import java.nio.file.*;
import java.security.*;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.hpke.*;
import org.bouncycastle.util.encoders.Hex;

public class PskCross {
    public static void main(String[] a) throws Exception {
        for (String line : Files.readAllLines(Path.of(a[0]))) {
            String[] f = line.split(" ");
            short kem = Short.parseShort(f[0]);
            byte[] pk = Hex.decode(f[1]), info = Hex.decode(f[2]), ikmE = Hex.decode(f[3]), aad = Hex.decode(f[4]), pt = Hex.decode(f[5]), ectx = Hex.decode(f[6]);
            byte[] psk = new byte[32]; java.util.Arrays.fill(psk, (byte) 0x5a);
            byte[] pskId = "psk-id-cross-check".getBytes("US-ASCII");
            SHAKEDigest filler = new SHAKEDigest(256);
            CryptoServicesRegistrar.setSecureRandom(new SecureRandom(new SecureRandomSpi() {
                int off;
                protected void engineSetSeed(byte[] s) {}
                protected void engineNextBytes(byte[] o) {
                    int n = Math.min(o.length, ikmE.length - off);
                    System.arraycopy(ikmE, off, o, 0, n); off += n;
                    if (n < o.length) filler.doOutput(o, n, o.length - n);
                }
                protected byte[] engineGenerateSeed(int n) { throw new IllegalStateException(); }
            }, null) {});
            HPKE hpke = new HPKE(HPKE.mode_psk, kem, HPKE.kdf_HKDF_SHA384, HPKE.aead_AES_GCM256);
            HPKEContextWithEncapsulation ctx = hpke.SetupPSKS(hpke.deserializePublicKey(pk), info, psk, pskId);
            CryptoServicesRegistrar.setSecureRandom(null);
            byte[] enc = ctx.getEncapsulation();
            System.out.println("PSKHEX " + kem + " " + Hex.toHexString(java.util.Arrays.copyOf(enc, 16)) + " " + Hex.toHexString(ctx.seal(aad, pt)) + " " + Hex.toHexString(ctx.export(ectx, 32)));
        }
    }
}
