// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.crypto.digests.SHAKEDigest;

/**
 * The named keys used by the shared vectors (vectors/keys.json). Every key is
 * derived from its name, so regeneration is byte-identical.
 */
final class TestKeys {

    /** A recipient test key. {@code psk} is null for base-mode suites. */
    record Recipient(String name, RecipientPrivateKey key, byte[] pskIdentifier, byte[] psk) {
    }

    /** A signer test key. */
    record Signer(String name, SignerPrivateKey key) {
    }

    private final Map<String, Recipient> recipients = new LinkedHashMap<>();
    private final Map<String, Signer> signers = new LinkedHashMap<>();
    /** Signers of trial suites (ADR 0059): written to vectors/trial/keys.json, never to keys.json. */
    private final Map<String, Signer> trialSigners = new LinkedHashMap<>();

    TestKeys() {
        recipient("alice-w0001", WrapSuite.MLKEM1024_P384_BASE, null, null);
        recipient("bob-w0001", WrapSuite.MLKEM1024_P384_BASE, null, null);
        recipient("carol-w0002", WrapSuite.MLKEM1024_P384_PSK, "test-psk/carol", "carol-w0002");
        // Same key and PSK identifier as carol (so the same key ID), but a different PSK.
        recipient("carol-w0002-wrong-psk", WrapSuite.MLKEM1024_P384_PSK, "test-psk/carol", "not-carol");
        recipient("dave-w0003", WrapSuite.MLKEM1024_BASE, null, null);
        recipient("erin-w8001", WrapSuite.TEST_MLKEM768_P256_BASE, null, null);
        recipient("mallory-w0001", WrapSuite.MLKEM1024_P384_BASE, null, null);
        signers.put("sam-s0001", new Signer("sam-s0001",
                SignerPrivateKey.fromSeed(SignatureSuite.ML_DSA_87, derive("key", "sam-s0001", 32))));
        trialSigner("tess-s0002", SignatureSuite.SLH_DSA_SHAKE_256S);
        trialSigner("trent-s0002", SignatureSuite.SLH_DSA_SHAKE_256S);
    }

    private void trialSigner(String name, SignatureSuite suite) {
        trialSigners.put(name, new Signer(name,
                SignerPrivateKey.fromSeed(suite, derive("key", name, suite.privateKeyLength()))));
    }

    private void recipient(String name, WrapSuite suite, String pskIdentifier, String pskLabel) {
        String seedName = name.endsWith("-wrong-psk") ? name.substring(0, name.length() - "-wrong-psk".length()) : name;
        byte[] seed = derive("key", seedName, suite.privateKeyLength());
        RecipientPrivateKey key;
        byte[] identifier = null;
        byte[] psk = null;
        if (suite.usesPsk()) {
            identifier = pskIdentifier.getBytes(StandardCharsets.US_ASCII);
            psk = derive("psk", pskLabel, 48);
            key = RecipientPrivateKey.fromSeed(suite, seed, identifier);
        } else {
            key = RecipientPrivateKey.fromSeed(suite, seed);
        }
        recipients.put(name, new Recipient(name, key, identifier, psk));
    }

    /** SHAKE256("post test " || kind || "/" || name), first {@code length} bytes. */
    static byte[] derive(String kind, String name, int length) {
        SHAKEDigest shake = new SHAKEDigest(256);
        byte[] in = ("post test " + kind + "/" + name).getBytes(StandardCharsets.UTF_8);
        shake.update(in, 0, in.length);
        byte[] out = new byte[length];
        shake.doOutput(out, 0, length);
        return out;
    }

    Recipient recipient(String name) {
        Recipient r = recipients.get(name);
        if (r == null) {
            throw new IllegalArgumentException("no test recipient " + name);
        }
        return r;
    }

    Signer signer(String name) {
        Signer s = signers.containsKey(name) ? signers.get(name) : trialSigners.get(name);
        if (s == null) {
            throw new IllegalArgumentException("no test signer " + name);
        }
        return s;
    }

    Collection<Recipient> recipients() {
        return recipients.values();
    }

    /** The signers of vectors/keys.json. */
    Collection<Signer> signers() {
        return signers.values();
    }

    /** The signers of trial suites, for vectors/trial/keys.json. */
    Collection<Signer> trialSigners() {
        return trialSigners.values();
    }

    private boolean isSigner(String name) {
        return signers.containsKey(name) || trialSigners.containsKey(name);
    }

    /** A provider holding the named keys: private keys and PSKs for recipients, private keys for signers. */
    LocalKeyProvider provider(Collection<String> names) {
        LocalKeyProvider.Builder b = LocalKeyProvider.builder();
        for (String name : names) {
            if (isSigner(name)) {
                b.signerPrivateKey(signer(name).key());
                continue;
            }
            Recipient r = recipient(name);
            b.recipientPrivateKey(r.key());
            if (r.psk() != null) {
                b.preSharedKey(r.key().keyId(), PreSharedKey.of(r.psk()));
            }
        }
        return b.build();
    }

    /** The key ID of a named key. */
    KeyId keyId(String name) {
        return isSigner(name) ? signer(name).key().keyId() : recipient(name).key().keyId();
    }

    List<KeyId> keyIds(Collection<String> names) {
        List<KeyId> ids = new ArrayList<>();
        for (String n : names) {
            ids.add(keyId(n));
        }
        return ids;
    }
}
