// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import com.codeheadsystems.post.tools.json.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The named test keys of {@code vectors/keys.json}, rebuilt from their
 * private seeds. Used by the vector tests and the interop tool.
 */
final class KeysFile {

    /** One named key: its JSON fields, and whether it is a signer key. */
    record Entry(String name, Map<String, Object> fields, boolean signer) {
    }

    private final Map<String, Entry> entries;

    private KeysFile(Map<String, Entry> entries) {
        this.entries = Collections.unmodifiableMap(entries);
    }

    /** Loads one or more keys files (keys.json, then trial/keys.json); names must be unique across them. */
    static KeysFile load(Path... files) throws IOException {
        Map<String, Entry> entries = new LinkedHashMap<>();
        for (Path file : files) {
            Map<String, Object> f = Json.asObject(Json.parse(Files.readString(file, StandardCharsets.UTF_8)));
            for (Object o : Json.array(f, "recipients")) {
                add(entries, Json.asObject(o), false);
            }
            for (Object o : Json.array(f, "signers")) {
                add(entries, Json.asObject(o), true);
            }
        }
        return new KeysFile(entries);
    }

    private static void add(Map<String, Entry> entries, Map<String, Object> e, boolean signer) {
        String name = Json.string(e, "name");
        if (entries.put(name, new Entry(name, e, signer)) != null) {
            throw new IllegalArgumentException("duplicate key name " + name);
        }
    }

    Collection<Entry> entries() {
        return entries.values();
    }

    Entry entry(String name) {
        Entry e = entries.get(name);
        if (e == null) {
            throw new IllegalArgumentException("no key named " + name + " in keys.json");
        }
        return e;
    }

    private static int id(Map<String, Object> e, String key) {
        return Integer.parseInt(Json.string(e, key).substring(2), 16);
    }

    private static byte[] hex(Map<String, Object> m, String key) {
        return Bytes.unhex(Json.string(m, key));
    }

    RecipientPrivateKey recipient(String name) {
        Map<String, Object> e = entry(name).fields();
        WrapSuite suite = WrapSuite.fromId(id(e, "wrap_suite")).orElseThrow();
        byte[] seed = hex(e, "private_seed");
        return suite.usesPsk() ? RecipientPrivateKey.fromSeed(suite, seed, hex(e, "psk_identifier"))
                : RecipientPrivateKey.fromSeed(suite, seed);
    }

    SignerPrivateKey signer(String name) {
        Map<String, Object> e = entry(name).fields();
        return SignerPrivateKey.fromSeed(SignatureSuite.fromId(id(e, "signature_suite")).orElseThrow(),
                hex(e, "private_seed"));
    }

    /** A key provider holding the named keys (and the PSK of each PSK recipient). */
    LocalKeyProvider provider(Collection<String> names) {
        LocalKeyProvider.Builder b = LocalKeyProvider.builder();
        for (String n : names) {
            Entry k = entry(n);
            if (k.signer()) {
                b.signerPrivateKey(signer(n));
            } else {
                RecipientPrivateKey r = recipient(n);
                b.recipientPrivateKey(r);
                if (k.fields().get("psk") != null) {
                    b.preSharedKey(r.keyId(), PreSharedKey.of(hex(k.fields(), "psk")));
                }
            }
        }
        return b.build();
    }

    KeyId keyId(String name) {
        return entry(name).signer() ? signer(name).keyId() : recipient(name).keyId();
    }
}
