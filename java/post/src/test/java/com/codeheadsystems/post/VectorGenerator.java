// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import com.codeheadsystems.post.tools.json.Json;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Generates the shared vectors in /vectors (spec section 15) and the fuzz
 * seed headers, using only test-only deterministic randomness (ADR 0023).
 * Every value is derived from a label, so regenerating gives byte-identical
 * files. Run with {@code ./gradlew :post:generateVectors}.
 */
public final class VectorGenerator {

    static final int FILE_VERSION = 1;
    private static final int EXP = 12;
    private static final int CHUNK_WIRE = (1 << EXP) + 16;
    private static final int MULTI = 2 * 4096 + 1000;

    private final TestKeys keys = new TestKeys();
    private final Map<String, byte[]> fuzzSeeds = new LinkedHashMap<>();

    public static void main(String[] args) throws IOException {
        Path vectorsDir = Path.of(args[0]);
        Path seedsDir = Path.of(args[1]);
        VectorGenerator g = new VectorGenerator();
        Map<String, String> files = g.generate();
        Files.createDirectories(vectorsDir);
        for (Map.Entry<String, String> f : files.entrySet()) {
            Files.writeString(vectorsDir.resolve(f.getKey()), f.getValue(), StandardCharsets.UTF_8);
        }
        Files.createDirectories(seedsDir);
        try (Stream<Path> old = Files.list(seedsDir)) {
            for (Path p : old.filter(p -> p.getFileName().toString().endsWith(".bin")).toList()) {
                Files.delete(p);
            }
        }
        for (Map.Entry<String, byte[]> s : g.fuzzSeeds().entrySet()) {
            Files.write(seedsDir.resolve(s.getKey() + ".bin"), s.getValue());
        }
        System.out.println("wrote " + files.keySet() + " and " + g.fuzzSeeds().size() + " fuzz seeds");
    }

    /** Generates every vector file, keyed by file name. */
    Map<String, String> generate() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("keys.json", Json.write(keysFile()));
        files.put("kat.json", Json.write(file("post-kat", kats())));
        files.put("negative.json", Json.write(file("post-negative", negatives())));
        files.put("upgrade.json", Json.write(file("post-upgrade", upgrades())));
        return files;
    }

    Map<String, byte[]> fuzzSeeds() {
        return fuzzSeeds;
    }

    // ------------------------------------------------------------------ policies

    /** The named policies of spec section 15.2. */
    static Policy policy(String name) {
        return switch (name) {
            case "default" -> Policy.defaults();
            case "allow-experimental" -> Policy.builder().allowExperimental(true).minimumSecurityClass(3).build();
            case "require-signature" -> Policy.builder().requireSignature(true).build();
            case "upgrade-source" -> Policy.upgradeSource();
            default -> throw new IllegalArgumentException("unknown policy " + name);
        };
    }

    // ------------------------------------------------------------------ files

    private static Map<String, Object> file(String format, List<Object> vectors) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("format", format);
        m.put("version", FILE_VERSION);
        m.put("spec_version", RegistryInfo.SPEC_VERSION);
        m.put("registry_version", RegistryInfo.REGISTRY_VERSION);
        m.put("license", "MIT");
        m.put("vectors", vectors);
        return m;
    }

    private Map<String, Object> keysFile() {
        List<Object> recipients = new ArrayList<>();
        for (TestKeys.Recipient r : keys.recipients()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", r.name());
            m.put("wrap_suite", String.format("0x%04x", r.key().suite().id()));
            m.put("private_seed", Bytes.hex(r.key().seed()));
            m.put("public_key", Bytes.hex(r.key().publicKey().encoded()));
            m.put("psk_identifier", r.pskIdentifier() == null ? null : Bytes.hex(r.pskIdentifier()));
            m.put("psk", r.psk() == null ? null : Bytes.hex(r.psk()));
            m.put("key_id", r.key().keyId().toHex());
            recipients.add(m);
        }
        List<Object> signers = new ArrayList<>();
        for (TestKeys.Signer s : keys.signers()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", s.name());
            m.put("signature_suite", String.format("0x%04x", s.key().suite().id()));
            m.put("private_seed", Bytes.hex(s.key().seed()));
            m.put("public_key", Bytes.hex(s.key().publicKey().encoded()));
            m.put("key_id", s.key().keyId().toHex());
            signers.add(m);
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("format", "post-test-keys");
        m.put("version", FILE_VERSION);
        m.put("spec_version", RegistryInfo.SPEC_VERSION);
        m.put("license", "MIT");
        m.put("notes", "Test keys only. Every key is derived from its name; never use them for real data.");
        m.put("recipients", recipients);
        m.put("signers", signers);
        return m;
    }

    // ------------------------------------------------------------------ making objects

    /** An object and everything the deterministic source handed out while making it. */
    record Made(byte[] object, byte[] objectId, byte[] dek, List<byte[]> ikme, byte[] signatureRnd, int chunkSizeExp) {
        Header header() {
            try {
                return HeaderCodec.parse(new ByteArrayInputStream(object));
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }

        int headerLength() {
            return header().bytes().length;
        }
    }

    Made make(String label, List<String> recipients, String signer, int exp, List<Extension> extensions, byte[] pt) {
        ScriptedRandomSource rs = ScriptedRandomSource.generating(label);
        List<String> all = new ArrayList<>(recipients);
        if (signer != null) {
            all.add(signer);
        }
        Encryptor.Builder b = Encryptor.builder(keys.provider(all))
                .recipients(keys.keyIds(recipients))
                .chunkSizeExp(exp)
                .randomSource(rs)
                .allowTestOnlySuites(true)
                .extensions(extensions);
        if (signer != null) {
            b.signer(keys.keyId(signer));
        }
        try {
            byte[] object = b.build().encrypt(pt);
            List<byte[]> drawn = rs.drawnBytes();
            return new Made(object, drawn.get(0), drawn.get(1), List.copyOf(rs.drawnIkme()),
                    signer == null ? null : drawn.get(2), exp);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static byte[] plaintext(String id, int length) {
        return TestKeys.derive("plaintext", id, length);
    }

    byte[] decrypt(byte[] object, List<String> keyNames, String policyName) throws IOException {
        return Decryptor.builder(keys.provider(keyNames)).policy(policy(policyName)).build().decrypt(object);
    }

    // ------------------------------------------------------------------ known-answer vectors

    private List<Object> kats() {
        List<Object> out = new ArrayList<>();
        String[][] suites = {
            {"w0001", "alice-w0001"}, {"w0002", "carol-w0002"}, {"w0003", "dave-w0003"},
        };
        for (String[] s : suites) {
            out.add(kat("kat-" + s[0] + "-empty", "One " + s[0] + " recipient; empty plaintext: a single empty final chunk.",
                    List.of(s[1]), null, EXP, List.of(), 0, "default", List.of(s[1])));
            out.add(kat("kat-" + s[0] + "-single-chunk", "One " + s[0] + " recipient; 100-byte plaintext in one final chunk.",
                    List.of(s[1]), null, EXP, List.of(), 100, "default", List.of(s[1])));
            out.add(kat("kat-" + s[0] + "-multi-chunk", "One " + s[0] + " recipient; 4 KiB chunks; 9192 bytes in three chunks.",
                    List.of(s[1]), null, EXP, List.of(), MULTI, "default", List.of(s[1])));
        }
        out.add(kat("kat-w0001-exact-multiple", "Plaintext of exactly two chunks: the final chunk is full, with no empty chunk after it.",
                List.of("alice-w0001"), null, EXP, List.of(), 8192, "default", List.of("alice-w0001")));
        out.add(kat("kat-w0001-default-chunk-size", "Default 64 KiB chunks; 70000 bytes in two chunks.",
                List.of("alice-w0001"), null, 16, List.of(), 70000, "default", List.of("alice-w0001")));
        out.add(kat("kat-w0001-max-chunk-size", "The largest chunk size, 1 MiB (chunk_size_exp 20); 100 bytes in one chunk.",
                List.of("alice-w0001"), null, 20, List.of(), 100, "default", List.of("alice-w0001")));
        out.add(kat("kat-s0001-signed-multi-chunk", "Signed with ML-DSA-87 (S-0x0001): footer over header and body.",
                List.of("alice-w0001"), "sam-s0001", EXP, List.of(), MULTI, "require-signature",
                List.of("alice-w0001", "sam-s0001")));
        out.add(kat("kat-multi-recipient-extension",
                "Three recipients of the same security class (W-0x0001, W-0x0001, W-0x0003) and an unknown"
                        + " non-critical private-use extension 0x7f01, which readers ignore.",
                List.of("alice-w0001", "bob-w0001", "dave-w0003"), null, EXP,
                List.of(new Extension(0x7f01, false, "post".getBytes(StandardCharsets.US_ASCII))), 5000, "default",
                List.of("dave-w0003")));
        out.add(kat("kat-w8001-single-chunk", "The test-only suite W-0x8001 (experimental range; needs a policy that allows it).",
                List.of("erin-w8001"), null, EXP, List.of(), 100, "allow-experimental", List.of("erin-w8001")));
        return out;
    }

    private Map<String, Object> kat(String id, String description, List<String> recipients, String signer, int exp,
            List<Extension> extensions, int length, String policy, List<String> decryptWith) {
        byte[] pt = plaintext(id, length);
        Made m = make(id, recipients, signer, exp, extensions, pt);
        try {
            if (!Arrays.equals(pt, decrypt(m.object(), decryptWith, policy))) {
                throw new IllegalStateException(id + " does not decrypt");
            }
        } catch (IOException e) {
            throw new IllegalStateException(id + " does not decrypt", e);
        }
        if (id.endsWith("-single-chunk") || id.equals("kat-s0001-signed-multi-chunk")
                || id.equals("kat-multi-recipient-extension")) {
            fuzzSeeds.put(id, Arrays.copyOf(m.object(), m.headerLength()));
        }
        Header h = m.header();
        byte[] oc = KeySchedule.objectContext(h.contentSuite().id(), m.objectId(), exp);
        byte[] hoc = KeySchedule.objectContextHash(oc);

        Map<String, Object> v = new LinkedHashMap<>();
        v.put("id", id);
        v.put("description", description);
        v.put("policy", policy);
        v.put("recipients", recipients);
        v.put("signer", signer);
        v.put("decrypt_with", decryptWith);
        v.put("chunk_size_exp", exp);
        List<Object> exts = new ArrayList<>();
        for (Extension e : extensions) {
            Map<String, Object> em = new LinkedHashMap<>();
            em.put("number", e.number());
            em.put("critical", e.critical());
            em.put("value", Bytes.hex(e.value()));
            exts.add(em);
        }
        v.put("extensions", exts);
        Map<String, Object> inputs = new LinkedHashMap<>();
        inputs.put("object_id", Bytes.hex(m.objectId()));
        inputs.put("dek", Bytes.hex(m.dek()));
        inputs.put("stanza_ikme", m.ikme().stream().map(Bytes::hex).toList());
        inputs.put("signature_rnd", m.signatureRnd() == null ? null : Bytes.hex(m.signatureRnd()));
        v.put("inputs", inputs);
        Map<String, Object> im = new LinkedHashMap<>();
        im.put("object_context", Bytes.hex(oc));
        im.put("object_context_hash", Bytes.hex(hoc));
        im.put("stanza_info", Bytes.hex(KeySchedule.stanzaInfo(hoc)));
        im.put("k_hdr", Bytes.hex(KeySchedule.headerKey(m.dek(), m.objectId(), 0, 48)));
        im.put("k_body", Bytes.hex(KeySchedule.bodyKey(m.dek(), m.objectId(), h.contentSuite().id(), 32)));
        im.put("header_length", h.bytes().length);
        im.put("header_mac", Bytes.hex(h.mac()));
        if (signer != null) {
            int footer = h.signatureSuite().signatureLength();
            byte[] body = Arrays.copyOfRange(m.object(), h.bytes().length, m.object().length - footer);
            im.put("signature_message", Bytes.hex(Bytes.concat(KeySchedule.sha384(h.bytes()), KeySchedule.sha384(body))));
        } else {
            im.put("signature_message", null);
        }
        v.put("intermediates", im);
        v.put("plaintext", Bytes.hex(pt));
        v.put("object", Bytes.hex(m.object()));
        return v;
    }

    // ------------------------------------------------------------------ raw header building (negative vectors)

    static byte[] rawStanza(int wrapId, byte[] keyId, int encLength, byte[] enc, int sealedLength, byte[] sealed) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Bytes.writeU16(out, wrapId);
        Bytes.writeU8(out, keyId.length);
        out.writeBytes(keyId);
        Bytes.writeU16(out, encLength);
        out.writeBytes(enc);
        Bytes.writeU16(out, sealedLength);
        out.writeBytes(sealed);
        return out.toByteArray();
    }

    static byte[] rawStanza(Stanza s) {
        return rawStanza(s.wrapSuiteId(), s.keyId().raw(), s.enc().length, s.enc(), s.sealedDek().length, s.sealedDek());
    }

    static byte[] sigDecl(Header h) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Bytes.writeU16(out, h.signed() ? h.signatureSuite().id() : 0);
        if (h.signed()) {
            Bytes.writeU8(out, h.signerKeyId().length());
            out.writeBytes(h.signerKeyId().raw());
        }
        return out.toByteArray();
    }

    /** Rebuilds a header from raw parts and MACs it with the object's DEK, as anyone holding the DEK could. */
    static byte[] header(byte[] preamble, byte[] contentHeader, int count, List<byte[]> stanzas, byte[] sigDecl,
            byte[] dek, byte[] objectId, int formatMajor) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(preamble);
        out.writeBytes(contentHeader);
        Bytes.writeU8(out, count);
        for (byte[] s : stanzas) {
            out.writeBytes(s);
        }
        out.writeBytes(sigDecl);
        byte[] macInput = out.toByteArray();
        byte[] kHdr = KeySchedule.headerKey(dek, objectId, formatMajor, 48);
        return Bytes.concat(macInput, KeySchedule.headerMac(kHdr, macInput, 0, macInput.length));
    }

    /** Replaces the header of a made object with {@code header}, keeping the body and footer. */
    static byte[] withHeader(Made m, byte[] header) {
        return Bytes.concat(header, Arrays.copyOfRange(m.object(), m.headerLength(), m.object().length));
    }

    /** Patches bytes inside the MAC-covered part of the header and recomputes the MAC. */
    static byte[] patchHeader(Made m, int offset, byte[] replacement) {
        Header h = m.header();
        byte[] macInput = Arrays.copyOf(h.bytes(), h.macOffset());
        System.arraycopy(replacement, 0, macInput, offset, replacement.length);
        int major = (macInput[4] & 0xFF) << 8 | (macInput[5] & 0xFF);
        byte[] kHdr = KeySchedule.headerKey(m.dek(), m.objectId(), major, 48);
        byte[] header = Bytes.concat(macInput, KeySchedule.headerMac(kHdr, macInput, 0, macInput.length));
        return withHeader(m, header);
    }

    static byte[] stanzasHeader(Made m, int count, List<byte[]> stanzas) {
        Header h = m.header();
        return header(h.preamble(), h.contentHeader(), count, stanzas, sigDecl(h), m.dek(), m.objectId(), 0);
    }

    static byte[] remove(byte[] b, int offset, int length) {
        return Bytes.concat(Arrays.copyOf(b, offset), Arrays.copyOfRange(b, offset + length, b.length));
    }

    // ------------------------------------------------------------------ negative vectors

    private List<Object> negatives() {
        List<Object> out = new ArrayList<>();
        List<String> alice = List.of("alice-w0001");
        Made base = make("neg-base", alice, null, EXP, List.of(), plaintext("neg-base", MULTI));
        Header bh = base.header();
        int hl = base.headerLength();
        Stanza aliceStanza = bh.stanzas().get(0);

        // ---- format: preamble and content header
        byte[] badMagic = base.object().clone();
        badMagic[0] ^= 0x01;
        out.add(neg("neg-bad-magic", "First magic byte changed from 0xc0 to 0xc1.", badMagic, alice, "default", "format"));
        out.add(neg("neg-unknown-format-major", "format_major 1, which v0.1 readers do not implement (MAC recomputed for major 1).",
                patchHeader(base, 4, new byte[] {0, 1}), alice, "default", "format"));
        out.add(neg("neg-unknown-content-suite", "Content suite 0x0002 is not registered.",
                patchHeader(base, 6, new byte[] {0, 2}), alice, "default", "format"));
        out.add(neg("neg-chunk-size-exp-too-small", "chunk_size_exp 11 is below the minimum of 12.",
                patchHeader(base, 40, new byte[] {11}), alice, "default", "format"));
        out.add(neg("neg-chunk-size-exp-too-large", "chunk_size_exp 21 is above the maximum of 20.",
                patchHeader(base, 40, new byte[] {21}), alice, "default", "format"));

        // ---- format: extensions (written through the encoder, so the MAC is valid)
        byte[] v = "x".getBytes(StandardCharsets.US_ASCII);
        out.add(neg("neg-unknown-critical-extension", "Extension 0x7f02 with the critical bit set; readers do not know it.",
                make("neg-ext-critical", alice, null, EXP, List.of(new Extension(0x7f02, true, v)), new byte[10]).object(),
                alice, "default", "format"));
        out.add(neg("neg-duplicate-extension", "Extension 0x7f01 appears twice.",
                make("neg-ext-dup", alice, null, EXP,
                        List.of(new Extension(0x7f01, false, v), new Extension(0x7f01, false, v)), new byte[10]).object(),
                alice, "default", "format"));
        out.add(neg("neg-extensions-out-of-order", "Extension 0x7f02 before 0x7f01.",
                make("neg-ext-order", alice, null, EXP,
                        List.of(new Extension(0x7f02, false, v), new Extension(0x7f01, false, v)), new byte[10]).object(),
                alice, "default", "format"));
        out.add(neg("neg-extension-number-zero", "Extension number 0 is reserved.",
                make("neg-ext-zero", alice, null, EXP, List.of(new Extension(0, false, v)), new byte[10]).object(),
                alice, "default", "format"));
        out.add(neg("neg-extension-too-long", "An extension value of 4097 bytes; the limit is 4096.",
                make("neg-ext-long", alice, null, EXP, List.of(new Extension(0x7f01, false, new byte[4097])), new byte[10])
                        .object(), alice, "default", "format"));
        List<Extension> many = new ArrayList<>();
        for (int i = 0; i < 33; i++) {
            many.add(new Extension(0x7f01 + i, false, new byte[0]));
        }
        out.add(neg("neg-too-many-extensions", "33 extensions; the limit is 32.",
                make("neg-ext-many", alice, null, EXP, many, new byte[10]).object(), alice, "default", "format"));

        // ---- format: recipients (headers rebuilt and MACed with the DEK)
        out.add(neg("neg-zero-recipients", "recipient_count 0.",
                withHeader(base, stanzasHeader(base, 0, List.of())), alice, "default", "format"));
        List<byte[]> sixtyFive = new ArrayList<>();
        for (int i = 1; i <= 65; i++) {
            sixtyFive.add(rawStanza(aliceStanza.wrapSuiteId(), new byte[] {(byte) i}, aliceStanza.enc().length,
                    aliceStanza.enc(), aliceStanza.sealedDek().length, aliceStanza.sealedDek()));
        }
        out.add(neg("neg-too-many-recipients", "65 stanzas with distinct, ordered one-byte key IDs; the limit is 64.",
                withHeader(base, stanzasHeader(base, 65, sixtyFive)), alice, "default", "format"));
        out.add(neg("neg-duplicate-recipient", "The same stanza twice.",
                withHeader(base, stanzasHeader(base, 2, List.of(rawStanza(aliceStanza), rawStanza(aliceStanza)))),
                alice, "default", "format"));
        Made two = make("neg-two", List.of("alice-w0001", "bob-w0001"), null, EXP, List.of(), new byte[10]);
        List<Stanza> ts = two.header().stanzas();
        out.add(neg("neg-recipients-out-of-order", "Two stanzas in descending key ID order.",
                withHeader(two, stanzasHeader(two, 2, List.of(rawStanza(ts.get(1)), rawStanza(ts.get(0))))),
                alice, "default", "format"));
        out.add(neg("neg-empty-key-id", "key_id_length 0.",
                withHeader(base, stanzasHeader(base, 1, List.of(rawStanza(aliceStanza.wrapSuiteId(), new byte[0],
                        aliceStanza.enc().length, aliceStanza.enc(), aliceStanza.sealedDek().length, aliceStanza.sealedDek())))),
                alice, "default", "format"));
        byte[] lastKeyId = new byte[32];
        Arrays.fill(lastKeyId, (byte) 0xFF);
        out.add(neg("neg-unknown-wrap-suite-second-stanza",
                "A valid stanza for alice, then a stanza with unregistered wrap suite 0x0004: the whole object is rejected.",
                withHeader(base, stanzasHeader(base, 2, List.of(rawStanza(aliceStanza), rawStanza(0x0004, lastKeyId,
                        aliceStanza.enc().length, aliceStanza.enc(), aliceStanza.sealedDek().length, aliceStanza.sealedDek())))),
                alice, "default", "format"));
        out.add(neg("neg-key-id-prefix-out-of-order",
                "Alice's stanza, then a stanza whose key ID is the first two bytes of alice's. A proper prefix sorts first,"
                        + " so this order is invalid.",
                withHeader(base, stanzasHeader(base, 2, List.of(rawStanza(aliceStanza), rawStanza(aliceStanza.wrapSuiteId(),
                        Arrays.copyOf(aliceStanza.keyId().raw(), 2), aliceStanza.enc().length, aliceStanza.enc(),
                        aliceStanza.sealedDek().length, aliceStanza.sealedDek())))),
                alice, "default", "format"));
        out.add(neg("neg-unknown-wrap-suite", "Wrap suite 0x0004 is not registered.",
                withHeader(base, stanzasHeader(base, 1, List.of(rawStanza(0x0004, aliceStanza.keyId().raw(),
                        aliceStanza.enc().length, aliceStanza.enc(), aliceStanza.sealedDek().length, aliceStanza.sealedDek())))),
                alice, "default", "format"));
        out.add(neg("neg-enc-length-mismatch", "enc_length 1664 (and 1664 bytes) for a suite whose Nenc is 1665.",
                withHeader(base, stanzasHeader(base, 1, List.of(rawStanza(aliceStanza.wrapSuiteId(), aliceStanza.keyId().raw(),
                        1664, Arrays.copyOf(aliceStanza.enc(), 1664), 48, aliceStanza.sealedDek())))),
                alice, "default", "format"));
        out.add(neg("neg-sealed-dek-length-mismatch", "sealed_dek_length 47 (and 47 bytes); it must be 48.",
                withHeader(base, stanzasHeader(base, 1, List.of(rawStanza(aliceStanza.wrapSuiteId(), aliceStanza.keyId().raw(),
                        aliceStanza.enc().length, aliceStanza.enc(), 47, Arrays.copyOf(aliceStanza.sealedDek(), 47))))),
                alice, "default", "format"));
        ByteArrayOutputStream unknownSig = new ByteArrayOutputStream();
        Bytes.writeU16(unknownSig, 0x0002);
        Bytes.writeU8(unknownSig, keys.keyId("sam-s0001").length());
        unknownSig.writeBytes(keys.keyId("sam-s0001").raw());
        out.add(neg("neg-unknown-signature-suite", "Signature suite 0x0002 is not registered.",
                withHeader(base, header(bh.preamble(), bh.contentHeader(), 1, List.of(rawStanza(aliceStanza)),
                        unknownSig.toByteArray(), base.dek(), base.objectId(), 0)), alice, "default", "format"));
        out.add(neg("neg-empty-signer-key-id", "A signature declaration for ML-DSA-87 with signer_key_id_length 0.",
                withHeader(base, header(bh.preamble(), bh.contentHeader(), 1, List.of(rawStanza(aliceStanza)),
                        new byte[] {0x00, 0x01, 0x00}, base.dek(), base.objectId(), 0)), alice, "default", "format"));
        out.add(neg("neg-truncated-header", "The object ends inside the first stanza.",
                Arrays.copyOf(base.object(), 100), alice, "default", "format"));

        // ---- authentication: header
        byte[] flippedMac = base.object().clone();
        flippedMac[bh.macOffset()] ^= 0x01;
        out.add(neg("neg-flipped-header-mac-bit", "One bit of the header MAC flipped.", flippedMac, alice, "default",
                "authentication"));
        out.add(neg("neg-two-stanzas-different-deks",
                "A malicious sender seals a different DEK to bob than to alice and MACs the header with alice's DEK."
                        + " Bob's DEK fails the header MAC.",
                twoDeks(), List.of("bob-w0001"), "default", "authentication"));
        out.add(neg("neg-stanza-from-another-object",
                "Bob's stanza from another object that has the same DEK but a different object_id, added to this object"
                        + " and the header re-MACed with the DEK. The stanza's HPKE info binds it to its own object.",
                movedStanza(), List.of("bob-w0001"), "default", "authentication"));
        Made carol = make("neg-carol", List.of("carol-w0002"), null, EXP, List.of(), new byte[10]);
        out.add(neg("neg-wrong-psk", "W-0x0002 object opened with the right private key but the wrong PSK.",
                carol.object(), List.of("carol-w0002-wrong-psk"), "default", "authentication"));

        // ---- key-unavailable and policy
        out.add(neg("neg-no-matching-key", "The reader holds no key named in the object.", base.object(),
                List.of("mallory-w0001"), "default", "key-unavailable"));
        out.add(neg("neg-mixed-security-classes",
                "Stanzas for W-0x0001 (class 5) and W-0x8001 (class 3) under a policy that allows experimental suites"
                        + " and class 3.", mixedClasses(), alice, "allow-experimental", "policy"));
        Made erin = make("neg-erin", List.of("erin-w8001"), null, EXP, List.of(), new byte[10]);
        out.add(neg("neg-experimental-suite-default-policy", "A W-0x8001 object under the default policy.",
                erin.object(), List.of("erin-w8001"), "default", "policy"));
        out.add(neg("neg-signature-required-unsigned", "An unsigned object under a policy that requires a signature.",
                base.object(), alice, "require-signature", "policy"));

        // ---- authentication: body
        out.add(neg("neg-truncated-body", "The last 5 bytes removed.",
                Arrays.copyOf(base.object(), base.object().length - 5), alice, "default", "authentication"));
        out.add(neg("neg-final-chunk-dropped", "The final chunk removed; the previous chunk is not flagged final.",
                Arrays.copyOf(base.object(), hl + 2 * CHUNK_WIRE), alice, "default", "authentication"));
        byte[] body = base.object();
        out.add(neg("neg-chunks-reordered", "Chunks 0 and 1 swapped.",
                Bytes.concat(Arrays.copyOf(body, hl), Arrays.copyOfRange(body, hl + CHUNK_WIRE, hl + 2 * CHUNK_WIRE),
                        Arrays.copyOfRange(body, hl, hl + CHUNK_WIRE), Arrays.copyOfRange(body, hl + 2 * CHUNK_WIRE, body.length)),
                alice, "default", "authentication"));
        out.add(neg("neg-chunk-dropped", "Chunk 1 of 3 removed.", remove(body, hl + CHUNK_WIRE, CHUNK_WIRE), alice,
                "default", "authentication"));
        byte[] flippedBody = body.clone();
        flippedBody[hl + 10] ^= 0x01;
        out.add(neg("neg-flipped-body-bit", "One bit of chunk 0 flipped.", flippedBody, alice, "default", "authentication"));
        out.add(neg("neg-trailing-byte", "One byte appended after the final chunk.", Bytes.concat(body, new byte[1]),
                alice, "default", "authentication"));
        out.add(neg("neg-empty-final-chunk-after-full",
                "A 4096-byte plaintext written as a full non-final chunk followed by an empty final chunk;"
                        + " only an empty plaintext may end in an empty chunk.", emptyFinalChunk(), alice, "default",
                "authentication"));

        // ---- signatures
        List<String> aliceSam = List.of("alice-w0001", "sam-s0001");
        Made signed = make("neg-signed", alice, "sam-s0001", EXP, List.of(), plaintext("neg-signed", MULTI));
        byte[] flippedSig = signed.object().clone();
        flippedSig[flippedSig.length - 1] ^= 0x01;
        out.add(neg("neg-signature-flipped", "One bit of the signature footer flipped.", flippedSig, aliceSam,
                "require-signature", "authentication"));
        out.add(neg("neg-signature-footer-removed", "The signature footer removed; the header still declares it.",
                Arrays.copyOf(signed.object(), signed.object().length - 4627), aliceSam, "require-signature",
                "authentication"));
        out.add(neg("neg-trailing-byte-after-footer", "One byte appended after the signature footer.",
                Bytes.concat(signed.object(), new byte[1]), aliceSam, "require-signature", "authentication"));
        out.add(neg("neg-signer-key-unavailable", "A signed object, a policy that requires signatures, and no verification key.",
                signed.object(), alice, "require-signature", "key-unavailable"));
        out.add(neg("neg-insider-body-swap",
                "Bob, a co-recipient who knows the DEK, replaces the body of an object signed by sam with his own"
                        + " chunks, keeping the header and signature. The footer signature covers the body.",
                insiderBodySwap(), aliceSam, "require-signature", "authentication"));
        return out;
    }

    private Map<String, Object> neg(String id, String description, byte[] object, List<String> decryptWith, String policy,
            String expected) {
        // Self-check: the vector must fail with exactly the expected error type.
        try {
            decrypt(object, decryptWith, policy);
            throw new IllegalStateException(id + " decrypted");
        } catch (PostException e) {
            if (!e.vectorName().equals(expected)) {
                throw new IllegalStateException(id + " failed with " + e.vectorName() + ", expected " + expected);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("id", id);
        v.put("description", description);
        v.put("policy", policy);
        v.put("decrypt_with", decryptWith);
        v.put("expected_error", expected);
        v.put("object", Bytes.hex(object));
        return v;
    }

    private byte[] sealTo(String recipient, Made m, byte[] dek) {
        RecipientPublicKey pk = keys.recipient(recipient).key().publicKey();
        Header h = m.header();
        byte[] info = KeySchedule.stanzaInfo(KeySchedule.objectContextHash(
                KeySchedule.objectContext(h.contentSuite().id(), m.objectId(), h.chunkSizeExp())));
        HpkeOps.Sealed s = HpkeOps.seal(pk.suite(), pk.parameter(), info, KeySchedule.stanzaAad(pk.suite().id(), pk.keyId()),
                dek, null, null, ScriptedRandomSource.generating("seal " + recipient + Bytes.hex(m.objectId())));
        return rawStanza(pk.suite().id(), pk.keyId().raw(), s.enc().length, s.enc(), s.sealedDek().length, s.sealedDek());
    }

    private static List<byte[]> sortedStanzas(byte[]... stanzas) {
        List<byte[]> list = new ArrayList<>(List.of(stanzas));
        // Key IDs start at offset 3 (u16 suite, u8 length) and are all 32 bytes here.
        list.sort((a, b) -> Arrays.compareUnsigned(a, 3, 35, b, 3, 35));
        return list;
    }

    private byte[] twoDeks() {
        Made m = make("neg-two-deks", List.of("alice-w0001"), null, EXP, List.of(), new byte[10]);
        byte[] otherDek = TestKeys.derive("other-dek", "neg-two-deks", 32);
        List<byte[]> stanzas = sortedStanzas(rawStanza(m.header().stanzas().get(0)), sealTo("bob-w0001", m, otherDek));
        return withHeader(m, stanzasHeader(m, 2, stanzas));
    }

    private byte[] movedStanza() {
        Made a = make("neg-moved-a", List.of("alice-w0001"), null, EXP, List.of(), new byte[10]);
        // Object B: same DEK as A, different object_id, sealed to bob.
        byte[] otherObjectId = TestKeys.derive("object-id", "neg-moved-b", 32);
        ScriptedRandomSource rs = ScriptedRandomSource.replaying(List.of(otherObjectId, a.dek()),
                List.of(TestKeys.derive("ikme", "neg-moved-b", 80)));
        byte[] b;
        try {
            b = Encryptor.builder(keys.provider(List.of("bob-w0001"))).recipients(keys.keyIds(List.of("bob-w0001")))
                    .chunkSizeExp(EXP).randomSource(rs).build().encrypt(new byte[10]);
            Stanza bobStanza = HeaderCodec.parse(new ByteArrayInputStream(b)).stanzas().get(0);
            List<byte[]> stanzas = sortedStanzas(rawStanza(a.header().stanzas().get(0)), rawStanza(bobStanza));
            return withHeader(a, stanzasHeader(a, 2, stanzas));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private byte[] mixedClasses() {
        Made m = make("neg-mixed", List.of("alice-w0001"), null, EXP, List.of(), new byte[10]);
        List<byte[]> stanzas = sortedStanzas(rawStanza(m.header().stanzas().get(0)), sealTo("erin-w8001", m, m.dek()));
        return withHeader(m, stanzasHeader(m, 2, stanzas));
    }

    private byte[] emptyFinalChunk() {
        byte[] pt = plaintext("neg-empty-final", 4096);
        Made m = make("neg-empty-final", List.of("alice-w0001"), null, EXP, List.of(), pt);
        Header h = m.header();
        byte[] hoc = KeySchedule.objectContextHash(KeySchedule.objectContext(h.contentSuite().id(), m.objectId(), EXP));
        ChunkCipher c = new ChunkCipher(KeySchedule.bodyKey(m.dek(), m.objectId(), h.contentSuite().id(), 32), hoc, 16);
        return Bytes.concat(h.bytes(), c.encrypt(0, false, pt, 0, pt.length), c.encrypt(1, true, new byte[0], 0, 0));
    }

    private byte[] insiderBodySwap() {
        Made m = make("neg-insider", List.of("alice-w0001", "bob-w0001"), "sam-s0001", EXP, List.of(),
                plaintext("neg-insider", 1000));
        Header h = m.header();
        byte[] hoc = KeySchedule.objectContextHash(KeySchedule.objectContext(h.contentSuite().id(), m.objectId(), EXP));
        ChunkCipher c = new ChunkCipher(KeySchedule.bodyKey(m.dek(), m.objectId(), h.contentSuite().id(), 32), hoc, 16);
        byte[] forged = "pay mallory".getBytes(StandardCharsets.US_ASCII);
        byte[] footer = Arrays.copyOfRange(m.object(), m.object().length - 4627, m.object().length);
        return Bytes.concat(h.bytes(), c.encrypt(0, true, forged, 0, forged.length), footer);
    }

    // ------------------------------------------------------------------ upgrade vectors

    private List<Object> upgrades() {
        List<Object> out = new ArrayList<>();
        out.add(upgrade("upgrade-rewrap-w8001-to-w0001",
                "Re-wrap from the test-only suite W-0x8001 to the default W-0x0001; the body is copied unchanged.",
                List.of("erin-w8001"), null, List.of(), List.of("alice-w0001"), null));
        out.add(upgrade("upgrade-rewrap-w0003-to-w0001",
                "Re-wrap from the CNSA suite W-0x0003 to two W-0x0001 recipients. The unknown non-critical extension"
                        + " 0x7f01 is kept byte for byte.",
                List.of("dave-w0003"), null,
                List.of(new Extension(0x7f01, false, "keep".getBytes(StandardCharsets.US_ASCII))),
                List.of("alice-w0001", "bob-w0001"), null));
        out.add(upgrade("upgrade-rewrap-resign",
                "Re-wrap a signed object from alice to bob, re-signing with sam's key over the new header and the body.",
                List.of("alice-w0001"), "sam-s0001", List.of(), List.of("bob-w0001"), "sam-s0001"));
        return out;
    }

    private Map<String, Object> upgrade(String id, String description, List<String> sourceRecipients, String sourceSigner,
            List<Extension> extensions, List<String> newRecipients, String newSigner) {
        byte[] pt = plaintext(id, MULTI);
        Made source = make(id + "/source", sourceRecipients, sourceSigner, EXP, extensions, pt);
        List<String> all = new ArrayList<>(sourceRecipients);
        all.addAll(newRecipients);
        if (sourceSigner != null) {
            all.add(sourceSigner);
        }
        if (newSigner != null && !all.contains(newSigner)) {
            all.add(newSigner);
        }
        ScriptedRandomSource rs = ScriptedRandomSource.generating(id);
        byte[] expected;
        try {
            expected = Upgrader.builder(keys.provider(all)).randomSource(rs).build()
                    .rewrap(source.object(), keys.keyIds(newRecipients), newSigner == null ? null : keys.keyId(newSigner));
            List<String> readers = new ArrayList<>(List.of(newRecipients.get(0)));
            if (newSigner != null) {
                readers.add(newSigner);
            }
            if (!Arrays.equals(pt, decrypt(expected, readers, newSigner == null ? "default" : "require-signature"))) {
                throw new IllegalStateException(id + " does not decrypt");
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        List<String> decryptWith = new ArrayList<>(sourceRecipients);
        if (sourceSigner != null) {
            decryptWith.add(sourceSigner);
        }
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("id", id);
        v.put("description", description);
        v.put("operation", "rewrap");
        v.put("source_policy", "upgrade-source");
        v.put("decrypt_with", decryptWith);
        v.put("new_recipients", newRecipients);
        v.put("signer", newSigner);
        v.put("expected_policy", newSigner == null ? "default" : "require-signature");
        Map<String, Object> inputs = new LinkedHashMap<>();
        inputs.put("stanza_ikme", rs.drawnIkme().stream().map(Bytes::hex).toList());
        inputs.put("signature_rnd", newSigner == null ? null : Bytes.hex(rs.drawnBytes().get(0)));
        v.put("inputs", inputs);
        v.put("plaintext", Bytes.hex(pt));
        v.put("source", Bytes.hex(source.object()));
        v.put("expected", Bytes.hex(expected));
        return v;
    }
}
