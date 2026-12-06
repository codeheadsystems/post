// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The strict header parser and the header encoder (spec section 5).
 *
 * <p>The parser reads exactly the header from a stream, checks every length
 * against its limit before reading, and throws {@link Fail#format()} for any
 * input a conforming writer would not produce (ADR 0001, ADR 0020, ADR 0029,
 * ADR 0030). I/O errors from the stream itself propagate as IOException.
 *
 * <p>The encoder does not validate; writers validate before encoding, and test
 * code uses it to build malformed objects.
 */
final class HeaderCodec {

    private HeaderCodec() {
    }

    // ------------------------------------------------------------------ parsing

    /** Reads bounded header fields and records every byte read. */
    private static final class Input {
        private final InputStream in;
        private final ByteArrayOutputStream raw = new ByteArrayOutputStream(4096);

        Input(InputStream in) {
            this.in = in;
        }

        byte[] read(int n) throws IOException {
            if (raw.size() + n > Wire.MAX_HEADER_LENGTH) {
                throw Fail.format();
            }
            byte[] b = in.readNBytes(n);
            if (b.length != n) {
                throw Fail.format();
            }
            raw.write(b, 0, n);
            return b;
        }

        int u8() throws IOException {
            return read(1)[0] & 0xFF;
        }

        int u16() throws IOException {
            byte[] b = read(2);
            return (b[0] & 0xFF) << 8 | (b[1] & 0xFF);
        }

        int position() {
            return raw.size();
        }

        byte[] bytes() {
            return raw.toByteArray();
        }
    }

    /** Parses one header from the start of {@code in}, leaving the stream positioned at the body. */
    static Header parse(InputStream in) throws IOException {
        Input r = new Input(in);

        // Preamble
        if (!Arrays.equals(r.read(Wire.MAGIC.length), Wire.MAGIC)) {
            throw Fail.format();
        }
        FormatVersion format = FormatVersion.fromMajor(r.u16()).orElseThrow(Fail::format);

        // Content header
        ContentSuite contentSuite = ContentSuite.fromId(r.u16()).orElseThrow(Fail::format);
        byte[] objectId = r.read(Wire.OBJECT_ID_LENGTH);
        int chunkSizeExp = r.u8();
        if (chunkSizeExp < contentSuite.chunkSizeExpMin() || chunkSizeExp > contentSuite.chunkSizeExpMax()) {
            throw Fail.format();
        }
        int extensionCount = r.u8();
        if (extensionCount > Wire.MAX_EXTENSIONS) {
            throw Fail.format();
        }
        List<Extension> extensions = new ArrayList<>(extensionCount);
        int previousNumber = 0;
        for (int i = 0; i < extensionCount; i++) {
            int type = r.u16();
            int number = type & Wire.EXTENSION_NUMBER_MASK;
            boolean critical = (type & Wire.CRITICAL_BIT) != 0;
            if (number == 0 || number <= previousNumber) {
                throw Fail.format(); // reserved, duplicate or out of order
            }
            previousNumber = number;
            int length = r.u16();
            if (length > Wire.MAX_EXTENSION_VALUE) {
                throw Fail.format();
            }
            byte[] value = r.read(length);
            Boolean registered = RegisteredExtensions.criticality(number);
            if (registered == null ? critical : registered != critical) {
                throw Fail.format(); // unknown critical extension, or criticality disagrees with the registry
            }
            extensions.add(new Extension(number, critical, value));
        }
        int contentHeaderEnd = r.position();

        // Recipients
        int recipientCount = r.u8();
        if (recipientCount < 1 || recipientCount > Wire.MAX_RECIPIENTS) {
            throw Fail.format();
        }
        List<Stanza> stanzas = new ArrayList<>(recipientCount);
        KeyId previousKeyId = null;
        for (int i = 0; i < recipientCount; i++) {
            int wrapSuiteId = r.u16();
            WrapSuite suite = WrapSuite.fromId(wrapSuiteId).orElseThrow(Fail::format);
            KeyId keyId = readKeyId(r);
            if (previousKeyId != null && keyId.compareTo(previousKeyId) <= 0) {
                throw Fail.format(); // duplicate or out of order
            }
            previousKeyId = keyId;
            if (r.u16() != suite.encLength()) {
                throw Fail.format();
            }
            byte[] enc = r.read(suite.encLength());
            if (r.u16() != suite.sealedDekLength()) {
                throw Fail.format();
            }
            byte[] sealedDek = r.read(suite.sealedDekLength());
            stanzas.add(new Stanza(wrapSuiteId, keyId, enc, sealedDek));
        }

        int recipientsEnd = r.position();

        // Signature declaration
        int sigSuiteId = r.u16();
        SignatureSuite signatureSuite = null;
        KeyId signerKeyId = null;
        if (sigSuiteId != 0) {
            signatureSuite = SignatureSuite.fromId(sigSuiteId).orElseThrow(Fail::format);
            signerKeyId = readKeyId(r);
        }

        // Header MAC
        int macOffset = r.position();
        byte[] mac = r.read(contentSuite.headerMacLength());

        return new Header(format, contentSuite, objectId, chunkSizeExp, List.copyOf(extensions),
                List.copyOf(stanzas), signatureSuite, signerKeyId, mac, r.bytes(), contentHeaderEnd, recipientsEnd,
                macOffset);
    }

    private static KeyId readKeyId(Input r) throws IOException {
        int length = r.u8();
        if (length < 1) {
            throw Fail.format();
        }
        return KeyId.of(r.read(length));
    }

    // ------------------------------------------------------------------ encoding

    static byte[] preamble(int formatMajor) {
        return Bytes.concat(Wire.MAGIC, Bytes.u16(formatMajor));
    }

    /** The signature declaration: u16(sig_suite_id), then the signer's key ID when signed. */
    static byte[] signatureDeclaration(int sigSuiteId, KeyId signerKeyId) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Bytes.writeU16(out, sigSuiteId);
        if (sigSuiteId != 0) {
            Bytes.writeU8(out, signerKeyId.length());
            out.writeBytes(signerKeyId.raw());
        }
        return out.toByteArray();
    }

    /** The content header: suite, object ID, chunk size exponent, extensions (in the order given). */
    static byte[] contentHeader(int contentSuiteId, byte[] objectId, int chunkSizeExp, List<Extension> extensions) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Bytes.writeU16(out, contentSuiteId);
        out.writeBytes(objectId);
        Bytes.writeU8(out, chunkSizeExp);
        Bytes.writeU8(out, extensions.size());
        for (Extension e : extensions) {
            Bytes.writeU16(out, e.wireType());
            Bytes.writeU16(out, e.value().length);
            out.writeBytes(e.value());
        }
        return out.toByteArray();
    }

    /** Everything the header MAC covers: preamble, content header, recipients and signature declaration. */
    static byte[] macInput(byte[] preamble, byte[] contentHeader, List<Stanza> stanzas, int sigSuiteId, KeyId signerKeyId) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(preamble);
        out.writeBytes(contentHeader);
        Bytes.writeU8(out, stanzas.size());
        for (Stanza s : stanzas) {
            Bytes.writeU16(out, s.wrapSuiteId());
            Bytes.writeU8(out, s.keyId().length());
            out.writeBytes(s.keyId().raw());
            Bytes.writeU16(out, s.enc().length);
            out.writeBytes(s.enc());
            Bytes.writeU16(out, s.sealedDek().length);
            out.writeBytes(s.sealedDek());
        }
        Bytes.writeU16(out, sigSuiteId);
        if (sigSuiteId != 0) {
            Bytes.writeU8(out, signerKeyId.length());
            out.writeBytes(signerKeyId.raw());
        }
        return out.toByteArray();
    }
}
