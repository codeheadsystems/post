// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Arrays;

/**
 * Jazzer fuzz target for the header parser (spec section 5). Run with
 * {@code ./gradlew :post:fuzz -PfuzzSeconds=600}.
 *
 * <p>Findings are any exception other than the uniform format failure, and any
 * violation of these properties of an accepted header:
 * <ul>
 *   <li>the parser consumed exactly the header bytes, within the size limit;</li>
 *   <li>every count and length is within its limit;</li>
 *   <li>re-encoding the parsed header gives back exactly the input bytes
 *       (one valid encoding per header, ADR 0001);</li>
 *   <li>the public {@link Inspector} agrees with the internal parser.</li>
 * </ul>
 */
public final class HeaderParserFuzzTarget {

    private HeaderParserFuzzTarget() {
    }

    public static void fuzzerTestOneInput(byte[] data) throws IOException {
        Header h;
        ByteArrayInputStream in = new ByteArrayInputStream(data);
        try {
            h = HeaderCodec.parse(in);
        } catch (Fail f) {
            if (f.kind() != Fail.Kind.FORMAT) {
                throw new AssertionError("parser failed with " + f.kind());
            }
            try {
                Inspector.inspect(data);
                throw new AssertionError("Inspector accepted what the parser rejected");
            } catch (PostFormatException expected) {
                return;
            }
        }

        byte[] raw = h.bytes();
        check(raw.length <= Wire.MAX_HEADER_LENGTH, "header over the size limit");
        check(in.available() == data.length - raw.length, "parser consumed more or less than the header");
        check(Arrays.equals(raw, Arrays.copyOf(data, raw.length)), "raw bytes differ from the input");
        check(h.stanzas().size() >= 1 && h.stanzas().size() <= Wire.MAX_RECIPIENTS, "recipient count");
        check(h.extensions().size() <= Wire.MAX_EXTENSIONS, "extension count");
        check(h.macOffset() + h.contentSuite().headerMacLength() == raw.length, "MAC position");

        byte[] reencoded = Bytes.concat(
                HeaderCodec.macInput(h.preamble(), h.contentHeader(), h.stanzas(),
                        h.signed() ? h.signatureSuite().id() : 0, h.signerKeyId()),
                h.mac());
        check(Arrays.equals(reencoded, raw), "re-encoding differs: the header has more than one encoding");
        byte[] contentHeader = HeaderCodec.contentHeader(h.contentSuite().id(), h.objectId(), h.chunkSizeExp(),
                h.extensions());
        check(Arrays.equals(contentHeader, h.contentHeader()), "content header re-encoding differs");

        HeaderInfo info = Inspector.inspect(data);
        check(info.headerLength() == raw.length, "Inspector header length");
        check(info.recipients().size() == h.stanzas().size(), "Inspector recipients");
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
