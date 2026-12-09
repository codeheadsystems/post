// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A strict JSON reader for JWKs and JWK Sets (spec section 8.5, ADR 0049):
 * RFC 8259 grammar with the I-JSON rules of RFC 7493 (UTF-8 only, no
 * duplicate member names, no lone surrogates), no byte order mark, nothing
 * after the value, at most {@link #MAX_INPUT_LENGTH} bytes and at most
 * {@link #MAX_DEPTH} nested arrays and objects. Every failure is
 * {@link Fail#format()}.
 *
 * <p>Objects are {@code LinkedHashMap<String, Object>}, arrays
 * {@code ArrayList<Object>}, strings {@code byte[]} (their UTF-8 bytes, so
 * that a private key member can be erased), and numbers and literals an
 * {@link Atom}. {@link #erase()} zeroes every string the reader produced.
 */
final class JwkJson {

    /** The largest JWK or JWK Set accepted, in bytes. */
    static final int MAX_INPUT_LENGTH = 1 << 20;
    /** The most arrays and objects that may be open at once. */
    static final int MAX_DEPTH = 32;

    /** A JSON number or literal; JWK members never need their value. */
    enum Atom {
        NUMBER, TRUE, FALSE, NULL
    }

    private final byte[] in;
    private final List<byte[]> strings = new ArrayList<>();
    private int pos;
    private int depth;

    JwkJson(byte[] in) {
        this.in = in;
    }

    /** Parses the whole input as one JSON value. */
    Object parse() {
        if (in.length > MAX_INPUT_LENGTH) {
            throw Fail.format();
        }
        skipWhitespace();
        Object v = value();
        skipWhitespace();
        if (pos != in.length) {
            throw Fail.format();
        }
        return v;
    }

    /** Zeroes every string value and member name produced so far. */
    void erase() {
        for (byte[] s : strings) {
            Bytes.zero(s);
        }
        strings.clear();
    }

    private void skipWhitespace() {
        while (pos < in.length) {
            byte b = in[pos];
            if (b != ' ' && b != '\t' && b != '\n' && b != '\r') {
                return;
            }
            pos++;
        }
    }

    private Object value() {
        if (pos >= in.length) {
            throw Fail.format();
        }
        return switch (in[pos]) {
            case '{' -> object();
            case '[' -> array();
            case '"' -> string();
            case 't' -> literal("true", Atom.TRUE);
            case 'f' -> literal("false", Atom.FALSE);
            case 'n' -> literal("null", Atom.NULL);
            default -> number();
        };
    }

    private void open() {
        if (++depth > MAX_DEPTH) {
            throw Fail.format();
        }
        pos++;
        skipWhitespace();
    }

    private Map<String, Object> object() {
        open();
        Map<String, Object> members = new LinkedHashMap<>();
        if (pos < in.length && in[pos] == '}') {
            pos++;
            depth--;
            return members;
        }
        while (true) {
            if (pos >= in.length || in[pos] != '"') {
                throw Fail.format();
            }
            String name = new String(string(), StandardCharsets.UTF_8);
            skipWhitespace();
            expect(':');
            skipWhitespace();
            Object v = value();
            if (members.putIfAbsent(name, v) != null) {
                throw Fail.format();
            }
            skipWhitespace();
            if (pos < in.length && in[pos] == ',') {
                pos++;
                skipWhitespace();
                continue;
            }
            expect('}');
            depth--;
            return members;
        }
    }

    private List<Object> array() {
        open();
        List<Object> items = new ArrayList<>();
        if (pos < in.length && in[pos] == ']') {
            pos++;
            depth--;
            return items;
        }
        while (true) {
            items.add(value());
            skipWhitespace();
            if (pos < in.length && in[pos] == ',') {
                pos++;
                skipWhitespace();
                continue;
            }
            expect(']');
            depth--;
            return items;
        }
    }

    private void expect(char c) {
        if (pos >= in.length || in[pos] != c) {
            throw Fail.format();
        }
        pos++;
    }

    private Atom literal(String word, Atom atom) {
        int n = word.length();
        if (in.length - pos < n) {
            throw Fail.format();
        }
        for (int i = 0; i < n; i++) {
            if (in[pos + i] != word.charAt(i)) {
                throw Fail.format();
            }
        }
        pos += n;
        return atom;
    }

    private Atom number() {
        if (pos < in.length && in[pos] == '-') {
            pos++;
        }
        if (pos < in.length && in[pos] == '0') {
            pos++;
        } else if (pos < in.length && in[pos] >= '1' && in[pos] <= '9') {
            digits();
        } else {
            throw Fail.format();
        }
        if (pos < in.length && in[pos] == '.') {
            pos++;
            requireDigits();
        }
        if (pos < in.length && (in[pos] == 'e' || in[pos] == 'E')) {
            pos++;
            if (pos < in.length && (in[pos] == '+' || in[pos] == '-')) {
                pos++;
            }
            requireDigits();
        }
        return Atom.NUMBER;
    }

    private void requireDigits() {
        if (pos >= in.length || in[pos] < '0' || in[pos] > '9') {
            throw Fail.format();
        }
        digits();
    }

    private void digits() {
        while (pos < in.length && in[pos] >= '0' && in[pos] <= '9') {
            pos++;
        }
    }

    /**
     * Reads a string starting at the opening quote and returns its UTF-8
     * bytes. The decoded form is never longer than the raw form, so one
     * buffer of the raw length suffices.
     */
    private byte[] string() {
        pos++;
        int end = pos;
        while (true) {
            if (end >= in.length) {
                throw Fail.format();
            }
            if (in[end] == '"') {
                break;
            }
            end += in[end] == '\\' ? 2 : 1;
        }
        byte[] buf = new byte[end - pos];
        int n = 0;
        try {
            while (pos < end) {
                int b = in[pos] & 0xff;
                if (b == '\\') {
                    n = escape(buf, n);
                } else if (b < 0x20) {
                    throw Fail.format();
                } else if (b < 0x80) {
                    buf[n++] = (byte) b;
                    pos++;
                } else {
                    int len = utf8Length(end);
                    System.arraycopy(in, pos, buf, n, len);
                    n += len;
                    pos += len;
                }
            }
            pos++; // the closing quote
            byte[] out = Arrays.copyOf(buf, n);
            strings.add(out);
            return out;
        } finally {
            Bytes.zero(buf);
        }
    }

    /** Decodes the escape at {@code pos} into {@code buf} at {@code n}; returns the new length. */
    private int escape(byte[] buf, int n) {
        if (pos + 1 >= in.length) {
            throw Fail.format();
        }
        byte c = in[pos + 1];
        byte simple = switch (c) {
            case '"' -> '"';
            case '\\' -> '\\';
            case '/' -> '/';
            case 'b' -> '\b';
            case 'f' -> '\f';
            case 'n' -> '\n';
            case 'r' -> '\r';
            case 't' -> '\t';
            default -> 0;
        };
        if (c != 'u') {
            if (simple == 0) {
                throw Fail.format();
            }
            buf[n] = simple;
            pos += 2;
            return n + 1;
        }
        int cp = hex4(pos + 2);
        pos += 6;
        if (cp >= 0xdc00 && cp <= 0xdfff) {
            throw Fail.format(); // a lone low surrogate
        }
        if (cp >= 0xd800 && cp <= 0xdbff) {
            if (pos + 1 >= in.length || in[pos] != '\\' || in[pos + 1] != 'u') {
                throw Fail.format(); // a lone high surrogate
            }
            int low = hex4(pos + 2);
            if (low < 0xdc00 || low > 0xdfff) {
                throw Fail.format();
            }
            pos += 6;
            cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
        }
        return putUtf8(buf, n, cp);
    }

    private int hex4(int at) {
        if (at + 4 > in.length) {
            throw Fail.format();
        }
        int v = 0;
        for (int i = 0; i < 4; i++) {
            int d = Character.digit(in[at + i], 16);
            if (d < 0 || in[at + i] < 0) {
                throw Fail.format();
            }
            v = (v << 4) | d;
        }
        return v;
    }

    private static int putUtf8(byte[] buf, int n, int cp) {
        if (cp < 0x80) {
            buf[n++] = (byte) cp;
        } else if (cp < 0x800) {
            buf[n++] = (byte) (0xc0 | (cp >> 6));
            buf[n++] = (byte) (0x80 | (cp & 0x3f));
        } else if (cp < 0x10000) {
            buf[n++] = (byte) (0xe0 | (cp >> 12));
            buf[n++] = (byte) (0x80 | ((cp >> 6) & 0x3f));
            buf[n++] = (byte) (0x80 | (cp & 0x3f));
        } else {
            buf[n++] = (byte) (0xf0 | (cp >> 18));
            buf[n++] = (byte) (0x80 | ((cp >> 12) & 0x3f));
            buf[n++] = (byte) (0x80 | ((cp >> 6) & 0x3f));
            buf[n++] = (byte) (0x80 | (cp & 0x3f));
        }
        return n;
    }

    /**
     * The length of the well-formed UTF-8 sequence at {@code pos} (RFC 3629:
     * no overlong forms, no surrogates, nothing above U+10FFFF), which must
     * end before {@code end}.
     */
    private int utf8Length(int end) {
        int b0 = in[pos] & 0xff;
        int len;
        int lo = 0x80;
        int hi = 0xbf;
        if (b0 >= 0xc2 && b0 <= 0xdf) {
            len = 2;
        } else if (b0 >= 0xe0 && b0 <= 0xef) {
            len = 3;
            if (b0 == 0xe0) {
                lo = 0xa0;
            } else if (b0 == 0xed) {
                hi = 0x9f;
            }
        } else if (b0 >= 0xf0 && b0 <= 0xf4) {
            len = 4;
            if (b0 == 0xf0) {
                lo = 0x90;
            } else if (b0 == 0xf4) {
                hi = 0x8f;
            }
        } else {
            throw Fail.format();
        }
        if (pos + len > end) {
            throw Fail.format();
        }
        int b1 = in[pos + 1] & 0xff;
        if (b1 < lo || b1 > hi) {
            throw Fail.format();
        }
        for (int i = 2; i < len; i++) {
            int b = in[pos + i] & 0xff;
            if (b < 0x80 || b > 0xbf) {
                throw Fail.format();
            }
        }
        return len;
    }
}
