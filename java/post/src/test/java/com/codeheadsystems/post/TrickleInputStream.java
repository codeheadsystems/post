// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.InputStream;

/** An input stream that returns 1 to 7 bytes per read, to exercise read-ahead logic. */
final class TrickleInputStream extends InputStream {

    private final byte[] data;
    private int position;
    private int step;

    TrickleInputStream(byte[] data) {
        this.data = data;
    }

    @Override
    public int read() {
        return position < data.length ? data[position++] & 0xFF : -1;
    }

    @Override
    public int read(byte[] b, int off, int len) {
        if (len == 0) {
            return 0;
        }
        if (position >= data.length) {
            return -1;
        }
        int n = Math.min(Math.min(len, 1 + (step++ % 7)), data.length - position);
        System.arraycopy(data, position, b, off, n);
        position += n;
        return n;
    }
}
