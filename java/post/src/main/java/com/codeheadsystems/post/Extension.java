// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

/** One header extension (ADR 0030). The value is kept byte for byte. */
record Extension(int number, boolean critical, byte[] value) {

    int wireType() {
        return (critical ? Wire.CRITICAL_BIT : 0) | number;
    }
}
