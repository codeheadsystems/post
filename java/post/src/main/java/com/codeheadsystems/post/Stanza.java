// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

/** One recipient stanza: the DEK sealed to one key (spec section 5.4). */
record Stanza(int wrapSuiteId, KeyId keyId, byte[] enc, byte[] sealedDek) {
}
