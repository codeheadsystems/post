// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

/** The bytes are not a valid post object, or use a format version, suite or critical extension this library does not know. */
public final class PostFormatException extends PostException {

    private static final long serialVersionUID = 1L;

    PostFormatException() {
        super("post: not a valid post object");
    }

    @Override
    public String vectorName() {
        return "format";
    }
}
