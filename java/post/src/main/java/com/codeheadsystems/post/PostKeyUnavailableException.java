// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

/** No stanza names a key the key provider holds, or a needed pre-shared key or required verification key is missing. */
public final class PostKeyUnavailableException extends PostException {

    private static final long serialVersionUID = 1L;

    PostKeyUnavailableException() {
        super("post: no usable key");
    }

    @Override
    public String vectorName() {
        return "key-unavailable";
    }
}
