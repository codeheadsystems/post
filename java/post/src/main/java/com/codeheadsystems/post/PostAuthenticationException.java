// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

/** A cryptographic check failed or the body is malformed: the object was damaged or tampered with, or a key does not match. */
public final class PostAuthenticationException extends PostException {

    private static final long serialVersionUID = 1L;

    PostAuthenticationException() {
        super("post: authentication failed");
    }

    @Override
    public String vectorName() {
        return "authentication";
    }
}
