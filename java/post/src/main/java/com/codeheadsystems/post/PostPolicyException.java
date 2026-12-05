// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

/** The object is valid but the reader's policy refuses it. */
public final class PostPolicyException extends PostException {

    private static final long serialVersionUID = 1L;

    PostPolicyException() {
        super("post: refused by policy");
    }

    @Override
    public String vectorName() {
        return "policy";
    }
}
