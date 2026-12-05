// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.IOException;

/**
 * A post object could not be processed. Every failure is one of four types
 * (ADR 0031). Each type has one fixed message and no cause, so an exception
 * never says which check failed.
 */
public abstract sealed class PostException extends IOException
        permits PostFormatException, PostPolicyException, PostKeyUnavailableException, PostAuthenticationException {

    private static final long serialVersionUID = 1L;

    PostException(String message) {
        super(message);
    }

    /** The name of this error type as used in the shared vectors. */
    public abstract String vectorName();
}
