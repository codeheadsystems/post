// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

/**
 * Internal failure signal. Internal code throws it without a stack trace or
 * message; the public API boundary converts it into a freshly created public
 * exception, so neither the message nor the stack trace reveals which check
 * failed (ADR 0031).
 */
final class Fail extends RuntimeException {

    private static final long serialVersionUID = 1L;

    enum Kind {
        FORMAT, POLICY, KEY_UNAVAILABLE, AUTHENTICATION
    }

    private static final Fail FORMAT = new Fail(Kind.FORMAT);
    private static final Fail POLICY = new Fail(Kind.POLICY);
    private static final Fail KEY_UNAVAILABLE = new Fail(Kind.KEY_UNAVAILABLE);
    private static final Fail AUTHENTICATION = new Fail(Kind.AUTHENTICATION);

    private final Kind kind;

    private Fail(Kind kind) {
        super(null, null, false, false);
        this.kind = kind;
    }

    static Fail format() {
        return FORMAT;
    }

    static Fail policy() {
        return POLICY;
    }

    static Fail keyUnavailable() {
        return KEY_UNAVAILABLE;
    }

    static Fail authentication() {
        return AUTHENTICATION;
    }

    Kind kind() {
        return kind;
    }

    /** Creates the public exception for this failure, here at the API boundary. */
    PostException toPublic() {
        return switch (kind) {
            case FORMAT -> new PostFormatException();
            case POLICY -> new PostPolicyException();
            case KEY_UNAVAILABLE -> new PostKeyUnavailableException();
            case AUTHENTICATION -> new PostAuthenticationException();
        };
    }
}
