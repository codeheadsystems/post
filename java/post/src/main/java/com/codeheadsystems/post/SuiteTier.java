// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

/** The tier of a registry entry (ADR 0057). */
public enum SuiteTier {
    /** The standard range: what readers accept by default once Active. */
    CORE,
    /** Pending a final standard: admitted by the Optional-tier switch or by name. */
    OPTIONAL,
    /** Admitted only by an allow-list entry naming the suite. */
    EXPERIMENTAL
}
