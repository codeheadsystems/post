// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

/** The lifecycle state of a registry entry (spec section 11). */
public enum SuiteState {
    /** Not yet released; test builds only. */
    PROPOSED,
    /** Writers produce it; readers accept it. */
    ACTIVE,
    /** Writers refuse it by default; readers accept it. */
    DEPRECATED,
    /** Readers refuse it unless the legacy setting is on; the upgrade tool reads it. */
    RETIRED,
    /** Broken: only the upgrade tool reads it, to upgrade it with priority. */
    WITHDRAWN
}
