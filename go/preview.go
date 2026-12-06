// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import "github.com/wolpert/post/go/internal/preview"

// The module-internal switch for writing test-only format versions (ADR
// 0039): internal/preview is importable only inside this module, so the
// published API has no way to write format 1.
func init() {
	preview.EncryptOption = EncryptOption(func(e *Encryptor) error {
		e.hooks = withTestOnlyFormats(e.hooks)
		return nil
	})
	preview.Upgrader = func(upgrader any) any {
		c := *upgrader.(*Upgrader)
		c.hooks = withTestOnlyFormats(c.hooks)
		return &c
	}
}

// withTestOnlyFormats returns a copy of h that also allows test-only format
// versions.
func withTestOnlyFormats(h *hooks) *hooks {
	var c hooks
	if h != nil {
		c = *h
	}
	c.allowTestOnlyFormats = true
	return &c
}
