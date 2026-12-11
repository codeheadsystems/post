// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//go:build post_unstable_format_1

package post

import "github.com/codeheadsystems/post/go/internal/preview"

// The module-internal switch for writing test-only format versions (ADR
// 0039). It exists only in builds with the post_unstable_format_1 build tag
// (ADR 0045), and internal/preview is importable only inside this module, so
// neither the published API nor a default build of a command in this module
// can write format 1.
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
