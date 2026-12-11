// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//go:build post_unstable_format_1

package post

import (
	"testing"

	"github.com/codeheadsystems/post/go/internal/preview"
)

// previewEncryptOption and previewUpgrader use the module-internal switch
// exactly as the interop tool does.
func previewEncryptOption() EncryptOption { return preview.EncryptOption.(EncryptOption) }

func previewUpgrader(u *Upgrader) *Upgrader { return preview.Upgrader(u).(*Upgrader) }

// TestPreviewHook: with the post_unstable_format_1 build tag (ADR 0045), the
// module-internal switch (internal/preview) allows test-only format versions
// and nothing else.
func TestPreviewHook(t *testing.T) {
	if !preview.Enabled() {
		t.Fatal("built with the " + preview.Tag + " tag, but the switch is off")
	}
	keys := loadTestKeys(t)
	p := keys.provider(t, "alice-w0001", "erin-w8001")
	opt := previewEncryptOption()
	e, err := NewEncryptor(p, []KeyID{keys.keyID(t, "alice-w0001")}, WithFormatVersion(Format1), opt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.EncryptBytes([]byte("x")); err != nil {
		t.Fatalf("the preview switch did not allow format 1: %v", err)
	}
	e, _ = NewEncryptor(p, []KeyID{keys.keyID(t, "erin-w8001")}, opt)
	if _, err := e.EncryptBytes([]byte("x")); err == nil {
		t.Fatal("the preview switch allowed a withdrawn test-only suite")
	}
	u := previewUpgrader(NewUpgrader(p))
	if u.hooks == nil || !u.hooks.allowTestOnlyFormats || u.hooks.allowTestOnly || u.hooks.allowAnyState || u.hooks.random != nil {
		t.Fatal("the preview upgrader switch is wider than test-only formats")
	}
}
