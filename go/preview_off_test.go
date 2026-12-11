// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//go:build !post_unstable_format_1

package post

import (
	"testing"

	"github.com/codeheadsystems/post/go/internal/preview"
)

// TestPreviewSwitchIsOff: without the post_unstable_format_1 build tag (ADR
// 0045), the module-internal switch is absent, so no command built from this
// module, the interop tool included, can write format 1.
func TestPreviewSwitchIsOff(t *testing.T) {
	if preview.Enabled() || preview.EncryptOption != nil || preview.Upgrader != nil {
		t.Fatal("the format 1 switch is set in a build without the " + preview.Tag + " tag")
	}
	keys := loadTestKeys(t)
	p := keys.provider(t, "alice-w0001")
	e, err := NewEncryptor(p, []KeyID{keys.keyID(t, "alice-w0001")}, WithFormatVersion(Format1))
	if err == nil {
		_, err = e.EncryptBytes([]byte("x"))
	}
	if err == nil {
		t.Fatal("a default build wrote format 1")
	}
}
