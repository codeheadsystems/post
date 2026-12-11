# SPDX-FileCopyrightText: 2026 The post authors
# SPDX-License-Identifier: MIT
"""Tests for signing-properties.py's java.util.Properties escaping."""

import importlib.util
import pathlib
import unittest

_spec = importlib.util.spec_from_file_location(
    "signing_properties", pathlib.Path(__file__).with_name("signing-properties.py")
)
signing_properties = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(signing_properties)
escape = signing_properties.escape


class EscapeTest(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(escape("abc 123"), "abc 123")

    def test_backslash(self):
        self.assertEqual(escape("a\\b"), "a\\\\b")

    def test_leading_space_only(self):
        self.assertEqual(escape(" a b"), "\\ a b")

    def test_separators_and_comments(self):
        self.assertEqual(escape("a=b:c#d!e"), "a\\=b\\:c\\#d\\!e")

    def test_controls(self):
        self.assertEqual(escape("a\tb\nc"), "a\\tb\\nc")
        self.assertEqual(escape("\x01"), "\\u0001")

    def test_non_ascii(self):
        self.assertEqual(escape("é"), "\\u00e9")
        self.assertEqual(escape("😀"), "\\ud83d\\ude00")


if __name__ == "__main__":
    unittest.main()
