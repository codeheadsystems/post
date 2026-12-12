# SPDX-FileCopyrightText: 2026 The post authors
# SPDX-License-Identifier: MIT
"""Tests for release.py. Run: python3 -m unittest discover -s tools/release"""

import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

import release

FILES = [
    "java/post/build.gradle.kts",
    "rust/post-envelope/Cargo.toml",
    "rust/post-cli/Cargo.toml",
    "registry/post-registry.json",
    "go/go.mod",
    "CHANGELOG.md",
]


class ReleaseCheckTest(unittest.TestCase):
    """Runs `check` against a copy of the repository's version files."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        for name in FILES:
            (self.dir / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(release.ROOT / name, self.dir / name)
        self.saved_root, release.ROOT = release.ROOT, self.dir
        self.version = release.versions()["java"]
        self.notes = self.dir / "notes.md"
        # Every test starts from an unreleased heading, whether or not the
        # repository's changelog has been dated for the release yet.
        path = self.dir / "CHANGELOG.md"
        text, n = re.subn(rf"^## {re.escape(self.version)} \(.*\)$", f"## {self.version} (Unreleased)",
                          path.read_text(), count=1, flags=re.MULTILINE)
        self.assertEqual(n, 1, "CHANGELOG.md has no section for the current version")
        path.write_text(text)

    def tearDown(self):
        release.ROOT = self.saved_root
        shutil.rmtree(self.dir)

    def edit(self, name, old, new):
        path = self.dir / name
        text = path.read_text()
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1))

    def date_changelog(self):
        self.edit("CHANGELOG.md", f"## {self.version} (Unreleased)", f"## {self.version} (2026-12-31)")

    def check(self, ref, dry_run=False):
        return release.check(ref, dry_run, "owner/repo", self.notes)

    def test_repository_versions_agree(self):
        out = self.check(f"refs/tags/v{self.version}", dry_run=True)
        self.assertEqual(out["version"], self.version)
        self.assertEqual(out["go-tag"], f"go/v{self.version}")

    def test_release_tag_publishes(self):
        self.date_changelog()
        out = self.check(f"refs/tags/v{self.version}")
        self.assertEqual((out["publish"], out["test-tag"], out["tag"]), ("true", "false", f"v{self.version}"))
        notes = self.notes.read_text()
        self.assertTrue(notes.startswith("> **Pre-1.0.**"))
        self.assertIn("gh attestation verify FILE --repo owner/repo", notes)
        self.assertIn("except `SHA256SUMS`", notes)
        self.assertIn("not notarized", notes)
        self.assertIn(f"blob/v{self.version}/adr/0044-", notes)

    def test_unreleased_changelog_blocks_publishing(self):
        with self.assertRaisesRegex(release.ReleaseError, "release date"):
            self.check(f"refs/tags/v{self.version}")

    def test_release_needs_a_valid_date(self):
        for heading in ("(2026-12-31", "2026-12-31", "(2026-13-01)", "(26-12-31)", "(2026-12-31) final"):
            self.edit("CHANGELOG.md", f"## {self.version} (Unreleased)", f"## {self.version} {heading}")
            with self.assertRaisesRegex(release.ReleaseError, "YYYY-MM-DD", msg=heading):
                self.check(f"refs/tags/v{self.version}")
            self.edit("CHANGELOG.md", f"## {self.version} {heading}", f"## {self.version} (Unreleased)")

    def test_dry_run_never_publishes(self):
        self.date_changelog()
        self.assertEqual(self.check(f"refs/tags/v{self.version}", dry_run=True)["publish"], "false")

    def test_test_tag_never_publishes(self):
        self.date_changelog()
        out = self.check(f"refs/tags/v{self.version}-test.1")
        self.assertEqual((out["publish"], out["test-tag"]), ("false", "true"))

    def test_branch_only_as_dry_run(self):
        self.assertEqual(self.check("refs/heads/main", dry_run=True)["publish"], "false")
        with self.assertRaisesRegex(release.ReleaseError, "only a dry run"):
            self.check("refs/heads/main")

    def test_tag_must_match_version(self):
        with self.assertRaisesRegex(release.ReleaseError, "does not match"):
            self.check("refs/tags/v9.9.9", dry_run=True)

    def test_go_tag_is_not_a_release_tag(self):
        with self.assertRaisesRegex(release.ReleaseError, "not a version tag"):
            self.check(f"refs/tags/go/v{self.version}")

    def test_rust_version_must_match(self):
        self.edit("rust/post-cli/Cargo.toml", f'version = "{self.version}"', 'version = "0.0.9"')
        with self.assertRaisesRegex(release.ReleaseError, "post-cli is 0.0.9"):
            self.check(f"refs/tags/v{self.version}", dry_run=True)

    def test_post_cli_requirement_must_match(self):
        self.edit("rust/post-cli/Cargo.toml", f'version = "={self.version}"', 'version = "=0.0.9"')
        with self.assertRaisesRegex(release.ReleaseError, "requires post-envelope is 0.0.9"):
            self.check(f"refs/tags/v{self.version}", dry_run=True)

    def test_spec_version_must_match_major_minor(self):
        self.edit("registry/post-registry.json", '"spec_version": "', '"spec_version": "9.')
        with self.assertRaisesRegex(release.ReleaseError, "must implement specification"):
            self.check(f"refs/tags/v{self.version}", dry_run=True)

    def test_changelog_section_required(self):
        self.edit("CHANGELOG.md", f"\n## {self.version} ", "\n## 0.0.1 ")
        with self.assertRaisesRegex(release.ReleaseError, "no '## "):
            self.check(f"refs/tags/v{self.version}", dry_run=True)


class ChangelogTest(unittest.TestCase):
    TEXT = "# Changelog\n\nintro\n\n## 0.3.0 (2027-01-01)\n\nthree\n\n## 0.2.0 (2026-12-31)\n\ntwo\n- item\n"

    def test_middle_and_last_sections(self):
        self.assertEqual(release.changelog_section(self.TEXT, "0.3.0"), ("0.3.0 (2027-01-01)", "three"))
        self.assertEqual(release.changelog_section(self.TEXT, "0.2.0"), ("0.2.0 (2026-12-31)", "two\n- item"))

    def test_prefix_is_not_a_match(self):
        with self.assertRaises(release.ReleaseError):
            release.changelog_section(self.TEXT, "0.2")


def bom(main, components):
    return {"bomFormat": "CycloneDX", "metadata": {"component": main}, "components": components}


class SbomTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.dir)

    def write(self, content):
        path = self.dir / "bom.json"
        path.write_text(json.dumps(content))
        return path

    def test_maven(self):
        main = {"group": "com.codeheadsystems", "name": "post", "version": "0.2.0"}
        bc = {"purl": "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.87?type=jar"}
        release.check_sbom("maven", "com.codeheadsystems:post", "0.2.0", self.write(bom(main, [bc])))
        with self.assertRaisesRegex(release.ReleaseError, "Bouncy Castle alone"):
            extra = {"purl": "pkg:maven/org.example/other@1?type=jar"}
            release.check_sbom("maven", "com.codeheadsystems:post", "0.2.0", self.write(bom(main, [bc, extra])))
        with self.assertRaisesRegex(release.ReleaseError, "describes"):
            release.check_sbom("maven", "com.codeheadsystems:post", "0.2.1", self.write(bom(main, [bc])))

    def test_cargo(self):
        main = {"name": "post-envelope", "version": "0.2.0"}
        deps = [{"name": n} for n in ("hpke", "ml-dsa", "aes-gcm", "hkdf", "hmac", "sha2")]
        release.check_sbom("cargo", "post-envelope", "0.2.0", self.write(bom(main, deps)))
        with self.assertRaisesRegex(release.ReleaseError, "hpke is missing"):
            release.check_sbom("cargo", "post-envelope", "0.2.0", self.write(bom(main, deps[1:])))
        with self.assertRaisesRegex(release.ReleaseError, "unpublished post-interop"):
            release.check_sbom("cargo", "post-envelope", "0.2.0",
                               self.write(bom(main, deps + [{"name": "post-interop"}])))

    def test_gomod(self):
        main = {"name": "example.com/post/go", "version": "v0.2.0"}
        std = {"purl": "pkg:golang/std@go1.27.4?type=module"}
        release.check_sbom("gomod", "example.com/post/go", "v0.2.0", self.write(bom(main, [std])))
        with self.assertRaisesRegex(release.ReleaseError, "no dependencies"):
            other = {"purl": "pkg:golang/golang.org/x/crypto@v0.1.0?type=module"}
            release.check_sbom("gomod", "example.com/post/go", "v0.2.0", self.write(bom(main, [std, other])))

    def test_set_go_sbom_version(self):
        ref = "pkg:golang/example.com/post/go?type=module"
        path = self.write({
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"bom-ref": ref, "name": "example.com/post/go",
                                       "purl": "pkg:golang/example.com/post/go?goarch=amd64&goos=linux&type=module"}},
            "dependencies": [{"ref": ref, "dependsOn": []}],
        })
        release.set_go_sbom_version(path, "v0.2.0")
        out = json.loads(path.read_text())
        main = out["metadata"]["component"]
        self.assertEqual(main["version"], "v0.2.0")
        self.assertEqual(main["purl"], "pkg:golang/example.com/post/go@v0.2.0?goarch=amd64&goos=linux&type=module")
        self.assertEqual(main["licenses"], [{"license": {"id": "MIT"}}])
        self.assertEqual(out["dependencies"][0]["ref"], main["bom-ref"])
        release.check_sbom("gomod", "example.com/post/go", "v0.2.0", path)


if __name__ == "__main__":
    unittest.main()
