#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The post authors
# SPDX-License-Identifier: MIT
"""Release helpers for .github/workflows/release.yml (ADR 0051). Standard
library only.

    tools/release/release.py check --ref refs/tags/v0.2.0 [--dry-run] --notes notes.md
        Checks that the tag, the Java and Rust versions, post-cli's requirement
        on post-envelope, the specification version and CHANGELOG.md agree;
        writes the release notes; prints GitHub step outputs (key=value).
    tools/release/release.py check-sbom --ecosystem maven|cargo|gomod --name N --version V FILE
        Checks a CycloneDX SBOM names the package and the dependencies we expect.
    tools/release/release.py set-go-sbom-version FILE VERSION
        Records the Go module's release version and license in its SBOM;
        cyclonedx-gomod can read neither from a subdirectory module's tag.

Exit status: 0 on success, 1 with a message on standard error otherwise.
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
DATED_HEADING = re.compile(r"\S+ \((\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\)")
TAG = re.compile(r"refs/tags/v(" + SEMVER.pattern + r")(-[0-9A-Za-z.-]+)?")

PRE_1_0_NOTICE = """\
> **Pre-1.0.** post stays at 0.x while its default suites rest on
> Internet-Drafts ([ADR 0044]({adr})).
> The format may still change before 1.0, and objects written with this
> release may need an upgrade (`post upgrade`) to be read by a later one.
> Do not protect real data with post yet."""


class ReleaseError(Exception):
    pass


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def one(pattern, text, what):
    found = re.findall(pattern, text, re.MULTILINE)
    if len(found) != 1:
        raise ReleaseError(f"expected one {what}, found {len(found)}")
    return found[0]


def toml_package_version(path):
    """The [package] version of a Cargo.toml (the first `version` line after it)."""
    text = read(path)
    section = text.split("[package]", 1)
    if len(section) != 2:
        raise ReleaseError(f"{path}: no [package] section")
    body = section[1].split("\n[", 1)[0]
    return one(r'^version = "([^"]+)"$', body, f"package version in {path}")


def versions():
    """Every version the release depends on, read from the files that set them."""
    return {
        "java": one(r'^version = "([^"]+)"$', read("java/post/build.gradle.kts"),
                    "version in java/post/build.gradle.kts"),
        "post-envelope": toml_package_version("rust/post-envelope/Cargo.toml"),
        "post-cli": toml_package_version("rust/post-cli/Cargo.toml"),
        "post-cli requires post-envelope": one(
            r'^post-envelope = \{ version = "=([^"]+)", path = "\.\./post-envelope" \}$',
            read("rust/post-cli/Cargo.toml"), "post-envelope requirement in rust/post-cli/Cargo.toml"),
        "spec": json.loads(read("registry/post-registry.json"))["spec_version"],
        "go module": one(r"^module (\S+)$", read("go/go.mod"), "module line in go/go.mod"),
    }


def changelog_section(text, version):
    """The body of the `## <version> ...` section of CHANGELOG.md, and its heading."""
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.startswith("## "):
            if start is not None:
                return heading, "\n".join(lines[start:i]).strip()
            words = line[3:].split()
            if words and words[0] == version:
                start, heading = i + 1, line[3:]
    if start is None:
        raise ReleaseError(f"CHANGELOG.md has no '## {version}' section")
    return heading, "\n".join(lines[start:]).strip()


def check(ref, dry_run, repository, notes_path):
    v = versions()
    version = v["java"]
    if not SEMVER.fullmatch(version):
        raise ReleaseError(f"java/post/build.gradle.kts version {version!r} is not MAJOR.MINOR.PATCH")
    for key in ("post-envelope", "post-cli", "post-cli requires post-envelope"):
        if v[key] != version:
            raise ReleaseError(f"{key} is {v[key]}, but the Java library is {version}: release them together")
    major, minor, _ = version.split(".")
    if v["spec"] != f"{major}.{minor}":
        raise ReleaseError(f"libraries {version} must implement specification {major}.{minor}, "
                           f"but the registry says {v['spec']}")

    tag_match = TAG.fullmatch(ref)
    test_tag = False
    if tag_match:
        if tag_match.group(1) != version:
            raise ReleaseError(f"tag v{tag_match.group(1)} does not match the library version {version}")
        test_tag = tag_match.group(5) is not None
    elif not dry_run:
        raise ReleaseError(f"{ref} is not a version tag (refs/tags/vMAJOR.MINOR.PATCH): "
                           "only a dry run may start from it")
    publish = bool(tag_match) and not test_tag and not dry_run

    heading, body = changelog_section(read("CHANGELOG.md"), version)
    if publish and not DATED_HEADING.fullmatch(heading):
        raise ReleaseError(f"CHANGELOG.md says '## {heading}': a release needs "
                           f"'## {version} (YYYY-MM-DD)', with the release date")

    module = v["go module"]
    tag = ref.removeprefix("refs/tags/") if tag_match else f"v{version}"
    adr = f"https://github.com/{repository}/blob/{tag}/adr/0044-stay-0x-while-defaults-rest-on-drafts.md"
    notes = "\n".join([
        PRE_1_0_NOTICE.format(adr=adr),
        "",
        f"post {version} implements specification {v['spec']}.",
        "",
        body,
        "",
        "## Packages",
        "",
        f"- Java: `com.codeheadsystems:post:{version}` on Maven Central (PGP-signed).",
        f"- Rust: `post-envelope` {version} (library) and `post-cli` {version} (the `post` command) on crates.io.",
        f"- Go: `go get {module}@v{version}` (tag `go/v{version}`).",
        "- The `post` command for Linux (x86_64, aarch64; static) and macOS (aarch64, x86_64),"
        " built with default features: it cannot write the format 1 preview. The macOS"
        " binaries are not notarized: macOS quarantines them when downloaded with a browser"
        " (`xattr -d com.apple.quarantine post` after verifying the attestation).",
        "",
        "Every file attached here except `SHA256SUMS` has a build provenance attestation."
        " The Java jar, each `.crate` and each `post` archive also have an attestation of"
        " their package's CycloneDX SBOM (`*.cdx.json`). The Go module has no file of its own:"
        " its SBOM has a provenance attestation, and the Go checksum database covers the module."
        " Check a file with:",
        "",
        "```sh",
        f"gh attestation verify FILE --repo {repository}",
        f"gh attestation verify FILE --repo {repository} --predicate-type https://cyclonedx.org/bom",
        "```",
        "",
    ])
    Path(notes_path).write_text(notes, encoding="utf-8")
    return {
        "version": version,
        "tag": tag,
        "go-tag": f"go/v{version}",
        "go-module": module,
        "test-tag": str(test_tag).lower(),
        "publish": str(publish).lower(),
    }


def check_sbom(ecosystem, name, version, path):
    bom = json.loads(Path(path).read_text(encoding="utf-8"))
    if bom.get("bomFormat") != "CycloneDX":
        raise ReleaseError(f"{path}: not a CycloneDX BOM")
    main = bom.get("metadata", {}).get("component", {})
    components = bom.get("components", [])
    purls = sorted(c.get("purl", "") for c in components)
    if ecosystem == "maven":
        group, artifact = name.split(":")
        if (main.get("group"), main.get("name"), main.get("version")) != (group, artifact, version):
            raise ReleaseError(f"{path}: describes {main.get('group')}:{main.get('name')}:{main.get('version')}")
        # The library's only runtime dependency is Bouncy Castle (ADR 0022).
        if len(purls) != 1 or not purls[0].startswith("pkg:maven/org.bouncycastle/bcprov-jdk18on@"):
            raise ReleaseError(f"{path}: expected Bouncy Castle alone, found {purls}")
    elif ecosystem == "cargo":
        if (main.get("name"), main.get("version")) != (name, version):
            raise ReleaseError(f"{path}: describes {main.get('name')} {main.get('version')}")
        names = {c.get("name") for c in components}
        for expected in ("hpke", "ml-dsa", "aes-gcm", "hkdf", "hmac", "sha2"):
            if expected not in names:
                raise ReleaseError(f"{path}: {expected} is missing")
        for tooling in ("post-interop", "post-registry-gen"):
            if tooling in names:
                raise ReleaseError(f"{path}: lists the unpublished {tooling}")
    elif ecosystem == "gomod":
        if (main.get("name"), main.get("version")) != (name, version):
            raise ReleaseError(f"{path}: describes {main.get('name')} {main.get('version')}")
        # The Go library uses the standard library only (ADR 0033).
        others = [p for p in purls if not p.startswith("pkg:golang/std@")]
        if others:
            raise ReleaseError(f"{path}: the Go module should have no dependencies, found {others}")
    else:
        raise ReleaseError(f"unknown ecosystem {ecosystem}")


def set_go_sbom_version(path, version):
    bom = json.loads(Path(path).read_text(encoding="utf-8"))
    main = bom["metadata"]["component"]
    old_ref = main["bom-ref"]
    purl = main["purl"].split("?", 1)
    base = purl[0].split("@", 1)[0]
    main["version"] = version
    main["purl"] = f"{base}@{version}" + (f"?{purl[1]}" if len(purl) == 2 else "")
    main["bom-ref"] = f"{base}@{version}?type=module"
    main["licenses"] = [{"license": {"id": "MIT"}}]
    for dep in bom.get("dependencies", []):
        if dep.get("ref") == old_ref:
            dep["ref"] = main["bom-ref"]
    Path(path).write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check")
    c.add_argument("--ref", required=True)
    c.add_argument("--dry-run", action="store_true")
    c.add_argument("--repository", default="OWNER/REPO")
    c.add_argument("--notes", required=True)
    s = sub.add_parser("check-sbom")
    s.add_argument("--ecosystem", required=True, choices=["maven", "cargo", "gomod"])
    s.add_argument("--name", required=True)
    s.add_argument("--version", required=True)
    s.add_argument("file")
    g = sub.add_parser("set-go-sbom-version")
    g.add_argument("file")
    g.add_argument("version")
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            for key, value in check(args.ref, args.dry_run, args.repository, args.notes).items():
                print(f"{key}={value}")
        elif args.command == "check-sbom":
            check_sbom(args.ecosystem, args.name, args.version, args.file)
            print(f"{args.file}: OK")
        else:
            set_go_sbom_version(args.file, args.version)
    except ReleaseError as e:
        print(f"release: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
