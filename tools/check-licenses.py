#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The post authors
# SPDX-License-Identifier: MIT
"""Checks dependency licenses against ADR 0037. Standard library only.

- Rust: every package that the published crates, post-envelope and post-cli
  (whose `post` binary is released too, ADR 0051), ship with or link (their
  normal and build dependencies, transitively) must offer a permissive,
  MIT-compatible license. Every other package in the workspace graph (test and tooling
  dependencies) may also be weak copyleft. Needs cargo.
- Go: the module has no dependencies at all (ADR 0033).

    tools/check-licenses.py           # prints the Rust license summary
Exit status: 0 if everything complies, 1 otherwise.
"""

import json
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHIPPED = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Zlib", "Unicode-3.0"}
TOOLING = SHIPPED | {"EPL-2.0", "MPL-2.0"}
PUBLISHED = ("post-envelope", "post-cli")


def parse(expression):
    """Parses an SPDX expression (with the legacy '/' meaning OR) into a tree."""
    tokens = re.findall(r"\(|\)|[A-Za-z0-9.+-]+|/", expression)
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def expr():
        node = term()
        while peek() in ("OR", "/"):
            take()
            node = ("OR", node, term())
        return node

    def term():
        node = factor()
        while peek() == "AND":
            take()
            node = ("AND", node, factor())
        return node

    def factor():
        if peek() == "(":
            take()
            node = expr()
            if take() != ")":
                raise ValueError("unbalanced parentheses in " + expression)
            return node
        ident = take()
        if peek() == "WITH":
            take()
            take()  # an exception never makes a license less permissive
        return ("ID", ident)

    tree = expr()
    if pos != len(tokens):
        raise ValueError("cannot parse " + expression)
    return tree


def allowed(tree, ok):
    kind = tree[0]
    if kind == "ID":
        return tree[1] in ok
    if kind == "OR":
        return allowed(tree[1], ok) or allowed(tree[2], ok)
    return allowed(tree[1], ok) and allowed(tree[2], ok)


def check_rust():
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=ROOT / "rust", check=True, capture_output=True, text=True).stdout)
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    members = set(meta["workspace_members"])
    roots = [i for i in members if packages[i]["name"] in PUBLISHED]
    if len(roots) != len(PUBLISHED):
        return [f"workspace members missing: expected {', '.join(PUBLISHED)}"]

    shipped, stack = set(), roots
    while stack:
        current = stack.pop()
        if current in shipped:
            continue
        shipped.add(current)
        for dep in nodes[current]["deps"]:
            if any(k["kind"] in (None, "build") for k in dep["dep_kinds"]):
                stack.append(dep["pkg"])

    problems, summary = [], defaultdict(list)
    for pid, node in nodes.items():
        if pid in members:
            continue
        p = packages[pid]
        name = f"{p['name']} {p['version']}"
        license_ = p.get("license")
        ok = SHIPPED if pid in shipped else TOOLING
        if not license_:
            problems.append(f"{name}: no license expression")
            continue
        try:
            good = allowed(parse(license_), ok)
        except (ValueError, IndexError) as e:
            problems.append(f"{name}: {e}")
            continue
        if not good:
            where = "shipped" if pid in shipped else "tooling"
            problems.append(f"{name} ({where}): {license_}")
        summary[(license_, pid in shipped)].append(name)

    print(f"Rust: {len(nodes) - len(members)} packages, {len(shipped - members)} shipped with "
          + " or ".join(PUBLISHED))
    for (license_, is_shipped), names in sorted(summary.items(), key=lambda x: (-len(x[1]), x[0])):
        tag = "shipped" if is_shipped else "tooling"
        listed = "" if len(names) > 4 else ": " + ", ".join(sorted(names))
        print(f"  {len(names):3} {tag:8} {license_}{listed}")
    return problems


def check_go():
    gomod = (ROOT / "go" / "go.mod").read_text()
    if re.search(r"^\s*require\b", gomod, re.MULTILINE):
        return ["go/go.mod has require lines; the Go library uses the standard library only (ADR 0033)"]
    print("Go: no dependencies")
    return []


def main():
    problems = check_rust() + check_go()
    if problems:
        print("FAILED:")
        for p in problems:
            print("  " + p)
        return 1
    print("PASSED (ADR 0037)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
