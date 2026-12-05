#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The post authors
# SPDX-License-Identifier: MIT
"""Cross-language interop matrix for post (ADR 0035).

Every implementation encrypts the corpus in cases.json; every implementation
decrypts every implementation's corpus; every implementation re-wraps every
implementation's corpus; and every implementation decrypts every re-wrapped
corpus. Standard library only.

    tools/interop/run.py                       # java, go, rust
    tools/interop/run.py --impls java,go       # a subset
    tools/interop/run.py --skip-build          # reuse the last build

Exit status: 0 if every cell passes, 1 otherwise.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KEYS = ROOT / "vectors" / "keys.json"
CASES = ROOT / "tools" / "interop" / "cases.json"


def java_command(out: Path):
    cp_file = ROOT / "java" / "post" / "build" / "interop" / "classpath.txt"
    java = Path(os.environ["JAVA_HOME"]) / "bin" / "java" if "JAVA_HOME" in os.environ else "java"
    return [str(java), "-cp", cp_file.read_text().strip(), "com.codeheadsystems.post.InteropTool"]


IMPLS = {
    "java": {
        "build": lambda out: [(["./gradlew", "-q", ":post:writeInteropClasspath"], ROOT / "java")],
        "command": java_command,
    },
    "go": {
        "build": lambda out: [(["go", "build", "-o", str(out / "bin" / "post-interop-go"),
                                "./internal/cmd/post-interop"], ROOT / "go")],
        "command": lambda out: [str(out / "bin" / "post-interop-go")],
    },
    "rust": {
        "build": lambda out: [(["cargo", "build", "--release", "--locked", "--bin", "post-interop"], ROOT / "rust")],
        "command": lambda out: [str(ROOT / "rust" / "target" / "release" / "post-interop")],
    },
}


def run_tool(command, args):
    """Runs one interop command; returns ({name: result}, exit status, stderr)."""
    proc = subprocess.run(command + args + ["--keys", str(KEYS), "--cases", str(CASES)],
                          capture_output=True, text=True)
    results = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
            results[entry["name"]] = entry["result"]
        except (ValueError, KeyError):
            results.setdefault("<unparsable output>", line)
    return results, proc.returncode, proc.stderr


def check(results, status, expected_names):
    """Returns the list of (name, problem) for one step."""
    problems = [(n, results.get(n, "no result")) for n in expected_names if results.get(n) != "ok"]
    extra = sorted(set(results) - set(expected_names))
    problems += [(n, "unexpected result line") for n in extra]
    if status != 0 and not problems:
        problems.append(("<exit status>", str(status)))
    if status == 0 and problems:
        problems.append(("<exit status>", "0 despite failures"))
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--impls", default="java,go,rust", help="comma-separated implementations")
    parser.add_argument("--out", default=str(ROOT / "build" / "interop"), help="working directory")
    parser.add_argument("--skip-build", action="store_true", help="do not rebuild the tools")
    args = parser.parse_args()

    impls = [i.strip() for i in args.impls.split(",") if i.strip()]
    unknown = [i for i in impls if i not in IMPLS]
    if unknown:
        parser.error("unknown implementation(s): " + ", ".join(unknown))
    out = Path(args.out).resolve()
    cases = json.loads(CASES.read_text())
    encrypt_names = [c["name"] for c in cases["encrypt"]]
    rewrap_names = [c["name"] for c in cases["rewrap"]]

    if out.exists():
        shutil.rmtree(out)
    (out / "bin").mkdir(parents=True)

    if not args.skip_build:
        for impl in impls:
            for command, cwd in IMPLS[impl]["build"](out):
                print(f"build {impl}: {' '.join(command)}", flush=True)
                subprocess.run(command, cwd=cwd, check=True)
    commands = {impl: IMPLS[impl]["command"](out) for impl in impls}

    failures = []
    summary = {"encrypt": {}, "decrypt": {}, "rewrap": {}, "decrypt-rewrapped": {}}

    def step(kind, key, command, cmd_args, names):
        results, status, stderr = run_tool(command, cmd_args)
        problems = check(results, status, names)
        summary[kind][key] = {"passed": len(names) - len([p for p in problems if p[0] in names]),
                              "total": len(names), "problems": problems}
        for name, problem in problems:
            failures.append(f"{kind} {key}: {name}: {problem}")
        if problems and stderr.strip():
            failures.append(f"{kind} {key}: stderr: {stderr.strip()[:2000]}")
        return not problems

    # 1. Every implementation encrypts the corpus.
    for p in impls:
        step("encrypt", p, commands[p], ["encrypt", "--out", str(out / p / "encrypted")], encrypt_names)
    # 2. Every implementation decrypts every corpus.
    for p in impls:
        for c in impls:
            step("decrypt", f"{p}->{c}", commands[c],
                 ["decrypt", "--set", "encrypt", "--in", str(out / p / "encrypted")], encrypt_names)
    # 3. Every implementation re-wraps every corpus.
    for p in impls:
        for r in impls:
            step("rewrap", f"{p}->{r}", commands[r],
                 ["rewrap", "--in", str(out / p / "encrypted"), "--out", str(out / p / f"rewrapped-by-{r}")],
                 rewrap_names)
    # 4. Every implementation decrypts every re-wrapped corpus.
    for p in impls:
        for r in impls:
            for c in impls:
                step("decrypt-rewrapped", f"{p}->{r}->{c}", commands[c],
                     ["decrypt", "--set", "rewrap", "--in", str(out / p / f"rewrapped-by-{r}")], rewrap_names)

    (out / "results.json").write_text(json.dumps(summary, indent=2) + "\n")

    def cell(kind, key):
        s = summary[kind][key]
        return f"{s['passed']}/{s['total']}"

    width = max(12, max(len(i) for i in impls) + 2)
    print()
    print("Encrypt (row) then decrypt (column):")
    print("".ljust(width) + "".join(c.ljust(width) for c in impls))
    for p in impls:
        print(p.ljust(width) + "".join(cell("decrypt", f"{p}->{c}").ljust(width) for c in impls))
    print()
    print("Encrypt -> re-wrap (row) then decrypt (column):")
    rw = max(width, max(len(p) + len(r) for p in impls for r in impls) + 6)
    print("".ljust(rw) + "".join(c.ljust(width) for c in impls))
    for p in impls:
        for r in impls:
            print(f"{p} -> {r}".ljust(rw)
                  + "".join(cell("decrypt-rewrapped", f"{p}->{r}->{c}").ljust(width) for c in impls))
    print()
    if failures:
        print(f"FAILED ({len(failures)} problems):")
        for f in failures:
            print("  " + f)
        return 1
    n = len(impls)
    print(f"PASSED: {n} encrypters x {n} decrypters x {len(encrypt_names)} cases; "
          f"{n * n} re-wrap pairs x {n} decrypters x {len(rewrap_names)} cases.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
