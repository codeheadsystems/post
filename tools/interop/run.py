#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The post authors
# SPDX-License-Identifier: MIT
"""Cross-language interop matrix for post (ADR 0035).

Every implementation encrypts the corpus in cases.json; every implementation
decrypts every implementation's corpus; for each upgrade operation (re-wrap,
header transform, re-encrypt), every implementation applies it to every
implementation's corpus, and every implementation decrypts every result.
The `post` command-line tool (ADR 0050) takes part as one more writer and
reader: `post encrypt` writes the corpus, which every implementation
decrypts, and `post decrypt` reads every corpus and every upgrade result,
through a file and through standard input and output. The `read` cases read
objects with a wrong key or a damaged signature. Where a library leaves out a
suite (LEAVES_OUT, ADR 0061), the matrix checks that it refuses it instead.
Standard library only.

    tools/interop/run.py                       # java, go, rust and the post tool
    tools/interop/run.py --impls java,go       # a subset
    tools/interop/run.py --no-cli              # without the post tool
    tools/interop/run.py --skip-build          # reuse the last build
    tools/interop/run.py --operations rewrap   # a subset of upgrade operations

Exit status: 0 if every cell passes, 1 otherwise.
"""

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OPERATIONS = ("rewrap", "transform", "reencrypt")
KEYS = ROOT / "vectors" / "keys.json"
CASES = ROOT / "tools" / "interop" / "cases.json"
REGISTRY = ROOT / "registry" / "post-registry.json"
CLI = ROOT / "rust" / "target" / "release" / "post"
CLI_BUILD = (["cargo", "build", "--release", "--locked", "-p", "post-cli"], ROOT / "rust")
# The four fixed messages of `post decrypt` (ADR 0031, ADR 0050).
CLI_ERRORS = {
    "post: malformed object": "format",
    "post: object refused by policy": "policy",
    "post: no usable key": "key-unavailable",
    "post: authentication failed": "authentication",
}
# The named policies of spec section 15.2 that `post decrypt` offers, as its
# options (ADR 0050). `require-signature` is the default policy with the
# case's signers given with --verify. `allow-experimental` and
# `upgrade-source` have no post option.
CLI_POLICIES = {
    "default": [],
    "require-signature": [],
    "strict": ["--policy", "strict"],
    "cnsa": ["--policy", "cnsa"],
}

# The suites each implementation leaves out (ADR 0061, spec section 15.3); the
# only place the matrix knows this. For these it expects a refusal in place of
# the round trip: exactly `policy` for every object that uses the suite, on
# decrypt and as an upgrade source, and `error` for writing the suite.
LEAVES_OUT = {
    "java": set(),
    "go": {"S-0x0002"},
    "rust": set(),
    "cli": set(),
}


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
        # The build tag lets the tool write format 1 (ADR 0045).
        "build": lambda out: [(["go", "build", "-tags", "post_unstable_format_1",
                                "-o", str(out / "bin" / "post-interop-go"),
                                "./internal/cmd/post-interop"], ROOT / "go")],
        "command": lambda out: [str(out / "bin" / "post-interop-go")],
    },
    "rust": {
        "build": lambda out: [(["cargo", "build", "--release", "--locked", "--bin", "post-interop"], ROOT / "rust")],
        "command": lambda out: [str(ROOT / "rust" / "target" / "release" / "post-interop")],
    },
}


class Corpus:
    """The cases of cases.json, and the result each implementation must give."""

    def __init__(self):
        self.cases = json.loads(CASES.read_text())
        self.sources = {c["name"]: c for c in self.cases["encrypt"]}
        keys = json.loads(KEYS.read_text())
        self.key_suites = {k["name"]: "W-" + k["wrap_suite"] for k in keys["recipients"]}
        self.key_suites.update({k["name"]: "S-" + k["signature_suite"] for k in keys["signers"]})

    def suites(self, case):
        """The wrap and signature suites of the object a case writes."""
        recipients = case.get("recipients") or case.get("new_recipients")
        if not recipients:  # a header transform keeps the source's
            recipients = self.sources[case["source"]]["recipients"]
        return {self.key_suites[n] for n in recipients + ([case["signer"]] if case["signer"] else [])}

    def leaves_out(self, impl, case):
        return bool(LEAVES_OUT[impl] & self.suites(case))

    def plaintext_length(self, case):
        return self.sources[case.get("source", case["name"])]["plaintext_length"]

    def encrypts(self, writer, case):
        return "error" if self.leaves_out(writer, case) else "ok"

    def upgrades(self, writer, upgrader, case):
        source = self.sources[case["source"]]
        if self.encrypts(writer, source) != "ok":
            return "missing"
        if self.leaves_out(upgrader, source):
            return "policy"
        return "error" if self.leaves_out(upgrader, case) else "ok"

    def decrypts(self, written, reader, case):
        """For an object whose write must have given the result `written`."""
        if written != "ok":
            return "missing"
        return "policy" if self.leaves_out(reader, case) else "ok"

    def reads(self, writer, reader, case):
        source = self.sources[case["source"]]
        expected = self.decrypts(self.encrypts(writer, source), reader, source)
        return case["result"] if expected == "ok" else expected

    def write_read_cases(self, path):
        """The `read` cases as an `encrypt` set, which every tool can decrypt."""
        path.write_text(json.dumps(dict(self.cases, encrypt=[
            dict(c, recipients=[], chunk_size_exp=16, plaintext_length=self.plaintext_length(c))
            for c in self.cases["read"]])))

    def write_read_objects(self, encrypted, target):
        """The objects of the `read` cases, from one implementation's corpus."""
        target.mkdir(parents=True)
        for case in self.cases["read"]:
            source = encrypted / f"{case['source']}.post"
            if not source.is_file():
                continue
            data = bytearray(source.read_bytes())
            if case["damage"] == "last-byte":  # of the signature, which ends the object
                data[-1] ^= 1
            elif case["damage"] is not None:
                raise ValueError(f"{case['name']}: unknown damage {case['damage']}")
            (target / f"{case['name']}.post").write_bytes(data)


def run_tool(command, args, cases=CASES):
    """Runs one interop command; returns ({name: result}, exit status, stderr)."""
    proc = subprocess.run(command + args + ["--keys", str(KEYS), "--cases", str(cases)],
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


def check(results, status, expected):
    """Compares one step with {name: expected result}; returns [(name, problem)]."""
    problems = []
    for name, want in expected.items():
        got = results.get(name, "no result")
        if got != want:
            problems.append((name, got if want == "ok" else f"{got}, expected {want}"))
    problems += [(n, "unexpected result line") for n in sorted(set(results) - set(expected))]
    want_status = int(any(r != "ok" for r in results.values()))
    if status != want_status:
        problems.append(("<exit status>", f"{status}, expected {want_status} for these results"))
    return problems


def b64u(hex_value):
    return base64.urlsafe_b64encode(bytes.fromhex(hex_value)).rstrip(b"=").decode()


def plaintext(length):
    return bytes(i % 251 for i in range(length))


def signature_algs():
    """The JWK `alg` of each signature suite ID: its registry name (spec 8.4)."""
    return {s["id"]: s["name"] for s in json.loads(REGISTRY.read_text())["signature_suites"]}


class Cli:
    """The post command-line tool as a writer and a reader of the corpus.

    Each test key of vectors/keys.json becomes a private and a public JWK Set
    (spec 8.4) in DIR/keys, as `post keygen` writes them.
    """

    def __init__(self, out, corpus):
        self.dir = out / "cli"
        self.corpus = corpus
        self.keys = {}
        keys_dir = self.dir / "keys"
        keys_dir.mkdir(parents=True)
        data = json.loads(KEYS.read_text())
        algs = signature_algs()
        for k in data["recipients"] + data["signers"]:
            if "wrap_suite" in k:
                jwk = {"kty": "AKP", "alg": "post-W-" + k["wrap_suite"], "use": "enc"}
                if k.get("psk_identifier"):
                    jwk["post_psk_id"] = b64u(k["psk_identifier"])
            else:
                jwk = {"kty": "AKP", "alg": algs[k["signature_suite"]], "use": "sig"}
            jwk.update({"kid": b64u(k["key_id"]), "pub": b64u(k["public_key"])})
            name = k["name"]
            (keys_dir / f"{name}.pub.jwks").write_text(json.dumps({"keys": [jwk]}))
            (keys_dir / f"{name}.priv.jwks").write_text(
                json.dumps({"keys": [dict(jwk, priv=b64u(k["private_seed"]))]}))
            self.keys[name] = {"kid": jwk["kid"], "psk": k.get("psk"), "signer": "wrap_suite" not in k}
        self.runs = 0

    def key_file(self, name, private):
        return str(self.dir / "keys" / f"{name}.{'priv' if private else 'pub'}.jwks")

    def psk_args(self, names, tag):
        """--psks with the PSKs of the PSK recipients among `names`, if any."""
        psks = {self.keys[n]["kid"]: b64u(self.keys[n]["psk"]) for n in names if self.keys[n]["psk"]}
        if not psks:
            return []
        path = self.dir / "psks" / f"{tag}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(psks))
        return ["--psks", str(path)]

    def encrypt(self, target):
        """`post encrypt` for every encrypt case into TARGET/<name>.post."""
        target.mkdir(parents=True)
        plain = self.dir / "plain"
        plain.mkdir(exist_ok=True)
        results, errors = {}, []
        for case in self.corpus.cases["encrypt"]:
            name = case["name"]
            source = plain / name
            source.write_bytes(plaintext(case["plaintext_length"]))
            args = [str(CLI), "encrypt"]
            for r in case["recipients"]:
                args += ["--recipients", self.key_file(r, False)]
            args += self.psk_args(case["recipients"], f"encrypt-{name}")
            if case["signer"]:
                args += ["--sign", self.key_file(case["signer"], True)]
            args += ["--chunk-size-exp", str(case["chunk_size_exp"]),
                     "--in", str(source), "--out", str(target / f"{name}.post")]
            proc = subprocess.run(args, capture_output=True, text=True)
            results[name] = "ok" if proc.returncode == 0 else "error"
            if proc.returncode != 0:
                errors.append(f"{name}: {proc.stderr.strip()}")
        return results, int(any(r != "ok" for r in results.values())), "\n".join(errors)

    def decrypt(self, set_name, source):
        """`post decrypt` for every case of SET_NAME in SOURCE, to a file and
        from standard input to standard output; returns run_tool's triple."""
        self.runs += 1
        out_dir = self.dir / "decrypted" / str(self.runs)
        out_dir.mkdir(parents=True)
        results, errors = {}, []
        for case in self.corpus.cases[set_name]:
            name = case["name"]
            obj = source / f"{name}.post"
            if not obj.is_file():
                results[name] = "missing"
                continue
            recipients = [n for n in case["decrypt_with"] if not self.keys[n]["signer"]]
            signers = [n for n in case["decrypt_with"] if self.keys[n]["signer"]]
            args = [str(CLI), "decrypt"]
            for n in recipients:
                args += ["--keys", self.key_file(n, True)]
            for n in signers:
                # A required signature must verify with these keys; otherwise
                # it is verified whenever --keys holds the key.
                args += ["--verify" if case["policy"] == "require-signature" else "--keys",
                         self.key_file(n, False)]
            if case["policy"] not in CLI_POLICIES:
                results[name] = "error"
                errors.append(f"{name}: policy {case['policy']} has no post option")
                continue
            args += CLI_POLICIES[case["policy"]]
            args += self.psk_args(recipients, f"{set_name}-{name}")
            expected = plaintext(self.corpus.plaintext_length(case))
            signer_kid = self.keys[case["signer"]]["kid"] if case.get("signer") else None

            to_file = out_dir / name
            proc = subprocess.run(args + ["--in", str(obj), "--out", str(to_file)], capture_output=True)
            result = self.result(proc, proc.stdout, lambda: to_file.read_bytes(), expected, signer_kid)
            if result != "ok" and proc.returncode != 0 and to_file.exists():
                result = "partial-output"
            streamed = subprocess.run(args, input=obj.read_bytes(), capture_output=True)
            stream_result = self.result(streamed, streamed.stderr, lambda: streamed.stdout, expected, signer_kid)
            if stream_result == "policy" and streamed.stdout:
                stream_result = "partial-output"
            if result != stream_result:
                result = f"file: {result}; stdout: {stream_result}"
            results[name] = result
            if result != "ok":
                errors += [f"{name}: {p.stderr.decode(errors='replace').strip()}" for p in (proc, streamed)]
        return results, int(any(r != "ok" for r in results.values())), "\n".join(errors)

    @staticmethod
    def result(proc, report_stream, output, expected, signer_kid):
        if proc.returncode == 1:
            first = proc.stderr.decode(errors="replace").splitlines()[:1]
            return CLI_ERRORS.get(first[0] if first else "", "error")
        if proc.returncode != 0:
            return "error"
        if output() != expected:
            return "mismatch"
        lines = report_stream.decode(errors="replace").strip().splitlines()
        try:
            report = json.loads(lines[-1])
        except (ValueError, IndexError):
            return "error"
        if report.get("result") != "ok":
            return "error"
        if signer_kid and (report.get("signature") != "verified" or report.get("signer") != signer_kid):
            return "signer-mismatch"
        return "ok"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--impls", default="java,go,rust", help="comma-separated implementations")
    parser.add_argument("--out", default=str(ROOT / "build" / "interop"), help="working directory")
    parser.add_argument("--skip-build", action="store_true", help="do not rebuild the tools")
    parser.add_argument("--operations", default=",".join(OPERATIONS),
                        help="comma-separated upgrade operations (rewrap, transform, reencrypt)")
    parser.add_argument("--no-cli", action="store_true", help="leave out the post command-line tool")
    args = parser.parse_args()

    impls = [i.strip() for i in args.impls.split(",") if i.strip()]
    unknown = [i for i in impls if i not in IMPLS]
    if unknown:
        parser.error("unknown implementation(s): " + ", ".join(unknown))
    operations = [o.strip() for o in args.operations.split(",") if o.strip()]
    if any(o not in OPERATIONS for o in operations):
        parser.error("unknown operation(s): " + ", ".join(o for o in operations if o not in OPERATIONS))
    out = Path(args.out).resolve()
    corpus = Corpus()
    cases = corpus.cases
    # The post tool writes and reads like an implementation, but does not
    # upgrade: `post upgrade` works on stores and is covered by the drill.
    writers = impls + ([] if args.no_cli else ["cli"])

    if out.exists():
        shutil.rmtree(out)
    (out / "bin").mkdir(parents=True)

    if not args.skip_build:
        builds = [(impl, b) for impl in impls for b in IMPLS[impl]["build"](out)]
        if not args.no_cli:
            builds.append(("cli", CLI_BUILD))
        for name, (command, cwd) in builds:
            print(f"build {name}: {' '.join(command)}", flush=True)
            subprocess.run(command, cwd=cwd, check=True)
    commands = {impl: IMPLS[impl]["command"](out) for impl in impls}
    cli = None if args.no_cli else Cli(out, corpus)

    read_cases = out / "read-cases.json"
    corpus.write_read_cases(read_cases)

    failures = []
    tally = Counter()  # expected results that were given
    summary = {"encrypt": {}, "decrypt": {}, "read": {}}
    for op in operations:
        summary[op] = {}
        summary["decrypt-" + op] = {}

    def step(kind, key, run, set_name, expect, written_to=None):
        """Runs one step and compares it with expect(case) for each case of a
        set. A step that writes objects into `written_to` must leave none for
        a case that failed."""
        expected = {c["name"]: expect(c) for c in cases[set_name]}
        results, status, stderr = run()
        problems = check(results, status, expected)
        if written_to:
            problems += [(n, "an object was written despite the failure") for n in expected
                         if results.get(n) != "ok" and (written_to / f"{n}.post").exists()]
        # A case whose source its writer leaves out has no object to test.
        present = [n for n, want in expected.items() if want != "missing"]
        bad = {name for name, _ in problems}
        good = [n for n in present if n not in bad]
        tally.update((kind, expected[n]) for n in good)
        summary[kind][key] = {"passed": len(good), "total": len(present),
                              "refused": sum(expected[n] == "policy" for n in good), "problems": problems}
        for name, problem in problems:
            failures.append(f"{kind} {key}: {name}: {problem}")
        if problems and stderr.strip():
            failures.append(f"{kind} {key}: stderr: {stderr.strip()[:2000]}")

    def decrypt(reader, set_name, source):
        if reader == "cli":
            return lambda: cli.decrypt(set_name, source)
        if set_name == "read":
            return lambda: run_tool(commands[reader], ["decrypt", "--set", "encrypt", "--in", str(source)], read_cases)
        return lambda: run_tool(commands[reader], ["decrypt", "--set", set_name, "--in", str(source)])

    # 1. Every implementation, and the post tool, encrypts the corpus.
    for p in writers:
        target = out / p / "encrypted"
        run = (lambda: cli.encrypt(target)) if p == "cli" else (
            lambda: run_tool(commands[p], ["encrypt", "--out", str(target)]))
        step("encrypt", p, run, "encrypt", lambda case: corpus.encrypts(p, case), target)
    # 2. Every implementation, and the post tool, decrypts every corpus, and
    #    reads it with a wrong key or a damaged signature.
    for p in writers:
        corpus.write_read_objects(out / p / "encrypted", out / p / "read")
        for c in writers:
            step("decrypt", f"{p}->{c}", decrypt(c, "encrypt", out / p / "encrypted"), "encrypt",
                 lambda case: corpus.decrypts(corpus.encrypts(p, case), c, case))
            step("read", f"{p}->{c}", decrypt(c, "read", out / p / "read"), "read",
                 lambda case: corpus.reads(p, c, case))
    # 3. For each upgrade operation, every implementation applies it to every
    #    implementation's corpus, and every implementation (and the post
    #    tool) decrypts every result.
    for op in operations:
        for p in impls:
            for r in impls:
                target = out / p / f"{op}-by-{r}"
                step(op, f"{p}->{r}",
                     lambda: run_tool(commands[r], [op, "--in", str(out / p / "encrypted"), "--out", str(target)]),
                     op, lambda case: corpus.upgrades(p, r, case), target)
        for p in impls:
            for r in impls:
                for c in writers:
                    step("decrypt-" + op, f"{p}->{r}->{c}", decrypt(c, op, out / p / f"{op}-by-{r}"), op,
                         lambda case: corpus.decrypts(corpus.upgrades(p, r, case), c, case))

    (out / "results.json").write_text(json.dumps(summary, indent=2) + "\n")

    def cell(kind, key):
        s = summary[kind][key]
        return f"{s['passed']}/{s['total']}" + ("*" if s["refused"] else "")

    width = max(12, max(len(i) for i in writers) + 2)
    print()
    print("Cells are cases as expected / cases. * includes cases refused with `policy`, because the")
    print("library leaves out a suite of the object (ADR 0061). cli is the post tool.")
    for kind, title in (("decrypt", "Encrypt (row) then decrypt (column):"),
                        ("read", "Encrypt (row) then read with a wrong or missing key or a damaged signature (column):")):
        print()
        print(title)
        print("".ljust(width) + "".join(c.ljust(width) for c in writers))
        for p in writers:
            print(p.ljust(width) + "".join(cell(kind, f"{p}->{c}").ljust(width) for c in writers))
    print()
    rw = max(width, max(len(p) + len(r) for p in impls for r in impls) + 6)
    for op in operations:
        print(f"Encrypt -> {op} (row) then decrypt (column):")
        print("".ljust(rw) + "".join(c.ljust(width) for c in writers))
        for p in impls:
            for r in impls:
                print(f"{p} -> {r}".ljust(rw)
                      + "".join(cell("decrypt-" + op, f"{p}->{r}->{c}").ljust(width) for c in writers))
        print()
    print()
    if failures:
        print(f"FAILED ({len(failures)} problems):")
        for f in failures:
            print("  " + f)
        return 1
    writes = ("encrypt",) + tuple(operations)
    counts = {
        "objects written": sum(tally[k, "ok"] for k in writes),
        "objects read": sum(n for (k, want), n in tally.items() if k not in writes and want == "ok"),
        "reads failed as expected": sum(n for (k, want), n in tally.items() if k == "read" and want not in ("ok", "policy")),
        "`policy` refusals on decrypt": sum(n for (k, want), n in tally.items() if k not in writes and want == "policy"),
        "`policy` refusals of an upgrade source": sum(tally[k, "policy"] for k in writes),
        "refusals to write": sum(tally[k, "error"] for k in writes),
    }
    print(f"PASSED ({', '.join(writers)}): " + "; ".join(f"{n} {what}" for what, n in counts.items()) + ".")
    return 0


if __name__ == "__main__":
    sys.exit(main())
