#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The post authors
# SPDX-License-Identifier: MIT
"""The upgrade drill (reports/phase3-plan.md, spec section 12.6). Standard library only.

1. Builds a store of v0.1 objects: the interop corpus written by Java, Go and
   Rust, and the format-0 known-answer vectors (including the withdrawn suite
   W-0x8001 and an unknown non-critical extension).
2. Records every object's plaintext digest with all three libraries.
3. Runs `post upgrade plan` (dry run), then `post upgrade run` towards the
   target (recipients alice-w0001 and bob-w0001, format 1, signed by
   sam-s0001), interrupted part-way and resumed; then runs it again, which
   must change nothing; then forces re-encrypt on part of the store.
4. Checks every object: format 1, exactly the target recipients, no
   withdrawn suite, signed by sam-s0001, and its plaintext unchanged as read
   by Java, Go and Rust. Checks the audit log holds no digest.

    tools/drill/run.py              # build everything and run the drill
    tools/drill/run.py --skip-build

Exit status: 0 if the drill passes, 1 otherwise.
"""

import argparse
import base64
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "interop"))
import run as interop  # noqa: E402  (the interop driver: tool builds and commands)

KEYS = ROOT / "vectors" / "keys.json"
KAT = ROOT / "vectors" / "kat.json"
DRILL_KEYS = ["alice-w0001", "bob-w0001", "carol-w0002", "dave-w0003", "erin-w8001", "sam-s0001"]
TARGET_RECIPIENTS = ["alice-w0001", "bob-w0001"]
TARGET_SIGNER = "sam-s0001"
IMPLS = ["java", "go", "rust"]


class DrillFailure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise DrillFailure(message)


def b64u(hex_value):
    return base64.urlsafe_b64encode(bytes.fromhex(hex_value)).rstrip(b"=").decode()


def write_key_files(out):
    """The drill keys as a JWK Set (spec 8.4) and a PSK file (ADR 0042)."""
    keys = json.loads(KEYS.read_text())
    by_name = {k["name"]: k for k in keys["recipients"] + keys["signers"]}
    algs = interop.signature_algs()
    jwks, psks = [], {}
    for name in DRILL_KEYS:
        k = by_name[name]
        if "wrap_suite" in k:
            jwk = {"kty": "AKP", "alg": "post-W-" + k["wrap_suite"], "use": "enc"}
            if k.get("psk_identifier"):
                jwk["post_psk_id"] = b64u(k["psk_identifier"])
                psks[b64u(k["key_id"])] = b64u(k["psk"])
        else:
            jwk = {"kty": "AKP", "alg": algs[k["signature_suite"]], "use": "sig"}
        jwk.update({"kid": b64u(k["key_id"]), "pub": b64u(k["public_key"]), "priv": b64u(k["private_seed"])})
        jwks.append(jwk)
    (out / "keys.jwks.json").write_text(json.dumps({"keys": jwks}, indent=2) + "\n")
    (out / "psks.json").write_text(json.dumps(psks, indent=2) + "\n")
    return {name: b64u(by_name[name]["key_id"]) for name in DRILL_KEYS}, \
        {name: by_name[name]["key_id"] for name in DRILL_KEYS}


def build_store(out, commands):
    store = out / "store"
    # Every library must read every object, so the store has none of a suite
    # that a library leaves out (ADR 0061).
    corpus = interop.Corpus()
    cases = out / "cases.json"
    cases.write_text(json.dumps(dict(corpus.cases, encrypt=[
        c for c in corpus.cases["encrypt"] if not any(corpus.leaves_out(i, c) for i in interop.IMPLS)])))
    for impl in IMPLS:
        target = store / impl
        results, status, stderr = interop.run_tool(commands[impl], ["encrypt", "--out", str(target)], cases)
        check(status == 0, f"{impl} encrypt failed: {results} {stderr[:500]}")
    vectors = store / "vectors"
    vectors.mkdir(parents=True)
    for v in json.loads(KAT.read_text())["vectors"]:
        if v.get("format_major", 0) == 0:
            (vectors / (v["id"] + ".post")).write_bytes(bytes.fromhex(v["object"]))
    return store


def digests(commands, impl, directory, keys, policy):
    proc = subprocess.run(commands[impl] + ["digest", "--keys", str(KEYS), "--decrypt-with", ",".join(keys),
                                           "--policy", policy, "--in", str(directory)],
                          capture_output=True, text=True)
    result = {}
    for line in proc.stdout.splitlines():
        entry = json.loads(line)
        result[entry["name"]] = entry.get("sha256") or entry["result"]
    return result


def all_digests(commands, store, keys, policy):
    """{relative path: digest}, checked to agree across the three libraries."""
    combined = {}
    for directory in sorted(p for p in store.iterdir() if p.is_dir() and not p.name.startswith(".")):
        per_impl = {impl: digests(commands, impl, directory, keys, policy) for impl in IMPLS}
        names = set().union(*(set(d) for d in per_impl.values()))
        for name in sorted(names):
            values = {impl: per_impl[impl].get(name) for impl in IMPLS}
            check(len(set(values.values())) == 1, f"libraries disagree on {directory.name}/{name}: {values}")
            combined[f"{directory.name}/{name}"] = values[IMPLS[0]]
    return combined


def jsonl(text):
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def post(cli, *args):
    """Runs the post tool; returns (exit status, JSON lines of stdout, stderr)."""
    proc = subprocess.run([str(cli)] + [str(a) for a in args], capture_output=True, text=True)
    return proc.returncode, jsonl(proc.stdout), proc.stderr


def summary(lines):
    return next(line["summary"] for line in lines if "summary" in line)


def in_vectors(path):
    """Whether a plan or run path (relative to the store, or absolute) is a vector object."""
    return "vectors" in Path(path).parts


def upgrade(cli, out, store, kids, command, *extra):
    target = ["--store", store, "--keys", out / "keys.jwks.json", "--psks", out / "psks.json",
              "--to", ",".join(kids[n] for n in TARGET_RECIPIENTS), "--format", "1",
              "--signer", kids[TARGET_SIGNER]]
    if command == "run":
        target += ["--operator", "drill"]
    return post(cli, "upgrade", command, *target, *extra)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default=str(ROOT / "build" / "drill"), help="working directory")
    parser.add_argument("--skip-build", action="store_true", help="do not rebuild the tools")
    parser.add_argument("--impls", default=",".join(IMPLS), help="libraries that read the store")
    args = parser.parse_args()
    IMPLS[:] = [i.strip() for i in args.impls.split(",") if i.strip()]
    out = Path(args.out).resolve()
    if out.exists():
        # Keep the built tools (out/bin) when reusing the last build.
        for child in out.iterdir():
            if args.skip_build and child.name == "bin":
                continue
            shutil.rmtree(child) if child.is_dir() else child.unlink()
    (out / "bin").mkdir(parents=True, exist_ok=True)

    if not args.skip_build:
        for impl in IMPLS:
            for command, cwd in interop.IMPLS[impl]["build"](out):
                print(f"build {impl}: {' '.join(command)}", flush=True)
                subprocess.run(command, cwd=cwd, check=True)
        command = ["cargo", "build", "--release", "--locked", "-p", "post-cli", "--features", "unstable-format-1"]
        print(f"build post: {' '.join(command)}", flush=True)
        subprocess.run(command, cwd=ROOT / "rust", check=True)
    commands = {impl: interop.IMPLS[impl]["command"](out) for impl in IMPLS}
    cli = ROOT / "rust" / "target" / "release" / "post"

    kids, key_ids = write_key_files(out)
    store = build_store(out, commands)
    before = all_digests(commands, store, DRILL_KEYS, "upgrade-source")
    failed = [path for path, value in before.items() if len(value) != 64]
    check(not failed, f"objects unreadable before the upgrade: {failed}")
    print(f"store: {len(before)} objects, all read identically by {', '.join(IMPLS)}")

    total = len(before)

    # 1. Dry run: everything needs an upgrade; the withdrawn suite is flagged.
    status, lines, err = upgrade(cli, out, store, kids, "plan")
    check(status == 0, f"plan failed ({status}): {err[:500]}")
    plan = summary(lines)
    print(f"plan: {json.dumps(plan)}")
    check(plan["status"].get("upgrade") == total, f"plan should upgrade all {total} objects: {plan['status']}")
    check(plan["priority"].get("withdrawn or retired", 0) >= 1, "the W-0x8001 object is not flagged for priority")
    check(any("0x8001" in str(k) for k in plan["wrap_suite"]), f"plan does not see W-0x8001: {plan['wrap_suite']}")

    # 2. Interrupted runs: after 10 objects, then inside one object after its
    #    new version is written but before it is verified and renamed.
    status, lines, err = upgrade(cli, out, store, kids, "run", "--test-stop", "after-objects:10")
    check(status == 3, f"the first run should stop after 10 objects (exit 3), got {status}: {err[:300]}")
    status, lines, err = upgrade(cli, out, store, kids, "run", "--test-stop", "after-write")
    check(status == 3, f"the second run should stop after a write (exit 3), got {status}: {err[:300]}")

    # 3. Resume to the end.
    status, lines, err = upgrade(cli, out, store, kids, "run")
    check(status == 0, f"the resumed run failed ({status}): {err[:500]}")
    print(f"resumed run: {json.dumps(summary(lines))}")

    # 4. Idempotent: another run changes nothing.
    status, lines, err = upgrade(cli, out, store, kids, "run")
    check(status == 0 and summary(lines) == {"unchanged": total},
          f"a second run should leave all {total} objects unchanged: {summary(lines)}")

    # 5. Forced re-encrypt (a suspected DEK exposure) on the vector objects.
    old_ids = {line["path"]: line["object_id"] for line in upgrade(cli, out, store, kids, "plan")[1]
               if "path" in line}
    status, lines, err = upgrade(cli, out, store / "vectors", kids, "run", "--reencrypt")
    check(status == 0, f"forced re-encrypt failed ({status}): {err[:500]}")
    reencrypted = summary(lines).get("upgraded", 0)
    check(reencrypted == sum(1 for p in old_ids if in_vectors(p)),
          f"forced re-encrypt should rewrite every vector object: {summary(lines)}")

    # 6. Every object at the target, nothing on a withdrawn suite, and object
    #    IDs renewed only where re-encrypted.
    status, lines, err = upgrade(cli, out, store, kids, "plan")
    final = summary(lines)
    check(final["status"] == {"at-target": total}, f"not every object is at the target: {final['status']}")
    check(not any("0x8001" in str(k) for k in final["wrap_suite"]), f"a withdrawn suite remains: {final}")
    check(final["format_major"] == {"1": total}, f"not every object is format 1: {final['format_major']}")
    for line in lines:
        if "path" in line:
            renewed = line["object_id"] != old_ids[line["path"]]
            check(renewed == in_vectors(line["path"]),
                  f"object_id of {line['path']} {'changed' if renewed else 'kept'} unexpectedly")

    # 7. The plaintext is unchanged, read by every library holding only the
    #    target keys, with the signature required.
    after = all_digests(commands, store, TARGET_RECIPIENTS + [TARGET_SIGNER], "require-signature")
    check(after == before, "plaintext changed or unreadable: " + ", ".join(
        p for p in sorted(set(before) | set(after)) if before.get(p) != after.get(p)))

    # 8. The audit log names every upgrade and holds no digest.
    audit_files = list(store.glob("**/.post-upgrade/audit.jsonl"))
    audit = [json.loads(line) for f in audit_files for line in f.read_text().splitlines() if line.strip()]
    upgraded = [entry for entry in audit if entry.get("result") == "upgraded"]
    check(len(upgraded) == total + reencrypted, f"audit log has {len(upgraded)} upgrades, want {total + reencrypted}")
    text = "".join(f.read_text() for f in audit_files)
    check(not any(d in text for d in before.values()), "the audit log contains a plaintext digest")

    print(f"DRILL PASSED: {total} objects upgraded to format 1 for {', '.join(TARGET_RECIPIENTS)}, "
          f"signed by {TARGET_SIGNER}, W-0x8001 gone, {reencrypted} re-encrypted, "
          f"read back identically by {', '.join(IMPLS)}.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except DrillFailure as e:
        print(f"DRILL FAILED: {e}")
        sys.exit(1)
