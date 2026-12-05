// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import com.codeheadsystems.post.tools.json.Json;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The Java side of the cross-language interop matrix ({@code tools/interop}).
 * It uses the public API with production randomness and the test keys of
 * {@code vectors/keys.json}; it lives in the test source set because it uses
 * test keys.
 *
 * <pre>
 * InteropTool encrypt --keys K --cases C --out DIR
 * InteropTool rewrap  --keys K --cases C --in DIR --out DIR
 * InteropTool decrypt --keys K --cases C --set encrypt|rewrap --in DIR
 * </pre>
 *
 * Every command prints one JSON line per case, {@code {"name":...,"result":...}},
 * and exits with status 0 if every result is {@code ok}, 1 otherwise, 2 on a
 * usage error. See {@code tools/interop/README.md} for the contract.
 */
final class InteropTool {

    private InteropTool() {
    }

    public static void main(String[] args) throws IOException {
        PrintStream out = System.out;
        if (args.length < 1 || !List.of("encrypt", "rewrap", "decrypt").contains(args[0])) {
            usage();
            return;
        }
        Map<String, String> opts = new HashMap<>();
        for (int i = 1; i + 1 < args.length; i += 2) {
            if (!args[i].startsWith("--")) {
                usage();
                return;
            }
            opts.put(args[i].substring(2), args[i + 1]);
        }
        if ((args.length - 1) % 2 != 0 || !opts.containsKey("keys") || !opts.containsKey("cases")) {
            usage();
            return;
        }
        KeysFile keys = KeysFile.load(Path.of(opts.get("keys")));
        Map<String, Object> cases = Json.asObject(Json.parse(
                Files.readString(Path.of(opts.get("cases")), StandardCharsets.UTF_8)));
        boolean allOk = switch (args[0]) {
            case "encrypt" -> encrypt(keys, cases, require(opts, "out"), out);
            case "rewrap" -> rewrap(keys, cases, require(opts, "in"), require(opts, "out"), out);
            case "decrypt" -> decrypt(keys, cases, opts.getOrDefault("set", ""), require(opts, "in"), out);
            default -> {
                usage();
                yield false;
            }
        };
        out.flush();
        System.exit(allOk ? 0 : 1);
    }

    private static void usage() {
        System.err.println("usage: InteropTool encrypt|rewrap|decrypt --keys FILE --cases FILE"
                + " [--in DIR] [--out DIR] [--set encrypt|rewrap]");
        System.exit(2);
    }

    private static Path require(Map<String, String> opts, String name) {
        String v = opts.get(name);
        if (v == null) {
            usage();
        }
        return Path.of(v);
    }

    /** Byte i of a case's plaintext is i mod 251. */
    static byte[] plaintext(long length) {
        byte[] p = new byte[Math.toIntExact(length)];
        for (int i = 0; i < p.length; i++) {
            p[i] = (byte) (i % 251);
        }
        return p;
    }

    @SuppressWarnings("unchecked")
    private static List<String> names(Map<String, Object> m, String key) {
        return (List<String>) (List<?>) Json.array(m, key);
    }

    private static List<Map<String, Object>> list(Map<String, Object> cases, String set) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object o : Json.array(cases, set)) {
            out.add(Json.asObject(o));
        }
        return out;
    }

    private static Map<String, Map<String, Object>> byName(Map<String, Object> cases) {
        Map<String, Map<String, Object>> m = new HashMap<>();
        for (Map<String, Object> c : list(cases, "encrypt")) {
            m.put(Json.string(c, "name"), c);
        }
        return m;
    }

    private static void result(PrintStream out, String name, String result) {
        out.println("{\"name\":\"" + name + "\",\"result\":\"" + result + "\"}");
    }

    private static boolean encrypt(KeysFile keys, Map<String, Object> cases, Path outDir, PrintStream out)
            throws IOException {
        Files.createDirectories(outDir);
        boolean allOk = true;
        for (Map<String, Object> c : list(cases, "encrypt")) {
            String name = Json.string(c, "name");
            try {
                Set<String> held = new LinkedHashSet<>(names(c, "recipients"));
                String signer = (String) c.get("signer");
                if (signer != null) {
                    held.add(signer);
                }
                Encryptor.Builder b = Encryptor.builder(keys.provider(List.copyOf(held)))
                        .recipients(names(c, "recipients").stream().map(keys::keyId).toList())
                        .chunkSizeExp((int) Json.integer(c, "chunk_size_exp"));
                if (signer != null) {
                    b.signer(keys.keyId(signer));
                }
                byte[] object = b.build().encrypt(plaintext(Json.integer(c, "plaintext_length")));
                Files.write(outDir.resolve(name + ".post"), object);
                result(out, name, "ok");
            } catch (PostException e) {
                allOk = false;
                result(out, name, e.vectorName());
            } catch (RuntimeException e) {
                allOk = false;
                result(out, name, "error");
            }
        }
        return allOk;
    }

    private static boolean rewrap(KeysFile keys, Map<String, Object> cases, Path inDir, Path outDir, PrintStream out)
            throws IOException {
        Files.createDirectories(outDir);
        boolean allOk = true;
        for (Map<String, Object> c : list(cases, "rewrap")) {
            String name = Json.string(c, "name");
            Path source = inDir.resolve(Json.string(c, "source") + ".post");
            if (!Files.exists(source)) {
                allOk = false;
                result(out, name, "missing");
                continue;
            }
            try {
                Set<String> held = new LinkedHashSet<>(names(c, "source_decrypt_with"));
                held.addAll(names(c, "new_recipients"));
                String signer = (String) c.get("signer");
                if (signer != null) {
                    held.add(signer);
                }
                byte[] rewrapped = Upgrader.builder(keys.provider(List.copyOf(held)))
                        .sourcePolicy(VectorGenerator.policy(Json.string(c, "source_policy"))).build()
                        .rewrap(Files.readAllBytes(source), names(c, "new_recipients").stream().map(keys::keyId).toList(),
                                signer == null ? null : keys.keyId(signer));
                Files.write(outDir.resolve(name + ".post"), rewrapped);
                result(out, name, "ok");
            } catch (PostException e) {
                allOk = false;
                result(out, name, e.vectorName());
            } catch (RuntimeException e) {
                allOk = false;
                result(out, name, "error");
            }
        }
        return allOk;
    }

    private static boolean decrypt(KeysFile keys, Map<String, Object> cases, String which, Path inDir,
            PrintStream out) throws IOException {
        if (!which.equals("encrypt") && !which.equals("rewrap")) {
            usage();
        }
        Map<String, Map<String, Object>> sources = byName(cases);
        boolean allOk = true;
        for (Map<String, Object> c : list(cases, which)) {
            String name = Json.string(c, "name");
            Map<String, Object> plainFrom = which.equals("encrypt") ? c : sources.get(Json.string(c, "source"));
            byte[] expected = plaintext(Json.integer(plainFrom, "plaintext_length"));
            Path file = inDir.resolve(name + ".post");
            if (!Files.exists(file)) {
                allOk = false;
                result(out, name, "missing");
                continue;
            }
            String r;
            try (DecryptingInputStream in = Decryptor.builder(keys.provider(names(c, "decrypt_with")))
                    .policy(VectorGenerator.policy(Json.string(c, "policy"))).build()
                    .decrypt(new ByteArrayInputStream(Files.readAllBytes(file)))) {
                byte[] pt = in.readAllBytes();
                String signer = (String) c.get("signer");
                Optional<KeyId> verified = in.verifiedSigner();
                if (!Arrays.equals(expected, pt) || !in.isComplete()) {
                    r = "mismatch";
                } else if (signer != null && !verified.equals(Optional.of(keys.keyId(signer)))) {
                    r = "signer-mismatch";
                } else {
                    r = "ok";
                }
            } catch (PostException e) {
                r = e.vectorName();
            } catch (RuntimeException e) {
                r = "error";
            }
            allOk &= r.equals("ok");
            result(out, name, r);
        }
        return allOk;
    }
}
