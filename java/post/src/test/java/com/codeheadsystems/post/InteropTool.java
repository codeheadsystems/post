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
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/**
 * The Java side of the cross-language interop matrix ({@code tools/interop}).
 * It uses the public API with production randomness and the test keys of
 * {@code vectors/keys.json}; it lives in the test source set because it uses
 * test keys, and it writes the test-only format 1 through the package-private
 * test switch (ADR 0039).
 *
 * <pre>
 * InteropTool encrypt   --keys K --cases C --out DIR
 * InteropTool rewrap    --keys K --cases C --in DIR --out DIR
 * InteropTool transform --keys K --cases C --in DIR --out DIR
 * InteropTool reencrypt --keys K --cases C --in DIR --out DIR
 * InteropTool decrypt   --keys K --cases C --set encrypt|rewrap|transform|reencrypt --in DIR
 * InteropTool digest    --keys K --decrypt-with NAME,NAME --policy P --in DIR
 * </pre>
 *
 * Every command prints one JSON line per case (or file),
 * {@code {"name":...,"result":...}}, and exits with status 0 if every result is
 * {@code ok}, 1 otherwise, 2 on a usage error. See
 * {@code tools/interop/README.md} for the contract.
 */
final class InteropTool {

    private static final List<String> COMMANDS = List.of("encrypt", "rewrap", "transform", "reencrypt", "decrypt", "digest");
    private static final List<String> OPERATIONS = List.of("rewrap", "transform", "reencrypt");

    private InteropTool() {
    }

    public static void main(String[] args) throws IOException {
        PrintStream out = System.out;
        if (args.length < 1 || !COMMANDS.contains(args[0])) {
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
        boolean needsCases = !args[0].equals("digest");
        if ((args.length - 1) % 2 != 0 || !opts.containsKey("keys") || (needsCases && !opts.containsKey("cases"))) {
            usage();
            return;
        }
        KeysFile keys = KeysFile.load(Path.of(opts.get("keys")));
        Map<String, Object> cases = needsCases
                ? Json.asObject(Json.parse(Files.readString(Path.of(opts.get("cases")), StandardCharsets.UTF_8)))
                : Map.of();
        boolean allOk = switch (args[0]) {
            case "encrypt" -> encrypt(keys, cases, require(opts, "out"), out);
            case "decrypt" -> decrypt(keys, cases, opts.getOrDefault("set", ""), require(opts, "in"), out);
            case "digest" -> digest(keys, opts, require(opts, "in"), out);
            default -> upgrade(args[0], keys, cases, require(opts, "in"), require(opts, "out"), out);
        };
        out.flush();
        System.exit(allOk ? 0 : 1);
    }

    private static void usage() {
        System.err.println("usage: InteropTool encrypt|rewrap|transform|reencrypt|decrypt|digest --keys FILE"
                + " [--cases FILE] [--in DIR] [--out DIR] [--set encrypt|rewrap|transform|reencrypt]"
                + " [--decrypt-with NAME,NAME] [--policy NAME]");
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

    private static String jsonString(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                default -> {
                    if (c < 0x20) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
                }
            }
        }
        return b.append('"').toString();
    }

    private static void result(PrintStream out, String name, String result) {
        out.println("{\"name\":" + jsonString(name) + ",\"result\":" + jsonString(result) + "}");
    }

    private static String failure(Exception e) {
        return e instanceof PostException p ? p.vectorName() : "error";
    }

    private static FormatVersion format(Map<String, Object> c) {
        return FormatVersion.fromMajor((int) Json.integer(c, "target_format_major"))
                .orElseThrow(() -> new IllegalArgumentException("unknown target_format_major"));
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
            } catch (PostException | RuntimeException e) {
                allOk = false;
                result(out, name, failure(e));
            }
        }
        return allOk;
    }

    /** Re-wrap, header transform or re-encrypt, for every case of that set. */
    private static boolean upgrade(String operation, KeysFile keys, Map<String, Object> cases, Path inDir, Path outDir,
            PrintStream out) throws IOException {
        Files.createDirectories(outDir);
        boolean allOk = true;
        for (Map<String, Object> c : list(cases, operation)) {
            String name = Json.string(c, "name");
            Path source = inDir.resolve(Json.string(c, "source") + ".post");
            if (!Files.exists(source)) {
                allOk = false;
                result(out, name, "missing");
                continue;
            }
            try {
                Set<String> held = new LinkedHashSet<>(names(c, "source_decrypt_with"));
                if (c.get("new_recipients") != null) {
                    held.addAll(names(c, "new_recipients"));
                }
                String signer = (String) c.get("signer");
                if (signer != null) {
                    held.add(signer);
                }
                KeyProvider provider = keys.provider(List.copyOf(held));
                KeyId signerId = signer == null ? null : keys.keyId(signer);
                byte[] object = Files.readAllBytes(source);
                Upgrader.Builder up = Upgrader.builder(provider)
                        .sourcePolicy(VectorGenerator.policy(Json.string(c, "source_policy")));
                byte[] upgraded = switch (operation) {
                    case "rewrap" -> up.build().rewrap(object,
                            names(c, "new_recipients").stream().map(keys::keyId).toList(), signerId);
                    case "transform" -> {
                        FormatVersion target = format(c);
                        yield up.allowTestOnlySuites(target.isTestOnly()).build().transform(object, target, signerId);
                    }
                    case "reencrypt" -> {
                        FormatVersion target = format(c);
                        Encryptor.Builder e = Encryptor.builder(provider)
                                .recipients(names(c, "new_recipients").stream().map(keys::keyId).toList())
                                .chunkSizeExp((int) Json.integer(c, "chunk_size_exp"))
                                .formatVersion(target)
                                .allowTestOnlySuites(target.isTestOnly());
                        if (signerId != null) {
                            e.signer(signerId);
                        }
                        yield up.build().reencrypt(object, e.build());
                    }
                    default -> throw new IllegalArgumentException(operation);
                };
                Files.write(outDir.resolve(name + ".post"), upgraded);
                result(out, name, "ok");
            } catch (PostException | RuntimeException e) {
                allOk = false;
                result(out, name, failure(e));
            }
        }
        return allOk;
    }

    private static boolean decrypt(KeysFile keys, Map<String, Object> cases, String which, Path inDir,
            PrintStream out) throws IOException {
        if (!which.equals("encrypt") && !OPERATIONS.contains(which)) {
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
            } catch (PostException | RuntimeException e) {
                r = failure(e);
            }
            allOk &= r.equals("ok");
            result(out, name, r);
        }
        return allOk;
    }

    /** Decrypts every regular file of a directory, in name order, and prints the SHA-256 of each plaintext. */
    private static boolean digest(KeysFile keys, Map<String, String> opts, Path inDir, PrintStream out)
            throws IOException {
        String with = opts.get("decrypt-with");
        String policyName = opts.get("policy");
        if (with == null || policyName == null) {
            usage();
        }
        List<String> keyNames = Arrays.stream(with.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
        Decryptor decryptor = Decryptor.builder(keys.provider(keyNames)).policy(VectorGenerator.policy(policyName)).build();
        List<Path> files;
        try (Stream<Path> listing = Files.list(inDir)) {
            files = listing.filter(Files::isRegularFile).sorted().toList();
        }
        boolean allOk = true;
        for (Path f : files) {
            String name = f.getFileName().toString();
            try (DecryptingInputStream in = decryptor.decrypt(Files.newInputStream(f))) {
                byte[] pt = in.readAllBytes();
                if (!in.isComplete()) {
                    allOk = false;
                    result(out, name, "mismatch");
                    continue;
                }
                out.println("{\"name\":" + jsonString(name) + ",\"result\":\"ok\",\"sha256\":\""
                        + Bytes.hex(MessageDigest.getInstance("SHA-256").digest(pt)) + "\"}");
            } catch (PostException | RuntimeException e) {
                allOk = false;
                result(out, name, failure(e));
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }
        }
        return allOk;
    }
}
