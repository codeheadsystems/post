// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post.codegen;

import com.codeheadsystems.post.tools.json.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Generates the Java registry constants from {@code registry/post-registry.json}
 * (ADR 0019). The output is deterministic and never edited by hand.
 *
 * <p>Usage: {@code GenerateRegistry <registry.json> <output-source-dir>}
 */
public final class GenerateRegistry {

    // REUSE-IgnoreStart
    /** The SPDX header of every generated file. */
    private static final String LICENSE_HEADER = "// SPDX-FileCopyrightText: 2026 The post authors\n"
            + "// SPDX-License-Identifier: MIT\n";
    // REUSE-IgnoreEnd

    private static final String PACKAGE = "com.codeheadsystems.post";
    private static final Set<String> STATES = Set.of("proposed", "active", "deprecated", "retired", "withdrawn");

    private GenerateRegistry() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length != 2) {
            throw new IllegalArgumentException("usage: GenerateRegistry <registry.json> <output-dir>");
        }
        Map<String, Object> registry = Json.asObject(Json.parse(Files.readString(Path.of(args[0]), StandardCharsets.UTF_8)));
        Path out = Path.of(args[1]).resolve(PACKAGE.replace('.', '/'));
        Files.createDirectories(out);
        write(out.resolve("FormatVersion.java"), formatVersions(Json.array(registry, "format_versions")));
        write(out.resolve("WrapSuite.java"), wrapSuites(Json.array(registry, "wrap_suites")));
        write(out.resolve("ContentSuite.java"), contentSuites(Json.array(registry, "content_suites")));
        write(out.resolve("SignatureSuite.java"), signatureSuites(Json.array(registry, "signature_suites")));
        write(out.resolve("RegisteredExtensions.java"), extensions(Json.array(registry, "extensions")));
        write(out.resolve("RegistryInfo.java"), info(registry));
    }

    private static void write(Path file, String source) throws IOException {
        Files.writeString(file, source, StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------ helpers

    private static int hex16(String value, String what) {
        if (!value.matches("0x[0-9a-f]{4}")) {
            throw new IllegalArgumentException(what + " must be 0x followed by four lower-case hex digits: " + value);
        }
        int v = Integer.parseInt(value.substring(2), 16);
        if (v == 0) {
            throw new IllegalArgumentException(what + " 0x0000 is reserved");
        }
        return v;
    }

    private static String constantName(String registryName) {
        if (!registryName.matches("[A-Z0-9][A-Za-z0-9-]*")) {
            throw new IllegalArgumentException("bad registry name " + registryName);
        }
        return registryName.replace('-', '_').toUpperCase(java.util.Locale.ROOT);
    }

    private static String state(Map<String, Object> e) {
        return state(e, Json.string(e, "name"));
    }

    private static String state(Map<String, Object> e, String what) {
        String s = Json.string(e, "state");
        if (!STATES.contains(s)) {
            throw new IllegalArgumentException("bad state " + s);
        }
        List<Object> history = Json.array(e, "history");
        if (history.isEmpty() || !Json.string(Json.asObject(history.get(history.size() - 1)), "state").equals(s)) {
            throw new IllegalArgumentException("the last history entry must match the current state for " + what);
        }
        for (Object h : history) {
            Map<String, Object> entry = Json.asObject(h);
            if (Json.string(entry, "state").equals("withdrawn") && (entry.get("reason") == null || entry.get("advisory") == null)) {
                throw new IllegalArgumentException("a withdrawn history entry needs a reason and an advisory: " + what);
            }
        }
        return "SuiteState." + s.toUpperCase(java.util.Locale.ROOT);
    }

    private static int securityClass(Map<String, Object> e) {
        long c = Json.integer(e, "security_class");
        if (c != 1 && c != 3 && c != 5) {
            throw new IllegalArgumentException("bad security class " + c);
        }
        return (int) c;
    }

    /**
     * The tier and provenance of a suite (ADR 0057, ADR 0061), as the
     * constructor arguments {@code tier, upstreamRevision, reviewDate}. Trial
     * suites (tier not core, or state Proposed) must record upstream, kats and
     * review_date; other suites may. Recording them never makes a suite a
     * trial suite.
     */
    private static String trial(Map<String, Object> e) {
        String name = Json.string(e, "name");
        String tier = Json.string(e, "tier");
        if (!Set.of("core", "optional", "experimental").contains(tier)) {
            throw new IllegalArgumentException("bad tier " + tier + " for " + name);
        }
        boolean needs = !tier.equals("core") || Json.string(e, "state").equals("proposed");
        String revision = null;
        String reviewDate = null;
        if (e.get("upstream") != null || needs) {
            Map<String, Object> upstream = Json.object(e, "upstream");
            revision = Json.string(upstream, "revision");
            Json.string(upstream, "name");
            Json.string(upstream, "url");
            List<Object> kats = Json.array(e, "kats");
            if (kats.isEmpty()) {
                throw new IllegalArgumentException("kats must not be empty for " + name);
            }
            for (Object k : kats) {
                Map<String, Object> kat = Json.asObject(k);
                Json.string(kat, "name");
                Json.string(kat, "url");
                if (!Json.string(kat, "sha256").matches("[0-9a-f]{64}")) {
                    throw new IllegalArgumentException("bad KAT SHA-256 for " + name);
                }
            }
            reviewDate = Json.string(e, "review_date");
            if (!reviewDate.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}")) {
                throw new IllegalArgumentException("bad review_date for " + name);
            }
        }
        return "SuiteTier." + tier.toUpperCase(java.util.Locale.ROOT) + ", " + quote(revision) + ", " + quote(reviewDate);
    }

    private static String quote(String s) {
        if (s == null) {
            return "null";
        }
        if (!s.matches("[\\x20-\\x7e]*") || s.contains("\"") || s.contains("\\")) {
            throw new IllegalArgumentException("registry text must be printable ASCII without quotes or backslashes: " + s);
        }
        return "\"" + s + "\"";
    }

    private static void checkUnique(Set<Integer> ids, Set<String> names, int id, String name, String kind) {
        if (!ids.add(id)) {
            throw new IllegalArgumentException("duplicate " + kind + " id " + id);
        }
        if (!names.add(name)) {
            throw new IllegalArgumentException("duplicate " + kind + " name " + name);
        }
    }

    private static void checkOneDefault(List<Object> entries, String kind) {
        long defaults = entries.stream().map(Json::asObject).filter(e -> Json.bool(e, "default")).count();
        if (defaults != 1) {
            throw new IllegalArgumentException("exactly one default " + kind + " suite is required, found " + defaults);
        }
    }

    private static String javadoc(Map<String, Object> e, int id) {
        return "    /** " + Json.string(e, "name") + String.format(" (0x%04x). ", id) + Json.string(e, "notes").replace("*/", "* /") + " */\n";
    }

    private static String header(String doc) {
        return LICENSE_HEADER
                + "//\n"
                + "// GENERATED from registry/post-registry.json by registry/generators/java. Do not edit.\n\n"
                + "package " + PACKAGE + ";\n\n"
                + "import java.util.Optional;\n\n"
                + "/**\n * " + doc + "\n *\n * <p>Generated from the registry; never edit by hand (ADR 0019).\n */\n";
    }

    private static final String COMMON_ACCESSORS = """
                /** The 16-bit registry identifier. */
                public int id() {
                    return id;
                }

                /** The registry name, for example {@code MLKEM1024-P384-BASE}. */
                public String registryName() {
                    return registryName;
                }

                /** The NIST post-quantum security category (1, 3 or 5). */
                public int securityClass() {
                    return securityClass;
                }

                /** The lifecycle state in this registry snapshot. */
                public SuiteState state() {
                    return state;
                }

                /** True for the default suite of this kind. */
                public boolean isDefault() {
                    return isDefault;
                }

                /** True for suites that only test builds may write (ADR 0027). */
                public boolean isTestOnly() {
                    return testOnly;
                }

                /** True if the identifier is in the experimental range 0x8000 to 0xFEFF. */
                public boolean isExperimental() {
                    return id >= 0x8000 && id <= 0xFEFF;
                }

                /** The tier (ADR 0057): core, optional or experimental. */
                public SuiteTier tier() {
                    return tier;
                }

                /** The pinned upstream revision, if the registry records one (ADR 0057, ADR 0061). */
                public Optional<String> upstreamRevision() {
                    return Optional.ofNullable(upstreamRevision);
                }

                /** When the entry was last reviewed against upstream, if the registry records it. */
                public Optional<String> reviewDate() {
                    return Optional.ofNullable(reviewDate);
                }

            """;

    private static String fromId(String type) {
        return "    /** Looks up a suite by its 16-bit identifier. */\n"
                + "    public static Optional<" + type + "> fromId(int id) {\n"
                + "        for (" + type + " s : values()) {\n"
                + "            if (s.id == id) {\n"
                + "                return Optional.of(s);\n"
                + "            }\n"
                + "        }\n"
                + "        return Optional.empty();\n"
                + "    }\n";
    }

    // ------------------------------------------------------------------ kinds

    private static String formatVersions(List<Object> entries) {
        long defaults = entries.stream().map(Json::asObject).filter(e -> Json.bool(e, "default")).count();
        if (defaults != 1) {
            throw new IllegalArgumentException("exactly one default format version is required, found " + defaults);
        }
        StringBuilder sb = new StringBuilder(header("The format versions of the post registry (ADR 0039)."));
        sb.append("public enum FormatVersion {\n");
        Set<Integer> majors = new HashSet<>();
        for (int i = 0; i < entries.size(); i++) {
            Map<String, Object> e = Json.asObject(entries.get(i));
            long major = Json.integer(e, "major");
            if (major < 0 || major > 0xFFFF || !majors.add((int) major)) {
                throw new IllegalArgumentException("bad or duplicate format_major " + major);
            }
            if (Json.bool(e, "default") && Json.bool(e, "test_only")) {
                throw new IllegalArgumentException("the default format version cannot be test-only");
            }
            sb.append("    /** format_major " + major + ". " + Json.string(e, "notes").replace("*/", "* /") + " */\n");
            sb.append(String.format("    V%d(%d, %s, %s, %s)%s%n", major, major,
                    Json.bool(e, "default"), Json.bool(e, "test_only"), state(e, "format " + major),
                    i + 1 < entries.size() ? "," : ";"));
        }
        sb.append("""

                    private final int major;
                    private final boolean isDefault;
                    private final boolean testOnly;
                    private final SuiteState state;

                    FormatVersion(int major, boolean isDefault, boolean testOnly, SuiteState state) {
                        this.major = major;
                        this.isDefault = isDefault;
                        this.testOnly = testOnly;
                        this.state = state;
                    }

                    /** The format_major value on the wire. */
                    public int major() {
                        return major;
                    }

                    /** The lifecycle state in this registry snapshot. */
                    public SuiteState state() {
                        return state;
                    }

                    /** True for the version writers produce by default. */
                    public boolean isDefault() {
                        return isDefault;
                    }

                    /** True for versions that only test builds may write (ADR 0039). */
                    public boolean isTestOnly() {
                        return testOnly;
                    }

                    /** The version writers produce by default. */
                    public static FormatVersion defaultVersion() {
                        for (FormatVersion v : values()) {
                            if (v.isDefault) {
                                return v;
                            }
                        }
                        throw new IllegalStateException("no default format version");
                    }

                    /** Looks up a format version by its format_major value. */
                    public static Optional<FormatVersion> fromMajor(int major) {
                        for (FormatVersion v : values()) {
                            if (v.major == major) {
                                return Optional.of(v);
                            }
                        }
                        return Optional.empty();
                    }
                }
                """);
        return sb.toString();
    }

    private static String wrapSuites(List<Object> entries) {
        checkOneDefault(entries, "wrap");
        StringBuilder sb = new StringBuilder(header("The wrap suites of the post registry."));
        sb.append("public enum WrapSuite {\n");
        Set<Integer> ids = new HashSet<>();
        Set<String> names = new HashSet<>();
        for (int i = 0; i < entries.size(); i++) {
            Map<String, Object> e = Json.asObject(entries.get(i));
            int id = hex16(Json.string(e, "id"), "wrap id");
            String name = Json.string(e, "name");
            checkUnique(ids, names, id, name, "wrap");
            Map<String, Object> hpke = Json.object(e, "hpke");
            String mode = Json.string(hpke, "mode");
            if (!mode.equals("base") && !mode.equals("psk")) {
                throw new IllegalArgumentException("bad HPKE mode " + mode);
            }
            sb.append(javadoc(e, id));
            sb.append(String.format("    %s(0x%04x, \"%s\", 0x%04x, 0x%04x, 0x%04x, %s, %d, %d, %d, %d, %d, %s, %s, %s, %s)%s\n",
                    constantName(name), id, name,
                    hex16(Json.string(hpke, "kem"), "kem"), hex16(Json.string(hpke, "kdf"), "kdf"), hex16(Json.string(hpke, "aead"), "aead"),
                    mode.equals("psk"),
                    Json.integer(e, "enc_length"), Json.integer(e, "public_key_length"),
                    Json.integer(e, "private_key_length"), Json.integer(e, "sealed_dek_length"),
                    securityClass(e), Json.bool(e, "default"), Json.bool(e, "test_only"), state(e), trial(e),
                    i + 1 < entries.size() ? "," : ";"));
        }
        sb.append("""

                    private final int id;
                    private final String registryName;
                    private final int hpkeKem;
                    private final int hpkeKdf;
                    private final int hpkeAead;
                    private final boolean pskMode;
                    private final int encLength;
                    private final int publicKeyLength;
                    private final int privateKeyLength;
                    private final int sealedDekLength;
                    private final int securityClass;
                    private final boolean isDefault;
                    private final boolean testOnly;
                    private final SuiteState state;
                    private final SuiteTier tier;
                    private final String upstreamRevision;
                    private final String reviewDate;

                    WrapSuite(int id, String registryName, int hpkeKem, int hpkeKdf, int hpkeAead, boolean pskMode,
                            int encLength, int publicKeyLength, int privateKeyLength, int sealedDekLength,
                            int securityClass, boolean isDefault, boolean testOnly, SuiteState state,
                            SuiteTier tier, String upstreamRevision, String reviewDate) {
                        this.id = id;
                        this.registryName = registryName;
                        this.hpkeKem = hpkeKem;
                        this.hpkeKdf = hpkeKdf;
                        this.hpkeAead = hpkeAead;
                        this.pskMode = pskMode;
                        this.encLength = encLength;
                        this.publicKeyLength = publicKeyLength;
                        this.privateKeyLength = privateKeyLength;
                        this.sealedDekLength = sealedDekLength;
                        this.securityClass = securityClass;
                        this.isDefault = isDefault;
                        this.testOnly = testOnly;
                        this.state = state;
                        this.tier = tier;
                        this.upstreamRevision = upstreamRevision;
                        this.reviewDate = reviewDate;
                    }

                """);
        sb.append(COMMON_ACCESSORS);
        sb.append("""
                    /** True if the suite uses HPKE PSK mode and needs a pre-shared key. */
                    public boolean usesPsk() {
                        return pskMode;
                    }

                    /** The length in bytes of a recipient public key. */
                    public int publicKeyLength() {
                        return publicKeyLength;
                    }

                    /** The length in bytes of a recipient private key (the KEM seed). */
                    public int privateKeyLength() {
                        return privateKeyLength;
                    }

                    int hpkeKem() {
                        return hpkeKem;
                    }

                    int hpkeKdf() {
                        return hpkeKdf;
                    }

                    int hpkeAead() {
                        return hpkeAead;
                    }

                    int encLength() {
                        return encLength;
                    }

                    int sealedDekLength() {
                        return sealedDekLength;
                    }

                """);
        sb.append(fromId("WrapSuite"));
        sb.append("}\n");
        return sb.toString();
    }

    private static String contentSuites(List<Object> entries) {
        checkOneDefault(entries, "content");
        StringBuilder sb = new StringBuilder(header("The content suites of the post registry."));
        sb.append("public enum ContentSuite {\n");
        Set<Integer> ids = new HashSet<>();
        Set<String> names = new HashSet<>();
        for (int i = 0; i < entries.size(); i++) {
            Map<String, Object> e = Json.asObject(entries.get(i));
            int id = hex16(Json.string(e, "id"), "content id");
            String name = Json.string(e, "name");
            checkUnique(ids, names, id, name, "content");
            long min = Json.integer(e, "chunk_size_exp_min");
            long max = Json.integer(e, "chunk_size_exp_max");
            long def = Json.integer(e, "chunk_size_exp_default");
            if (min > def || def > max) {
                throw new IllegalArgumentException("chunk size exponents out of order for " + name);
            }
            sb.append(javadoc(e, id));
            sb.append(String.format("    %s(0x%04x, \"%s\", %d, %d, %d, %d, %d, %d, %d, %d, %dL, %d, %s, %s, %s, %s)%s\n",
                    constantName(name), id, name,
                    Json.integer(e, "dek_length"), Json.integer(e, "header_mac_length"), Json.integer(e, "body_key_length"),
                    Json.integer(e, "nonce_length"), Json.integer(e, "tag_length"), min, max, def,
                    Json.integer(e, "max_chunks"),
                    securityClass(e), Json.bool(e, "default"), Json.bool(e, "test_only"), state(e), trial(e),
                    i + 1 < entries.size() ? "," : ";"));
        }
        sb.append("""

                    private final int id;
                    private final String registryName;
                    private final int dekLength;
                    private final int headerMacLength;
                    private final int bodyKeyLength;
                    private final int nonceLength;
                    private final int tagLength;
                    private final int chunkSizeExpMin;
                    private final int chunkSizeExpMax;
                    private final int chunkSizeExpDefault;
                    private final long maxChunks;
                    private final int securityClass;
                    private final boolean isDefault;
                    private final boolean testOnly;
                    private final SuiteState state;
                    private final SuiteTier tier;
                    private final String upstreamRevision;
                    private final String reviewDate;

                    ContentSuite(int id, String registryName, int dekLength, int headerMacLength, int bodyKeyLength,
                            int nonceLength, int tagLength, int chunkSizeExpMin, int chunkSizeExpMax, int chunkSizeExpDefault,
                            long maxChunks, int securityClass, boolean isDefault, boolean testOnly, SuiteState state,
                            SuiteTier tier, String upstreamRevision, String reviewDate) {
                        this.id = id;
                        this.registryName = registryName;
                        this.dekLength = dekLength;
                        this.headerMacLength = headerMacLength;
                        this.bodyKeyLength = bodyKeyLength;
                        this.nonceLength = nonceLength;
                        this.tagLength = tagLength;
                        this.chunkSizeExpMin = chunkSizeExpMin;
                        this.chunkSizeExpMax = chunkSizeExpMax;
                        this.chunkSizeExpDefault = chunkSizeExpDefault;
                        this.maxChunks = maxChunks;
                        this.securityClass = securityClass;
                        this.isDefault = isDefault;
                        this.testOnly = testOnly;
                        this.state = state;
                        this.tier = tier;
                        this.upstreamRevision = upstreamRevision;
                        this.reviewDate = reviewDate;
                    }

                """);
        sb.append(COMMON_ACCESSORS);
        sb.append("""
                    /** The smallest allowed chunk size exponent. */
                    public int chunkSizeExpMin() {
                        return chunkSizeExpMin;
                    }

                    /** The largest allowed chunk size exponent. */
                    public int chunkSizeExpMax() {
                        return chunkSizeExpMax;
                    }

                    /** The chunk size exponent writers use by default. */
                    public int chunkSizeExpDefault() {
                        return chunkSizeExpDefault;
                    }

                    /** The largest number of chunks an object may have. */
                    public long maxChunks() {
                        return maxChunks;
                    }

                    int dekLength() {
                        return dekLength;
                    }

                    int headerMacLength() {
                        return headerMacLength;
                    }

                    int bodyKeyLength() {
                        return bodyKeyLength;
                    }

                    int nonceLength() {
                        return nonceLength;
                    }

                    int tagLength() {
                        return tagLength;
                    }

                """);
        sb.append(fromId("ContentSuite"));
        sb.append("}\n");
        return sb.toString();
    }

    private static String signatureSuites(List<Object> entries) {
        checkOneDefault(entries, "signature");
        StringBuilder sb = new StringBuilder(header("The signature suites of the post registry."));
        sb.append("public enum SignatureSuite {\n");
        Set<Integer> ids = new HashSet<>();
        Set<String> names = new HashSet<>();
        for (int i = 0; i < entries.size(); i++) {
            Map<String, Object> e = Json.asObject(entries.get(i));
            int id = hex16(Json.string(e, "id"), "signature id");
            String name = Json.string(e, "name");
            checkUnique(ids, names, id, name, "signature");
            sb.append(javadoc(e, id));
            sb.append(String.format("    %s(0x%04x, \"%s\", %d, %d, %d, %d, %s, %s, %s, %s)%s\n",
                    constantName(name), id, name,
                    Json.integer(e, "public_key_length"), Json.integer(e, "private_key_length"), Json.integer(e, "signature_length"),
                    securityClass(e), Json.bool(e, "default"), Json.bool(e, "test_only"), state(e), trial(e),
                    i + 1 < entries.size() ? "," : ";"));
        }
        sb.append("""

                    private final int id;
                    private final String registryName;
                    private final int publicKeyLength;
                    private final int privateKeyLength;
                    private final int signatureLength;
                    private final int securityClass;
                    private final boolean isDefault;
                    private final boolean testOnly;
                    private final SuiteState state;
                    private final SuiteTier tier;
                    private final String upstreamRevision;
                    private final String reviewDate;

                    SignatureSuite(int id, String registryName, int publicKeyLength, int privateKeyLength, int signatureLength,
                            int securityClass, boolean isDefault, boolean testOnly, SuiteState state,
                            SuiteTier tier, String upstreamRevision, String reviewDate) {
                        this.id = id;
                        this.registryName = registryName;
                        this.publicKeyLength = publicKeyLength;
                        this.privateKeyLength = privateKeyLength;
                        this.signatureLength = signatureLength;
                        this.securityClass = securityClass;
                        this.isDefault = isDefault;
                        this.testOnly = testOnly;
                        this.state = state;
                        this.tier = tier;
                        this.upstreamRevision = upstreamRevision;
                        this.reviewDate = reviewDate;
                    }

                """);
        sb.append(COMMON_ACCESSORS);
        sb.append("""
                    /** The length in bytes of a signer public key. */
                    public int publicKeyLength() {
                        return publicKeyLength;
                    }

                    /** The length in bytes of a signer private key (the seed). */
                    public int privateKeyLength() {
                        return privateKeyLength;
                    }

                    /** The length in bytes of a signature (the footer). */
                    public int signatureLength() {
                        return signatureLength;
                    }

                """);
        sb.append(fromId("SignatureSuite"));
        sb.append("}\n");
        return sb.toString();
    }

    private static String extensions(List<Object> entries) {
        StringBuilder cases = new StringBuilder();
        Set<Integer> numbers = new HashSet<>();
        for (Object o : entries) {
            Map<String, Object> e = Json.asObject(o);
            int number = hex16(Json.string(e, "number"), "extension number");
            if (number > 0x7FFF || !numbers.add(number)) {
                throw new IllegalArgumentException("bad or duplicate extension number " + number);
            }
            cases.append(String.format("            case 0x%04x -> Boolean.valueOf(%s);%n", number, Json.bool(e, "critical")));
        }
        return LICENSE_HEADER
                + "//\n"
                + "// GENERATED from registry/post-registry.json by registry/generators/java. Do not edit.\n\n"
                + "package " + PACKAGE + ";\n\n"
                + "/** The extensions registered in the post registry (ADR 0030). Generated; never edit by hand. */\n"
                + "final class RegisteredExtensions {\n\n"
                + "    private RegisteredExtensions() {\n    }\n\n"
                + "    /** Returns the registered criticality of an extension number, or null if it is not registered. */\n"
                + "    static Boolean criticality(int number) {\n"
                + "        return switch (number) {\n"
                + cases
                + "            default -> null;\n"
                + "        };\n"
                + "    }\n"
                + "}\n";
    }

    private static String info(Map<String, Object> registry) {
        return LICENSE_HEADER
                + "//\n"
                + "// GENERATED from registry/post-registry.json by registry/generators/java. Do not edit.\n\n"
                + "package " + PACKAGE + ";\n\n"
                + "/** Versions of the registry snapshot and specification this library implements. */\n"
                + "public final class RegistryInfo {\n\n"
                + "    /** The registry version this library was generated from. */\n"
                + "    public static final String REGISTRY_VERSION = \"" + Json.string(registry, "registry_version") + "\";\n\n"
                + "    /** The specification version this library implements. */\n"
                + "    public static final String SPEC_VERSION = \"" + Json.string(registry, "spec_version") + "\";\n\n"
                + "    private RegistryInfo() {\n    }\n"
                + "}\n";
    }
}
