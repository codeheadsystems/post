// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Generates the Rust registry constants of `post-envelope` from
//! `registry/post-registry.json` (spec section 11.1). The registry is the
//! source of truth: no identifier is typed by hand.
//!
//! The output is committed (a published crate cannot reach the registry
//! file), and `post-envelope`'s tests fail if it differs from a fresh
//! generation. Regenerate with `cargo run -p post-registry-gen` in `rust/`.

use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fmt::Write;

type Obj = Map<String, Value>;

fn obj<'a>(v: &'a Value, what: &str) -> Result<&'a Obj, String> {
    v.as_object()
        .ok_or_else(|| format!("{what}: expected an object"))
}

fn field<'a>(o: &'a Obj, key: &str, what: &str) -> Result<&'a Value, String> {
    o.get(key).ok_or_else(|| format!("{what}: missing `{key}`"))
}

fn string<'a>(o: &'a Obj, key: &str, what: &str) -> Result<&'a str, String> {
    field(o, key, what)?
        .as_str()
        .ok_or_else(|| format!("{what}: `{key}` is not a string"))
}

fn integer(o: &Obj, key: &str, what: &str) -> Result<u64, String> {
    field(o, key, what)?
        .as_u64()
        .ok_or_else(|| format!("{what}: `{key}` is not a non-negative integer"))
}

fn boolean(o: &Obj, key: &str, what: &str) -> Result<bool, String> {
    field(o, key, what)?
        .as_bool()
        .ok_or_else(|| format!("{what}: `{key}` is not a boolean"))
}

fn array<'a>(o: &'a Obj, key: &str, what: &str) -> Result<&'a Vec<Value>, String> {
    field(o, key, what)?
        .as_array()
        .ok_or_else(|| format!("{what}: `{key}` is not an array"))
}

/// Parses a `0x` followed by four lower-case hex digits.
fn hex_id(s: &str, what: &str) -> Result<u16, String> {
    let digits = s
        .strip_prefix("0x")
        .filter(|d| {
            d.len() == 4
                && d.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or_else(|| format!("{what}: `{s}` is not a 0x-prefixed 4-digit lower-case hex ID"))?;
    u16::from_str_radix(digits, 16).map_err(|e| format!("{what}: {e}"))
}

/// `MLKEM1024-P384-BASE` becomes `Mlkem1024P384Base`.
fn variant(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut c = part.chars();
            match c.next() {
                Some(first) => {
                    first.to_ascii_uppercase().to_string() + &c.as_str().to_ascii_lowercase()
                }
                None => String::new(),
            }
        })
        .collect()
}

fn state(s: &str, what: &str) -> Result<&'static str, String> {
    Ok(match s {
        "proposed" => "SuiteState::Proposed",
        "active" => "SuiteState::Active",
        "deprecated" => "SuiteState::Deprecated",
        "retired" => "SuiteState::Retired",
        "withdrawn" => "SuiteState::Withdrawn",
        _ => return Err(format!("{what}: unknown state `{s}`")),
    })
}

fn mode(s: &str, what: &str) -> Result<bool, String> {
    match s {
        "base" => Ok(false),
        "psk" => Ok(true),
        _ => Err(format!("{what}: unknown HPKE mode `{s}`")),
    }
}

/// The tier and provenance of a suite (ADR 0057, ADR 0061), as the values of
/// `tier()`, `upstream_revision()` and `review_date()`. Trial suites (tier not
/// core, or state Proposed) must record `upstream`, `kats` and `review_date`;
/// other suites may. Recording them never makes a suite a trial suite.
fn trial(o: &Obj, what: &str) -> Result<[String; 3], String> {
    let tier = match string(o, "tier", what)? {
        "core" => "SuiteTier::Core",
        "optional" => "SuiteTier::Optional",
        "experimental" => "SuiteTier::Experimental",
        t => return Err(format!("{what}: unknown tier `{t}`")),
    };
    let needs = tier != "SuiteTier::Core" || string(o, "state", what)? == "proposed";
    if !needs && o.get("upstream").is_none() {
        return Ok([tier.to_string(), "None".into(), "None".into()]);
    }
    let upstream = obj(field(o, "upstream", what)?, what)?;
    let revision = string(upstream, "revision", what)?;
    string(upstream, "name", what)?;
    string(upstream, "url", what)?;
    let kats = array(o, "kats", what)?;
    if kats.is_empty() {
        return Err(format!("{what}: `kats` must not be empty"));
    }
    for k in kats {
        let k = obj(k, what)?;
        string(k, "name", what)?;
        string(k, "url", what)?;
        let sha = string(k, "sha256", what)?;
        if sha.len() != 64
            || !sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!("{what}: bad KAT SHA-256 `{sha}`"));
        }
    }
    let review_date = string(o, "review_date", what)?;
    let b = review_date.as_bytes();
    let date = b.len() == 10
        && b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        });
    if !date {
        return Err(format!("{what}: bad review_date `{review_date}`"));
    }
    Ok([
        tier.to_string(),
        format!("Some({revision:?})"),
        format!("Some({review_date:?})"),
    ])
}

/// Doc comment text: the registry notes, wrapped at about 76 columns.
fn doc(out: &mut String, indent: &str, text: &str) {
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.len() + 1 + word.len() > 76 {
            let _ = writeln!(out, "{indent}/// {line}");
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        let _ = writeln!(out, "{indent}/// {line}");
    }
}

struct Accessor {
    name: &'static str,
    ty: &'static str,
    doc: &'static str,
    values: Vec<String>,
}

fn emit_enum(
    out: &mut String,
    ty: &str,
    kind_letter: &str,
    type_doc: &str,
    entries: &[(String, u16, String, String)],
    accessors: &[Accessor],
) {
    let _ = writeln!(out, "/// {type_doc}");
    out.push_str("#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]\n");
    out.push_str("#[non_exhaustive]\n");
    let _ = writeln!(out, "pub enum {ty} {{");
    for (variant, id, name, notes) in entries {
        let _ = writeln!(out, "    /// {kind_letter}-0x{id:04x} `{name}`.");
        out.push_str("    ///\n");
        doc(out, "    ", notes);
        let _ = writeln!(out, "    {variant},");
    }
    out.push_str("}\n\n");

    let _ = writeln!(out, "impl {ty} {{");
    out.push_str("    /// Every suite of this kind in the registry snapshot, in ID order.\n");
    let _ = write!(out, "    pub const ALL: &'static [{ty}] = &[");
    let list: Vec<String> = entries.iter().map(|e| format!("{ty}::{}", e.0)).collect();
    let one_line = list.join(", ");
    if one_line.len() + 40 + ty.len() <= 100 {
        let _ = writeln!(out, "{one_line}];");
    } else {
        out.push('\n');
        for v in &list {
            let _ = writeln!(out, "        {v},");
        }
        out.push_str("    ];\n");
    }
    out.push('\n');

    out.push_str("    /// The suite with this ID, if the registry snapshot has one.\n");
    out.push_str("    pub const fn from_id(id: u16) -> Option<Self> {\n");
    out.push_str("        match id {\n");
    for (variant, id, _, _) in entries {
        let _ = writeln!(out, "            0x{id:04x} => Some({ty}::{variant}),");
    }
    out.push_str("            _ => None,\n");
    out.push_str("        }\n");
    out.push_str("    }\n");

    let mut all: Vec<Accessor> = vec![
        Accessor {
            name: "id",
            ty: "u16",
            doc: "The registry ID.",
            values: entries.iter().map(|e| format!("0x{:04x}", e.1)).collect(),
        },
        Accessor {
            name: "name",
            ty: "&'static str",
            doc: "The registry name.",
            values: entries.iter().map(|e| format!("\"{}\"", e.2)).collect(),
        },
    ];
    for a in accessors {
        all.push(Accessor {
            name: a.name,
            ty: a.ty,
            doc: a.doc,
            values: a.values.clone(),
        });
    }
    for a in &all {
        out.push('\n');
        let _ = writeln!(out, "    /// {}", a.doc);
        let _ = writeln!(out, "    pub const fn {}(self) -> {} {{", a.name, a.ty);
        out.push_str("        match self {\n");
        for (i, (variant, _, _, _)) in entries.iter().enumerate() {
            let _ = writeln!(out, "            {ty}::{variant} => {},", a.values[i]);
        }
        out.push_str("        }\n");
        out.push_str("    }\n");
    }
    out.push_str("}\n\n");
}

/// One format version of the registry (spec section 5.12, ADR 0039).
struct Format {
    major: u16,
    default: bool,
    test_only: bool,
    state: &'static str,
    notes: String,
}

/// Emits `FormatVersion`: every `format_major` the registry defines.
fn emit_format_versions(out: &mut String, versions: &[Value]) -> Result<(), String> {
    let mut list = Vec::new();
    let mut majors = BTreeSet::new();
    for v in versions {
        let v = obj(v, "format version")?;
        let major = integer(v, "major", "format version")?;
        let what = format!("format version {major}");
        let major = u16::try_from(major).map_err(|_| format!("{what}: major exceeds u16"))?;
        if !majors.insert(major) {
            return Err(format!("{what}: duplicate"));
        }
        list.push(Format {
            major,
            default: boolean(v, "default", &what)?,
            test_only: boolean(v, "test_only", &what)?,
            state: state(string(v, "state", &what)?, &what)?,
            notes: string(v, "notes", &what)?.to_string(),
        });
    }
    let defaults: Vec<&Format> = list.iter().filter(|v| v.default).collect();
    if defaults.len() != 1 {
        return Err("format versions: exactly one must be the default".into());
    }
    if defaults[0].test_only || defaults[0].state != "SuiteState::Active" {
        return Err("format versions: the default must be Active and not test-only".into());
    }
    let default_major = defaults[0].major;
    list.sort_by_key(|v| v.major);

    out.push_str("/// A format version: the `format_major` of an object (spec section 5.12,\n");
    out.push_str("/// ADR 0039).\n");
    out.push_str("#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]\n");
    out.push_str("#[non_exhaustive]\n");
    out.push_str("pub enum FormatVersion {\n");
    for v in &list {
        let _ = writeln!(out, "    /// `format_major = {}`.", v.major);
        out.push_str("    ///\n");
        doc(out, "    ", &v.notes);
        let _ = writeln!(out, "    V{},", v.major);
    }
    out.push_str("}\n\n");
    out.push_str("impl FormatVersion {\n");
    out.push_str("    /// Every format version in the registry snapshot, in order.\n");
    let all: Vec<String> = list
        .iter()
        .map(|v| format!("FormatVersion::V{}", v.major))
        .collect();
    let _ = writeln!(
        out,
        "    pub const ALL: &'static [FormatVersion] = &[{}];\n",
        all.join(", ")
    );
    out.push_str("    /// The format version writers produce by default.\n");
    let _ = writeln!(
        out,
        "    pub const DEFAULT: FormatVersion = FormatVersion::V{default_major};\n"
    );
    out.push_str("    /// The format version with this `format_major`, if the registry has one.\n");
    out.push_str("    pub const fn from_major(major: u16) -> Option<Self> {\n");
    out.push_str("        match major {\n");
    for v in &list {
        let _ = writeln!(
            out,
            "            {} => Some(FormatVersion::V{}),",
            v.major, v.major
        );
    }
    out.push_str("            _ => None,\n");
    out.push_str("        }\n");
    out.push_str("    }\n");
    let accessors: [(&str, &str, &str, Vec<String>); 4] = [
        (
            "major",
            "u16",
            "The `format_major` value.",
            list.iter().map(|v| v.major.to_string()).collect(),
        ),
        (
            "is_default",
            "bool",
            "Whether writers produce this version by default.",
            list.iter().map(|v| v.default.to_string()).collect(),
        ),
        (
            "is_test_only",
            "bool",
            "Whether only test builds may write this version (ADR 0039).",
            list.iter().map(|v| v.test_only.to_string()).collect(),
        ),
        (
            "state",
            "SuiteState",
            "The lifecycle state in this registry snapshot.",
            list.iter().map(|v| v.state.to_string()).collect(),
        ),
    ];
    for (name, ty, doc_text, values) in accessors {
        out.push('\n');
        let _ = writeln!(out, "    /// {doc_text}");
        let _ = writeln!(out, "    pub const fn {name}(self) -> {ty} {{");
        out.push_str("        match self {\n");
        for (v, value) in list.iter().zip(values) {
            let _ = writeln!(out, "            FormatVersion::V{} => {value},", v.major);
        }
        out.push_str("        }\n");
        out.push_str("    }\n");
    }
    out.push_str("}\n\n");
    Ok(())
}

/// Generates the Rust source for the registry snapshot in `registry_json`.
pub fn generate(registry_json: &str) -> Result<String, String> {
    let root: Value =
        serde_json::from_str(registry_json).map_err(|e| format!("registry JSON: {e}"))?;
    let root = obj(&root, "registry")?;
    if string(root, "registry", "registry")? != "post" {
        return Err("registry: `registry` is not \"post\"".into());
    }
    let registry_version = string(root, "registry_version", "registry")?;
    let spec_version = string(root, "spec_version", "registry")?;

    let mut out = String::new();
    // REUSE-IgnoreStart
    out.push_str("// SPDX-FileCopyrightText: 2026 The post authors\n");
    out.push_str("// SPDX-License-Identifier: MIT\n");
    // REUSE-IgnoreEnd
    out.push_str("//\n");
    out.push_str(
        "// @generated by post-registry-gen from registry/post-registry.json. Do not edit:\n",
    );
    out.push_str("// change the registry and run `cargo run -p post-registry-gen` in rust/.\n\n");
    out.push_str(
        "//! Suite identifiers and parameters from the registry snapshot (spec section 11).\n\n",
    );
    out.push_str("use crate::{SuiteState, SuiteTier};\n\n");
    out.push_str("/// The registry version this library was generated from.\n");
    let _ = writeln!(
        out,
        "pub const REGISTRY_VERSION: &str = \"{registry_version}\";\n"
    );
    out.push_str("/// The specification version of the registry snapshot.\n");
    let _ = writeln!(out, "pub const SPEC_VERSION: &str = \"{spec_version}\";\n");

    emit_format_versions(&mut out, array(root, "format_versions", "registry")?)?;

    let mut seen_ids: BTreeSet<(char, u16)> = BTreeSet::new();
    let mut check_id = |kind: char, id: u16, what: &str| -> Result<(), String> {
        if id == 0 {
            return Err(format!("{what}: ID 0x0000 is reserved"));
        }
        if !seen_ids.insert((kind, id)) {
            return Err(format!("{what}: duplicate ID 0x{id:04x}"));
        }
        Ok(())
    };

    // Wrap suites.
    let mut entries = Vec::new();
    let names = [
        "hpke_kem",
        "hpke_kdf",
        "hpke_aead",
        "uses_psk",
        "enc_length",
        "public_key_length",
        "private_key_length",
        "sealed_dek_length",
        "security_class",
        "is_default",
        "is_test_only",
        "state",
        "tier",
        "upstream_revision",
        "review_date",
    ];
    let mut cols: Vec<Vec<String>> = vec![Vec::new(); names.len()];
    for w in array(root, "wrap_suites", "registry")? {
        let w = obj(w, "wrap suite")?;
        let name = string(w, "name", "wrap suite")?;
        let what = format!("wrap suite {name}");
        let id = hex_id(string(w, "id", &what)?, &what)?;
        check_id('W', id, &what)?;
        let hpke = obj(field(w, "hpke", &what)?, &what)?;
        let row = [
            format!("0x{:04x}", hex_id(string(hpke, "kem", &what)?, &what)?),
            format!("0x{:04x}", hex_id(string(hpke, "kdf", &what)?, &what)?),
            format!("0x{:04x}", hex_id(string(hpke, "aead", &what)?, &what)?),
            mode(string(hpke, "mode", &what)?, &what)?.to_string(),
            integer(w, "enc_length", &what)?.to_string(),
            integer(w, "public_key_length", &what)?.to_string(),
            integer(w, "private_key_length", &what)?.to_string(),
            integer(w, "sealed_dek_length", &what)?.to_string(),
            integer(w, "security_class", &what)?.to_string(),
            boolean(w, "default", &what)?.to_string(),
            boolean(w, "test_only", &what)?.to_string(),
            state(string(w, "state", &what)?, &what)?.to_string(),
        ];
        let row = row.into_iter().chain(trial(w, &what)?);
        for (c, v) in cols.iter_mut().zip(row) {
            c.push(v);
        }
        let notes = string(w, "notes", &what)?.to_string();
        entries.push((variant(name), id, name.to_string(), notes));
    }
    let docs = [
        "The HPKE KEM ID (draft-ietf-hpke-pq-05, RFC 9180).",
        "The HPKE KDF ID.",
        "The HPKE AEAD ID.",
        "Whether the suite uses HPKE PSK mode.",
        "`Nenc`: the length of the KEM encapsulation in a stanza.",
        "The length of an encoded recipient public key.",
        "The length of a private key seed.",
        "The length of the sealed DEK in a stanza.",
        "The NIST post-quantum security category.",
        "Whether this is the default wrap suite.",
        "Whether the suite may only be written by test builds (ADR 0027).",
        "The lifecycle state in this registry snapshot.",
        "The tier (ADR 0057): core, optional or experimental.",
        "The pinned upstream revision, if the registry records one (ADR 0057, ADR 0061).",
        "When the entry was last reviewed against upstream, if the registry records it.",
    ];
    let types = [
        "u16",
        "u16",
        "u16",
        "bool",
        "usize",
        "usize",
        "usize",
        "usize",
        "u8",
        "bool",
        "bool",
        "SuiteState",
        "SuiteTier",
        "Option<&'static str>",
        "Option<&'static str>",
    ];
    let accessors: Vec<Accessor> = (0..names.len())
        .map(|i| Accessor {
            name: names[i],
            ty: types[i],
            doc: docs[i],
            values: cols[i].clone(),
        })
        .collect();
    emit_enum(
        &mut out,
        "WrapSuite",
        "W",
        "A wrap suite: how the DEK is sealed to one recipient (spec section 6.4).",
        &entries,
        &accessors,
    );

    // Content suites.
    let mut entries = Vec::new();
    let names = [
        "dek_length",
        "header_mac_length",
        "body_key_length",
        "nonce_length",
        "tag_length",
        "chunk_size_exp_min",
        "chunk_size_exp_max",
        "chunk_size_exp_default",
        "max_chunks",
        "security_class",
        "is_default",
        "is_test_only",
        "state",
        "tier",
        "upstream_revision",
        "review_date",
    ];
    let keys = [
        "dek_length",
        "header_mac_length",
        "body_key_length",
        "nonce_length",
        "tag_length",
        "chunk_size_exp_min",
        "chunk_size_exp_max",
        "chunk_size_exp_default",
        "max_chunks",
        "security_class",
    ];
    let mut cols: Vec<Vec<String>> = vec![Vec::new(); names.len()];
    for c in array(root, "content_suites", "registry")? {
        let c = obj(c, "content suite")?;
        let name = string(c, "name", "content suite")?;
        let what = format!("content suite {name}");
        let id = hex_id(string(c, "id", &what)?, &what)?;
        check_id('C', id, &what)?;
        let mut row: Vec<String> = Vec::new();
        for k in keys {
            row.push(integer(c, k, &what)?.to_string());
        }
        row.push(boolean(c, "default", &what)?.to_string());
        row.push(boolean(c, "test_only", &what)?.to_string());
        row.push(state(string(c, "state", &what)?, &what)?.to_string());
        row.extend(trial(c, &what)?);
        for (col, v) in cols.iter_mut().zip(row) {
            col.push(v);
        }
        let notes = string(c, "notes", &what)?.to_string();
        entries.push((variant(name), id, name.to_string(), notes));
    }
    let docs = [
        "The DEK length in bytes.",
        "`Nmac`: the header MAC length in bytes.",
        "The body key length in bytes.",
        "The chunk nonce length in bytes.",
        "The chunk tag length in bytes.",
        "The smallest allowed `chunk_size_exp`.",
        "The largest allowed `chunk_size_exp`.",
        "The `chunk_size_exp` writers should use by default.",
        "The largest number of chunks in one object.",
        "The NIST post-quantum security category.",
        "Whether this is the default content suite.",
        "Whether the suite may only be written by test builds.",
        "The lifecycle state in this registry snapshot.",
        "The tier (ADR 0057): core, optional or experimental.",
        "The pinned upstream revision, if the registry records one (ADR 0057, ADR 0061).",
        "When the entry was last reviewed against upstream, if the registry records it.",
    ];
    let types = [
        "usize",
        "usize",
        "usize",
        "usize",
        "usize",
        "u8",
        "u8",
        "u8",
        "u64",
        "u8",
        "bool",
        "bool",
        "SuiteState",
        "SuiteTier",
        "Option<&'static str>",
        "Option<&'static str>",
    ];
    let accessors: Vec<Accessor> = (0..names.len())
        .map(|i| Accessor {
            name: names[i],
            ty: types[i],
            doc: docs[i],
            values: cols[i].clone(),
        })
        .collect();
    emit_enum(
        &mut out,
        "ContentSuite",
        "C",
        "A content suite: the body encryption and header MAC (spec sections 6.5 and 6.6).",
        &entries,
        &accessors,
    );

    // Signature suites.
    let mut entries = Vec::new();
    let names = [
        "public_key_length",
        "private_key_length",
        "signature_length",
        "security_class",
        "is_default",
        "is_test_only",
        "state",
        "tier",
        "upstream_revision",
        "review_date",
    ];
    let mut cols: Vec<Vec<String>> = vec![Vec::new(); names.len()];
    for s in array(root, "signature_suites", "registry")? {
        let s = obj(s, "signature suite")?;
        let name = string(s, "name", "signature suite")?;
        let what = format!("signature suite {name}");
        let id = hex_id(string(s, "id", &what)?, &what)?;
        check_id('S', id, &what)?;
        let row = [
            integer(s, "public_key_length", &what)?.to_string(),
            integer(s, "private_key_length", &what)?.to_string(),
            integer(s, "signature_length", &what)?.to_string(),
            integer(s, "security_class", &what)?.to_string(),
            boolean(s, "default", &what)?.to_string(),
            boolean(s, "test_only", &what)?.to_string(),
            state(string(s, "state", &what)?, &what)?.to_string(),
        ];
        let row = row.into_iter().chain(trial(s, &what)?);
        for (col, v) in cols.iter_mut().zip(row) {
            col.push(v);
        }
        let notes = string(s, "notes", &what)?.to_string();
        entries.push((variant(name), id, name.to_string(), notes));
    }
    let docs = [
        "The length of an encoded public key.",
        "The length of a private key seed.",
        "`Nsig`: the signature (footer) length.",
        "The NIST post-quantum security category.",
        "Whether this is the default signature suite.",
        "Whether the suite may only be written by test builds.",
        "The lifecycle state in this registry snapshot.",
        "The tier (ADR 0057): core, optional or experimental.",
        "The pinned upstream revision, if the registry records one (ADR 0057, ADR 0061).",
        "When the entry was last reviewed against upstream, if the registry records it.",
    ];
    let types = [
        "usize",
        "usize",
        "usize",
        "u8",
        "bool",
        "bool",
        "SuiteState",
        "SuiteTier",
        "Option<&'static str>",
        "Option<&'static str>",
    ];
    let accessors: Vec<Accessor> = (0..names.len())
        .map(|i| Accessor {
            name: names[i],
            ty: types[i],
            doc: docs[i],
            values: cols[i].clone(),
        })
        .collect();
    emit_enum(
        &mut out,
        "SignatureSuite",
        "S",
        "A signature suite: optional sender signatures (spec sections 6.7 and 10).",
        &entries,
        &accessors,
    );

    // Extensions.
    out.push_str("/// A registered content-header extension (spec section 5.4).\n");
    out.push_str("#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n");
    out.push_str("pub struct RegisteredExtension {\n");
    out.push_str("    /// The extension number (1 to 0x7fff).\n");
    out.push_str("    pub number: u16,\n");
    out.push_str("    /// The registry name.\n");
    out.push_str("    pub name: &'static str,\n");
    out.push_str("    /// The criticality the registry gives it.\n");
    out.push_str("    pub critical: bool,\n");
    out.push_str("}\n\n");
    let exts = array(root, "extensions", "registry")?;
    let mut ext_lines = Vec::new();
    let mut ext_numbers = BTreeSet::new();
    for e in exts {
        let e = obj(e, "extension")?;
        let name = string(e, "name", "extension")?;
        let what = format!("extension {name}");
        let number = hex_id(string(e, "number", &what)?, &what)?;
        if number == 0 || number > 0x7fff || !ext_numbers.insert(number) {
            return Err(format!("{what}: bad or duplicate number 0x{number:04x}"));
        }
        let critical = boolean(e, "critical", &what)?;
        ext_lines.push(format!(
            "    RegisteredExtension {{\n        number: 0x{number:04x},\n        name: \"{name}\",\n        critical: {critical},\n    }},\n"
        ));
    }
    out.push_str(
        "/// Every registered extension, in number order. The v0.1 registry defines none.\n",
    );
    if ext_lines.is_empty() {
        out.push_str("pub const REGISTERED_EXTENSIONS: &[RegisteredExtension] = &[];\n");
    } else {
        out.push_str("pub const REGISTERED_EXTENSIONS: &[RegisteredExtension] = &[\n");
        for l in ext_lines {
            out.push_str(&l);
        }
        out.push_str("];\n");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::trial;
    use serde_json::{Value, json};

    fn suite(extra: Value) -> super::Obj {
        let mut o = json!({ "name": "X", "state": "active", "tier": "core" });
        for (k, v) in extra.as_object().expect("object") {
            o[k] = v.clone();
        }
        o.as_object().expect("object").clone()
    }

    fn metadata() -> Value {
        json!({
            "upstream": { "name": "FIPS 205", "revision": "r1", "url": "https://example.org" },
            "kats": [{ "name": "k", "url": "https://example.org/k", "sha256": "0".repeat(64) }],
            "review_date": "2026-12-12",
        })
    }

    fn with(mut base: Value, extra: Value) -> Value {
        for (k, v) in extra.as_object().expect("object") {
            base[k] = v.clone();
        }
        base
    }

    #[test]
    fn core_active_suites_need_no_trial_metadata() {
        assert_eq!(
            trial(&suite(json!({})), "s").expect("ok"),
            ["SuiteTier::Core", "None", "None"]
        );
    }

    #[test]
    fn trial_suites_carry_their_metadata() {
        for extra in [
            json!({ "tier": "optional" }),
            json!({ "tier": "experimental" }),
            json!({ "state": "proposed" }),
            json!({}),
        ] {
            let got = trial(&suite(with(metadata(), extra.clone())), "s").expect("ok");
            assert_eq!(got[1], "Some(\"r1\")", "{extra}");
            assert_eq!(got[2], "Some(\"2026-12-12\")", "{extra}");
        }
    }

    #[test]
    fn trial_suites_without_valid_metadata_are_refused() {
        for extra in [
            json!({ "tier": "optional" }),
            json!({ "tier": "experimental" }),
            json!({ "state": "proposed" }),
        ] {
            assert!(trial(&suite(extra.clone()), "s").is_err(), "{extra}");
        }
        let bad = [
            json!({ "tier": "gold" }),
            json!({ "tier": 1 }),
            json!({ "kats": [] }),
            json!({ "kats": [{ "name": "k", "url": "u", "sha256": "ABC" }] }),
            json!({ "kats": [{ "name": "k", "url": "u", "sha256": "A".repeat(64) }] }),
            json!({ "kats": [{ "name": "k", "sha256": "0".repeat(64) }] }),
            json!({ "review_date": "2026-12-1" }),
            json!({ "review_date": "2026/12/12" }),
            json!({ "upstream": { "name": "n", "url": "u" } }),
            json!({ "upstream": { "revision": "r", "url": "u" } }),
        ];
        for extra in bad {
            let s = suite(with(
                with(metadata(), json!({ "state": "proposed" })),
                extra.clone(),
            ));
            assert!(trial(&s, "s").is_err(), "{extra}");
        }
    }
}
