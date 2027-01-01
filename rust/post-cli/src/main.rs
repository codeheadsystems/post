// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! `post`: the command-line tool (ADR 0050) and upgrade runner (ADR 0042,
//! spec section 12.6). See `README.md` for the commands, the key files and
//! the store layout. Pre-1.0: do not protect real data with it.

#![forbid(unsafe_code)]

mod b64;
mod decrypt;
mod encrypt;
mod json;
mod keygen;
mod keys;
mod output;
mod plan;
mod runner;
mod state;

use keys::KeyRing;
use plan::{Kind, Target, assess, describe, refusal};
use post_envelope::{
    ContentSuite, Encryptor, FormatVersion, Inspector, KeyId, SuiteState, SuiteTier,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
usage: post keygen  --suite SUITE --private FILE --public FILE [--psk-id TEXT]
       post encrypt --recipients JWKS... [--psks FILE] [--sign JWKS] [--chunk-size-exp N]
                    [--format N] [--in FILE] [--out FILE] [--force]
       post decrypt --keys JWKS... [--psks FILE] [--verify JWKS...] [--policy NAME]
                    [--in FILE] [--out FILE] [--force]
       post inspect FILE...
       post upgrade plan --store DIR --keys JWKS [--psks FILE] --to KID[,KID...]
                         [--format N] [--content-suite 0xNNNN] [--chunk-size-exp N]
                         [--signer KID] [--drop-signatures] [--reencrypt]
       post upgrade run  (the same options) [--audit-log FILE] [--operator NAME]";

fn usage() -> ExitCode {
    for line in USAGE.lines() {
        output::say_err(line);
    }
    ExitCode::from(2)
}

/// `--name value` options, repeatable `--name value` options and `--flag`
/// switches.
pub struct Args {
    values: BTreeMap<String, String>,
    lists: BTreeMap<String, Vec<String>>,
    flags: BTreeSet<String>,
}

/// The options of `post upgrade plan`.
const PLAN_VALUES: [&str; 8] = [
    "store",
    "keys",
    "psks",
    "to",
    "format",
    "content-suite",
    "chunk-size-exp",
    "signer",
];
const PLAN_FLAGS: [&str; 2] = ["drop-signatures", "reencrypt"];
/// The extra options of `post upgrade run`, including the hidden test hooks.
const RUN_VALUES: [&str; 3] = ["audit-log", "operator", "test-stop"];
const RUN_FLAGS: [&str; 3] = ["test-corrupt", "test-substitute", "test-touch-source"];

/// Parses options against the subcommand's lists. An unknown option, a
/// repeated one (other than those in `lists_allowed`), or a missing value is
/// an error (exit status 2) before anything is read or written.
///
/// An option that takes a value takes the next argument, whatever it starts
/// with: a `kid` is base64url, so about one key in 4,096 has a `kid` that
/// starts with `--`.
pub fn parse_options(
    args: &[String],
    values_allowed: &[&str],
    lists_allowed: &[&str],
    flags_allowed: &[&str],
) -> Result<Args, String> {
    let mut values = BTreeMap::new();
    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut flags = BTreeSet::new();
    let mut i = 0;
    while i < args.len() {
        let name = args[i]
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected argument {}", args[i]))?;
        if flags_allowed.contains(&name) {
            if !flags.insert(name.to_string()) {
                return Err(format!("--{name} given twice"));
            }
            i += 1;
            continue;
        }
        if !values_allowed.contains(&name) && !lists_allowed.contains(&name) {
            return Err(format!("unknown option --{name}"));
        }
        let value = args
            .get(i + 1)
            .ok_or_else(|| format!("--{name} needs a value"))?;
        if lists_allowed.contains(&name) {
            lists
                .entry(name.to_string())
                .or_default()
                .push(value.clone());
        } else if values.insert(name.to_string(), value.clone()).is_some() {
            return Err(format!("--{name} given twice"));
        }
        i += 2;
    }
    Ok(Args {
        values,
        lists,
        flags,
    })
}

fn parse_args(
    args: &[String],
    values_allowed: &[&str],
    flags_allowed: &[&str],
) -> Result<Args, String> {
    parse_options(args, values_allowed, &[], flags_allowed)
}

impl Args {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    pub fn require(&self, name: &str) -> Result<&str, String> {
        self.get(name)
            .ok_or_else(|| format!("--{name} is required"))
    }

    /// The values of a repeatable option, in the order given.
    pub fn list(&self, name: &str) -> &[String] {
        self.lists.get(name).map_or(&[], Vec::as_slice)
    }

    pub fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }
}

/// `--format`: a registry format version that this build of post may write.
/// `post` decides by its own feature, whatever features Cargo unifies into
/// post-envelope for other crates of the build (ADR 0042).
pub fn parse_format(args: &Args) -> Result<FormatVersion, String> {
    let format = match args.get("format") {
        None => FormatVersion::DEFAULT,
        Some(s) => s
            .parse::<u16>()
            .ok()
            .and_then(FormatVersion::from_major)
            .ok_or_else(|| format!("--format {s}: not a registry format version"))?,
    };
    if format.is_test_only() && !cfg!(feature = "unstable-format-1") {
        return Err(format!(
            "format {} is test-only until 1.0 (ADR 0039); this build of post cannot write it \
             (build with --features unstable-format-1 for the drill)",
            format.major()
        ));
    }
    Ok(format)
}

/// One entry of `trial_suites` in the report of `post inspect`.
fn trial_suite(
    suite: &str,
    name: &str,
    tier: SuiteTier,
    state: SuiteState,
    upstream_revision: &str,
    review_date: &str,
) -> Value {
    json!({
        "suite": suite,
        "name": name,
        "tier": format!("{tier:?}").to_lowercase(),
        "state": format!("{state:?}").to_lowercase(),
        "upstream_revision": upstream_revision,
        "review_date": review_date,
    })
}

fn inspect(files: &[String]) -> ExitCode {
    if files.is_empty() {
        return usage();
    }
    let mut ok = true;
    for f in files {
        let line = match File::open(f).map_err(|_| "cannot open").and_then(|file| {
            Inspector::inspect_reader(BufReader::new(file)).map_err(|_| "not a post object")
        }) {
            Ok(info) => {
                let mut v = describe(&info);
                v["file"] = Value::from(f.as_str());
                v["header_length"] = Value::from(info.header_length);
                v["extensions"] = json!(
                    info.extensions
                        .iter()
                        .map(|e| json!({ "number": e.number, "critical": e.critical, "length": e.value.len() }))
                        .collect::<Vec<_>>()
                );
                v["signer"] = json!(info.signature.as_ref().map(|s| plan::kid(&s.key_id)));
                let trial = info.trial_suites();
                if !trial.is_empty() {
                    v["trial_suites"] = trial
                        .iter()
                        .map(|t| {
                            trial_suite(
                                &t.suite.to_string(),
                                t.name,
                                t.tier,
                                t.state,
                                t.upstream_revision,
                                t.review_date,
                            )
                        })
                        .collect();
                }
                v
            }
            Err(why) => {
                ok = false;
                json!({ "file": f, "error": why })
            }
        };
        output::say(&line);
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The keys and the target of `post upgrade`, checked before any object is
/// touched.
fn setup(args: &Args) -> Result<(KeyRing, Target), String> {
    let ring = KeyRing::load(
        Path::new(args.require("keys")?),
        args.get("psks").map(Path::new),
    )?;
    let recipients: BTreeSet<KeyId> = args
        .require("to")?
        .split(',')
        .filter(|s| !s.is_empty())
        .map(KeyRing::parse_key_id)
        .collect::<Result<_, _>>()?;
    let format = parse_format(args)?;
    let content_suite = match args.get("content-suite") {
        None => ContentSuite::Aes256GcmStream,
        Some(s) => u16::from_str_radix(s.trim_start_matches("0x"), 16)
            .ok()
            .and_then(ContentSuite::from_id)
            .ok_or_else(|| format!("--content-suite {s}: not a registry content suite"))?,
    };
    let chunk_size_exp = args
        .get("chunk-size-exp")
        .map(|s| {
            s.parse::<u8>()
                .map_err(|_| format!("--chunk-size-exp {s}: not a number"))
        })
        .transpose()?;
    let signer = args.get("signer").map(KeyRing::parse_key_id).transpose()?;
    let target = Target {
        recipients,
        format,
        content_suite,
        chunk_size_exp,
        signer,
        drop_signatures: args.flags.contains("drop-signatures"),
        force_reencrypt: args.flags.contains("reencrypt"),
    };

    // The writer rules for the target, up front: build an encryptor for it.
    let provider = ring.provider();
    let mut b = Encryptor::builder()
        .recipients(target.recipients.iter().cloned())
        .content_suite(content_suite)
        .format_version(format);
    if let Some(e) = chunk_size_exp {
        b = b.chunk_size_exp(e);
    }
    if let Some(s) = &target.signer {
        b = b.signer(s.clone());
    }
    b.build(&provider)
        .map_err(|e| format!("the target cannot be written: {e}"))?;
    // Verify-before-replace reads results back with a target recipient's key.
    if !target.recipients.iter().any(|id| {
        ring.recipients.get(id).is_some_and(|r| {
            r.private.is_some() && (!r.public.suite().uses_psk() || r.psk.is_some())
        })
    }) {
        return Err(
            "the keys hold no private key of a target recipient, needed to verify results".into(),
        );
    }
    Ok((ring, target))
}

fn upgrade_plan(store: &Path, target: &Target) -> Result<ExitCode, String> {
    let entries = plan::walk(store)?;
    let mut counts: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut bump = |group: &str, key: String| {
        *counts
            .entry(group.to_string())
            .or_default()
            .entry(key)
            .or_default() += 1;
    };
    let mut unreadable = false;
    for e in &entries {
        let info = match (e.kind(), &e.info) {
            (Kind::Object, Some(info)) => info,
            (Kind::Unreadable, _) => {
                unreadable = true;
                bump("status", "unreadable".into());
                output::say(json!({ "path": e.name, "status": "unreadable",
                            "reason": "starts like a post object but its header does not parse" }));
                continue;
            }
            (Kind::CliTemporary, _) => {
                bump("status", "skipped-temporary".into());
                output::say(json!({ "path": e.name, "status": "skipped-temporary" }));
                continue;
            }
            _ => {
                bump("status", "not-post".into());
                output::say(json!({ "path": e.name, "status": "not-post" }));
                continue;
            }
        };
        let a = assess(info, target);
        let reason = a
            .blocked
            .map(str::to_string)
            .or_else(|| (!a.ops.is_empty()).then(|| refusal(e)).flatten());
        let status = if reason.is_some() {
            "blocked"
        } else if a.ops.is_empty() {
            "at-target"
        } else {
            "upgrade"
        };
        bump("status", status.into());
        bump("format_major", info.format_major.to_string());
        bump(
            "content_suite",
            format!("0x{:04x}", info.content_suite.id()),
        );
        for r in &info.recipients {
            bump("wrap_suite", format!("0x{:04x}", r.wrap_suite.id()));
        }
        if let Some(s) = &info.signature {
            bump("signature_suite", format!("0x{:04x}", s.suite.id()));
        }
        for op in &a.ops {
            bump("operation", op.name().into());
        }
        if a.priority {
            bump("priority", "withdrawn or retired".into());
        }
        let mut line = describe(info);
        line["path"] = Value::from(e.name.as_str());
        line["status"] = Value::from(status);
        line["operations"] = json!(a.ops.iter().map(|o| o.name()).collect::<Vec<_>>());
        line["priority"] = Value::from(a.priority);
        if let Some(why) = reason {
            line["reason"] = Value::from(why);
        }
        output::say(&line);
    }
    output::say(json!({ "summary": counts }));
    Ok(if unreadable {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn upgrade(args: &[String]) -> Result<ExitCode, String> {
    let Some(sub) = args.first() else {
        return Ok(usage());
    };
    let parsed = match sub.as_str() {
        "plan" => parse_args(&args[1..], &PLAN_VALUES, &PLAN_FLAGS)?,
        "run" => {
            let values: Vec<&str> = PLAN_VALUES.iter().chain(&RUN_VALUES).copied().collect();
            let flags: Vec<&str> = PLAN_FLAGS.iter().chain(&RUN_FLAGS).copied().collect();
            parse_args(&args[1..], &values, &flags)?
        }
        _ => return Ok(usage()),
    };
    let (ring, target) = setup(&parsed)?;
    let store = PathBuf::from(parsed.require("store")?);
    if !store.is_dir() {
        return Err(format!("--store {}: not a directory", store.display()));
    }
    if sub == "plan" {
        return upgrade_plan(&store, &target);
    }
    let hooks = runner::TestHooks {
        stop: parsed
            .get("test-stop")
            .map(|s| runner::Stop::parse(s).ok_or_else(|| format!("--test-stop {s}")))
            .transpose()?,
        corrupt: parsed.flags.contains("test-corrupt"),
        substitute: parsed.flags.contains("test-substitute"),
        touch_source: parsed.flags.contains("test-touch-source"),
    };
    let opts = runner::Options {
        store: &store,
        audit_log: parsed.get("audit-log").map_or_else(
            || store.join(plan::STATE_DIR).join("audit.jsonl"),
            PathBuf::from,
        ),
        operator: parsed
            .get("operator")
            .map(str::to_string)
            .or_else(|| std::env::var("USER").ok())
            .unwrap_or_else(|| "unknown".into()),
        hooks,
    };
    Ok(ExitCode::from(runner::run(&ring, &target, &opts)?))
}

/// A command's exit status, or a usage or setup error: one line on standard
/// error and exit status 2.
fn or_setup_error(result: Result<ExitCode, String>) -> ExitCode {
    match result {
        Ok(code) => code,
        Err(e) => {
            output::say_err(format_args!("post: {e}"));
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect()
    {
        Ok(args) => args,
        Err(bad) => {
            return or_setup_error(Err(format!(
                "an argument is not valid Unicode: {}",
                bad.to_string_lossy()
            )));
        }
    };
    match args.first().map(String::as_str) {
        Some("keygen") => or_setup_error(keygen::run(&args[1..])),
        Some("encrypt") => or_setup_error(encrypt::run(&args[1..])),
        Some("decrypt") => or_setup_error(decrypt::run(&args[1..])),
        Some("inspect") => inspect(&args[1..]),
        Some("upgrade") => or_setup_error(upgrade(&args[1..])),
        Some("--version") => {
            output::say(format_args!(
                "post {} (spec {}, registry {})",
                env!("CARGO_PKG_VERSION"),
                post_envelope::SPEC_VERSION,
                post_envelope::REGISTRY_VERSION
            ));
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Args, String> {
        let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        parse_options(&args, &["to", "signer"], &["recipients"], &["force"])
    }

    #[test]
    fn a_value_may_start_with_two_dashes() {
        // A base64url kid can start with "--".
        let args = parse(&[
            "--to",
            "--3vsW",
            "--recipients",
            "--x",
            "--signer",
            "--force",
        ])
        .expect("parses");
        assert_eq!(args.get("to"), Some("--3vsW"));
        assert_eq!(args.get("signer"), Some("--force"));
        assert_eq!(args.list("recipients"), ["--x".to_string()]);
        assert!(!args.flag("force"));
    }

    #[test]
    fn missing_values_and_strays_are_still_errors() {
        assert_eq!(
            parse(&["--to"]).err().as_deref(),
            Some("--to needs a value")
        );
        // The value is taken, and what follows it is a stray argument.
        assert!(parse(&["--to", "--force", "x"]).is_err());
        assert!(parse(&["--to", "a", "--to", "b"]).is_err());
        assert!(parse(&["--force", "--force"]).is_err());
        assert!(parse(&["--unknown", "a"]).is_err());
    }

    /// No registered suite is a trial suite today (ADR 0061), so the report's
    /// format is checked on made-up values.
    #[test]
    fn a_trial_suite_is_reported_with_its_provenance() {
        let got = trial_suite(
            "W-0x8002",
            "SOME-KEM",
            SuiteTier::Optional,
            SuiteState::Proposed,
            "draft-05",
            "2026-12-12",
        );
        assert_eq!(
            got,
            json!({
                "suite": "W-0x8002",
                "name": "SOME-KEM",
                "tier": "optional",
                "state": "proposed",
                "upstream_revision": "draft-05",
                "review_date": "2026-12-12",
            })
        );
    }
}
