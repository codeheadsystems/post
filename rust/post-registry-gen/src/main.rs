// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! `post-registry-gen [REGISTRY_JSON [OUT_RS]]`
//!
//! Defaults, relative to this crate: `../../registry/post-registry.json` and
//! `../post-envelope/src/registry.rs`.

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut args = std::env::args_os().skip(1);
    let input = args
        .next()
        .map(PathBuf::from)
        .unwrap_or_else(|| here.join("../../registry/post-registry.json"));
    let output = args
        .next()
        .map(PathBuf::from)
        .unwrap_or_else(|| here.join("../post-envelope/src/registry.rs"));
    let json = match std::fs::read_to_string(&input) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cannot read {}: {e}", input.display());
            return ExitCode::FAILURE;
        }
    };
    match post_registry_gen::generate(&json) {
        Ok(src) => {
            if let Err(e) = std::fs::write(&output, src) {
                eprintln!("cannot write {}: {e}", output.display());
                return ExitCode::FAILURE;
            }
            println!("wrote {}", output.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
