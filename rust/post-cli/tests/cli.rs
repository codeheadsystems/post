// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! `post keygen`, `post encrypt` and `post decrypt` end to end, through the
//! binary (ADR 0050): round trips with the library, truncation and tampering
//! through a file and through standard output, wrong and missing keys,
//! signatures, reader policies, bad options, and that no partial output
//! survives a failure.

use post_envelope::{
    Decryptor, Encryptor, Inspector, KeyId, LocalKeyProvider, PreSharedKey, RecipientPrivateKey,
    RecipientPublicKey, SignatureSuite, SignerPrivateKey, SignerPublicKey, WrapSuite,
};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(B64[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

fn unb64(s: &str) -> Vec<u8> {
    let value = |c: u8| B64.iter().position(|&a| a == c).expect("base64url") as u32;
    let mut out = Vec::new();
    for chunk in s.as_bytes().chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= value(c) << (18 - 6 * i);
        }
        for i in 0..chunk.len() - 1 {
            out.push(((n >> (16 - 8 * i)) & 0xff) as u8);
        }
    }
    out
}

fn kid(id: &KeyId) -> String {
    b64(id.as_bytes())
}

fn plaintext(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
        .collect()
}

/// The fixed messages of the four error types (ADR 0031, ADR 0050).
const AUTHENTICATION: &str = "post: authentication failed";
const KEY_UNAVAILABLE: &str = "post: no usable key";
const POLICY: &str = "post: object refused by policy";
const FORMAT: &str = "post: malformed object";
const DISCARD: &str = "post: the plaintext already written to standard output is not a \
                       complete, authentic object; discard it";

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A fresh directory holding each test key as a private and a public JWK
/// Set, and a PSK file for carol.
struct Fixture {
    root: PathBuf,
    alice: RecipientPrivateKey,
    carol: RecipientPrivateKey,
    dave: RecipientPrivateKey,
    mallory: RecipientPrivateKey,
    sam: SignerPrivateKey,
    trent: SignerPrivateKey,
    carol_psk: Vec<u8>,
}

fn recipient_jwk(k: &RecipientPrivateKey, private: bool) -> Value {
    let mut jwk = json!({
        "kty": "AKP",
        "alg": format!("post-W-0x{:04x}", k.suite().id()),
        "use": "enc",
        "pub": b64(k.public_key().encoded()),
        "kid": kid(k.key_id()),
    });
    if private {
        jwk["priv"] = Value::from(b64(k.seed()));
    }
    if let Some(id) = k.public_key().psk_identifier() {
        jwk["post_psk_id"] = Value::from(b64(id));
    }
    jwk
}

fn signer_jwk(k: &SignerPrivateKey, private: bool) -> Value {
    let mut jwk = json!({
        "kty": "AKP",
        "alg": "ML-DSA-87",
        "use": "sig",
        "pub": b64(k.public_key().encoded()),
        "kid": kid(k.key_id()),
    });
    if private {
        jwk["priv"] = Value::from(b64(k.seed()));
    }
    jwk
}

impl Fixture {
    fn new() -> Fixture {
        let root = std::env::temp_dir().join(format!(
            "post-cli-crypt-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("out")).expect("dir");
        let f = Fixture {
            alice: RecipientPrivateKey::generate(WrapSuite::Mlkem1024P384Base).expect("alice"),
            carol: RecipientPrivateKey::generate_with_psk_identifier(
                WrapSuite::Mlkem1024P384Psk,
                b"kms/carol",
            )
            .expect("carol"),
            dave: RecipientPrivateKey::generate(WrapSuite::Mlkem1024Base).expect("dave"),
            mallory: RecipientPrivateKey::generate(WrapSuite::Mlkem1024P384Base).expect("mallory"),
            sam: SignerPrivateKey::generate(SignatureSuite::MlDsa87).expect("sam"),
            trent: SignerPrivateKey::generate(SignatureSuite::MlDsa87).expect("trent"),
            carol_psk: vec![0x5a; 48],
            root,
        };
        for (name, k) in [
            ("alice", &f.alice),
            ("carol", &f.carol),
            ("dave", &f.dave),
            ("mallory", &f.mallory),
        ] {
            f.write_json(
                &format!("{name}.pub"),
                &json!({ "keys": [recipient_jwk(k, false)] }),
            );
            f.write_json(
                &format!("{name}.priv"),
                &json!({ "keys": [recipient_jwk(k, true)] }),
            );
        }
        for (name, k) in [("sam", &f.sam), ("trent", &f.trent)] {
            f.write_json(
                &format!("{name}.pub"),
                &json!({ "keys": [signer_jwk(k, false)] }),
            );
            f.write_json(
                &format!("{name}.priv"),
                &json!({ "keys": [signer_jwk(k, true)] }),
            );
        }
        f.write_json("psks", &json!({ kid(f.carol.key_id()): b64(&f.carol_psk) }));
        f.write_json(
            "wrong-psks",
            &json!({ kid(f.carol.key_id()): b64(&[0x77; 48]) }),
        );
        f
    }

    fn path(&self, name: &str) -> String {
        self.root.join(name).to_str().expect("utf-8").to_string()
    }

    fn write_json(&self, name: &str, v: &Value) {
        std::fs::write(self.root.join(name), v.to_string()).expect("write");
    }

    fn put(&self, name: &str, bytes: &[u8]) -> String {
        std::fs::write(self.root.join(name), bytes).expect("put");
        self.path(name)
    }

    /// Runs `post` with `args`, where a `@name` argument is the path of
    /// `name` in the fixture, feeding `stdin`.
    fn post(&self, args: &[&str], stdin: &[u8]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_post"))
            .args(self.resolve(args))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("runs post");
        let mut input = child.stdin.take().expect("stdin");
        let data = stdin.to_vec();
        let feeder = std::thread::spawn(move || {
            // post may exit before reading everything (a usage error).
            let _ = input.write_all(&data);
        });
        let out = child.wait_with_output().expect("waits");
        feeder.join().expect("feeder");
        out
    }

    /// `args` with each `@name` replaced by the path of `name`.
    fn resolve(&self, args: &[&str]) -> Vec<String> {
        args.iter()
            .map(|a| match a.strip_prefix('@') {
                Some(name) => self.path(name),
                None => (*a).to_string(),
            })
            .collect()
    }

    /// Runs `post` with standard output a pipe whose reading end is already
    /// closed, so that every write to it fails (EPIPE), as when the reader of
    /// a pipeline has exited.
    fn post_to_closed_stdout(&self, args: &[&str]) -> Output {
        let (reader, writer) = std::io::pipe().expect("pipe");
        drop(reader);
        Command::new(env!("CARGO_BIN_EXE_post"))
            .args(self.resolve(args))
            .stdin(Stdio::null())
            .stdout(writer)
            .stderr(Stdio::piped())
            .spawn()
            .expect("runs post")
            .wait_with_output()
            .expect("waits")
    }

    /// A provider holding every private key, PSK and signing key.
    fn provider(&self) -> LocalKeyProvider {
        let mut p = LocalKeyProvider::new();
        for k in [&self.alice, &self.carol, &self.dave, &self.mallory] {
            p.add_recipient_private_key(k.clone());
        }
        p.add_pre_shared_key(
            self.carol.key_id().clone(),
            PreSharedKey::new(&self.carol_psk).expect("psk"),
        );
        p.add_signer_private_key(self.sam.clone());
        p.add_signer_private_key(self.trent.clone());
        p
    }

    /// The files in `out/`.
    fn out_entries(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.root.join("out"))
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn status(out: &Output) -> i32 {
    out.status.code().expect("exit status")
}

fn report(text: &[u8]) -> Value {
    let text = String::from_utf8_lossy(text);
    let line = text.lines().last().expect("a report line");
    serde_json::from_str(line).expect("the report is JSON")
}

#[test]
fn round_trip_through_files_and_standard_streams() {
    let f = Fixture::new();
    let pt = plaintext(70_000);
    let input = f.put("plain", &pt);

    // File to file: the report is on standard output.
    let out = f.post(
        &[
            "encrypt",
            "--recipients",
            "@alice.pub",
            "--recipients",
            "@carol.pub",
            "--recipients",
            "@dave.pub",
            "--psks",
            "@psks",
            "--sign",
            "@sam.priv",
            "--chunk-size-exp",
            "14",
            "--in",
            &input,
            "--out",
            "@out/obj.post",
        ],
        b"",
    );
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    let r = report(&out.stdout);
    assert_eq!(r["format_major"], 0);
    assert_eq!(r["chunk_size_exp"], 14);
    assert_eq!(r["signer"], kid(f.sam.key_id()));
    assert_eq!(r["recipients"].as_array().expect("array").len(), 3);
    assert!(out.stderr.is_empty());

    // The library reads it: every recipient, the signature verifies.
    let object = std::fs::read(f.root.join("out/obj.post")).expect("object");
    let info = Inspector::inspect(&object).expect("inspects");
    assert_eq!(info.format_major, 0);
    assert_eq!(info.chunk_size_exp, 14);
    let mut reader = Decryptor::new(f.provider())
        .reader(object.as_slice())
        .expect("opens");
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut got).expect("reads");
    assert_eq!(got, pt);
    assert_eq!(reader.verified_signer(), Some(f.sam.key_id()));

    // Each recipient decrypts to a file, with the signature required.
    for (keys, extra) in [
        ("@alice.priv", vec![]),
        ("@carol.priv", vec!["--psks", "@psks"]),
        ("@dave.priv", vec!["--policy", "strict"]),
    ] {
        let _ = std::fs::remove_file(f.root.join("out/plain"));
        let mut args = vec![
            "decrypt",
            "--keys",
            keys,
            "--verify",
            "@sam.pub",
            "--in",
            "@out/obj.post",
            "--out",
            "@out/plain",
        ];
        args.extend(extra);
        let out = f.post(&args, b"");
        assert_eq!(status(&out), 0, "{keys}: {}", stderr(&out));
        assert_eq!(std::fs::read(f.root.join("out/plain")).expect("plain"), pt);
        let r = report(&out.stdout);
        assert_eq!(r["signature"], "verified");
        assert_eq!(r["signer"], kid(f.sam.key_id()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(f.root.join("out/plain"))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "decrypted files are private");
        }
    }

    // Standard input to standard output, both ways: the report goes to
    // standard error.
    let out = f.post(&["encrypt", "--recipients", "@alice.pub"], &pt);
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(report(&out.stderr)["signer"], Value::Null);
    let object = out.stdout;
    let out = f.post(
        &[
            "decrypt",
            "--keys",
            "@alice.priv",
            "--in",
            "-",
            "--out",
            "-",
        ],
        &object,
    );
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(out.stdout, pt);
    assert_eq!(report(&out.stderr)["signature"], "none");

    // A signed object read without the verification key: not verified.
    let out = f.post(
        &["decrypt", "--keys", "@alice.priv", "--in", "@out/obj.post"],
        b"",
    );
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(out.stdout, pt);
    assert_eq!(report(&out.stderr)["signature"], "not verified");

    // With the verification key in --keys: verified, without being required.
    let both = json!({ "keys": [recipient_jwk(&f.alice, true), signer_jwk(&f.sam, false)] });
    f.write_json("alice-and-sam", &both);
    let out = f.post(
        &[
            "decrypt",
            "--keys",
            "@alice-and-sam",
            "--in",
            "@out/obj.post",
        ],
        b"",
    );
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(report(&out.stderr)["signature"], "verified");
    // No temporary file is left behind.
    assert_eq!(
        f.out_entries(),
        vec!["obj.post".to_string(), "plain".to_string()]
    );
}

#[test]
fn objects_written_by_the_library_are_read() {
    let f = Fixture::new();
    for (len, exp) in [
        (0usize, 12u8),
        (1, 12),
        (4096, 12),
        (8192, 12),
        (100_000, 16),
    ] {
        let pt = plaintext(len);
        let enc = Encryptor::builder()
            .recipient(f.alice.key_id().clone())
            .chunk_size_exp(exp)
            .build(&f.provider())
            .expect("encryptor");
        let input = f.put("lib.post", &enc.encrypt(&pt).expect("encrypts"));
        let out = f.post(&["decrypt", "--keys", "@alice.priv", "--in", &input], b"");
        assert_eq!(status(&out), 0, "{len}: {}", stderr(&out));
        assert_eq!(out.stdout, pt, "{len}");
    }
}

#[test]
fn empty_input_round_trips() {
    let f = Fixture::new();
    let out = f.post(&["encrypt", "--recipients", "@dave.pub"], b"");
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    let out = f.post(
        &["decrypt", "--keys", "@dave.priv", "--out", "@out/empty"],
        &out.stdout,
    );
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(std::fs::read(f.root.join("out/empty")).expect("empty"), b"");
}

/// An object of four chunks of 4096 bytes (the last one partial), and its
/// plaintext and header length.
fn four_chunks(f: &Fixture, signer: Option<&SignerPrivateKey>) -> (Vec<u8>, Vec<u8>, usize) {
    let pt = plaintext(3 * 4096 + 100);
    let mut b = Encryptor::builder()
        .recipient(f.alice.key_id().clone())
        .chunk_size_exp(12);
    if let Some(s) = signer {
        b = b.signer(s.key_id().clone());
    }
    let object = b
        .build(&f.provider())
        .expect("encryptor")
        .encrypt(&pt)
        .expect("encrypts");
    let header = Inspector::inspect(&object).expect("inspects").header_length;
    (pt, object, header)
}

const CHUNK: usize = 4096 + 16;

#[test]
fn truncation_and_tampering_through_a_file_and_standard_output() {
    let f = Fixture::new();
    let (pt, object, h) = four_chunks(&f, None);
    let flip = |at: usize| {
        let mut o = object.clone();
        o[at] ^= 0x01;
        o
    };
    // (case, damaged object, plaintext bytes a streaming reader may release)
    let cases: Vec<(&str, Vec<u8>, usize)> = vec![
        ("header byte", flip(20), 0),
        ("header MAC", flip(h - 1), 0),
        ("first chunk", flip(h + 5), 0),
        ("middle chunk", flip(h + CHUNK + 5), 4096),
        ("final chunk", flip(object.len() - 1), 3 * 4096),
        (
            "final chunk dropped",
            object[..h + 3 * CHUNK].to_vec(),
            2 * 4096,
        ),
        (
            "truncated in the second chunk",
            object[..h + CHUNK + 100].to_vec(),
            4096,
        ),
        (
            "truncated in the first chunk",
            object[..h + 100].to_vec(),
            0,
        ),
        (
            "truncated in the final chunk",
            object[..object.len() - 10].to_vec(),
            3 * 4096,
        ),
        (
            "trailing byte",
            [object.as_slice(), &[0]].concat(),
            3 * 4096,
        ),
        ("body removed", object[..h].to_vec(), 0),
    ];
    for (name, damaged, released) in &cases {
        let input = f.put("damaged.post", damaged);

        // To a file: exit 1, the fixed message, and no file at all.
        let out = f.post(
            &[
                "decrypt",
                "--keys",
                "@alice.priv",
                "--in",
                &input,
                "--out",
                "@out/plain",
            ],
            b"",
        );
        assert_eq!(status(&out), 1, "{name}");
        assert_eq!(stderr(&out), format!("{AUTHENTICATION}\n"), "{name}");
        assert!(out.stdout.is_empty(), "{name}");
        assert!(
            f.out_entries().is_empty(),
            "{name}: a partial file survived"
        );

        // To standard output: exit 1, only verified plaintext was written,
        // and the reminder to discard it.
        let out = f.post(&["decrypt", "--keys", "@alice.priv", "--in", &input], b"");
        assert_eq!(status(&out), 1, "{name}");
        assert_eq!(out.stdout.len(), *released, "{name}");
        assert_eq!(out.stdout, pt[..*released], "{name}");
        let expected = if *released > 0 {
            format!("{AUTHENTICATION}\n{DISCARD}\n")
        } else {
            format!("{AUTHENTICATION}\n")
        };
        assert_eq!(stderr(&out), expected, "{name}");

        // The same through standard input.
        let out = f.post(&["decrypt", "--keys", "@alice.priv"], damaged);
        assert_eq!(status(&out), 1, "{name}");
        assert_eq!(out.stdout, pt[..*released], "{name}");
    }

    // A malformed header is a format error, still with no output.
    let mut bad = object.clone();
    bad[0] ^= 0xff;
    let input = f.put("bad-magic.post", &bad);
    let out = f.post(
        &[
            "decrypt",
            "--keys",
            "@alice.priv",
            "--in",
            &input,
            "--out",
            "@out/plain",
        ],
        b"",
    );
    assert_eq!(status(&out), 1);
    assert_eq!(stderr(&out), format!("{FORMAT}\n"));
    assert!(f.out_entries().is_empty());
}

#[test]
fn a_failed_signature_releases_no_final_chunk() {
    let f = Fixture::new();
    let (pt, object, _) = four_chunks(&f, Some(&f.sam));
    let mut forged = object.clone();
    let last = forged.len() - 1;
    forged[last] ^= 0x01; // in the signature
    let input = f.put("forged.post", &forged);

    let out = f.post(
        &[
            "decrypt",
            "--keys",
            "@alice.priv",
            "--verify",
            "@sam.pub",
            "--in",
            &input,
            "--out",
            "@out/plain",
        ],
        b"",
    );
    assert_eq!(status(&out), 1);
    assert_eq!(stderr(&out), format!("{AUTHENTICATION}\n"));
    assert!(f.out_entries().is_empty());

    let out = f.post(
        &[
            "decrypt",
            "--keys",
            "@alice.priv",
            "--verify",
            "@sam.pub",
            "--in",
            &input,
        ],
        b"",
    );
    assert_eq!(status(&out), 1);
    assert_eq!(out.stdout, pt[..3 * 4096], "the final chunk is held back");
    assert_eq!(stderr(&out), format!("{AUTHENTICATION}\n{DISCARD}\n"));

    // Without the verification key, the signature is not checked (and the
    // report says so).
    let out = f.post(&["decrypt", "--keys", "@alice.priv", "--in", &input], b"");
    assert_eq!(status(&out), 0);
    assert_eq!(report(&out.stderr)["signature"], "not verified");
}

#[test]
fn signatures_required_with_verify() {
    let f = Fixture::new();
    let (_, unsigned, _) = four_chunks(&f, None);
    let (pt, signed, _) = four_chunks(&f, Some(&f.sam));
    let unsigned = f.put("unsigned.post", &unsigned);
    let signed = f.put("signed.post", &signed);
    let decrypt = |input: &str, verify: &str| {
        f.post(
            &[
                "decrypt",
                "--keys",
                "@alice.priv",
                "--verify",
                verify,
                "--in",
                input,
                "--out",
                "@out/plain",
            ],
            b"",
        )
    };

    // An unsigned object: refused by the policy.
    let out = decrypt(&unsigned, "@sam.pub");
    assert_eq!(status(&out), 1);
    assert_eq!(stderr(&out), format!("{POLICY}\n"));
    // Signed by someone else: the required verification key is not held,
    // even though --keys could hold it.
    let out = decrypt(&signed, "@trent.pub");
    assert_eq!(status(&out), 1);
    assert_eq!(stderr(&out), format!("{KEY_UNAVAILABLE}\n"));
    assert!(f.out_entries().is_empty());
    // Several --verify sets: any of their keys will do.
    let out = f.post(
        &[
            "decrypt",
            "--keys",
            "@alice.priv",
            "--verify",
            "@trent.pub",
            "--verify",
            "@sam.pub",
            "--in",
            &signed,
            "--out",
            "@out/plain",
        ],
        b"",
    );
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(std::fs::read(f.root.join("out/plain")).expect("plain"), pt);
    // A --verify set without a signer key is a setup error.
    let out = decrypt(&signed, "@alice.pub");
    assert_eq!(status(&out), 2);
}

#[test]
fn wrong_and_missing_keys() {
    let f = Fixture::new();
    let pt = plaintext(5000);
    let mut b = Encryptor::builder()
        .recipient(f.carol.key_id().clone())
        .build(&f.provider())
        .expect("encryptor");
    let to_carol = f.put("carol.post", &b.encrypt(&pt).expect("encrypts"));
    b = Encryptor::builder()
        .recipient(f.alice.key_id().clone())
        .build(&f.provider())
        .expect("encryptor");
    let to_alice = f.put("alice.post", &b.encrypt(&pt).expect("encrypts"));
    let decrypt = |args: &[&str]| {
        let mut all = vec!["decrypt", "--out", "@out/plain"];
        all.extend_from_slice(args);
        f.post(&all, b"")
    };

    // Not a recipient.
    let out = decrypt(&["--keys", "@mallory.priv", "--in", &to_alice]);
    assert_eq!(status(&out), 1);
    assert_eq!(stderr(&out), format!("{KEY_UNAVAILABLE}\n"));
    // A PSK recipient without its PSK: the key is not usable.
    let out = decrypt(&["--keys", "@carol.priv", "--in", &to_carol]);
    assert_eq!(status(&out), 1);
    assert_eq!(stderr(&out), format!("{KEY_UNAVAILABLE}\n"));
    // The wrong PSK: authentication, like any other failed check.
    let out = decrypt(&[
        "--keys",
        "@carol.priv",
        "--psks",
        "@wrong-psks",
        "--in",
        &to_carol,
    ]);
    assert_eq!(status(&out), 1);
    assert_eq!(stderr(&out), format!("{AUTHENTICATION}\n"));
    // The right one.
    let out = decrypt(&[
        "--keys",
        "@carol.priv",
        "--psks",
        "@psks",
        "--in",
        &to_carol,
    ]);
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    std::fs::remove_file(f.root.join("out/plain")).expect("rm");

    // Public keys only: a setup error before reading.
    let out = decrypt(&["--keys", "@alice.pub", "--in", &to_alice]);
    assert_eq!(status(&out), 2);
    // A key file that does not exist, or is not a JWK Set.
    let out = decrypt(&["--keys", "@nothing", "--in", &to_alice]);
    assert_eq!(status(&out), 2);
    let out = decrypt(&["--keys", "@psks", "--in", &to_alice]);
    assert_eq!(status(&out), 2);
    // The same kid in two key files.
    let out = decrypt(&[
        "--keys",
        "@alice.priv",
        "--keys",
        "@alice.pub",
        "--in",
        &to_alice,
    ]);
    assert_eq!(status(&out), 2);
    assert!(
        stderr(&out).contains("another key file"),
        "{}",
        stderr(&out)
    );
    assert!(f.out_entries().is_empty());

    // Encrypt: no recipients, a set without recipient keys, a PSK recipient
    // without its PSK, a signing set without a private key.
    for args in [
        vec!["encrypt", "--in", &to_alice],
        vec!["encrypt", "--recipients", "@nothing"],
        vec!["encrypt", "--recipients", "@sam.pub"],
        vec!["encrypt", "--recipients", "@carol.pub"],
        vec![
            "encrypt",
            "--recipients",
            "@alice.pub",
            "--sign",
            "@sam.pub",
        ],
        vec![
            "encrypt",
            "--recipients",
            "@alice.pub",
            "--sign",
            "@alice.priv",
        ],
    ] {
        let mut args = args.clone();
        args.extend(["--out", "@out/obj.post"]);
        let out = f.post(&args, b"data");
        assert_eq!(status(&out), 2, "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).starts_with("post: "), "{args:?}");
        assert!(f.out_entries().is_empty(), "{args:?}");
    }
}

#[test]
fn reader_policies() {
    let f = Fixture::new();
    let pt = plaintext(100);
    let hybrid = f
        .post(&["encrypt", "--recipients", "@alice.pub"], &pt)
        .stdout;
    let cnsa = f
        .post(&["encrypt", "--recipients", "@dave.pub"], &pt)
        .stdout;
    let out = f.post(
        &["decrypt", "--keys", "@alice.priv", "--policy", "cnsa"],
        &hybrid,
    );
    assert_eq!(status(&out), 1);
    assert_eq!(stderr(&out), format!("{POLICY}\n"));
    assert!(out.stdout.is_empty());
    let out = f.post(
        &["decrypt", "--keys", "@dave.priv", "--policy", "cnsa"],
        &cnsa,
    );
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(out.stdout, pt);
    for name in ["upgrade-source", "allow-experimental", "none"] {
        let out = f.post(
            &["decrypt", "--keys", "@dave.priv", "--policy", name],
            &cnsa,
        );
        assert_eq!(status(&out), 2, "{name}");
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn existing_outputs_are_replaced_only_with_force() {
    let f = Fixture::new();
    let pt = plaintext(3000);
    let input = f.put("plain", &pt);
    let existing = f.put("out/obj.post", b"keep me");
    let encrypt = |extra: &[&str]| {
        let mut args = vec![
            "encrypt",
            "--recipients",
            "@alice.pub",
            "--in",
            &input,
            "--out",
            &existing,
        ];
        args.extend_from_slice(extra);
        f.post(&args, b"")
    };
    let out = encrypt(&[]);
    assert_eq!(status(&out), 2);
    assert!(stderr(&out).contains("--force"), "{}", stderr(&out));
    assert_eq!(std::fs::read(&existing).expect("read"), b"keep me");
    let out = encrypt(&["--force"]);
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(f.out_entries(), vec!["obj.post".to_string()]);

    let plain_out = f.put("out/plain", b"keep me too");
    let decrypt = |extra: &[&str]| {
        let mut args = vec![
            "decrypt",
            "--keys",
            "@alice.priv",
            "--in",
            &existing,
            "--out",
            &plain_out,
        ];
        args.extend_from_slice(extra);
        f.post(&args, b"")
    };
    let out = decrypt(&[]);
    assert_eq!(status(&out), 2);
    assert_eq!(std::fs::read(&plain_out).expect("read"), b"keep me too");
    let out = decrypt(&["--force"]);
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(std::fs::read(&plain_out).expect("read"), pt);

    // A failed decrypt with --force leaves the existing file as it was.
    let mut damaged = std::fs::read(&existing).expect("read");
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    let damaged = f.put("damaged.post", &damaged);
    let out = f.post(
        &[
            "decrypt",
            "--keys",
            "@alice.priv",
            "--in",
            &damaged,
            "--out",
            &plain_out,
            "--force",
        ],
        b"",
    );
    assert_eq!(status(&out), 1);
    assert_eq!(std::fs::read(&plain_out).expect("read"), pt);
    assert_eq!(
        f.out_entries(),
        vec!["obj.post".to_string(), "plain".to_string()]
    );
}

#[test]
fn a_failed_input_leaves_no_output() {
    let f = Fixture::new();
    // A directory opens but cannot be read: the encryption fails part-way.
    let dir = f.path("out");
    let out = f.post(
        &[
            "encrypt",
            "--recipients",
            "@alice.pub",
            "--in",
            &dir,
            "--out",
            "@out/obj.post",
        ],
        b"",
    );
    assert_eq!(status(&out), 2);
    assert!(
        stderr(&out).starts_with("post: cannot read the input"),
        "{}",
        stderr(&out)
    );
    assert!(f.out_entries().is_empty());
    let out = f.post(
        &[
            "decrypt",
            "--keys",
            "@alice.priv",
            "--in",
            &dir,
            "--out",
            "@out/plain",
        ],
        b"",
    );
    assert_eq!(status(&out), 2);
    assert!(f.out_entries().is_empty());
    // A missing input.
    let out = f.post(
        &["encrypt", "--recipients", "@alice.pub", "--in", "@absent"],
        b"",
    );
    assert_eq!(status(&out), 2);
    assert!(out.stdout.is_empty());
}

#[test]
fn bad_options_are_usage_errors() {
    let f = Fixture::new();
    for args in [
        vec!["encrypt", "--recipients", "@alice.pub", "--bogus"],
        vec![
            "encrypt",
            "--recipients",
            "@alice.pub",
            "--in",
            "-",
            "--in",
            "-",
        ],
        vec!["encrypt", "--recipients"],
        vec!["encrypt", "--recipients", "@alice.pub", "stray"],
        vec!["encrypt", "--recipients", "@alice.pub", "--force"],
        vec![
            "encrypt",
            "--recipients",
            "@alice.pub",
            "--chunk-size-exp",
            "21",
        ],
        vec![
            "encrypt",
            "--recipients",
            "@alice.pub",
            "--chunk-size-exp",
            "11",
        ],
        vec![
            "encrypt",
            "--recipients",
            "@alice.pub",
            "--chunk-size-exp",
            "big",
        ],
        vec!["encrypt", "--recipients", "@alice.pub", "--format", "7"],
        vec![
            "encrypt",
            "--recipients",
            "@alice.pub",
            "--sign",
            "@sam.priv",
            "--sign",
            "@sam.priv",
        ],
        vec!["decrypt", "--keys", "@alice.priv", "--force"],
        vec!["decrypt", "--keys", "@alice.priv", "--policy"],
        vec![
            "decrypt",
            "--keys",
            "@alice.priv",
            "--psks",
            "@psks",
            "--psks",
            "@psks",
        ],
        vec!["decrypt"],
        vec!["decrypt", "--to", "x"],
        vec!["keygen"],
        vec!["keygen", "--private", "@k.priv"],
        vec!["keygen", "--private", "@k.priv", "--public", "@k.priv"],
        vec![
            "keygen",
            "--suite",
            "W-0x8001",
            "--private",
            "@k.priv",
            "--public",
            "@k.pub",
        ],
        vec![
            "keygen",
            "--suite",
            "W-0x0002",
            "--private",
            "@k.priv",
            "--public",
            "@k.pub",
        ],
        vec![
            "keygen",
            "--psk-id",
            "x",
            "--private",
            "@k.priv",
            "--public",
            "@k.pub",
        ],
        vec![
            "keygen",
            "--suite",
            "S-0x0001",
            "--psk-id",
            "x",
            "--private",
            "@k.priv",
            "--public",
            "@k.pub",
        ],
        vec![
            "keygen",
            "--force",
            "--private",
            "@k.priv",
            "--public",
            "@k.pub",
        ],
    ] {
        let out = f.post(&args, b"data");
        assert_eq!(status(&out), 2, "{args:?}: {}", stderr(&out));
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(
            stderr(&out).starts_with("post: "),
            "{args:?}: {}",
            stderr(&out)
        );
        assert!(!f.root.join("k.priv").exists() && !f.root.join("k.pub").exists());
    }
}

#[test]
fn format_1_only_with_the_feature() {
    let f = Fixture::new();
    let out = f.post(
        &["encrypt", "--recipients", "@alice.pub", "--format", "1"],
        b"data",
    );
    if cfg!(feature = "unstable-format-1") {
        assert_eq!(status(&out), 0, "{}", stderr(&out));
        assert_eq!(
            Inspector::inspect(&out.stdout)
                .expect("inspects")
                .format_major,
            1
        );
        let back = f.post(&["decrypt", "--keys", "@alice.priv"], &out.stdout);
        assert_eq!(status(&back), 0, "{}", stderr(&back));
        assert_eq!(back.stdout, b"data");
    } else {
        assert_eq!(status(&out), 2);
        assert!(stderr(&out).contains("test-only"), "{}", stderr(&out));
        assert!(out.stdout.is_empty());
    }
}

fn keys_of(path: &Path) -> Vec<Value> {
    let set: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("read")).expect("json");
    set["keys"].as_array().expect("keys").clone()
}

#[test]
fn keygen_writes_matching_private_and_public_key_sets() {
    let f = Fixture::new();
    for (suite, extra) in [
        ("W-0x0001", vec![]),
        ("W-0x0002", vec!["--psk-id", "kms/zoe"]),
        ("W-0x0003", vec![]),
        ("S-0x0001", vec![]),
    ] {
        let private = f.root.join(format!("{suite}.priv"));
        let public = f.root.join(format!("{suite}.pub"));
        let mut args = vec![
            "keygen",
            "--suite",
            suite,
            "--private",
            private.to_str().expect("utf-8"),
            "--public",
            public.to_str().expect("utf-8"),
        ];
        args.extend(extra);
        let out = f.post(&args, b"");
        assert_eq!(status(&out), 0, "{suite}: {}", stderr(&out));
        let r = report(&out.stdout);

        let private_keys = keys_of(&private);
        let public_keys = keys_of(&public);
        assert_eq!(private_keys.len(), 1);
        assert_eq!(public_keys.len(), 1);
        let (sk, pk) = (&private_keys[0], &public_keys[0]);
        assert!(
            pk.get("priv").is_none(),
            "{suite}: no private member in the public JWK"
        );
        let mut without_priv = sk.clone();
        without_priv.as_object_mut().expect("object").remove("priv");
        assert_eq!(&without_priv, pk, "{suite}");
        assert_eq!(pk["kty"], "AKP");
        assert_eq!(pk["kid"], r["kid"]);

        // The kid is the key ID of the seed's key (spec 8.2, 8.4).
        let seed = unb64(sk["priv"].as_str().expect("priv"));
        let public_bytes = unb64(pk["pub"].as_str().expect("pub"));
        let key_id = if suite == "S-0x0001" {
            assert_eq!(pk["alg"], "ML-DSA-87");
            assert_eq!(pk["use"], "sig");
            let k = SignerPrivateKey::from_seed(SignatureSuite::MlDsa87, &seed).expect("seed");
            assert_eq!(k.public_key().encoded(), public_bytes.as_slice());
            let p =
                SignerPublicKey::from_bytes(SignatureSuite::MlDsa87, &public_bytes).expect("pub");
            assert_eq!(p.key_id(), k.key_id());
            k.key_id().clone()
        } else {
            let w = WrapSuite::from_id(u16::from_str_radix(&suite[4..], 16).expect("hex"))
                .expect("suite");
            assert_eq!(pk["alg"], format!("post-{suite}"));
            assert_eq!(pk["use"], "enc");
            let k = if w.uses_psk() {
                assert_eq!(pk["post_psk_id"], b64(b"kms/zoe"));
                RecipientPrivateKey::from_seed_with_psk_identifier(w, &seed, b"kms/zoe")
            } else {
                assert!(pk.get("post_psk_id").is_none());
                RecipientPrivateKey::from_seed(w, &seed)
            }
            .expect("seed");
            assert_eq!(k.public_key().encoded(), public_bytes.as_slice());
            if !w.uses_psk() {
                let p = RecipientPublicKey::from_bytes(w, &public_bytes).expect("pub");
                assert_eq!(p.key_id(), k.key_id());
            }
            k.key_id().clone()
        };
        assert_eq!(r["kid"], kid(&key_id));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode(&private), 0o600, "{suite}");
        }
        // Run again: nothing is overwritten.
        let before = std::fs::read(&private).expect("read");
        let out = f.post(&args, b"");
        assert_eq!(status(&out), 2, "{suite}");
        assert_eq!(std::fs::read(&private).expect("read"), before);
    }
    // Two fresh keys differ.
    let out = f.post(
        &[
            "keygen",
            "--private",
            "@again.priv",
            "--public",
            "@again.pub",
        ],
        b"",
    );
    assert_eq!(status(&out), 0);
    assert_ne!(
        keys_of(&f.root.join("again.priv"))[0]["priv"],
        keys_of(&f.root.join("W-0x0001.priv"))[0]["priv"]
    );

    // A public file that already exists: neither file is written.
    std::fs::write(f.root.join("taken.pub"), b"x").expect("write");
    let out = f.post(
        &[
            "keygen",
            "--private",
            "@taken.priv",
            "--public",
            "@taken.pub",
        ],
        b"",
    );
    assert_eq!(status(&out), 2);
    assert!(!f.root.join("taken.priv").exists());
    assert_eq!(std::fs::read(f.root.join("taken.pub")).expect("read"), b"x");
}

#[test]
fn keygen_keys_encrypt_and_decrypt() {
    let f = Fixture::new();
    for (name, suite, extra) in [
        ("k1", "W-0x0001", vec![]),
        ("k2", "W-0x0002", vec!["--psk-id", "kms/k2"]),
        ("k3", "W-0x0003", vec![]),
        ("ks", "S-0x0001", vec![]),
    ] {
        let private = format!("@{name}.priv");
        let public = format!("@{name}.pub");
        let mut args = vec![
            "keygen",
            "--suite",
            suite,
            "--private",
            &private,
            "--public",
            &public,
        ];
        args.extend(extra);
        let out = f.post(&args, b"");
        assert_eq!(status(&out), 0, "{}", stderr(&out));
    }
    let k2 = keys_of(&f.root.join("k2.pub"))[0]["kid"].clone();
    f.write_json(
        "k2.psks",
        &json!({ k2.as_str().expect("kid"): b64(&[0x11; 48]) }),
    );
    let pt = plaintext(20_000);
    let out = f.post(
        &[
            "encrypt",
            "--recipients",
            "@k1.pub",
            "--recipients",
            "@k2.pub",
            "--recipients",
            "@k3.pub",
            "--psks",
            "@k2.psks",
            "--sign",
            "@ks.priv",
        ],
        &pt,
    );
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    let object = out.stdout;
    for (keys, extra) in [
        ("@k1.priv", vec![]),
        ("@k2.priv", vec!["--psks", "@k2.psks"]),
        ("@k3.priv", vec![]),
    ] {
        let mut args = vec!["decrypt", "--keys", keys, "--verify", "@ks.pub"];
        args.extend(extra);
        let out = f.post(&args, &object);
        assert_eq!(status(&out), 0, "{keys}: {}", stderr(&out));
        assert_eq!(out.stdout, pt);
        assert_eq!(report(&out.stderr)["signature"], "verified");
    }
}

#[test]
fn messages_do_not_depend_on_which_check_failed() {
    let f = Fixture::new();
    let (_, object, h) = four_chunks(&f, Some(&f.sam));
    let mut messages = std::collections::BTreeSet::new();
    for at in [
        h - 1,
        h + 3,
        h + CHUNK + 3,
        object.len() - 200,
        object.len() - 1,
    ] {
        let mut o = object.clone();
        o[at] ^= 0x80;
        let out = f.post(
            &[
                "decrypt",
                "--keys",
                "@alice.priv",
                "--verify",
                "@sam.pub",
                "--out",
                "@out/x",
            ],
            &o,
        );
        assert_eq!(status(&out), 1);
        messages.insert(stderr(&out));
    }
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert!(f.out_entries().is_empty());
}

#[test]
fn a_failed_write_to_standard_output_reminds_to_discard() {
    use std::io::Read;
    let f = Fixture::new();
    // Far more than a pipe holds, so post is still writing when the reader
    // goes away.
    let pt = plaintext(8 << 20);
    let object = Encryptor::builder()
        .recipient(f.alice.key_id().clone())
        .build(&f.provider())
        .expect("encryptor")
        .encrypt(&pt)
        .expect("encrypts");
    let input = f.put("big.post", &object);
    let mut child = Command::new(env!("CARGO_BIN_EXE_post"))
        .args(f.resolve(&["decrypt", "--keys", "@alice.priv", "--in", &input]))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("runs post");
    let mut stdout = child.stdout.take().expect("stdout");
    let mut first = vec![0u8; 1000];
    stdout.read_exact(&mut first).expect("some plaintext");
    assert_eq!(first, pt[..1000]);
    drop(stdout);
    let out = child.wait_with_output().expect("waits");
    assert_eq!(status(&out), 2, "{}", stderr(&out));
    let lines: Vec<String> = stderr(&out).lines().map(str::to_string).collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].starts_with("post: cannot write to standard output"),
        "{lines:?}"
    );
    assert_eq!(lines[1], DISCARD);
}

#[cfg(unix)]
#[test]
fn a_destination_that_is_not_a_regular_file_is_refused() {
    let f = Fixture::new();
    let pt = plaintext(3000);
    let input = f.put("plain", &pt);
    let object = f.put("obj.post", &{
        let out = f.post(
            &["encrypt", "--recipients", "@alice.pub", "--in", &input],
            b"",
        );
        assert_eq!(status(&out), 0, "{}", stderr(&out));
        out.stdout
    });
    let socket = f.root.join("out/socket");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("socket");
    std::fs::create_dir(f.root.join("out/dir")).expect("dir");
    for dest in [
        "/dev/null".to_string(),
        f.path("out/socket"),
        f.path("out/dir"),
    ] {
        for force in [false, true] {
            let mut encrypt = vec![
                "encrypt",
                "--recipients",
                "@alice.pub",
                "--in",
                &input,
                "--out",
                &dest,
            ];
            let mut decrypt = vec![
                "decrypt",
                "--keys",
                "@alice.priv",
                "--in",
                &object,
                "--out",
                &dest,
            ];
            if force {
                encrypt.push("--force");
                decrypt.push("--force");
            }
            for args in [encrypt, decrypt] {
                let out = f.post(&args, b"");
                assert_eq!(status(&out), 2, "{args:?}: {}", stderr(&out));
                assert!(
                    stderr(&out).contains("is not a regular file")
                        && stderr(&out).contains("omit --out"),
                    "{args:?}: {}",
                    stderr(&out)
                );
                assert!(out.stdout.is_empty(), "{args:?}");
            }
        }
    }
    assert_eq!(
        f.out_entries(),
        vec!["dir".to_string(), "socket".to_string()],
        "nothing written next to them"
    );
}

#[cfg(unix)]
#[test]
fn a_non_unicode_argument_is_a_usage_error() {
    use std::os::unix::ffi::OsStrExt;
    let f = Fixture::new();
    let bad = std::ffi::OsStr::from_bytes(b"out/\xffbad");
    for args in [
        vec![
            std::ffi::OsStr::new("encrypt"),
            std::ffi::OsStr::new("--out"),
            bad,
        ],
        vec![std::ffi::OsStr::new("inspect"), bad],
        vec![bad],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_post"))
            .args(&args)
            .current_dir(&f.root)
            .stdin(Stdio::null())
            .output()
            .expect("runs post");
        assert_eq!(status(&out), 2, "{args:?}: {}", stderr(&out));
        assert!(
            stderr(&out).starts_with("post: an argument is not valid Unicode"),
            "{}",
            stderr(&out)
        );
        assert!(out.stdout.is_empty());
    }
    assert!(f.out_entries().is_empty());
}

#[test]
fn a_closed_standard_output_does_not_undo_a_committed_result() {
    // The work is committed before the report line is printed; failing to
    // print it is no reason for any exit status but 0 (ADR 0050).
    let f = Fixture::new();
    let out = f.post_to_closed_stdout(&[
        "keygen",
        "--private",
        "@out/k.priv",
        "--public",
        "@out/k.pub",
    ]);
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(keys_of(&f.root.join("out/k.pub")).len(), 1);

    let pt = plaintext(5000);
    let input = f.put("plain", &pt);
    let out = f.post_to_closed_stdout(&[
        "encrypt",
        "--recipients",
        "@alice.pub",
        "--in",
        &input,
        "--out",
        "@out/obj.post",
    ]);
    assert_eq!(status(&out), 0, "{}", stderr(&out));

    let out = f.post_to_closed_stdout(&[
        "decrypt",
        "--keys",
        "@alice.priv",
        "--in",
        "@out/obj.post",
        "--out",
        "@out/plain",
    ]);
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(std::fs::read(f.root.join("out/plain")).expect("read"), pt);

    // Commands that only print: their exit status is still theirs.
    let out = f.post_to_closed_stdout(&["inspect", "@out/obj.post"]);
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    let out = f.post_to_closed_stdout(&["inspect", "@plain"]);
    assert_eq!(status(&out), 1, "{}", stderr(&out));
    let out = f.post_to_closed_stdout(&["--version"]);
    assert_eq!(status(&out), 0, "{}", stderr(&out));
}

#[test]
fn a_closed_standard_error_does_not_change_the_exit_status() {
    let f = Fixture::new();
    let run = |args: &[&str]| {
        let (reader, writer) = std::io::pipe().expect("pipe");
        drop(reader);
        Command::new(env!("CARGO_BIN_EXE_post"))
            .args(f.resolve(args))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(writer)
            .output()
            .expect("runs post")
    };
    // Usage, a setup error, an object failure and a report on standard error.
    assert_eq!(status(&run(&[])), 2);
    assert_eq!(status(&run(&["encrypt", "--bogus"])), 2);
    let damaged = f.put("damaged.post", b"POST but not an object");
    assert_eq!(
        status(&run(&[
            "decrypt",
            "--keys",
            "@alice.priv",
            "--in",
            &damaged
        ])),
        1
    );
    let input = f.put("plain", &plaintext(100));
    let out = run(&["encrypt", "--recipients", "@alice.pub", "--in", &input]);
    assert_eq!(status(&out), 0);
    assert!(!out.stdout.is_empty());
}

/// One vector's object from a file under `/vectors`.
fn vector_object(file: &str, id: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(file);
    let f: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("read")).expect("JSON");
    let v = f
        .as_object()
        .and_then(|o| {
            o.values()
                .filter_map(Value::as_array)
                .flatten()
                .find(|v| v["id"] == id)
        })
        .unwrap_or_else(|| panic!("no vector {id}"));
    let hex = v["object"].as_str().expect("object");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn inspect_reports_an_slh_dsa_signature_and_no_trial_suite() {
    let f = Fixture::new();
    f.put(
        "slh.post",
        &vector_object("s-0x0002.json", "s0002-single-chunk"),
    );
    f.put(
        "mldsa.post",
        &vector_object("kat.json", "kat-s0001-signed-multi-chunk"),
    );
    let out = f.post(&["inspect", "@slh.post", "@mldsa.post"], b"");
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    let text = String::from_utf8(out.stdout).expect("UTF-8");
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("JSON"))
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["signature_suite"], "0x0002");
    assert_eq!(lines[1]["signature_suite"], "0x0001");
    for line in &lines {
        assert!(line.get("trial_suites").is_none(), "{line}");
    }
}

/// The note `encrypt` prints before it signs with S-0x0002.
const SLOW: &str =
    "note: signing with SLH-DSA-SHAKE-256s (S-0x0002) is slow: about a second per object";

/// The length of an SLH-DSA-SHAKE-256s signature, the object's footer.
const SLH_DSA_SIGNATURE: usize = 29_792;

#[test]
fn slh_dsa_from_keygen_to_verified_decryption() {
    let f = Fixture::new();
    for name in ["tess", "trent2"] {
        let out = f.post(
            &[
                "keygen",
                "--suite",
                "S-0x0002",
                "--private",
                &format!("@{name}.priv"),
                "--public",
                &format!("@{name}.pub"),
            ],
            b"",
        );
        assert_eq!(status(&out), 0, "{}", stderr(&out));
        assert!(out.stderr.is_empty(), "making a key is not signing");
        let r = report(&out.stdout);
        assert_eq!(r["suite"], "S-0x0002");
        assert_eq!(r["alg"], "SLH-DSA-SHAKE-256s");
    }
    let tess = keys_of(&f.root.join("tess.priv"))[0].clone();
    assert_eq!(tess["alg"], "SLH-DSA-SHAKE-256s");
    assert_eq!(unb64(tess["priv"].as_str().expect("priv")).len(), 96);

    // To a file: the report on standard output, only the note on standard error.
    let pt = plaintext(10_000);
    let input = f.put("plain", &pt);
    let sign = |set: &str, out: &str| {
        f.post(
            &[
                "encrypt",
                "--recipients",
                "@alice.pub",
                "--sign",
                set,
                "--chunk-size-exp",
                "12",
                "--in",
                &input,
                "--out",
                out,
            ],
            b"",
        )
    };
    let out = sign("@tess.priv", "@out/obj.post");
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(stderr(&out), format!("{SLOW}\n"));
    let stdout = String::from_utf8(out.stdout.clone()).expect("UTF-8");
    assert_eq!(stdout.lines().count(), 1);
    assert_eq!(report(&out.stdout)["signer"], tess["kid"]);

    // To standard output: the note first, the report still the last line.
    let out = f.post(
        &[
            "encrypt",
            "--recipients",
            "@alice.pub",
            "--sign",
            "@tess.priv",
        ],
        &pt,
    );
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    let text = stderr(&out);
    assert_eq!(text.lines().count(), 2, "{text}");
    assert_eq!(text.lines().next(), Some(SLOW));
    assert_eq!(report(&out.stderr)["signer"], tess["kid"]);
    let back = f.post(
        &["decrypt", "--keys", "@alice.priv", "--verify", "@tess.pub"],
        &out.stdout,
    );
    assert_eq!(status(&back), 0, "{}", stderr(&back));
    assert_eq!(back.stdout, pt);
    assert_eq!(stderr(&back).lines().count(), 1, "no note on decrypt");

    let object = std::fs::read(f.root.join("out/obj.post")).expect("object");
    let decrypt = |object: &str, extra: &[&str]| {
        let mut args = vec![
            "decrypt",
            "--keys",
            "@alice.priv",
            "--in",
            object,
            "--out",
            "@out/plain",
        ];
        args.extend(extra);
        f.post(&args, b"")
    };
    let out = decrypt("@out/obj.post", &["--verify", "@tess.pub"]);
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(std::fs::read(f.root.join("out/plain")).expect("plain"), pt);
    let r = report(&out.stdout);
    assert_eq!(r["signature"], "verified");
    assert_eq!(r["signer"], tess["kid"]);

    // Another key, a policy without the suite, and a signature damaged at
    // either end: `--out` keeps what it held, even with --force.
    let start = object.len() - SLH_DSA_SIGNATURE;
    for (name, at) in [("first", start), ("last", object.len() - 1)] {
        let mut damaged = object.clone();
        damaged[at] ^= 0x01;
        f.put(&format!("{name}.post"), &damaged);
    }
    let missing_byte = f.put("short.post", &object[..object.len() - 1]);
    let tess_pub = ["--force", "--verify", "@tess.pub"];
    for (object, extra, message) in [
        ("@first.post", tess_pub.to_vec(), AUTHENTICATION),
        ("@last.post", tess_pub.to_vec(), AUTHENTICATION),
        (missing_byte.as_str(), tess_pub.to_vec(), AUTHENTICATION),
        (
            "@out/obj.post",
            vec!["--force", "--verify", "@trent2.pub"],
            KEY_UNAVAILABLE,
        ),
        (
            "@out/obj.post",
            vec!["--force", "--policy", "cnsa", "--verify", "@tess.pub"],
            POLICY,
        ),
    ] {
        std::fs::write(f.root.join("out/plain"), b"earlier").expect("write");
        let out = decrypt(object, &extra);
        assert_eq!(status(&out), 1, "{object} {extra:?}");
        assert_eq!(stderr(&out), format!("{message}\n"), "{object} {extra:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(
            std::fs::read(f.root.join("out/plain")).expect("plain"),
            b"earlier"
        );
        assert_eq!(f.out_entries(), ["obj.post", "plain"]);
    }

    let out = f.post(&["inspect", "@out/obj.post"], b"");
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    let r = report(&out.stdout);
    assert_eq!(r["signature_suite"], "0x0002");
    assert_eq!(r["signer"], tess["kid"]);
    assert!(r.get("trial_suites").is_none(), "{r}");

    // A set of several signers: exactly one private key, of either suite.
    let tess_public = keys_of(&f.root.join("tess.pub"))[0].clone();
    let sam = |private| signer_jwk(&f.sam, private);
    f.write_json("both", &json!({ "keys": [tess, sam(true)] }));
    f.write_json("neither", &json!({ "keys": [tess_public, sam(false)] }));
    f.write_json("slh", &json!({ "keys": [sam(false), tess] }));
    f.write_json("mldsa", &json!({ "keys": [tess_public, sam(true)] }));
    for set in ["both", "neither"] {
        let out = sign(&format!("@{set}"), "@out/none.post");
        assert_eq!(status(&out), 2, "{set}");
        assert_eq!(
            stderr(&out),
            format!(
                "post: --sign {}: the file must hold exactly one signer private key \
                 (ML-DSA-87 or SLH-DSA-SHAKE-256s)\n",
                f.path(set)
            )
        );
        assert!(!f.root.join("out/none.post").exists());
    }
    let out = sign("@slh", "@out/slh.post");
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(report(&out.stdout)["signer"], tess["kid"]);
    assert_eq!(stderr(&out), format!("{SLOW}\n"));
    let out = sign("@mldsa", "@out/mldsa.post");
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(report(&out.stdout)["signer"], kid(f.sam.key_id()));
    assert!(out.stderr.is_empty(), "no note for ML-DSA-87");
}

/// Text with a control of every kind that is escaped for a terminal: C0 (a
/// newline too, which would start a forged line), DEL, C1 and bidirectional.
const HOSTILE: &str = "x\u{1b}[31m\npost: forged\r\t\u{7f}\u{9b}2J\u{202e}\u{2066}\u{200f}é";
const ESCAPED: &str =
    "x\\u001b[31m\\u000apost: forged\\u000d\\u0009\\u007f\\u009b2J\\u202e\\u2066\\u200fé";

#[test]
fn untrusted_text_in_messages_is_escaped() {
    let f = Fixture::new();
    let mut jwk = recipient_jwk(&f.alice, false);
    jwk["alg"] = Value::from(HOSTILE);
    f.write_json("bad.pub", &json!({ "keys": [jwk] }));
    let out = f.post(&["encrypt", "--recipients", "@bad.pub"], b"");
    assert_eq!(status(&out), 2);
    assert_eq!(
        stderr(&out),
        format!(
            "post: {}: JWK 0: unknown `alg` {ESCAPED}\n",
            f.path("bad.pub")
        )
    );
    // File names and arguments.
    let out = f.post(
        &["encrypt", "--recipients", "@alice.pub", "--in", HOSTILE],
        b"",
    );
    assert_eq!(status(&out), 2);
    assert!(
        stderr(&out).starts_with(&format!("post: cannot open {ESCAPED}: ")),
        "{}",
        stderr(&out)
    );
    assert_eq!(stderr(&out).lines().count(), 1);
}

#[test]
fn json_reports_escape_controls_and_keep_their_values() {
    let f = Fixture::new();
    let out = f.post(&["inspect", HOSTILE], b"");
    assert_eq!(status(&out), 1);
    let text = String::from_utf8(out.stdout).expect("utf-8");
    assert_eq!(text.matches('\n').count(), 1, "{text:?}");
    for c in [
        '\u{1b}', '\u{7f}', '\u{9b}', '\u{202e}', '\u{2066}', '\u{200f}',
    ] {
        assert!(!text.contains(c), "{c:?} in {text:?}");
    }
    assert_eq!(report(text.as_bytes())["file"], HOSTILE);
}

#[test]
fn the_usage_text_keeps_its_lines() {
    let f = Fixture::new();
    let out = f.post(&[], b"");
    assert_eq!(status(&out), 2);
    let text = stderr(&out);
    assert!(text.starts_with("usage: post keygen "), "{text}");
    assert!(text.ends_with(" [--operator NAME]\n"), "{text}");
    assert_eq!(text.lines().count(), 10, "{text}");
    assert!(!text.contains("\\u"), "{text}");
}

#[test]
fn decrypted_plaintext_is_never_escaped() {
    let f = Fixture::new();
    let object = f.post(
        &["encrypt", "--recipients", "@alice.pub"],
        HOSTILE.as_bytes(),
    );
    let out = f.post(&["decrypt", "--keys", "@alice.priv"], &object.stdout);
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    assert_eq!(out.stdout, HOSTILE.as_bytes());
}
