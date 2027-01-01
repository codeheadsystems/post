// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! `post upgrade` end to end, through the binary (spec section 12.6,
//! ADR 0042): the dry run, idempotency, resume after an interruption at every
//! stage, verify-before-replace, the audit log, signatures and priority.

use post_envelope::{
    Decryptor, Encryptor, Inspector, KeyId, LocalKeyProvider, Policy, PreSharedKey,
    RecipientPrivateKey, SignatureSuite, SignerPrivateKey, WrapSuite,
};
use serde_json::{Value, json};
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

fn kid(id: &KeyId) -> String {
    b64(id.as_bytes())
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn plaintext(seed: u8, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// Test keys and their JWK Set.
struct Keys {
    alice: RecipientPrivateKey,
    bob: RecipientPrivateKey,
    carol: RecipientPrivateKey,
    carol_psk: PreSharedKey,
    dave: RecipientPrivateKey,
    sam: SignerPrivateKey,
}

impl Keys {
    fn new() -> Keys {
        Keys {
            alice: RecipientPrivateKey::generate(WrapSuite::Mlkem1024P384Base).expect("alice"),
            bob: RecipientPrivateKey::generate(WrapSuite::Mlkem1024P384Base).expect("bob"),
            carol: RecipientPrivateKey::generate_with_psk_identifier(
                WrapSuite::Mlkem1024P384Psk,
                b"kms/carol",
            )
            .expect("carol"),
            carol_psk: PreSharedKey::new(&[0x5a; 48]).expect("psk"),
            dave: RecipientPrivateKey::generate(WrapSuite::Mlkem1024Base).expect("dave"),
            sam: SignerPrivateKey::generate(SignatureSuite::MlDsa87).expect("sam"),
        }
    }

    fn provider(&self) -> LocalKeyProvider {
        let mut p = LocalKeyProvider::new();
        for k in [&self.alice, &self.bob, &self.carol, &self.dave] {
            p.add_recipient_private_key(k.clone());
        }
        p.add_pre_shared_key(self.carol.key_id().clone(), self.carol_psk.clone());
        p.add_signer_private_key(self.sam.clone());
        p
    }

    /// Writes `keys.jwks` (private JWKs, spec section 8.4) and `psks.json`.
    fn write(&self, dir: &Path) -> (PathBuf, PathBuf) {
        let mut keys = Vec::new();
        for k in [&self.alice, &self.bob, &self.carol, &self.dave] {
            let mut jwk = json!({
                "kty": "AKP",
                "alg": format!("post-W-0x{:04x}", k.suite().id()),
                "use": "enc",
                "pub": b64(k.public_key().encoded()),
                "priv": b64(k.seed()),
                "kid": kid(k.key_id()),
            });
            if let Some(id) = k.public_key().psk_identifier() {
                jwk["post_psk_id"] = Value::from(b64(id));
            }
            keys.push(jwk);
        }
        keys.push(json!({
            "kty": "AKP",
            "alg": "ML-DSA-87",
            "use": "sig",
            "pub": b64(self.sam.public_key().encoded()),
            "priv": b64(self.sam.seed()),
            "kid": kid(self.sam.key_id()),
        }));
        let jwks = dir.join("keys.jwks");
        std::fs::write(&jwks, json!({ "keys": keys }).to_string()).expect("jwks");
        let psks = dir.join("psks.json");
        std::fs::write(
            &psks,
            json!({ kid(self.carol.key_id()): b64(&[0x5a; 48]) }).to_string(),
        )
        .expect("psks");
        (jwks, psks)
    }
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A fresh directory with `store/` and the key files.
struct Fixture {
    root: PathBuf,
    store: PathBuf,
    jwks: PathBuf,
    psks: PathBuf,
}

impl Fixture {
    fn new(keys: &Keys) -> Fixture {
        let root = std::env::temp_dir().join(format!(
            "post-cli-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let store = root.join("store");
        std::fs::create_dir_all(store.join("nested")).expect("store");
        let (jwks, psks) = keys.write(&root);
        Fixture {
            root,
            store,
            jwks,
            psks,
        }
    }

    fn put(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.store.join(name), bytes).expect("put");
    }

    fn get(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.store.join(name)).expect("get")
    }

    fn post(&self, sub: &str, extra: &[&str]) -> Output {
        self.command(sub, extra).output().expect("runs post")
    }

    fn command(&self, sub: &str, extra: &[&str]) -> Command {
        let mut args = vec![
            "upgrade",
            sub,
            "--store",
            self.store.to_str().expect("utf-8"),
            "--keys",
            self.jwks.to_str().expect("utf-8"),
            "--psks",
            self.psks.to_str().expect("utf-8"),
        ];
        args.extend_from_slice(extra);
        let mut command = Command::new(env!("CARGO_BIN_EXE_post"));
        command.args(&args).env("USER", "tester");
        command
    }

    fn audit(&self) -> Vec<Value> {
        std::fs::read_to_string(self.store.join(".post-upgrade/audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).expect("audit line is JSON"))
            .collect()
    }

    fn temporaries(&self) -> usize {
        fn count(dir: &Path) -> usize {
            std::fs::read_dir(dir)
                .map(|it| {
                    it.filter_map(Result::ok)
                        .map(|e| {
                            if e.path().is_dir() {
                                count(&e.path())
                            } else {
                                usize::from(
                                    e.file_name()
                                        .to_string_lossy()
                                        .contains(".post-upgrade-tmp-"),
                                )
                            }
                        })
                        .sum()
                })
                .unwrap_or(0)
        }
        count(&self.store)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn lines(out: &Output) -> Vec<Value> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).expect("output line is JSON"))
        .collect()
}

fn encrypt(keys: &Keys, to: &[&RecipientPrivateKey], signed: bool, pt: &[u8]) -> Vec<u8> {
    let mut b = Encryptor::builder()
        .recipients(to.iter().map(|k| k.key_id().clone()))
        .chunk_size_exp(12);
    if signed {
        b = b.signer(keys.sam.key_id().clone());
    }
    b.build(&keys.provider())
        .expect("encryptor")
        .encrypt(pt)
        .expect("encrypts")
}

/// A store of three objects for dave or carol, one already for alice, and a
/// file that is not an object.
fn populate(keys: &Keys, f: &Fixture) -> Vec<(String, Vec<u8>)> {
    let objects = vec![
        (
            "a.post".to_string(),
            encrypt(keys, &[&keys.dave], false, &plaintext(1, 10_000)),
        ),
        (
            "nested/b.post".to_string(),
            encrypt(keys, &[&keys.carol], false, &plaintext(2, 0)),
        ),
        (
            "c.post".to_string(),
            encrypt(keys, &[&keys.dave, &keys.carol], false, &plaintext(3, 5000)),
        ),
        (
            "d.post".to_string(),
            encrypt(keys, &[&keys.alice], false, &plaintext(4, 100)),
        ),
    ];
    for (name, bytes) in &objects {
        f.put(name, bytes);
    }
    f.put("notes.txt", b"not an object");
    objects
}

fn plaintext_of(keys: &Keys, object: &[u8]) -> Vec<u8> {
    Decryptor::with_policy(keys.provider(), Policy::upgrade_source())
        .decrypt(object)
        .expect("decrypts")
}

fn recipients_of(object: &[u8]) -> Vec<KeyId> {
    Inspector::inspect(object)
        .expect("inspects")
        .recipients
        .into_iter()
        .map(|r| r.key_id)
        .collect()
}

#[test]
fn dry_run_reports_and_changes_nothing() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let objects = populate(&keys, &f);
    let to = kid(keys.alice.key_id());
    let out = f.post("plan", &["--to", &to]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines = lines(&out);
    let status = |path: &str| {
        lines
            .iter()
            .find(|l| l["path"] == path)
            .map(|l| l["status"].as_str().expect("status").to_string())
    };
    assert_eq!(status("a.post").as_deref(), Some("upgrade"));
    assert_eq!(status("nested/b.post").as_deref(), Some("upgrade"));
    assert_eq!(status("d.post").as_deref(), Some("at-target"));
    assert_eq!(status("notes.txt").as_deref(), Some("not-post"));
    let summary = &lines.last().expect("summary")["summary"];
    assert_eq!(summary["status"]["upgrade"], 3);
    assert_eq!(summary["wrap_suite"]["0x0003"], 2);
    assert_eq!(summary["operation"]["rewrap"], 3);
    for (name, bytes) in &objects {
        assert_eq!(&f.get(name), bytes, "{name} changed by a dry run");
    }
    assert!(
        !f.store.join(".post-upgrade").exists(),
        "a dry run writes no state"
    );
}

#[test]
fn run_upgrades_and_a_second_run_changes_nothing() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let objects = populate(&keys, &f);
    let to = format!("{},{}", kid(keys.alice.key_id()), kid(keys.bob.key_id()));
    let out = f.post("run", &["--to", &to]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut want = vec![keys.alice.key_id().clone(), keys.bob.key_id().clone()];
    want.sort();
    for (name, bytes) in &objects {
        let now = f.get(name);
        assert_eq!(recipients_of(&now), want, "{name}");
        assert_eq!(
            plaintext_of(&keys, &now),
            plaintext_of(&keys, bytes),
            "{name}"
        );
    }
    let after_first: Vec<Vec<u8>> = objects.iter().map(|(n, _)| f.get(n)).collect();
    let audit_lines = f.audit().len();
    assert_eq!(audit_lines, 4, "one audit entry per object");

    let out = f.post("run", &["--to", &to]);
    assert!(out.status.success());
    for l in lines(&out).iter().filter(|l| l["path"].is_string()) {
        assert!(
            l["result"] == "unchanged" || l["result"] == "not-post",
            "second run: {l}"
        );
    }
    let after_second: Vec<Vec<u8>> = objects.iter().map(|(n, _)| f.get(n)).collect();
    assert_eq!(after_first, after_second, "a second run changed objects");
    assert_eq!(f.temporaries(), 0);
}

#[test]
fn resume_after_an_interruption_at_every_stage() {
    let keys = Keys::new();
    for stage in [
        "after-start",
        "after-write",
        "after-verify",
        "after-rename",
        "after-objects:1",
        "after-objects:2",
    ] {
        let f = Fixture::new(&keys);
        let objects = populate(&keys, &f);
        let to = kid(keys.bob.key_id());
        let out = f.post("run", &["--to", &to, "--test-stop", stage]);
        assert_eq!(out.status.code(), Some(3), "{stage}: stopped");
        // Every object is the original or a complete upgrade.
        for (name, bytes) in &objects {
            let now = f.get(name);
            assert_eq!(
                plaintext_of(&keys, &now),
                plaintext_of(&keys, bytes),
                "{stage}: {name}"
            );
        }
        let out = f.post("run", &["--to", &to]);
        assert!(
            out.status.success(),
            "{stage}: resume: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        for (name, bytes) in &objects {
            let now = f.get(name);
            assert_eq!(
                recipients_of(&now),
                vec![keys.bob.key_id().clone()],
                "{stage}: {name}"
            );
            assert_eq!(
                plaintext_of(&keys, &now),
                plaintext_of(&keys, bytes),
                "{stage}: {name}"
            );
        }
        assert_eq!(f.temporaries(), 0, "{stage}: temporary files left");
        // Every upgraded object has exactly one successful audit entry.
        let audit = f.audit();
        for (name, _) in &objects {
            let done = audit
                .iter()
                .filter(|l| {
                    l["path"] == name.as_str()
                        && l["result"]
                            .as_str()
                            .is_some_and(|r| r.starts_with("upgraded"))
                })
                .count();
            assert_eq!(done, 1, "{stage}: {name}: audit entries");
        }
        if stage == "after-rename" {
            assert!(
                audit
                    .iter()
                    .any(|l| l["result"] == "upgraded (finished after an interruption)"),
                "{stage}: the interrupted object's record is finished"
            );
        }
    }
}

#[test]
fn a_failed_verification_leaves_the_original() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let objects = populate(&keys, &f);
    let to = kid(keys.bob.key_id());
    let out = f.post("run", &["--to", &to, "--test-corrupt"]);
    assert_eq!(out.status.code(), Some(1));
    for (name, bytes) in &objects {
        assert_eq!(
            &f.get(name),
            bytes,
            "{name} replaced despite a failed verification"
        );
    }
    assert_eq!(f.temporaries(), 0);
    let failures: Vec<_> = f
        .audit()
        .into_iter()
        .filter(|l| {
            l["result"]
                .as_str()
                .is_some_and(|r| r.starts_with("failed: verification"))
        })
        .collect();
    assert_eq!(failures.len(), 4);
}

#[test]
fn the_audit_log_records_without_secrets() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let objects = populate(&keys, &f);
    let to = kid(keys.bob.key_id());
    let out = f.post("run", &["--to", &to, "--operator", "drill-operator"]);
    assert!(out.status.success());
    let audit = f.audit();
    let entry = audit
        .iter()
        .find(|l| l["path"] == "a.post")
        .expect("an entry for a.post");
    assert!(
        entry["time"]
            .as_str()
            .is_some_and(|t| t.ends_with('Z') && t.len() == 20)
    );
    assert_eq!(entry["operator"], "drill-operator");
    assert_eq!(entry["operations"], json!(["rewrap"]));
    assert_eq!(entry["result"], "upgraded");
    assert_eq!(entry["source"]["format_major"], 0);
    assert_eq!(entry["source"]["wrap_suites"], json!(["0x0003"]));
    assert_eq!(entry["new"]["wrap_suites"], json!(["0x0001"]));
    assert_eq!(entry["target"]["recipients"], json!([to]));
    let source_id = hex(&Inspector::inspect(&objects[0].1).expect("source").object_id);
    assert_eq!(entry["source"]["object_id"], source_id.as_str());
    // No plaintext, digest or key material.
    let text = std::fs::read_to_string(f.store.join(".post-upgrade/audit.jsonl")).expect("log");
    for secret in [
        hex(keys.bob.seed()),
        b64(keys.bob.seed()),
        hex(keys.dave.seed()),
        b64(keys.dave.seed()),
        hex(keys.sam.seed()),
    ] {
        assert!(!text.contains(&secret), "key material in the audit log");
    }
    assert!(!text.contains("sha") && !text.contains("digest"));
    assert!(!text.contains(&hex(&plaintext(1, 32))));
}

#[test]
fn signed_objects_need_a_signer_or_permission_to_drop() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let signed = encrypt(&keys, &[&keys.dave], true, &plaintext(9, 3000));
    f.put("s.post", &signed);
    let to = kid(keys.alice.key_id());

    let out = f.post("run", &["--to", &to]);
    assert_eq!(out.status.code(), Some(1), "blocked");
    assert_eq!(f.get("s.post"), signed);

    let sam = kid(keys.sam.key_id());
    let out = f.post("run", &["--to", &to, "--signer", &sam]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let now = f.get("s.post");
    let info = Inspector::inspect(&now).expect("inspects");
    assert_eq!(info.signature.expect("signed").key_id, *keys.sam.key_id());
    let mut r = Decryptor::with_policy(
        keys.provider(),
        Policy::named("require-signature").expect("p"),
    )
    .reader(&now[..])
    .expect("reader");
    std::io::copy(&mut r, &mut std::io::sink()).expect("reads");
    assert_eq!(r.verified_signer(), Some(keys.sam.key_id()));

    let f2 = Fixture::new(&keys);
    f2.put("s.post", &signed);
    let out = f2.post("run", &["--to", &to, "--drop-signatures"]);
    assert!(out.status.success());
    assert!(
        Inspector::inspect(&f2.get("s.post"))
            .expect("inspects")
            .signature
            .is_none()
    );
}

#[test]
fn forced_reencrypt_gives_a_new_object_id() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let src = encrypt(&keys, &[&keys.alice], false, &plaintext(5, 9000));
    f.put("x.post", &src);
    let to = kid(keys.alice.key_id());
    let out = f.post(
        "run",
        &["--to", &to, "--reencrypt", "--chunk-size-exp", "14"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let now = f.get("x.post");
    let (a, b) = (
        Inspector::inspect(&src).expect("a"),
        Inspector::inspect(&now).expect("b"),
    );
    assert_ne!(a.object_id, b.object_id);
    assert_eq!(b.chunk_size_exp, 14);
    assert_eq!(plaintext_of(&keys, &now), plaintext(5, 9000));
    assert_eq!(f.audit()[0]["operations"], json!(["reencrypt"]));
}

#[test]
fn withdrawn_suites_are_planned_and_upgraded_first() {
    // A W-0x8001 object (withdrawn in 0.2) from the shared vectors, and the
    // test key that reads it.
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let kat: Value = serde_json::from_str(
        &std::fs::read_to_string(repo.join("vectors/kat.json")).expect("kat.json"),
    )
    .expect("json");
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(repo.join("vectors/keys.json")).expect("keys.json"),
    )
    .expect("json");
    let v = kat["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .find(|v| v["recipients"] == json!(["erin-w8001"]) && v["signer"].is_null())
        .expect("a W-0x8001 vector");
    let erin_seed = vectors["recipients"]
        .as_array()
        .expect("recipients")
        .iter()
        .find(|r| r["name"] == "erin-w8001")
        .map(|r| unhex(r["private_seed"].as_str().expect("seed")))
        .expect("erin");
    let erin = RecipientPrivateKey::from_seed(WrapSuite::TestMlkem768P256Base, &erin_seed)
        .expect("erin key");

    let keys = Keys::new();
    let f = Fixture::new(&keys);
    populate(&keys, &f);
    f.put(
        "zz-withdrawn.post",
        &unhex(v["object"].as_str().expect("object")),
    );
    // Add erin's JWK to the key file.
    let mut set: Value =
        serde_json::from_str(&std::fs::read_to_string(&f.jwks).expect("jwks")).expect("json");
    set["keys"].as_array_mut().expect("keys").push(json!({
        "kty": "AKP",
        "alg": "post-W-0x8001",
        "pub": b64(erin.public_key().encoded()),
        "priv": b64(erin.seed()),
        "kid": kid(erin.key_id()),
    }));
    std::fs::write(&f.jwks, set.to_string()).expect("jwks");

    let to = kid(keys.alice.key_id());
    let plan = lines(&f.post("plan", &["--to", &to]));
    let w = plan
        .iter()
        .find(|l| l["path"] == "zz-withdrawn.post")
        .expect("planned");
    assert_eq!(w["priority"], true);
    assert_eq!(
        plan.last().expect("summary")["summary"]["priority"]["withdrawn or retired"],
        1
    );

    let out = f.post("run", &["--to", &to]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let first = lines(&out)
        .into_iter()
        .find(|l| l["result"] == "upgraded")
        .expect("an upgrade");
    assert_eq!(
        first["path"], "zz-withdrawn.post",
        "the withdrawn object goes first"
    );
    assert_eq!(first["priority"], true);
    let now = f.get("zz-withdrawn.post");
    assert_eq!(recipients_of(&now), vec![keys.alice.key_id().clone()]);
    assert_eq!(
        Decryptor::new(keys.provider())
            .decrypt(&now)
            .expect("default policy reads it now"),
        unhex(v["plaintext"].as_str().expect("plaintext"))
    );
}

#[test]
fn format_1_targets_need_the_unstable_feature() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let objects = populate(&keys, &f);
    let to = kid(keys.alice.key_id());
    let out = f.post("run", &["--to", &to, "--format", "1"]);
    if !cfg!(feature = "unstable-format-1") {
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("format"));
        for (name, bytes) in &objects {
            assert_eq!(&f.get(name), bytes);
        }
        return;
    }
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for (name, bytes) in &objects {
        let now = f.get(name);
        let info = Inspector::inspect(&now).expect("inspects");
        assert_eq!(info.format_major, 1, "{name}");
        assert_eq!(
            plaintext_of(&keys, &now),
            plaintext_of(&keys, bytes),
            "{name}"
        );
    }
    let d = f
        .audit()
        .into_iter()
        .find(|l| l["path"] == "d.post")
        .expect("d.post");
    assert_eq!(
        d["operations"],
        json!(["transform"]),
        "alice's object only changes format"
    );
    let a = f
        .audit()
        .into_iter()
        .find(|l| l["path"] == "a.post")
        .expect("a.post");
    assert_eq!(a["operations"], json!(["rewrap", "transform"]));
}

#[test]
fn state_directories_of_sub_stores_are_not_objects() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    populate(&keys, &f);
    // A run over the sub-store `nested` leaves its own state directory there.
    std::fs::create_dir_all(f.store.join("nested/.post-upgrade")).expect("mkdir");
    std::fs::write(f.store.join("nested/.post-upgrade/audit.jsonl"), b"{}\n").expect("write");
    let out = f.post("plan", &["--to", &kid(keys.alice.key_id())]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !lines(&out).iter().any(|l| l["path"]
            .as_str()
            .is_some_and(|p| p.contains(".post-upgrade"))),
        "a sub-store's state directory was reported as a store entry"
    );
}

fn result_of<'a>(lines: &'a [Value], path: &str) -> &'a Value {
    lines
        .iter()
        .find(|l| l["path"] == path)
        .unwrap_or_else(|| panic!("no line for {path}"))
}

#[cfg(unix)]
#[test]
fn permissions_are_kept() {
    use std::os::unix::fs::PermissionsExt;
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    populate(&keys, &f);
    for (name, mode) in [("a.post", 0o640), ("c.post", 0o604)] {
        std::fs::set_permissions(f.store.join(name), std::fs::Permissions::from_mode(mode))
            .expect("chmod");
    }
    let out = f.post("run", &["--to", &kid(keys.bob.key_id())]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for (name, mode) in [("a.post", 0o640), ("c.post", 0o604)] {
        let now = std::fs::metadata(f.store.join(name))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(now & 0o7777, mode, "{name}");
        assert_eq!(recipients_of(&f.get(name)), vec![keys.bob.key_id().clone()]);
    }
}

#[test]
fn a_hard_linked_object_is_refused() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let objects = populate(&keys, &f);
    std::fs::hard_link(f.store.join("a.post"), f.root.join("outside-link")).expect("link");
    let to = kid(keys.bob.key_id());
    let plan = lines(&f.post("plan", &["--to", &to]));
    assert_eq!(result_of(&plan, "a.post")["status"], "blocked");
    let out = f.post("run", &["--to", &to]);
    assert_eq!(out.status.code(), Some(1));
    let l = lines(&out);
    assert_eq!(result_of(&l, "a.post")["result"], "blocked");
    assert!(
        result_of(&l, "a.post")["reason"]
            .as_str()
            .is_some_and(|r| r.contains("hard links"))
    );
    assert_eq!(
        f.get("a.post"),
        objects[0].1,
        "the linked object is untouched"
    );
    assert_eq!(
        std::fs::read(f.root.join("outside-link")).expect("link"),
        objects[0].1
    );
    // The other objects are upgraded.
    assert_eq!(
        recipients_of(&f.get("c.post")),
        vec![keys.bob.key_id().clone()]
    );
}

#[test]
fn only_the_runner_s_own_temporaries_are_removed() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let objects = populate(&keys, &f);
    // Objects whose names merely contain the marker are objects.
    let lookalikes = ["innocent.post-upgrade-tmp-1", ".hidden.post-upgrade-tmp-12"];
    for name in lookalikes {
        f.put(name, &objects[0].1);
    }
    // A real stray temporary of a crashed run.
    f.put(".a.post.post-upgrade-tmp-999-0", b"partial");
    let to = kid(keys.bob.key_id());
    let out = f.post("run", &["--to", &to]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let l = lines(&out);
    assert_eq!(
        result_of(&l, ".a.post.post-upgrade-tmp-999-0")["result"],
        "removed-temporary"
    );
    assert!(!f.store.join(".a.post.post-upgrade-tmp-999-0").exists());
    for name in lookalikes {
        assert_eq!(result_of(&l, name)["result"], "upgraded", "{name}");
        assert_eq!(
            recipients_of(&f.get(name)),
            vec![keys.bob.key_id().clone()],
            "{name}"
        );
        assert_eq!(
            plaintext_of(&keys, &f.get(name)),
            plaintext_of(&keys, &objects[0].1)
        );
    }
}

#[test]
fn command_line_temporaries_are_skipped_and_kept() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let objects = populate(&keys, &f);
    // Left by `post encrypt` killed part-way (truncated) and killed just
    // before naming its output (complete). Either may also belong to a
    // `post encrypt` still running, so the runner neither upgrades nor
    // removes them.
    let truncated = ".big.post-tmp-1-0";
    let complete = "nested/.e.post.post-tmp-22-3";
    let half = &objects[0].1[..objects[0].1.len() / 2];
    f.put(truncated, half);
    f.put(complete, &objects[2].1);
    // Names that only look like one are objects.
    let lookalikes = ["big.post-tmp-1-0", ".big.post-tmp-1-0.bak"];
    for name in lookalikes {
        f.put(name, &objects[3].1);
    }
    let to = kid(keys.bob.key_id());

    let out = f.post("plan", &["--to", &to]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan = lines(&out);
    for name in [truncated, complete] {
        assert_eq!(
            result_of(&plan, name)["status"],
            "skipped-temporary",
            "{name}"
        );
    }
    for name in lookalikes {
        assert_eq!(result_of(&plan, name)["status"], "upgrade", "{name}");
    }
    let summary = &plan.last().expect("summary")["summary"];
    assert_eq!(summary["status"]["skipped-temporary"], 2);

    for run in 0..2 {
        let out = f.post("run", &["--to", &to]);
        assert!(
            out.status.success(),
            "run {run}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let l = lines(&out);
        for name in [truncated, complete] {
            assert_eq!(result_of(&l, name)["result"], "skipped-temporary", "{name}");
        }
        let summary = &l.last().expect("summary")["summary"];
        assert_eq!(summary["skipped-temporary"], 2, "run {run}");
        assert!(
            !l.iter().any(|x| x["result"] == "removed-temporary"),
            "run {run}: a command-line temporary was removed"
        );
    }
    assert_eq!(f.get(truncated), half);
    assert_eq!(f.get(complete), objects[2].1);
    for name in lookalikes {
        assert_eq!(
            recipients_of(&f.get(name)),
            vec![keys.bob.key_id().clone()],
            "{name}"
        );
    }
    assert!(
        !f.audit()
            .iter()
            .any(|e| e["path"] == truncated || e["path"] == complete),
        "temporaries are not objects and have no audit entries"
    );
}

#[test]
fn a_closed_standard_output_does_not_stop_a_run() {
    // Standard output only mirrors the audit log; a reader that went away
    // must not stop the run between objects or change its exit status.
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    populate(&keys, &f);
    let to = kid(keys.bob.key_id());
    let closed = || {
        let (reader, writer) = std::io::pipe().expect("pipe");
        drop(reader);
        writer
    };
    // The dry run's exit status does not depend on its output either.
    let out = f
        .command("plan", &["--to", &to])
        .stdout(closed())
        .stderr(Stdio::piped())
        .output()
        .expect("runs post");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let writer = closed();
    let out = f
        .command("run", &["--to", &to])
        .stdout(writer)
        .stderr(Stdio::piped())
        .output()
        .expect("runs post");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for name in ["a.post", "nested/b.post", "c.post", "d.post"] {
        assert_eq!(
            recipients_of(&f.get(name)),
            vec![keys.bob.key_id().clone()],
            "{name}"
        );
    }
    assert_eq!(f.audit().len(), 4);
}

#[test]
fn unknown_options_and_missing_values_exit_2_and_change_nothing() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let objects = populate(&keys, &f);
    let to = kid(keys.bob.key_id());
    for extra in [
        vec!["--to", to.as_str(), "--content-suit", "0x0001"],
        vec!["--to", "--format", "1"],
        vec!["--to", to.as_str(), "--signer"],
        vec!["--to", to.as_str(), "--reencrypt", "--reencrypt"],
        vec!["--to", to.as_str(), "stray"],
    ] {
        for sub in ["plan", "run"] {
            let out = f.post(sub, &extra);
            assert_eq!(out.status.code(), Some(2), "{sub} {extra:?}");
            assert!(
                !String::from_utf8_lossy(&out.stderr).is_empty(),
                "{sub} {extra:?}"
            );
        }
    }
    // Run-only options are not plan options.
    let out = f.post("plan", &["--to", &to, "--operator", "x"]);
    assert_eq!(out.status.code(), Some(2));
    for (name, bytes) in &objects {
        assert_eq!(&f.get(name), bytes, "{name}");
    }
    assert!(
        !f.store.join(".post-upgrade").exists(),
        "nothing was written"
    );
}

#[test]
fn unverifiable_source_signatures_are_not_re_signed() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    // Signed by a key the runner's key file does not hold.
    let rogue = SignerPrivateKey::generate(SignatureSuite::MlDsa87).expect("rogue");
    let mut p = keys.provider();
    p.add_signer_private_key(rogue.clone());
    let unverifiable = Encryptor::builder()
        .recipient(keys.dave.key_id().clone())
        .signer(rogue.key_id().clone())
        .build(&p)
        .expect("encryptor")
        .encrypt(&plaintext(7, 2000))
        .expect("encrypts");
    let verifiable = encrypt(&keys, &[&keys.dave], true, &plaintext(8, 2000));
    f.put("rogue.post", &unverifiable);
    f.put("sam.post", &verifiable);
    let to = kid(keys.alice.key_id());
    let sam = kid(keys.sam.key_id());

    let out = f.post("run", &["--to", &to, "--signer", &sam]);
    assert_eq!(out.status.code(), Some(1));
    let l = lines(&out);
    assert_eq!(result_of(&l, "rogue.post")["result"], "failed");
    assert!(
        result_of(&l, "rogue.post")["reason"]
            .as_str()
            .is_some_and(|r| r.contains("signature cannot be verified")),
        "{}",
        result_of(&l, "rogue.post")
    );
    assert_eq!(f.get("rogue.post"), unverifiable, "left unchanged");
    assert_eq!(result_of(&l, "sam.post")["result"], "upgraded");

    // Dropping is allowed, and says whether the dropped signature verified.
    let f2 = Fixture::new(&keys);
    f2.put("rogue.post", &unverifiable);
    f2.put("sam.post", &verifiable);
    let out = f2.post("run", &["--to", &to, "--drop-signatures"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let l = lines(&out);
    assert_eq!(
        result_of(&l, "rogue.post")["dropped_signature"],
        "not verified"
    );
    assert_eq!(result_of(&l, "sam.post")["dropped_signature"], "verified");
    let audit = f2.audit();
    let entry = audit
        .iter()
        .find(|e| e["path"] == "rogue.post")
        .expect("audit");
    assert_eq!(entry["dropped_signature"], "not verified");
}

#[test]
fn damaged_post_objects_are_unreadable_failures() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    populate(&keys, &f);
    let mut damaged = encrypt(&keys, &[&keys.dave], false, &plaintext(6, 100));
    damaged[6] = 0xff; // the content suite ID
    damaged[7] = 0xff;
    f.put("damaged.post", &damaged);
    let mut newer = encrypt(&keys, &[&keys.dave], false, &plaintext(6, 100));
    newer[5] = 9; // format_major 9
    f.put("newer.post", &newer);
    let to = kid(keys.bob.key_id());

    let out = f.post("plan", &["--to", &to]);
    assert_eq!(out.status.code(), Some(1));
    let l = lines(&out);
    assert_eq!(result_of(&l, "damaged.post")["status"], "unreadable");
    assert_eq!(result_of(&l, "newer.post")["status"], "unreadable");
    assert_eq!(result_of(&l, "notes.txt")["status"], "not-post");

    let out = f.post("run", &["--to", &to]);
    assert_eq!(out.status.code(), Some(1));
    let l = lines(&out);
    assert_eq!(result_of(&l, "damaged.post")["result"], "unreadable");
    assert_eq!(f.get("damaged.post"), damaged);
    assert_eq!(result_of(&l, "a.post")["result"], "upgraded");
    assert!(f.audit().iter().any(|e| e["path"] == "damaged.post"));
}

/// The host name the runner records in its lock.
fn hostname() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|h| h.trim().to_string())
}

#[test]
fn a_second_run_is_refused_while_the_lock_is_held() {
    let Some(host) = hostname() else {
        return; // stale-lock detection needs Linux /proc
    };
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let objects = populate(&keys, &f);
    let to = kid(keys.bob.key_id());
    let lock = f.store.join(".post-upgrade/lock");
    std::fs::create_dir_all(lock.parent().expect("dir")).expect("mkdir");
    // Held by a running process on this host (this test).
    std::fs::write(
        &lock,
        json!({ "pid": std::process::id(), "host": host, "started": "now" }).to_string(),
    )
    .expect("lock");
    let out = f.post("run", &["--to", &to]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("lock"));
    for (name, bytes) in &objects {
        assert_eq!(&f.get(name), bytes, "{name}");
    }
    // A lock left by a process that no longer runs is taken over.
    std::fs::write(
        &lock,
        json!({ "pid": 999_999_999u64, "host": host, "started": "then" }).to_string(),
    )
    .expect("lock");
    let out = f.post("run", &["--to", &to]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        lines(&out)
            .iter()
            .any(|l| l["note"].as_str().is_some_and(|n| n.contains("took over")))
    );
    assert!(!lock.exists(), "released at the end of the run");
}

#[test]
fn a_source_changed_before_the_rename_is_not_replaced() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let objects = populate(&keys, &f);
    let out = f.post(
        "run",
        &["--to", &kid(keys.bob.key_id()), "--test-touch-source"],
    );
    assert_eq!(out.status.code(), Some(1));
    let l = lines(&out);
    for (name, bytes) in &objects[..3] {
        assert_eq!(result_of(&l, name)["result"], "failed", "{name}");
        assert!(
            result_of(&l, name)["reason"]
                .as_str()
                .is_some_and(|r| r.contains("changed"))
        );
        assert_eq!(&f.get(name), bytes, "{name} replaced");
    }
    assert_eq!(f.temporaries(), 0);
}

#[test]
fn a_result_with_other_plaintext_fails_verification() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let objects = populate(&keys, &f);
    let out = f.post(
        "run",
        &["--to", &kid(keys.bob.key_id()), "--test-substitute"],
    );
    assert_eq!(out.status.code(), Some(1));
    let l = lines(&out);
    for (name, bytes) in &objects[..3] {
        assert!(
            result_of(&l, name)["reason"]
                .as_str()
                .is_some_and(|r| r.contains("plaintext differs")),
            "{name}: {}",
            result_of(&l, name)
        );
        assert_eq!(&f.get(name), bytes, "{name} replaced");
    }
}

/// Keys whose `kid`s start with `--` (key IDs starting 0xfb 0xe_), found once
/// by trying PSK identifiers and seeds. A `kid` is base64url, so about one key
/// in 4,096 is like this; the option parser once took such a value for a
/// missing one.
fn dash_keys() -> (RecipientPrivateKey, SignerPrivateKey) {
    let recipient = RecipientPrivateKey::from_seed_with_psk_identifier(
        WrapSuite::Mlkem1024P384Psk,
        &[0x2d; 32],
        b"kms/dash-2477",
    )
    .expect("recipient");
    let mut seed = [0u8; 32];
    seed[..4].copy_from_slice(&2862u32.to_be_bytes());
    let signer = SignerPrivateKey::from_seed(SignatureSuite::MlDsa87, &seed).expect("signer");
    (recipient, signer)
}

#[test]
fn kids_that_start_with_two_dashes_are_option_values() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let (recipient, signer) = dash_keys();
    let to = kid(recipient.key_id());
    let by = kid(signer.key_id());
    assert!(to.starts_with("--") && by.starts_with("--"), "{to} {by}");

    // Add both keys, and the recipient's PSK, to the fixture's key files.
    let psk = [0x3c; 48];
    let mut jwks: Value =
        serde_json::from_str(&std::fs::read_to_string(&f.jwks).expect("jwks")).expect("JSON");
    let list = jwks["keys"].as_array_mut().expect("keys");
    list.push(json!({
        "kty": "AKP",
        "alg": format!("post-W-0x{:04x}", recipient.suite().id()),
        "use": "enc",
        "pub": b64(recipient.public_key().encoded()),
        "priv": b64(recipient.seed()),
        "kid": to,
        "post_psk_id": b64(b"kms/dash-2477"),
    }));
    list.push(json!({
        "kty": "AKP",
        "alg": "ML-DSA-87",
        "use": "sig",
        "pub": b64(signer.public_key().encoded()),
        "priv": b64(signer.seed()),
        "kid": by,
    }));
    std::fs::write(&f.jwks, jwks.to_string()).expect("jwks");
    let mut psks: Value =
        serde_json::from_str(&std::fs::read_to_string(&f.psks).expect("psks")).expect("JSON");
    psks[&to] = Value::from(b64(&psk));
    std::fs::write(&f.psks, psks.to_string()).expect("psks");

    let pt = plaintext(9, 3000);
    f.put("a.post", &encrypt(&keys, &[&keys.dave], false, &pt));
    for sub in ["plan", "run"] {
        let out = f.post(sub, &["--to", &to, "--signer", &by]);
        assert!(
            out.status.success(),
            "{sub}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let upgraded = f.get("a.post");
    assert!(recipients_of(&upgraded) == vec![recipient.key_id().clone()]);
    let signature = Inspector::inspect(&upgraded).expect("inspects").signature;
    assert!(signature.is_some_and(|s| &s.key_id == signer.key_id()));
    let mut p = LocalKeyProvider::new();
    p.add_recipient_private_key(recipient.clone());
    p.add_pre_shared_key(
        recipient.key_id().clone(),
        PreSharedKey::new(&psk).expect("psk"),
    );
    p.add_signer_public_key(signer.public_key().clone());
    assert_eq!(Decryptor::new(p).decrypt(&upgraded).expect("decrypts"), pt);
}

/// Adds an S-0x0002 signer to the fixture's key file and gives its `kid`.
fn add_slh_dsa_signer(f: &Fixture) -> (SignerPrivateKey, String) {
    let tess = SignerPrivateKey::generate(SignatureSuite::SlhDsaShake256s).expect("tess");
    let by = kid(tess.key_id());
    let mut jwks: Value =
        serde_json::from_str(&std::fs::read_to_string(&f.jwks).expect("jwks")).expect("JSON");
    jwks["keys"].as_array_mut().expect("keys").push(json!({
        "kty": "AKP",
        "alg": "SLH-DSA-SHAKE-256s",
        "use": "sig",
        "pub": b64(tess.public_key().encoded()),
        "priv": b64(tess.seed()),
        "kid": by,
    }));
    std::fs::write(&f.jwks, jwks.to_string()).expect("jwks");
    (tess, by)
}

#[test]
fn signers_change_from_ml_dsa_to_slh_dsa_and_back() {
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    let (tess, by_tess) = add_slh_dsa_signer(&f);
    let by_sam = kid(keys.sam.key_id());
    let to = kid(keys.alice.key_id());
    let objects = [
        ("a.post", plaintext(1, 10_000)),
        ("nested/b.post", plaintext(2, 0)),
    ];
    for (name, pt) in &objects {
        f.put(name, &encrypt(&keys, &[&keys.dave], true, pt));
    }
    f.put("notes.txt", b"not an object");
    // Not signed by the run, so not in the note's count: a blocked object.
    #[cfg(unix)]
    {
        let linked = encrypt(&keys, &[&keys.dave], true, b"linked");
        std::fs::write(f.root.join("linked"), linked).expect("write");
        std::fs::hard_link(f.root.join("linked"), f.store.join("linked.post")).expect("link");
    }
    let suite_of = |name: &str| {
        Inspector::inspect(&f.get(name))
            .expect("inspects")
            .signature
            .expect("signed")
            .suite
    };
    let mut p = keys.provider();
    p.add_signer_public_key(tess.public_key().clone());
    let verified = |name: &str| {
        let object = f.get(name);
        let mut reader = Decryptor::new(&p).reader(&object[..]).expect("opens");
        let mut pt = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut pt).expect("reads");
        (pt, reader.verified_signer().cloned())
    };

    let args = ["--to", &to, "--signer", &by_tess];
    let out = f.post("plan", &args);
    assert!(out.status.success());
    assert!(out.stderr.is_empty(), "plan signs nothing");
    let summary = lines(&out).pop().expect("summary");
    let signed = if cfg!(unix) { 3 } else { 2 };
    assert_eq!(summary["summary"]["signature_suite"]["0x0001"], signed);

    // A damaged result is not put in place.
    let before = f.get("a.post");
    let mut corrupt = args.to_vec();
    corrupt.push("--test-corrupt");
    let out = f.post("run", &corrupt);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(f.get("a.post"), before);

    let out = f.post("run", &args);
    let blocked = i32::from(cfg!(unix));
    assert_eq!(out.status.code(), Some(blocked));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "note: signing with SLH-DSA-SHAKE-256s (S-0x0002) is slow: about a second for each \
         object; objects to sign: 2\n"
    );
    // Every line of standard output is still JSON, and the last the summary.
    assert_eq!(
        lines(&out).pop().expect("summary")["summary"]["upgraded"],
        2
    );
    for (name, pt) in &objects {
        assert_eq!(suite_of(name), SignatureSuite::SlhDsaShake256s, "{name}");
        assert_eq!(
            verified(name),
            (pt.clone(), Some(tess.key_id().clone())),
            "{name}"
        );
    }

    // At the target already: nothing is signed, so there is no note.
    let out = f.post("run", &args);
    assert_eq!(out.status.code(), Some(blocked));
    assert!(out.stderr.is_empty());
    assert_eq!(result_of(&lines(&out), "a.post")["result"], "unchanged");

    // A damaged S-0x0002 source is not re-signed.
    let good = f.get("a.post");
    let mut damaged = good.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 0x01;
    f.put("a.post", &damaged);
    let out = f.post("run", &["--to", &to, "--signer", &by_sam]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stderr.is_empty(), "no note for an ML-DSA-87 signer");
    assert_eq!(result_of(&lines(&out), "a.post")["result"], "failed");
    assert_eq!(f.get("a.post"), damaged);

    // Back to ML-DSA-87.
    f.put("a.post", &good);
    let out = f.post("run", &["--to", &to, "--signer", &by_sam]);
    assert_eq!(out.status.code(), Some(blocked));
    assert!(out.stderr.is_empty());
    for (name, pt) in &objects {
        assert_eq!(suite_of(name), SignatureSuite::MlDsa87, "{name}");
        assert_eq!(
            verified(name),
            (pt.clone(), Some(keys.sam.key_id().clone())),
            "{name}"
        );
    }
    assert_eq!(f.temporaries(), 0);
}

/// Everything under `dir`, with the contents of files and the targets of
/// links: what a refused run must leave as it was.
#[cfg(unix)]
fn snapshot(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).expect("read_dir") {
        let path = e.expect("entry").path();
        let ty = std::fs::symlink_metadata(&path).expect("meta").file_type();
        let what = if ty.is_dir() {
            out.extend(snapshot(&path));
            "directory".to_string()
        } else if ty.is_symlink() {
            format!("link to {:?}", std::fs::read_link(&path).expect("link"))
        } else if ty.is_file() {
            hex(&std::fs::read(&path).expect("read"))
        } else {
            "special".to_string()
        };
        out.push((path, what));
    }
    out.sort();
    out
}

/// Runs `command`, killing it if it hangs.
#[cfg(unix)]
fn output_within_a_minute(mut command: Command) -> Output {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("runs post");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while child.try_wait().expect("waits").is_none() {
        if std::time::Instant::now() > deadline {
            child.kill().expect("kill");
            panic!("the run hangs");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    child.wait_with_output().expect("output")
}

/// Runs an upgrade that must be refused with `why`, changing nothing.
#[cfg(unix)]
fn assert_refused(f: &Fixture, args: &[&str], why: &str) {
    let before = snapshot(&f.root);
    let out = output_within_a_minute(f.command("run", args));
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(2), "{why}: {stderr}");
    assert!(
        stderr.starts_with("post: ") && stderr.contains(why),
        "want {why:?}: {stderr}"
    );
    assert_eq!(snapshot(&f.root), before, "{why}: something changed");
}

#[cfg(unix)]
#[test]
fn a_state_directory_that_is_not_a_directory_is_refused() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    populate(&keys, &f);
    f.put(".a.post.post-upgrade-tmp-999-0", b"partial");
    let to = kid(keys.bob.key_id());
    let state = f.store.join(".post-upgrade");
    let outside = f.root.join("outside");
    std::fs::create_dir(&outside).expect("mkdir");

    for target in [outside, f.root.join("absent")] {
        symlink(&target, &state).expect("symlink");
        assert_refused(&f, &["--to", &to], ".post-upgrade is a symbolic link");
        std::fs::remove_file(&state).expect("remove");
    }
    std::fs::write(&state, b"x").expect("write");
    assert_refused(&f, &["--to", &to], ".post-upgrade is not a directory");
    std::fs::remove_file(&state).expect("remove");

    // A new one is private; one made by an earlier version is used as it is.
    let mode = || {
        std::fs::metadata(&state)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777
    };
    assert!(f.post("run", &["--to", &to]).status.success());
    assert_eq!(mode(), 0o700);
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(f.post("run", &["--to", &to]).status.success());
    assert_eq!(mode(), 0o755);
}

#[cfg(unix)]
#[test]
fn state_files_that_are_links_or_special_are_refused() {
    use std::os::unix::fs::symlink;
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    populate(&keys, &f);
    f.put(".a.post.post-upgrade-tmp-999-0", b"partial");
    let to = kid(keys.bob.key_id());
    let outside = f.root.join("outside");
    // As a lock this would be stale, and taken over.
    let stale = json!({ "pid": 999_999_999u64, "host": hostname(), "started": "then" });
    std::fs::write(&outside, format!("{stale}\n")).expect("write");
    let state = f.store.join(".post-upgrade");
    std::fs::create_dir(&state).expect("mkdir");

    for name in ["lock", "journal.jsonl", "audit.jsonl"] {
        let path = state.join(name);
        for target in [outside.clone(), f.root.join("absent")] {
            symlink(&target, &path).expect("symlink");
            assert_refused(&f, &["--to", &to], &format!("{name} is a symbolic link"));
            std::fs::remove_file(&path).expect("remove");
        }
        std::fs::hard_link(&outside, &path).expect("link");
        assert_refused(&f, &["--to", &to], &format!("{name} has 2 hard links"));
        std::fs::remove_file(&path).expect("remove");

        std::fs::create_dir(&path).expect("mkdir");
        assert_refused(&f, &["--to", &to], &format!("{name} is not a regular file"));
        std::fs::remove_dir(&path).expect("remove");

        let made = Command::new("mkfifo").arg(&path).status().expect("mkfifo");
        assert!(made.success());
        assert_refused(&f, &["--to", &to], &format!("{name} is not a regular file"));
        std::fs::remove_file(&path).expect("remove");
    }
    let out = f.post("run", &["--to", &to]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn an_audit_log_is_checked_only_inside_the_store() {
    use std::os::unix::fs::symlink;
    let keys = Keys::new();
    let f = Fixture::new(&keys);
    populate(&keys, &f);
    let to = kid(keys.bob.key_id());
    let text = |p: &Path| p.to_str().expect("utf-8").to_string();
    let outside = f.root.join("outside");
    std::fs::create_dir(&outside).expect("mkdir");
    let log = outside.join("audit.jsonl");
    std::fs::write(&log, b"").expect("write");

    // A link in the store, directly, through `..`, and through a directory
    // elsewhere that leads into the store.
    symlink(&log, f.store.join("log")).expect("symlink");
    symlink(&f.store, f.root.join("way-in")).expect("symlink");
    for path in [
        f.store.join("log"),
        f.store.join("nested/../log"),
        f.root.join("way-in/log"),
    ] {
        let args = ["--to", &to, "--audit-log", &text(&path)];
        assert_refused(&f, &args, "log is a symbolic link");
    }
    // A directory in the store that leads out of it.
    symlink(&outside, f.store.join("logs")).expect("symlink");
    for path in [
        f.store.join("logs/audit.jsonl"),
        f.store.join("logs/new/audit.jsonl"),
    ] {
        let args = ["--to", &to, "--audit-log", &text(&path)];
        assert_refused(&f, &args, "logs is a symbolic link");
    }

    // Outside the store, the operator's links are followed; `..` may lead
    // there from the store; and a plain file in the store is fine.
    symlink(&log, f.root.join("link")).expect("symlink");
    let size = |p: &Path| std::fs::metadata(p).map_or(0, |m| m.len());
    for (path, real) in [
        (f.root.join("link"), log.clone()),
        (f.store.join("../outside/other"), outside.join("other")),
        (f.store.join("new/dir/log"), f.store.join("new/dir/log")),
        (f.root.join("way-in/plain"), f.store.join("plain")),
    ] {
        let before = size(&real);
        let out = f.post(
            "run",
            &["--to", &to, "--reencrypt", "--audit-log", &text(&path)],
        );
        assert!(
            out.status.success(),
            "{}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(size(&real) > before, "{}", path.display());
    }
}
