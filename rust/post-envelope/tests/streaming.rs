// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Streaming behaviour through the public API: short reads and `Interrupted`
//! errors, body mutations read in small pieces, errors from the input, and
//! sinks that fail part-way. Adapted from the independent review's tests.

use post_envelope::*;
use std::io::{self, Read, Write};

const CHUNK: usize = 4096;
const WIRE_CHUNK: usize = CHUNK + 16;

fn setup(sign: bool) -> (LocalKeyProvider, Encryptor) {
    let k = RecipientPrivateKey::generate(WrapSuite::Mlkem1024Base).unwrap();
    let s = SignerPrivateKey::generate(SignatureSuite::MlDsa87).unwrap();
    let mut p = LocalKeyProvider::new();
    p.add_recipient_private_key(k.clone());
    p.add_signer_private_key(s.clone());
    let mut b = Encryptor::builder()
        .recipient(k.key_id().clone())
        .chunk_size_exp(12);
    if sign {
        b = b.signer(s.key_id().clone());
    }
    let e = b.build(&p).unwrap();
    (p, e)
}

fn plaintext(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 % 251) as u8).collect()
}

/// A source with pseudo-random short reads and `Interrupted` errors, and
/// optionally one other error once `fail_at` bytes have been read.
struct Chaos<'a> {
    data: &'a [u8],
    pos: usize,
    state: u64,
    fail_at: Option<usize>,
    failed: bool,
}

impl<'a> Chaos<'a> {
    fn new(data: &'a [u8], seed: u64, fail_at: Option<usize>) -> Chaos<'a> {
        Chaos {
            data,
            pos: 0,
            state: seed,
            fail_at,
            failed: false,
        }
    }
}

impl Read for Chaos<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.state = self
            .state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let r = (self.state >> 33) as usize;
        if r.is_multiple_of(5) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if let Some(f) = self.fail_at
            && self.pos >= f
            && !self.failed
        {
            self.failed = true;
            return Err(io::Error::other("input failed"));
        }
        let n = (1 + r % 7000)
            .min(buf.len())
            .min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Reads to the end in 1000-byte pieces. On success the plaintext must equal
/// `expect`; on an error, what was released must be a prefix of `expect`,
/// and three more reads must each fail.
fn drain<R: Read>(r: &mut DecryptingReader<R>, expect: &[u8]) -> Result<(), io::Error> {
    let mut got = Vec::new();
    let mut buf = [0u8; 1000];
    loop {
        match r.read(&mut buf) {
            Ok(0) => {
                assert_eq!(got, expect);
                assert!(r.is_complete());
                return Ok(());
            }
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                assert!(expect.starts_with(&got), "released a non-prefix");
                for _ in 0..3 {
                    assert!(
                        r.read(&mut buf).is_err(),
                        "a read after an error did not fail"
                    );
                }
                assert!(!r.is_complete());
                return Err(e);
            }
        }
    }
}

#[test]
fn short_reads_and_interruptions() {
    for sign in [false, true] {
        let (p, e) = setup(sign);
        for len in [0usize, 1, 4095, 4096, 4097, 8192, 8193, 12288, 20000] {
            let pt = plaintext(len);
            let obj = e.encrypt(&pt).unwrap();
            for seed in 0..5u64 {
                let mut r = Decryptor::new(&p)
                    .reader(Chaos::new(&obj, seed, None))
                    .unwrap();
                drain(&mut r, &pt).unwrap_or_else(|e| panic!("len {len} signed {sign}: {e}"));
            }
        }
    }
}

#[test]
fn body_mutations_read_in_small_pieces() {
    for sign in [false, true] {
        let (p, e) = setup(sign);
        let pt = plaintext(3 * CHUNK + 17);
        let obj = e.encrypt(&pt).unwrap();
        let hl = Inspector::inspect(&obj).unwrap().header_length;
        let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
        for cut in (hl..obj.len()).step_by(3) {
            cases.push((format!("cut at {cut}"), obj[..cut].to_vec()));
        }
        for extra in [1usize, 15, 16, 17, 4096, 4112, 5000] {
            let mut o = obj.clone();
            o.extend(std::iter::repeat_n(0xaa, extra));
            cases.push((format!("{extra} extra bytes"), o));
        }
        let mut o = obj.clone();
        o.extend_from_slice(&obj[hl..hl + WIRE_CHUNK]);
        cases.push(("first chunk repeated at the end".into(), o));
        let mut o = obj[..hl].to_vec();
        o.extend_from_slice(&obj[hl + WIRE_CHUNK..]);
        cases.push(("first chunk dropped".into(), o));
        let mut o = obj[..hl + WIRE_CHUNK].to_vec();
        o.extend_from_slice(&obj[hl + 2 * WIRE_CHUNK..]);
        cases.push(("second chunk dropped".into(), o));
        let mut o = obj.clone();
        o[hl..hl + WIRE_CHUNK].copy_from_slice(&obj[hl + WIRE_CHUNK..hl + 2 * WIRE_CHUNK]);
        o[hl + WIRE_CHUNK..hl + 2 * WIRE_CHUNK].copy_from_slice(&obj[hl..hl + WIRE_CHUNK]);
        cases.push(("first two chunks swapped".into(), o));
        for (name, o) in cases {
            for seed in 0..2u64 {
                let mut r = Decryptor::new(&p)
                    .reader(Chaos::new(&o, seed, None))
                    .unwrap();
                let err =
                    drain(&mut r, &pt).expect_err(&format!("{name}, signed {sign}: accepted"));
                assert_eq!(Error::from_io(&err), Some(Error::Authentication), "{name}");
            }
            assert_eq!(
                Decryptor::new(&p).decrypt(&o),
                Err(Error::Authentication),
                "{name}"
            );
        }
    }
}

#[test]
fn an_input_error_ends_the_stream() {
    let (p, e) = setup(false);
    let pt = plaintext(5 * CHUNK);
    let obj = e.encrypt(&pt).unwrap();
    let hl = Inspector::inspect(&obj).unwrap().header_length;
    // The input fails once after the first chunk, then would continue: the
    // reader must not resume and must never report completion.
    let mut r = Decryptor::new(&p)
        .reader(Chaos::new(&obj, 3, Some(hl + WIRE_CHUNK)))
        .unwrap();
    let err = drain(&mut r, &pt).expect_err("the input error was ignored");
    assert_eq!(err.kind(), io::ErrorKind::Other);
    assert_eq!(
        Error::from_io(&err),
        None,
        "an input error is not one of the four"
    );
}

/// A sink that accepts at most `limit` bytes in total.
struct Limited<'a> {
    out: &'a mut Vec<u8>,
    limit: usize,
}

impl Write for Limited<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.out.len() + b.len() > self.limit {
            return Err(io::Error::other("sink full"));
        }
        self.out.extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_failing_sink_never_yields_a_readable_object() {
    for sign in [false, true] {
        let (p, e) = setup(sign);
        let pt = plaintext(4 * CHUNK + 5);
        let full_length = e.encrypt(&pt).unwrap().len();
        for limit in (0..full_length).step_by(97) {
            let mut out = Vec::new();
            if let Ok(mut w) = e.writer(Limited {
                out: &mut out,
                limit,
            }) {
                if w.write_all(&pt).is_ok() {
                    assert!(w.finish().is_err(), "limit {limit}: finish succeeded");
                } else {
                    assert!(w.write(b"x").is_err(), "limit {limit}: write after failure");
                    assert!(w.finish().is_err(), "limit {limit}: finish after failure");
                }
            }
            assert!(
                Decryptor::new(&p).decrypt(&out).is_err(),
                "limit {limit}, signed {sign}: a partial object decrypted"
            );
        }
        // Dropped without finish(): never a readable object.
        for n in [0usize, CHUNK, 4 * CHUNK + 5] {
            let mut out = Vec::new();
            {
                let mut w = e.writer(&mut out).unwrap();
                w.write_all(&pt[..n]).unwrap();
            }
            assert!(
                Decryptor::new(&p).decrypt(&out).is_err(),
                "dropped after {n} bytes"
            );
        }
    }
}
