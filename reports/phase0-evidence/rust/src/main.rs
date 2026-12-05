// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT
//
// Scratch harness: verify that HPKE encapsulation in `hpke` (rozbb) and `hpke-rs` (libcrux)
// can be derandomized from OUTSIDE the crate with a replay RNG that yields ikmE.
use rand_core::{TryCryptoRng, TryRng};
use std::convert::Infallible;

#[derive(Clone)]
struct Replay { buf: Vec<u8> }
impl TryRng for Replay {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> { rand_core::utils::next_word_via_fill(self) }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> { rand_core::utils::next_word_via_fill(self) }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        assert!(dest.len() <= self.buf.len(), "replay RNG exhausted");
        let rest = self.buf.split_off(dest.len());
        dest.copy_from_slice(&self.buf);
        self.buf = rest;
        Ok(())
    }
}
impl TryCryptoRng for Replay {}

fn h(v: &serde_json::Value, k: &str) -> Vec<u8> { hex::decode(v[k].as_str().unwrap_or("")).unwrap() }

fn rozbb<K: hpke::Kem>(tv: &serde_json::Value, psk: Option<(&[u8], &[u8])>) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use hpke::{Deserializable, Serializable, OpModeS, PskBundle, aead::AesGcm256, kdf::HkdfSha384};
    let pk = K::PublicKey::from_bytes(&h(tv, "pkRm")).unwrap();
    let mode = match psk { None => OpModeS::Base, Some((p, id)) => OpModeS::Psk(PskBundle::new(p, id).unwrap()) };
    let mut rng = Replay { buf: h(tv, "ikmE") };
    let (enc, mut ctx) = hpke::setup_sender_with_rng::<AesGcm256, HkdfSha384, K>(&mode, &pk, &h(tv, "info"), &mut rng).unwrap();
    let e0 = &tv["encryptions"][0];
    let ct = ctx.seal(&h(e0, "pt"), &h(e0, "aad")).unwrap();
    let mut exp = vec![0u8; 32];
    ctx.export(&h(&tv["exports"][0], "exporter_context"), &mut exp).unwrap();
    (enc.to_bytes().to_vec(), ct, exp)
}

fn hpkers(kem: hpke_rs_crypto::types::KemAlgorithm, tv: &serde_json::Value, psk: Option<(&[u8], &[u8])>) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use hpke_rs::{Hpke, Mode, HpkePublicKey};
    use hpke_rs_crypto::types::{KdfAlgorithm, AeadAlgorithm};
    use hpke_rs_libcrux::HpkeLibcrux;
    let mode = if psk.is_some() { Mode::Psk } else { Mode::Base };
    let mut hp = Hpke::<HpkeLibcrux<Replay>>::new_with_rng(mode, kem, KdfAlgorithm::HkdfSha384, AeadAlgorithm::Aes256Gcm, Replay { buf: h(tv, "ikmE") });
    let pk = HpkePublicKey::new(h(tv, "pkRm"));
    let (enc, mut ctx) = hp.setup_sender(&pk, &h(tv, "info"), psk.map(|p| p.0), psk.map(|p| p.1), None).unwrap();
    let e0 = &tv["encryptions"][0];
    let ct = ctx.seal(&h(e0, "aad"), &h(e0, "pt")).unwrap();
    let exp = ctx.export(&h(&tv["exports"][0], "exporter_context"), 32).unwrap();
    (enc, ct, exp)
}

fn main() {
    use hpke_rs_crypto::types::KemAlgorithm;
    for path in std::env::args().skip(1) {
        let vs: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        for tv in &vs {
            let (kem, kdf, aead, mode) = (tv["kem_id"].as_u64().unwrap(), tv["kdf_id"].as_u64().unwrap(), tv["aead_id"].as_u64().unwrap(), tv["mode"].as_u64().unwrap());
            if !((kem == 0x42 || kem == 0x51) && kdf == 2 && aead == 2) { continue; }
            let want = (h(tv, "enc"), h(&tv["encryptions"][0], "ct"), h(&tv["exports"][0], "exported_value"));
            let psk_v = (h(tv, "psk"), h(tv, "psk_id"));
            let psk = if mode == 1 { Some((psk_v.0.as_slice(), psk_v.1.as_slice())) } else { None };
            let r = if kem == 0x42 { rozbb::<hpke::kem::MlKem1024>(tv, psk) } else { rozbb::<hpke::kem::MlKem1024P384>(tv, psk) };
            let s = hpkers(if kem == 0x42 { KemAlgorithm::MlKem1024 } else { KemAlgorithm::MlKem1024P384 }, tv, psk);
            let exp_len = tv["exports"][0]["L"].as_u64().unwrap() as usize;
            let chk = |g: &(Vec<u8>, Vec<u8>, Vec<u8>)| g.0 == want.0 && g.1 == want.1 && g.2[..exp_len] == want.2[..];
            println!("{path}: mode {mode} kem 0x{kem:04x} ikmE {}B -> hpke(rozbb) match={} hpke-rs(libcrux) match={}", h(tv, "ikmE").len(), chk(&r), chk(&s));
        }
    }
    // PSK cross-check between the two crates (no published PQ PSK vectors exist).
    let vs: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(std::env::args().nth(1).unwrap()).unwrap()).unwrap();
    let psk = [0x5au8; 32]; let psk_id = b"psk-id-cross-check";
    for tv in vs.iter().filter(|t| (t["kem_id"] == 0x42 || t["kem_id"] == 0x51) && t["kdf_id"] == 2 && t["aead_id"] == 2) {
        let kem = tv["kem_id"].as_u64().unwrap();
        let r = if kem == 0x42 { rozbb::<hpke::kem::MlKem1024>(tv, Some((&psk, psk_id))) } else { rozbb::<hpke::kem::MlKem1024P384>(tv, Some((&psk, psk_id))) };
        let s = hpkers(if kem == 0x42 { KemAlgorithm::MlKem1024 } else { KemAlgorithm::MlKem1024P384 }, tv, Some((&psk, psk_id)));
        println!("PSK-mode cross-check kem 0x{kem:04x}: enc equal={} ct equal={} export equal={}", r.0 == s.0, r.1 == s.1, r.2 == s.2); println!("PSKHEX {kem} {} {} {}", hex::encode(&r.0[..16]), hex::encode(&r.1), hex::encode(&r.2));
    }
}
