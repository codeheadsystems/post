// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! The key schedule of spec section 6 and the key IDs of section 8.2.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(crate) const LABEL_STANZA: &[u8] = b"post/stanza";
pub(crate) const LABEL_BODY: &[u8] = b"post/body";
pub(crate) const LABEL_KEY_ID: &[u8] = b"post/key-id";

/// Key ID kinds (spec section 8.2).
pub(crate) const KIND_RECIPIENT: u8 = 0x01;
pub(crate) const KIND_SIGNER: u8 = 0x02;

pub(crate) fn sha384(data: &[u8]) -> [u8; 48] {
    Sha384::digest(data).into()
}

/// `"post/<major>/header"`.
pub(crate) fn header_label(major: u16) -> Vec<u8> {
    format!("post/{major}/header").into_bytes()
}

/// `"post/<major>/signature"`: the ML-DSA context string.
pub(crate) fn signature_context(major: u16) -> Vec<u8> {
    format!("post/{major}/signature").into_bytes()
}

/// `OC = u16(content_suite_id) || object_id || u8(chunk_size_exp)`.
pub(crate) fn object_context(
    content_suite_id: u16,
    object_id: &[u8; 32],
    chunk_size_exp: u8,
) -> [u8; 35] {
    let mut oc = [0u8; 35];
    oc[..2].copy_from_slice(&content_suite_id.to_be_bytes());
    oc[2..34].copy_from_slice(object_id);
    oc[34] = chunk_size_exp;
    oc
}

/// `info = "post/stanza" || H_OC`.
pub(crate) fn stanza_info(h_oc: &[u8; 48]) -> Vec<u8> {
    let mut info = Vec::with_capacity(LABEL_STANZA.len() + 48);
    info.extend_from_slice(LABEL_STANZA);
    info.extend_from_slice(h_oc);
    info
}

/// `aad = u16(wrap_suite_id) || key_id`.
pub(crate) fn stanza_aad(wrap_suite_id: u16, key_id: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(2 + key_id.len());
    aad.extend_from_slice(&wrap_suite_id.to_be_bytes());
    aad.extend_from_slice(key_id);
    aad
}

fn hkdf_sha384(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha384>::new(Some(salt), ikm)
        .expand(info, out)
        .expect("HKDF-SHA-384 output lengths here are at most 48 bytes");
}

/// `K_hdr = HKDF-SHA-384(salt = object_id, IKM = DEK, info = "post/<major>/header", L)`.
pub(crate) fn header_key(
    dek: &[u8],
    object_id: &[u8; 32],
    major: u16,
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut k = Zeroizing::new(vec![0u8; len]);
    hkdf_sha384(object_id, dek, &header_label(major), &mut k);
    k
}

/// `HMAC-SHA-384(K_hdr, data)`.
pub(crate) fn header_mac(k_hdr: &[u8], data: &[u8]) -> [u8; 48] {
    let mut mac =
        <Hmac<Sha384> as KeyInit>::new_from_slice(k_hdr).expect("HMAC takes keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Constant-time comparison of the header MAC (spec section 6.5).
pub(crate) fn header_mac_matches(k_hdr: &[u8], data: &[u8], expected: &[u8]) -> bool {
    let computed = header_mac(k_hdr, data);
    computed.len() == expected.len() && bool::from(computed.ct_eq(expected))
}

/// `K_body = HKDF-SHA-384(salt = object_id, IKM = DEK, info = "post/body" || u16(content_suite_id), L)`.
pub(crate) fn body_key(
    dek: &[u8],
    object_id: &[u8; 32],
    content_suite_id: u16,
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut info = Vec::with_capacity(LABEL_BODY.len() + 2);
    info.extend_from_slice(LABEL_BODY);
    info.extend_from_slice(&content_suite_id.to_be_bytes());
    let mut k = Zeroizing::new(vec![0u8; len]);
    hkdf_sha384(object_id, dek, &info, &mut k);
    k
}

/// `nonce_i = u88(i) || u8(final)`.
pub(crate) fn chunk_nonce(index: u64, is_final: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&index.to_be_bytes());
    n[11] = u8::from(is_final);
    n
}

/// `key_id = SHA-384("post/key-id" || u8(kind) || u16(suite_id) || u16(len(pk)) || pk
///                   || u8(len(psk_identifier)) || psk_identifier)[0:32]`.
pub(crate) fn key_id(
    kind: u8,
    suite_id: u16,
    public_key: &[u8],
    psk_identifier: &[u8],
) -> [u8; 32] {
    let pk_len = u16::try_from(public_key.len()).expect("public keys are shorter than 64 KiB");
    let psk_len =
        u8::try_from(psk_identifier.len()).expect("PSK identifiers are at most 255 bytes");
    let mut h = Sha384::new();
    h.update(LABEL_KEY_ID);
    h.update([kind]);
    h.update(suite_id.to_be_bytes());
    h.update(pk_len.to_be_bytes());
    h.update(public_key);
    h.update([psk_len]);
    h.update(psk_identifier);
    let full: [u8; 48] = h.finalize().into();
    let mut id = [0u8; 32];
    id.copy_from_slice(&full[..32]);
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The keyed HMAC state behind K_hdr and the HKDF PRK behind K_body and
    /// K_hdr must erase themselves on drop (spec section 6.8). Both
    /// `Hmac<Sha384>` and `Hkdf<Sha384>` keep that state in two SHA-384 block
    /// cores (inner and outer), which erase themselves on drop only with the
    /// `zeroize` feature of `sha2`; this fails to compile if it is lost.
    #[test]
    fn keyed_hash_state_zeroizes_on_drop() {
        fn zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        zeroize_on_drop::<<Sha384 as hmac::digest::block_api::EagerHash>::Core>();
        zeroize_on_drop::<Sha384>();
    }

    #[test]
    fn labels_match_the_spec_hex() {
        // Spec section 6.1.
        assert_eq!(crate::util::hex(LABEL_STANZA), "706f73742f7374616e7a61");
        assert_eq!(crate::util::hex(LABEL_BODY), "706f73742f626f6479");
        assert_eq!(
            crate::util::hex(&header_label(0)),
            "706f73742f302f686561646572"
        );
        assert_eq!(
            crate::util::hex(&signature_context(0)),
            "706f73742f302f7369676e6174757265"
        );
        assert_eq!(crate::util::hex(LABEL_KEY_ID), "706f73742f6b65792d6964");
    }

    #[test]
    fn nonce_layout() {
        assert_eq!(
            crate::util::hex(&chunk_nonce(0, false)),
            "000000000000000000000000"
        );
        assert_eq!(
            crate::util::hex(&chunk_nonce(1, true)),
            "000000000000000000000101"
        );
        assert_eq!(
            crate::util::hex(&chunk_nonce(0xffff_ffff, false)),
            "00000000000000ffffffff00"
        );
    }
}
