// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Body chunks (spec section 6.6): AES-256-GCM under `K_body`, nonce
//! `u88(i) || u8(final)`, associated data `H_OC`.

use crate::keyschedule::chunk_nonce;
use aes_gcm::aead::Aead;
use aes_gcm::aead::Payload;
use aes_gcm::{Aes256Gcm, KeyInit};

/// The body cipher of one object. The `aes` key schedule is zeroized on drop.
pub(crate) struct ChunkCipher {
    aead: Aes256Gcm,
    h_oc: [u8; 48],
}

impl ChunkCipher {
    pub(crate) fn new(k_body: &[u8], h_oc: [u8; 48]) -> ChunkCipher {
        ChunkCipher {
            aead: Aes256Gcm::new_from_slice(k_body).expect("K_body is 32 bytes"),
            h_oc,
        }
    }

    /// `ciphertext || tag` for chunk `index`.
    pub(crate) fn seal(&self, index: u64, is_final: bool, plaintext: &[u8]) -> Vec<u8> {
        let nonce = chunk_nonce(index, is_final);
        self.aead
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plaintext,
                    aad: &self.h_oc,
                },
            )
            .expect("AES-GCM encryption of a chunk cannot fail")
    }

    /// The plaintext of chunk `index`, or `None` if the tag does not verify
    /// (compared in constant time by `aes-gcm`). The plaintext is erased when
    /// dropped.
    pub(crate) fn open(
        &self,
        index: u64,
        is_final: bool,
        chunk: &[u8],
    ) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let nonce = chunk_nonce(index, is_final);
        self.aead
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: chunk,
                    aad: &self.h_oc,
                },
            )
            .ok()
            .map(zeroize::Zeroizing::new)
    }
}
