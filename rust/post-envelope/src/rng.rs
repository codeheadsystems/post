// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Every random value the library uses comes through [`Randomness`]
//! (ADR 0023): the DEK, `object_id`, HPKE encapsulation randomness and
//! signing randomness (ML-DSA `rnd`, SLH-DSA `opt_rand`).
//!
//! Outside tests the only variant is the operating system's RNG. The
//! scripted variant, which replays a vector's inputs, exists only under
//! `#[cfg(test)]`, so no build of the published crate can select it.

use core::convert::Infallible;
use rand_core::{TryCryptoRng, TryRng};

/// Fills `out` from the operating system's RNG. A failing OS RNG leaves no
/// safe way to continue, so this panics, as the `hpke` crate's own system RNG
/// does.
fn os_fill(out: &mut [u8]) {
    getrandom::fill(out).expect("post: the operating system's random number generator failed");
}

/// An RNG handed to a provider (`hpke`, `ml-dsa`) for one operation.
pub(crate) struct DrawRng {
    kind: DrawKind,
}

enum DrawKind {
    Os,
    #[cfg(test)]
    Replay {
        buf: Vec<u8>,
        pos: usize,
    },
}

impl TryRng for DrawRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        match &mut self.kind {
            DrawKind::Os => os_fill(dest),
            #[cfg(test)]
            DrawKind::Replay { buf, pos } => {
                let end = *pos + dest.len();
                assert!(
                    end <= buf.len(),
                    "test randomness: replayed value exhausted"
                );
                dest.copy_from_slice(&buf[*pos..end]);
                *pos = end;
            }
        }
        Ok(())
    }
}

impl TryCryptoRng for DrawRng {}

/// The randomness source of one operation.
pub(crate) struct Randomness {
    kind: Kind,
}

enum Kind {
    Os,
    #[cfg(test)]
    Scripted(scripted::Scripted),
}

impl Randomness {
    /// The operating system's RNG: the only source outside tests.
    pub(crate) const fn os() -> Randomness {
        Randomness { kind: Kind::Os }
    }

    /// Fills `out` with a fresh random value (`object_id`, DEK).
    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        match &mut self.kind {
            Kind::Os => os_fill(out),
            #[cfg(test)]
            Kind::Scripted(s) => s.fill(out),
        }
    }

    /// The RNG for one HPKE encapsulation (`ikmE`).
    pub(crate) fn encapsulation(&mut self) -> DrawRng {
        match &mut self.kind {
            Kind::Os => DrawRng { kind: DrawKind::Os },
            #[cfg(test)]
            Kind::Scripted(s) => s.encapsulation(),
        }
    }

    /// The RNG for one signature: the 32-byte `rnd` of FIPS 204 or `opt_rand`
    /// of FIPS 205.
    pub(crate) fn signing(&mut self) -> DrawRng {
        match &mut self.kind {
            Kind::Os => DrawRng { kind: DrawKind::Os },
            #[cfg(test)]
            Kind::Scripted(s) => s.signing(),
        }
    }
}

#[cfg(test)]
pub(crate) mod scripted {
    //! Test-only replay of a vector's recorded inputs.

    use super::{DrawKind, DrawRng, Kind, Randomness};
    use std::collections::VecDeque;

    pub(crate) struct Scripted {
        bytes: VecDeque<Vec<u8>>,
        ikme: VecDeque<Vec<u8>>,
    }

    impl Scripted {
        fn pop(queue: &mut VecDeque<Vec<u8>>, what: &str) -> Vec<u8> {
            queue
                .pop_front()
                .unwrap_or_else(|| panic!("test randomness: no {what} left in the script"))
        }

        pub(super) fn fill(&mut self, out: &mut [u8]) {
            let v = Self::pop(&mut self.bytes, "value");
            assert_eq!(
                v.len(),
                out.len(),
                "test randomness: scripted value has the wrong length"
            );
            out.copy_from_slice(&v);
        }

        pub(super) fn encapsulation(&mut self) -> DrawRng {
            DrawRng {
                kind: DrawKind::Replay {
                    buf: Self::pop(&mut self.ikme, "ikmE"),
                    pos: 0,
                },
            }
        }

        pub(super) fn signing(&mut self) -> DrawRng {
            let buf = Self::pop(&mut self.bytes, "signature rnd");
            assert_eq!(
                buf.len(),
                32,
                "test randomness: signature rnd must be 32 bytes"
            );
            DrawRng {
                kind: DrawKind::Replay { buf, pos: 0 },
            }
        }
    }

    impl Randomness {
        /// Replays `bytes` (in draw order: `object_id`, DEK, signature
        /// `rnd`) and one `ikmE` per encapsulation, in stanza wire order.
        pub(crate) fn scripted(bytes: Vec<Vec<u8>>, ikme: Vec<Vec<u8>>) -> Randomness {
            Randomness {
                kind: Kind::Scripted(Scripted {
                    bytes: bytes.into(),
                    ikme: ikme.into(),
                }),
            }
        }
    }
}
