// NONOS Operating System (AGPL-3.0-or-later)

//! Keccak-256: the Merkle hash of `merkle.rs` and the transcript of
//! `transcript.rs`, behind the `Hash` interface.

use super::{Challenger, Hash};
use crate::fp::Fp;
use crate::fp3::Fp3;
use crate::merkle::Digest;
use crate::transcript::Transcript;

pub struct Keccak;

impl Hash for Keccak {
    type Challenger = Transcript;
    fn leaf(row: &[Fp]) -> Digest {
        crate::merkle::leaf(row)
    }
    fn node(children: &[Digest]) -> Digest {
        crate::merkle::node(children)
    }
}

/// Keccak-256 cut to its first 25 bytes for leaves and nodes: 200 bits, so
/// 100 bits against collisions, which is what binds a Merkle commitment. The
/// last seven bytes of every digest are zero and never sent; the transcript
/// is Keccak-256's own.
pub struct Keccak25;

fn cut(mut d: Digest) -> Digest {
    d[Keccak25::DIGEST_BYTES..].fill(0);
    d
}

impl Hash for Keccak25 {
    type Challenger = Transcript;
    const DIGEST_BYTES: usize = 25;
    fn leaf(row: &[Fp]) -> Digest {
        cut(crate::merkle::leaf(row))
    }
    fn node(children: &[Digest]) -> Digest {
        cut(crate::merkle::node(children))
    }
}

impl Challenger for Transcript {
    fn new(label: &[u8]) -> Self {
        Transcript::new(label)
    }
    fn absorb(&mut self, data: &[u8]) {
        Transcript::absorb(self, data)
    }
    fn absorb_digest(&mut self, d: &Digest) {
        Transcript::absorb(self, d)
    }
    fn absorb_fp(&mut self, xs: &[Fp]) {
        Transcript::absorb_fp(self, xs)
    }
    fn absorb_fp3(&mut self, xs: &[Fp3]) {
        Transcript::absorb_fp3(self, xs)
    }
    fn draw_fp(&mut self) -> Fp {
        Transcript::draw_fp(self)
    }
    fn draw_fp3(&mut self) -> Fp3 {
        Transcript::draw_fp3(self)
    }
    fn draw_index(&mut self, bits: u32) -> usize {
        Transcript::draw_index(self, bits)
    }
    fn grind(&mut self, bits: u32) -> u64 {
        Transcript::grind(self, bits)
    }
    fn check_grind(&mut self, nonce: u64, bits: u32) -> bool {
        Transcript::check_grind(self, nonce, bits)
    }
}
