// NONOS Operating System (AGPL-3.0-or-later)

//! The hash a proof commits and draws with, chosen per layer.
//!
//! Keccak-256 serves the layers a kernel or a chain checks; Poseidon2 serves
//! the inner layers a recursion circuit checks, where Keccak would cost
//! thousands of columns. Both give 32-byte digests (Poseidon2's are four
//! field elements, big-endian), so trees, proofs and the wire are the same
//! for either; what changes is how a leaf, a node and a transcript hash.

mod keccak;
mod poseidon2;

pub use keccak::{Keccak, Keccak25};
pub use poseidon2::{Poseidon2, Poseidon2Challenger};

use crate::fp::Fp;
use crate::fp3::Fp3;
use crate::merkle::Digest;

/// A Fiat-Shamir transcript.
pub trait Challenger: Clone {
    fn new(label: &[u8]) -> Self;
    /// Bytes: labels, identities, statements.
    fn absorb(&mut self, data: &[u8]);
    /// A commitment, as its hash reads it.
    fn absorb_digest(&mut self, d: &crate::merkle::Digest);
    fn absorb_fp(&mut self, xs: &[Fp]);
    fn absorb_fp3(&mut self, xs: &[Fp3]);
    fn draw_fp(&mut self) -> Fp;
    fn draw_fp3(&mut self) -> Fp3;
    /// A uniform index below 2^bits, bits ≤ 32.
    fn draw_index(&mut self, bits: u32) -> usize;
    /// Search a nonce meeting a `bits`-bit grind, absorb it, return it.
    fn grind(&mut self, bits: u32) -> u64;
    /// Check a claimed nonce and absorb it; false refuses the proof.
    fn check_grind(&mut self, nonce: u64, bits: u32) -> bool;
}

/// A commitment and transcript hash.
pub trait Hash {
    type Challenger: Challenger;
    /// The bytes of a digest that carry it: the rest of its 32 are zero.
    const DIGEST_BYTES: usize = 32;
    /// A row's leaf.
    fn leaf(row: &[Fp]) -> Digest;
    /// A group of children's parent.
    fn node(children: &[Digest]) -> Digest;
}
