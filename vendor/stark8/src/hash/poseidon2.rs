// NONOS Operating System (AGPL-3.0-or-later)

//! Poseidon2 (`crate::poseidon2`) as a commitment and transcript hash.
//!
//! - A leaf is a sponge over its row: the row's length in lane 7, rate
//!   lanes 0..4 overwritten chunk by chunk, a permutation after each.
//! - A binary node is the truncated permutation of `l ‖ r`; a wider node is a
//!   sponge over its children's elements with lane 6 set to one, so it never
//!   reads as a leaf of the same length. Depths are fixed by the parameter
//!   set, so a leaf and a node are never read at the same height.
//! - A digest is four canonical elements, written as 32 big-endian bytes.
//! - The transcript is a duplex: absorbing overwrites the rate lanes in
//!   turn, squeezing permutes and reads them. Bytes enter as 7-byte chunks
//!   after their length, so every byte string has one encoding.

use super::{Challenger, Hash};
use crate::fp::{Fp, P};
use crate::fp3::Fp3;
use crate::merkle::Digest;
use crate::poseidon2::{compress, permute, RATE, WIDTH};
use alloc::vec::Vec;

pub struct Poseidon2;

pub fn to_digest(x: &[Fp; RATE]) -> Digest {
    let mut d = [0u8; 32];
    for (i, v) in x.iter().enumerate() {
        d[8 * i..8 * i + 8].copy_from_slice(&v.value().to_be_bytes());
    }
    d
}

pub fn from_digest(d: &Digest) -> [Fp; RATE] {
    core::array::from_fn(|i| {
        Fp::new(u64::from_be_bytes(
            d[8 * i..8 * i + 8].try_into().unwrap_or([0; 8]),
        ))
    })
}

fn sponge(xs: &[Fp], tag: Fp) -> [Fp; RATE] {
    let mut s = [Fp::ZERO; WIDTH];
    s[WIDTH - 1] = Fp::new(xs.len() as u64);
    s[WIDTH - 2] = tag;
    for chunk in xs.chunks(RATE) {
        s[..chunk.len()].copy_from_slice(chunk);
        s = permute(s);
    }
    core::array::from_fn(|i| s[i])
}

impl Hash for Poseidon2 {
    type Challenger = Poseidon2Challenger;
    fn leaf(row: &[Fp]) -> Digest {
        to_digest(&sponge(row, Fp::ZERO))
    }
    fn node(children: &[Digest]) -> Digest {
        if let [l, r] = children {
            return to_digest(&compress(&from_digest(l), &from_digest(r)));
        }
        let xs: Vec<Fp> = children.iter().flat_map(from_digest).collect();
        to_digest(&sponge(&xs, Fp::ONE))
    }
}

/// The duplex transcript.
#[derive(Clone)]
pub struct Poseidon2Challenger {
    s: [Fp; WIDTH],
    pos: usize,
    out: Vec<Fp>,
}

impl Poseidon2Challenger {
    fn put(&mut self, x: Fp) {
        self.out.clear();
        self.s[self.pos] = x;
        self.pos += 1;
        if self.pos == RATE {
            self.s = permute(self.s);
            self.pos = 0;
        }
    }

    fn take(&mut self) -> Fp {
        if self.out.is_empty() {
            self.s = permute(self.s);
            self.pos = 0;
            self.out = self.s[..RATE].iter().rev().copied().collect();
        }
        self.out.pop().unwrap_or(Fp::ZERO)
    }

    /// Whether `nonce` meets `bits` bits: canonical, and the element squeezed
    /// after absorbing it below 2^(64 - bits).
    fn grind_ok(&self, nonce: u64, bits: u32) -> bool {
        if nonce >= P || bits >= 64 {
            return false;
        }
        if bits == 0 {
            return true;
        }
        let mut t = self.clone();
        t.put(Fp::new(nonce));
        t.take().value() >> (64 - bits) == 0
    }
}

impl Challenger for Poseidon2Challenger {
    fn new(label: &[u8]) -> Self {
        let mut c = Poseidon2Challenger {
            s: [Fp::ZERO; WIDTH],
            pos: 0,
            out: Vec::new(),
        };
        c.absorb(label);
        c
    }
    fn absorb(&mut self, data: &[u8]) {
        self.put(Fp::new(data.len() as u64));
        for chunk in data.chunks(7) {
            let mut w = [0u8; 8];
            w[8 - chunk.len()..].copy_from_slice(chunk);
            self.put(Fp::new(u64::from_be_bytes(w)));
        }
    }
    fn absorb_digest(&mut self, d: &Digest) {
        from_digest(d).into_iter().for_each(|x| self.put(x));
    }
    fn absorb_fp(&mut self, xs: &[Fp]) {
        xs.iter().for_each(|&x| self.put(x));
    }
    fn absorb_fp3(&mut self, xs: &[Fp3]) {
        xs.iter().flat_map(|x| x.c).for_each(|x| self.put(x));
    }
    fn draw_fp(&mut self) -> Fp {
        self.take()
    }
    fn draw_fp3(&mut self) -> Fp3 {
        Fp3::new(self.take(), self.take(), self.take())
    }
    /// The low bits of a squeezed element: 2^bits divides p - 1 for bits ≤ 32,
    /// so with p - 1 itself refused the index is exactly uniform.
    fn draw_index(&mut self, bits: u32) -> usize {
        loop {
            let v = self.take().value();
            if v != P - 1 {
                return (v & ((1u64 << bits) - 1)) as usize;
            }
        }
    }
    fn grind(&mut self, bits: u32) -> u64 {
        let nonce = (0u64..).find(|&n| self.grind_ok(n, bits)).unwrap_or(0);
        self.put(Fp::new(nonce));
        nonce
    }
    fn check_grind(&mut self, nonce: u64, bits: u32) -> bool {
        let ok = self.grind_ok(nonce, bits);
        self.put(Fp::new(nonce));
        ok
    }
}
