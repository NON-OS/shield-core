// NONOS Operating System (AGPL-3.0-or-later)

//! The Fiat-Shamir transcript: a 32-byte Keccak chain.
//!
//! Absorbing sets `s ← H(s ‖ 0x00 ‖ data)`. Every draw squeezes
//! `H(s ‖ 0x01 ‖ counter)` and then absorbs nothing, so draws are a function of
//! everything absorbed before them and of their own position. Every integer
//! is big-endian, as an EVM reads it. A field element is drawn exactly: 8-byte
//! words at or above p are rejected and the next word taken, so every element
//! of F_p is equally likely.
//!
//! A grind of g bits is a nonce n with `H(s ‖ 0x02 ‖ n)` starting with g zero
//! bits; the verifier checks it with one hash and absorbs it.

use crate::fp::{Fp, P};
use crate::fp3::Fp3;
use crate::keccak::Keccak;
use crate::merkle::Digest;

#[derive(Clone)]
pub struct Transcript {
    state: Digest,
    counter: u64,
}

fn hash(state: &Digest, tag: u8, data: &[u8]) -> Digest {
    let mut k = Keccak::default();
    k.update(state);
    k.update(&[tag]);
    k.update(data);
    k.finalize()
}

impl Transcript {
    /// A transcript bound to a protocol label and a parameter identity.
    pub fn new(label: &[u8]) -> Transcript {
        Transcript {
            state: hash(&[0; 32], 0, label),
            counter: 0,
        }
    }

    /// The chain's current state, for a verifier that starts from a constant
    /// prefix (an on-chain one holds the state after the fixed absorbs).
    pub fn state(&self) -> Digest {
        self.state
    }

    pub fn absorb(&mut self, data: &[u8]) {
        self.state = hash(&self.state, 0, data);
        self.counter = 0;
    }

    pub fn absorb_fp(&mut self, xs: &[Fp]) {
        let mut k = Keccak::default();
        k.update(&self.state);
        k.update(&[0]);
        for x in xs {
            k.update(&x.value().to_be_bytes());
        }
        self.state = k.finalize();
        self.counter = 0;
    }

    pub fn absorb_fp3(&mut self, xs: &[Fp3]) {
        let mut k = Keccak::default();
        k.update(&self.state);
        k.update(&[0]);
        for x in xs {
            for c in x.c {
                k.update(&c.value().to_be_bytes());
            }
        }
        self.state = k.finalize();
        self.counter = 0;
    }

    /// The next 32 squeezed bytes.
    fn squeeze(&mut self) -> Digest {
        let out = hash(&self.state, 1, &self.counter.to_be_bytes());
        self.counter += 1;
        out
    }

    /// One uniform word below `bound` by rejection on squeezed 8-byte words.
    fn word_below(&mut self, bound: u64) -> u64 {
        loop {
            let block = self.squeeze();
            for w in block.as_chunks::<8>().0 {
                let v = u64::from_be_bytes(*w);
                if v < bound {
                    return v;
                }
            }
        }
    }

    pub fn draw_fp(&mut self) -> Fp {
        Fp::new(self.word_below(P))
    }

    /// A uniform element of F_p³ from one squeezed block: its first three
    /// big-endian words, the whole block redrawn unless all three are below
    /// p, so the three coordinates are uniform and independent.
    pub fn draw_fp3(&mut self) -> Fp3 {
        loop {
            let b = self.squeeze();
            let w =
                |i: usize| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap_or([0xFF; 8]));
            if (0..3).all(|i| w(i) < P) {
                return Fp3::new(Fp::new(w(0)), Fp::new(w(1)), Fp::new(w(2)));
            }
        }
    }

    /// A uniform index below `2^bits`, bits ≤ 63: the low bits of one
    /// squeezed word, exactly uniform since the range is a power of two.
    pub fn draw_index(&mut self, bits: u32) -> usize {
        let b = self.squeeze();
        let w = u64::from_be_bytes(b[..8].try_into().unwrap_or([0; 8]));
        (w & ((1u64 << bits) - 1)) as usize
    }

    fn pow_ok(&self, nonce: u64, bits: u32) -> bool {
        let h = hash(&self.state, 2, &nonce.to_be_bytes());
        let lead = u64::from_be_bytes(h[..8].try_into().unwrap_or([0xFF; 8]));
        bits == 0 || lead.leading_zeros() >= bits
    }

    /// Search the smallest nonce for a `bits`-bit grind, absorb it, return it.
    pub fn grind(&mut self, bits: u32) -> u64 {
        #[cfg(feature = "std")]
        let nonce = crate::grind::smallest(|n| self.pow_ok(n, bits));
        #[cfg(not(feature = "std"))]
        let nonce = (0u64..).find(|&n| self.pow_ok(n, bits)).unwrap_or(0);
        self.absorb(&nonce.to_be_bytes());
        nonce
    }

    /// Check a claimed nonce and absorb it; false refuses the proof.
    pub fn check_grind(&mut self, nonce: u64, bits: u32) -> bool {
        let ok = bits <= 64 && self.pow_ok(nonce, bits);
        self.absorb(&nonce.to_be_bytes());
        ok
    }
}
