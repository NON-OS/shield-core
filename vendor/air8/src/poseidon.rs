// NONOS Operating System (AGPL-3.0-or-later)

//! Poseidon over Goldilocks, width 8, x^7, every round full, the permutation
//! format 7's engine defines (`nonos_stark::air::Poseidon`).
//!
//! The matrix and the round constants are read from their pinned text,
//! `spec/attest8/poseidon.txt`, one `mds <row> <col> <value>` or
//! `rc <round> <lane> <value>` line each. A test holds that text to format 7's
//! engine, so this crate needs no part of it to build.

use stark8::field::Field;
use stark8::Fp;

pub const WIDTH: usize = 8;
pub const RATE: usize = 4;
/// Rounds per compression, as log2: the note tree's 32.
pub const LOG_ROUNDS: u32 = 5;
pub const ROUNDS: usize = 1 << LOG_ROUNDS;

/// The matrix and the round constants.
pub struct Params {
    pub mds: [[Fp; WIDTH]; WIDTH],
    pub rc: [[Fp; WIDTH]; ROUNDS],
}

/// The pinned constants.
const TEXT: &str = include_str!("../../spec/attest8/poseidon.txt");

impl Params {
    /// The constants of `TEXT`. Every entry is present exactly once in the
    /// pinned file; a test holds it to the engine and to `as_text`.
    pub fn new() -> Params {
        let mut p = Params {
            mds: [[Fp::ZERO; WIDTH]; WIDTH],
            rc: [[Fp::ZERO; WIDTH]; ROUNDS],
        };
        for line in TEXT.lines() {
            let mut w = line.split(' ');
            let (kind, a, b, v) = (w.next(), w.next(), w.next(), w.next());
            let num = |x: Option<&str>| x.and_then(|t| t.parse::<u64>().ok());
            let (Some(a), Some(b), Some(v)) = (num(a), num(b), num(v)) else {
                continue;
            };
            let (a, b, v) = (a as usize, b as usize, Fp::new(v));
            match kind {
                Some("mds") if a < WIDTH && b < WIDTH => p.mds[a][b] = v,
                Some("rc") if a < ROUNDS && b < WIDTH => p.rc[a][b] = v,
                _ => {}
            }
        }
        p
    }

    /// One round: x^7 on every lane, the matrix, then `rc`.
    pub fn round<F: Field>(&self, s: &[F], rc: &[F]) -> [F; WIDTH] {
        let sb: [F; WIDTH] = core::array::from_fn(|i| {
            let x2 = s[i].square();
            x2 * x2 * x2 * s[i]
        });
        core::array::from_fn(|j| {
            (0..WIDTH).fold(rc[j], |acc, i| acc + F::from(self.mds[j][i]) * sb[i])
        })
    }

    /// Every constant as text, `mds` then `rc` lines (`emit_attest8`).
    pub fn as_text(&self) -> alloc::string::String {
        use core::fmt::Write;
        let mut s = alloc::string::String::new();
        for (j, row) in self.mds.iter().enumerate() {
            for (i, v) in row.iter().enumerate() {
                let _ = writeln!(s, "mds {j} {i} {}", v.value());
            }
        }
        for (r, row) in self.rc.iter().enumerate() {
            for (i, v) in row.iter().enumerate() {
                let _ = writeln!(s, "rc {r} {i} {}", v.value());
            }
        }
        s
    }

    /// The two-to-one compression: permute `[l | r]`, keep the rate lanes.
    pub fn compress(&self, l: &[Fp; RATE], r: &[Fp; RATE]) -> [Fp; RATE] {
        let mut s = [Fp::ZERO; WIDTH];
        s[..RATE].copy_from_slice(l);
        s[RATE..].copy_from_slice(r);
        for rc in &self.rc {
            s = self.round(&s, rc);
        }
        core::array::from_fn(|i| s[i])
    }
}

impl Default for Params {
    fn default() -> Self {
        Params::new()
    }
}
