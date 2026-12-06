// NONOS Operating System (AGPL-3.0-or-later)

//! Zero knowledge. Three masks, each covering what a proof reveals:
//!
//! - **Trace.** The last `2q + 2` rows of every column are uniform and no
//!   transition reads them. A column is revealed at the q query points, at the
//!   q points after them through the composition, and at z and gz: 2q + 2
//!   points off H. The map from the random rows to those values is a scaled
//!   Cauchy matrix, invertible, so the values are uniform.
//! - **Composition.** H is cut at stride s = n - (q + 1), and chunk j gets
//!   `x^s ρ_j - ρ_{j-1}` with ρ uniform of degree at most q. The masks cancel in
//!   `Σ x^{js} H'_j = H`, every chunk stays below degree n, and the q + 1
//!   values of each chunk a proof reveals are uniform but for that one sum.
//! - **FRI.** A uniform G of degree below n is committed beside the chunks
//!   and added to the DEEP polynomial, so every FRI opening is an opening of
//!   a uniform polynomial of degree below n.
//!
//! The randomness is a Keccak stream from the caller's entropy.

use crate::fp::{Fp, P};
use crate::fp3::Fp3;
use crate::keccak::Keccak;
use alloc::vec::Vec;

/// Random trace rows for q queries.
pub fn rows(queries: usize) -> usize {
    2 * queries + 2
}

/// Values each composition chunk reveals: the q queries and z.
pub fn chunk_reveals(queries: usize) -> usize {
    queries + 1
}

/// A Keccak stream: block i is `H(seed ‖ i)`.
pub struct Rng {
    seed: [u8; 32],
    block: [u8; 32],
    counter: u64,
    used: usize,
}

impl Rng {
    pub fn new(entropy: &[u8]) -> Rng {
        let mut k = Keccak::default();
        k.update(b"NONOS-STARK8-ZK");
        k.update(entropy);
        Rng {
            seed: k.finalize(),
            block: [0; 32],
            counter: 0,
            used: 32,
        }
    }

    fn word(&mut self) -> u64 {
        if self.used == 32 {
            let mut k = Keccak::default();
            k.update(&self.seed);
            k.update(&self.counter.to_le_bytes());
            self.block = k.finalize();
            self.counter += 1;
            self.used = 0;
        }
        let w = self.block[self.used..self.used + 8]
            .try_into()
            .map(u64::from_le_bytes)
            .unwrap_or(0);
        self.used += 8;
        w
    }

    /// A uniform base element, by rejection.
    pub fn fp(&mut self) -> Fp {
        loop {
            let w = self.word();
            if w < P {
                return Fp::new(w);
            }
        }
    }

    pub fn fp3(&mut self) -> Fp3 {
        Fp3::new(self.fp(), self.fp(), self.fp())
    }

    pub fn poly3(&mut self, len: usize) -> Vec<Fp3> {
        (0..len).map(|_| self.fp3()).collect()
    }
}

/// Overwrite the last `rows` rows of every column with uniform values.
pub fn randomize_rows(trace: &mut [Vec<Fp>], rows: usize, rng: &mut Rng) {
    for col in trace.iter_mut() {
        let n = col.len();
        for v in &mut col[n - rows..] {
            *v = rng.fp();
        }
    }
}

/// Cut H's coefficients at stride s and mask: `H'_j = H_j + x^s ρ_j - ρ_{j-1}`,
/// ρ_j of `reveal` coefficients, none on the last chunk. Each H'_j has n = s +
/// reveal coefficients.
pub fn masked_chunks(
    h: &[Fp3],
    chunks: usize,
    s: usize,
    reveal: usize,
    rng: &mut Rng,
) -> Vec<Vec<Fp3>> {
    let n = s + reveal;
    let rho: Vec<Vec<Fp3>> = (0..chunks.saturating_sub(1))
        .map(|_| rng.poly3(reveal))
        .collect();
    (0..chunks)
        .map(|j| {
            let mut c = alloc::vec![Fp3::ZERO; n];
            for (i, v) in h.iter().skip(j * s).take(s).enumerate() {
                c[i] = *v;
            }
            if let Some(r) = rho.get(j) {
                for (i, v) in r.iter().enumerate() {
                    c[s + i] = c[s + i] + *v;
                }
            }
            if let Some(r) = j.checked_sub(1).and_then(|k| rho.get(k)) {
                for (i, v) in r.iter().enumerate() {
                    c[i] = c[i] - *v;
                }
            }
            c
        })
        .collect()
}
