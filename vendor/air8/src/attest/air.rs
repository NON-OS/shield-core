// NONOS Operating System (AGPL-3.0-or-later)

//! The AIR. Columns: the eight Poseidon lanes, four sibling lanes, a direction
//! bit. Row 32c + r holds the state before round r of compression c. Every row
//! applies its round, y = round(state, rc_r); a row with r < 31 passes y on,
//! and the load row r = 31 passes on the compression's output with the next
//! sibling, ordered by the direction bit:
//!
//!   lanes 0..4:  next_i = y_i + L·b·(s_i - y_i)
//!   lanes 4..8:  next_i = y_i + L·(s_{i-4} + b·(y_{i-4} - s_{i-4}) - y_i)
//!   every row:   b·(b - 1) = 0
//!
//! with L the periodic load selector, s the sibling lanes and b the bit. The
//! padding compressions after the slot keep hashing, so no row is free.
//! Boundaries pin row 0 to the leaf's preimage, the bit of the last slot load
//! to zero, and the root row's lanes 0 to 3 to R. Degree 9.

use super::{Statement, LEAF_DOMAIN, LOG_ROWS, ROOT_ROW};
use crate::poseidon::{Params, ROUNDS, WIDTH};
use alloc::vec::Vec;
use stark8::air::{Air, Boundary};
use stark8::field::Field;
use stark8::Fp;

pub const SIB: usize = WIDTH;
pub const BIT: usize = WIDTH + 4;
pub const COLUMNS: usize = WIDTH + 5;

pub struct AttestAir {
    pub st: Statement,
    pub p: Params,
}

impl AttestAir {
    pub fn new(st: Statement) -> AttestAir {
        AttestAir {
            st,
            p: Params::new(),
        }
    }
}

impl Air for AttestAir {
    fn width(&self) -> usize {
        COLUMNS
    }
    fn log_rows(&self) -> u32 {
        LOG_ROWS
    }
    fn max_degree(&self) -> usize {
        9
    }
    fn constraints(&self) -> usize {
        WIDTH + 1
    }
    fn eval<F: Field>(&self, cur: &[F], next: &[F], per: &[F], out: &mut [F]) {
        let (rc, load) = (&per[..WIDTH], per[WIDTH]);
        let y = self.p.round(&cur[..WIDTH], rc);
        let b = cur[BIT];
        for i in 0..4 {
            let s = cur[SIB + i];
            out[i] = next[i] - y[i] - load * b * (s - y[i]);
            out[4 + i] = next[4 + i] - y[4 + i] - load * (s + b * (y[i] - s) - y[4 + i]);
        }
        out[WIDTH] = b * (b - F::ONE);
    }
    fn periodic(&self) -> Vec<Vec<Fp>> {
        let mut cols: Vec<Vec<Fp>> = (0..WIDTH)
            .map(|j| self.p.rc.iter().map(|r| r[j]).collect())
            .collect();
        cols.push(
            (0..ROUNDS)
                .map(|r| if r == ROUNDS - 1 { Fp::ONE } else { Fp::ZERO })
                .collect(),
        );
        cols
    }
    fn boundaries(&self) -> Vec<Boundary> {
        let d = self.st.digest;
        let row0 = [
            Fp::new(LEAF_DOMAIN),
            d[0],
            d[1],
            d[2],
            d[3],
            Fp::new(self.st.kind),
            Fp::ZERO,
            Fp::ZERO,
        ];
        let mut b: Vec<Boundary> = row0
            .iter()
            .enumerate()
            .map(|(column, &value)| Boundary {
                column,
                row: 0,
                value,
            })
            .collect();
        b.push(Boundary {
            column: BIT,
            row: ROOT_ROW - 1,
            value: Fp::ZERO,
        });
        b.extend((0..4).map(|i| Boundary {
            column: i,
            row: ROOT_ROW,
            value: self.st.root[i],
        }));
        b
    }
    fn statement(&self) -> Vec<u8> {
        let mut s = b"NONOS-ATTEST-8".to_vec();
        s.extend(self.st.words().iter().flat_map(|w| w.to_be_bytes()));
        s
    }
}
