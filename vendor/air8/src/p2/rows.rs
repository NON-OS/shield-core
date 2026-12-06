// NONOS Operating System (AGPL-3.0-or-later)

//! The periodic columns, the native step a trace builder runs, and the
//! transition constraints.

use super::{EXT, INT, LIN, LOAD, OUT, PERIOD};
use alloc::vec::Vec;
use stark8::field::Field;
use stark8::poseidon2::constants::{EXTERNAL_FINAL, EXTERNAL_INITIAL, INTERNAL};
use stark8::poseidon2::{external, external_round, internal_round, WIDTH};
use stark8::Fp;

/// Twelve periodic columns of 32 rows: the eight lanes' constants, then the
/// selectors.
pub const PERIODIC: usize = 12;

/// Column j of the periodic table.
pub fn periodic() -> Vec<Vec<Fp>> {
    let one = |b: bool| if b { Fp::ONE } else { Fp::ZERO };
    let mut cols: Vec<Vec<Fp>> = (0..WIDTH)
        .map(|j| {
            (0..PERIOD)
                .map(|r| match r {
                    1..=4 => EXTERNAL_INITIAL[r - 1][j],
                    5..=26 if j == 0 => INTERNAL[r - 5],
                    27..=30 => EXTERNAL_FINAL[r - 27][j],
                    _ => Fp::ZERO,
                })
                .collect()
        })
        .collect();
    cols.push((0..PERIOD).map(|r| one(r == 0)).collect());
    cols.push(
        (0..PERIOD)
            .map(|r| one((1..5).contains(&r) || (27..OUT).contains(&r)))
            .collect(),
    );
    cols.push((0..PERIOD).map(|r| one((5..27).contains(&r))).collect());
    cols.push((0..PERIOD).map(|r| one(r == OUT)).collect());
    cols
}

/// The state after step r, for r below 31.
pub fn step(s: &[Fp; WIDTH], r: usize) -> [Fp; WIDTH] {
    let mut t = *s;
    match r {
        0 => external(&mut t),
        1..=4 => external_round(&mut t, &EXTERNAL_INITIAL[r - 1]),
        5..=26 => internal_round(&mut t, INTERNAL[r - 5]),
        27..=30 => external_round(&mut t, &EXTERNAL_FINAL[r - 27]),
        _ => {}
    }
    t
}

/// The eight transition constraints between `cur` and `next`, with `per`
/// the periodic values at cur's row. On load rows they are off: the circuit
/// constrains what follows a permutation's output.
pub fn constraints<F: Field>(cur: &[F], next: &[F], per: &[F], out: &mut [F]) {
    let rc: [F; WIDTH] = core::array::from_fn(|j| per[j]);
    let (lin, ext, int, load) = (per[LIN], per[EXT], per[INT], per[LOAD]);
    let x: [F; WIDTH] = core::array::from_fn(|j| cur[j]);
    let mut l = x;
    external(&mut l);
    let mut e = x;
    for (v, c) in e.iter_mut().zip(rc) {
        let a = *v + c;
        let a2 = a.square();
        *v = a2 * a2 * a2 * a;
    }
    external(&mut e);
    let mut i = x;
    let a = i[0] + rc[0];
    let a2 = a.square();
    i[0] = a2 * a2 * a2 * a;
    stark8::poseidon2::internal(&mut i);
    for j in 0..WIDTH {
        out[j] = next[j] * (F::ONE - load) - lin * l[j] - ext * e[j] - int * i[j];
    }
}
