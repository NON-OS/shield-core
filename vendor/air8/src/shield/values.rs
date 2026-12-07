// NONOS Operating System (AGPL-3.0-or-later)

//! The values' range checks and conservation, and each input's position
//! bound: below 8n + 4, so a transfer may spend a queue leaf it inserts but
//! never one of its own outputs.

use super::layout::*;
use super::token;
use crate::shield::expr::{Rules, E};
use crate::shield::program::{k, Win};
use stark8::Fp;

/// Each value's range-check segment ends equal to it, and the assets
/// balance. In the transfer asset, input 0 and the deposit pay outputs 0
/// and 1 and the payout; in ETH, input 1 pays output 2, the fee and the tip.
/// When the transfer asset is ETH the two are one asset and the sum balances.
pub fn values(r: &mut Rules, words: &[u64]) {
    for j in 0..VALUES {
        r.at(64 * j + 63, E::Cur(RACC).minus(E::Cur(V + j)));
    }
    let v = |j| E::Cur(V + j);
    let w = |i: usize| E::c(Fp::new(words[i]));
    let a = v(0)
        .plus(w(public::AMOUNT_IN))
        .minus(v(2))
        .minus(v(3))
        .minus(w(public::AMOUNT_OUT));
    let b = v(1).minus(v(4)).minus(w(public::FEE)).minus(w(public::TIP));
    // The same two rules for either asset, so the rule count, the row sets
    // and the transcript never depend on it.
    let id = k(token(words));
    r.at(0, a.plus(k(1).minus(id.clone()).times(b.clone())));
    r.at(0, id.times(b));
}

/// Input i's position is below 8n + 4: the range check proves
/// 8n + 3 - pos below 2^61, and for a position past it that difference,
/// taken in the field, is about p. A dummy's is void. Lane 1's
/// accumulator is held across two more load rows, to its segment's end.
pub fn bounds(r: &mut Rules, words: &[u64]) {
    let limit = k(8).times(k(words[public::N])).plus(k(3));
    for (lane, &seg) in BOUND_SEGMENTS.iter().enumerate() {
        let real = k(1).minus(E::Cur(DUMMY[lane]));
        let gap = limit.clone().minus(E::Cur(ACC[lane]));
        r.at(64 * seg + 63, E::Cur(RACC).minus(real.times(gap)));
    }
    for c in [NF_BLOCK + 2, NF_BLOCK + 3] {
        let row = Win { lane: 1, c }.row();
        r.at(row, E::Next(ACC[1]).minus(E::Cur(ACC[1])));
    }
}

/// The value each bound segment range-checks, for the trace.
pub fn gap(n: u64, pos: u64, dummy: bool) -> u64 {
    if dummy {
        0
    } else {
        (8 * n + 3).wrapping_sub(pos)
    }
}
