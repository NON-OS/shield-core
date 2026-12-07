// NONOS Operating System (AGPL-3.0-or-later)

//! Spending one input: nk, pk, the owner tag, the note's commitment, the
//! 32-level path to R_mem (skipped for a dummy), the position, and the
//! nullifier.

use super::hash::{CM, NK as TAG_NK, PK as TAG_PK, T as TAG_T};
use super::layout::*;
use super::limbs;
use crate::shield::expr::{Rules, E};
use crate::shield::program::{absorb, accumulate, digest, k, level, output_is, reg4, start, Win};

/// Spending input `lane`: nk, pk, t, cm, the path to R_mem, nf.
pub fn spend(r: &mut Rules, lane: usize, words: &[u64]) {
    let win = |c| Win { lane, c };
    let w = |c, i| win(c).w(lane, i);
    let o = |c: usize, i| win(c).out(lane, i);
    start(
        r,
        &win(NK_BLOCK),
        k(TAG_NK),
        4,
        core::array::from_fn(|i| w(NK_BLOCK, i)),
    );
    output_is(r, lane, NK_BLOCK, reg4(NK), None);
    start(
        r,
        &win(PK_BLOCK),
        k(TAG_PK),
        4,
        core::array::from_fn(|i| o(PK_BLOCK, i)),
    );
    // t = H_T(pk, r): pk from the permutation that computed it, r witnessed.
    start(
        r,
        &win(T_BLOCK),
        k(TAG_T),
        8,
        core::array::from_fn(|i| o(T_BLOCK, i)),
    );
    let c1 = T_BLOCK + 1;
    absorb(r, &win(c1), core::array::from_fn(|i| w(c1, i)));
    // cm = H_CM(t, v, asset): input 0 in the transfer asset, input 1 in ETH.
    start(
        r,
        &win(CM_BLOCK),
        k(CM),
        8,
        core::array::from_fn(|i| o(CM_BLOCK, i)),
    );
    let [a0, a1, a2] = limbs(words, lane == 0);
    let c2 = CM_BLOCK + 1;
    absorb(r, &win(c2), [E::Cur(V + lane), a0, a1, a2]);
    output_is(r, lane, c2, reg4(CMI[lane]), None);
    for l in 0..DEPTH {
        let c = PATH_BLOCK + l;
        level(r, &win(c), core::array::from_fn(|i| o(c, i)), lane);
        accumulate(r, &win(c), lane, l == 0);
    }
    let last = PATH_BLOCK + DEPTH - 1;
    let d = E::Cur(DUMMY[lane]);
    output_is(
        r,
        lane,
        last,
        digest(words, public::R_MEM),
        Some(k(1).minus(d)),
    );
    super::nullify::nullifier(r, lane, words);
}
