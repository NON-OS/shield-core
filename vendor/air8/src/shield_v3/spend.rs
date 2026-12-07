// NONOS Operating System (AGPL-3.0-or-later)

//! Spending one input: nk, pk, the note's commitment, the 32-level path to
//! R_mem (skipped for a dummy), the position, and the nullifier.

use super::hash::{CM, NK as TAG_NK, PK as TAG_PK};
use super::layout::*;
use super::program::{absorb, accumulate, asset_id, digest, k, level, output_is, reg4, start, Win};
use crate::shield::expr::{Rules, E};

/// Spending input `lane`: nk, pk, cm, the path to R_mem, nf.
pub fn spend(r: &mut Rules, lane: usize, words: &[u64]) {
    let win = |c| Win { lane, c };
    let w = |c, i| win(c).w(lane, i);
    start(
        r,
        &win(NK_BLOCK),
        k(TAG_NK),
        4,
        core::array::from_fn(|i| w(NK_BLOCK, i)),
    );
    output_is(r, lane, NK_BLOCK, reg4(NK), None);
    let o = |c: usize, i| win(c).out(lane, i);
    start(
        r,
        &win(PK_BLOCK),
        k(TAG_PK),
        4,
        core::array::from_fn(|i| o(PK_BLOCK, i)),
    );
    let o3 = |i| o(CM_BLOCK, i);
    start(r, &win(CM_BLOCK), k(CM), 10, core::array::from_fn(o3));
    let (c1, id) = (CM_BLOCK + 1, k(asset_id(words, lane == 0)));
    absorb(r, &win(c1), [E::Cur(V + lane), id, w(c1, 0), w(c1, 1)]);
    absorb(r, &win(c1 + 1), [w(c1 + 1, 0), w(c1 + 1, 1), k(0), k(0)]);
    output_is(r, lane, c1 + 1, reg4(CMI[lane]), None);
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
        Some(k(1).minus(d.clone())),
    );
    super::nullify::nullifier(r, lane, words);
}
