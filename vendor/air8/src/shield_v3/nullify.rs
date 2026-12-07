// NONOS Operating System (AGPL-3.0-or-later)

//! The rest of the transfer's rules: each input's nullifier, the outputs'
//! commitments, the inserted subtree and the insert's two walks, the values'
//! range checks and their conservation.

use super::hash::CM;
use super::layout::*;
use super::program::{
    absorb, accumulate, asset_id, digest, input, k, level, nf_tag, output_is, start, Win,
};
use crate::shield::expr::{Rules, E};
use stark8::Fp;

/// Input `lane`'s nullifier: H_NF(nk, cm, pos), or for a dummy
/// H_NF_DUMMY(seed, 0, 0, 0, 0, 0), the seed in the witness lanes.
pub fn nullifier(r: &mut Rules, lane: usize, words: &[u64]) {
    let d = E::Cur(DUMMY[lane]);
    let real = |e: E| k(1).minus(d.clone()).times(e);
    let win = |c| Win { lane, c };
    let c = NF_BLOCK;
    let first: [E; 4] =
        core::array::from_fn(|i| E::select(d.clone(), E::Cur(NK + i), win(c).w(lane, i)));
    start(r, &win(c), nf_tag(d.clone()), 9, first);
    absorb(
        r,
        &win(c + 1),
        core::array::from_fn(|i| real(E::Cur(CMI[lane] + i))),
    );
    // The position is the path's accumulator, held from the last level
    // across these two load rows to the one that absorbs it.
    for b in [c, c + 1] {
        r.at(win(b).row(), E::Next(ACC[lane]).minus(E::Cur(ACC[lane])));
    }
    absorb(r, &win(c + 2), [real(E::Cur(ACC[lane])), k(0), k(0), k(0)]);
    output_is(r, lane, c + 2, digest(words, public::NF[lane]), None);
}

/// Output j's commitment on `lane` from block c: pk and rho from the
/// witness lanes, the value from its register, the asset id from the words.
pub fn commit(r: &mut Rules, lane: usize, c: usize, j: usize, words: &[u64]) {
    let win = |b| Win { lane, c: b };
    let w = |b, i| win(b).w(lane, i);
    let id = k(asset_id(words, j < 2));
    start(r, &win(c), k(CM), 10, core::array::from_fn(|i| w(c, i)));
    absorb(
        r,
        &win(c + 1),
        [E::Cur(V + 2 + j), id, w(c + 1, 0), w(c + 1, 1)],
    );
    absorb(r, &win(c + 2), [w(c + 2, 0), w(c + 2, 1), k(0), k(0)]);
    output_is(r, lane, c + 2, digest(words, public::CM[j]), None);
}

/// The subtree [cm0, cm1, cm2, 0] and the insert: A walks the empty slot to
/// R_old and B the subtree root to R′, on A's siblings and bits, whose
/// weighted sum is n.
pub fn insert(r: &mut Rules, words: &[u64]) {
    let (cm, zero) = (
        |j| digest(words, public::CM[j]),
        || [k(0), k(0), k(0), k(0)],
    );
    let cat = |a: [E; 4], b: [E; 4]| -> [E; 8] {
        let [a0, a1, a2, a3] = a;
        let [b0, b1, b2, b3] = b;
        [a0, a1, a2, a3, b0, b1, b2, b3]
    };
    input(
        r,
        &Win {
            lane: 0,
            c: SUB_BLOCK,
        },
        cat(cm(0), cm(1)),
    );
    input(
        r,
        &Win {
            lane: 1,
            c: SUB_BLOCK,
        },
        cat(cm(2), zero()),
    );
    let top = Win {
        lane: 1,
        c: TOP_BLOCK,
    };
    let (ao, bo) = (
        core::array::from_fn(|i| top.out(0, i)),
        core::array::from_fn(|i| top.out(1, i)),
    );
    input(r, &top, cat(ao, bo));
    let empty = stark8::poseidon2::zeros(2)[2];
    for l in 0..INSERT_DEPTH {
        let c = INSERT_BLOCK + l;
        let (wa, wb) = (Win { lane: 0, c }, Win { lane: 1, c });
        let old: [E; 4] = match l {
            0 => empty.map(E::c),
            _ => core::array::from_fn(|i| wa.out(0, i)),
        };
        level(r, &wa, old, 0);
        level(r, &wb, core::array::from_fn(|i| wb.out(1, i)), 0);
        accumulate(r, &wa, 0, l == 0);
    }
    let last = INSERT_BLOCK + INSERT_DEPTH - 1;
    output_is(r, 0, last, digest(words, public::R_OLD), None);
    output_is(r, 1, last, digest(words, public::R_NEW), None);
    r.at(output_row(last), E::Cur(ACC[0]).minus(k(words[public::N])));
}

/// Each value's range-check segment ends equal to it, and the assets
/// balance. In the token, input 0 and the deposit pay outputs 0 and 1 and the
/// payout; in ETH, input 1 pays output 2, the fee and the tip. When the
/// transfer asset is ETH the two are one asset and the sum balances.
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
    // id 1 (a token): the two balance apart. id 0 (ETH): one asset, so their
    // sum balances and the second rule is void. The same two rules either
    // way, so the rule count, the row sets and the transcript never depend
    // on the asset.
    let id = k(asset_id(words, true));
    r.at(0, a.plus(k(1).minus(id.clone()).times(b.clone())));
    r.at(0, id.times(b));
}
