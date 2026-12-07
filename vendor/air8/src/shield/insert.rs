// NONOS Operating System (AGPL-3.0-or-later)

//! The 8-leaf subtree [q0, q1, q2, q3, o0, o1, o2, 0] and the insert.
//!
//! A block's rule sees only the previous block's two outputs, and the two
//! halves need four nodes below them, so the left half Q is carried: set
//! into the carry columns on one load row, held on the next, read on the
//! third.
//!
//! | block | lane A | lane B |
//! |---|---|---|
//! | s | node(q0, q1) | node(q2, q3) |
//! | s + 1 | Q = node(A, B) | |
//! | s + 2 | node(o0, o1), Q carried in | node(o2, 0) |
//! | s + 3 | R = node(A, B), Q held | |
//! | s + 4 | | node(Q, R), the subtree root |
//!
//! Then A walks the empty subtree to R_old and B the subtree root to R′,
//! on A's siblings and bits, whose weighted sum is n.

use super::layout::*;
use crate::shield::expr::{Rules, E};
use crate::shield::program::{accumulate, digest, input, k, level, output_is, Win};

fn cat(a: [E; 4], b: [E; 4]) -> [E; 8] {
    let [a0, a1, a2, a3] = a;
    let [b0, b1, b2, b3] = b;
    [a0, a1, a2, a3, b0, b1, b2, b3]
}

pub fn insert(r: &mut Rules, words: &[u64]) {
    let q = |j: usize| digest(words, public::Q[j]);
    let cm = |j: usize| digest(words, public::CM[j]);
    let zero = || [k(0), k(0), k(0), k(0)];
    let win = |lane, c| Win { lane, c };
    let both = |c: usize| {
        let w = win(0, c);
        cat(
            core::array::from_fn(|i| w.out(0, i)),
            core::array::from_fn(|i| w.out(1, i)),
        )
    };
    let s = SUB_BLOCK;
    input(r, &win(0, s), cat(q(0), q(1)));
    input(r, &win(1, s), cat(q(2), q(3)));
    input(r, &win(0, s + 1), both(s + 1));
    for (i, &col) in CARRY.iter().enumerate() {
        r.at(
            win(0, s + 2).row(),
            E::Next(col).minus(win(0, s + 2).out(0, i)),
        );
        r.at(win(0, s + 3).row(), E::Next(col).minus(E::Cur(col)));
    }
    input(r, &win(0, s + 2), cat(cm(0), cm(1)));
    input(r, &win(1, s + 2), cat(cm(2), zero()));
    input(r, &win(0, s + 3), both(s + 3));
    let held = core::array::from_fn(|i| E::Cur(CARRY[i]));
    input(
        r,
        &win(1, s + 4),
        cat(held, core::array::from_fn(|i| win(1, s + 4).out(0, i))),
    );
    let empty = stark8::poseidon2::zeros(SUB_HEIGHT)[SUB_HEIGHT];
    for l in 0..INSERT_DEPTH {
        let c = INSERT_BLOCK + l;
        let (wa, wb) = (win(0, c), win(1, c));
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
