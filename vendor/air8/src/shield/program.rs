// NONOS Operating System (AGPL-3.0-or-later)

//! The transfer's row rules, block by block (`layout`). A block's input is
//! set on the load row before it: `Next` cells are the input, `Cur` cells
//! the previous block's output, the witness lanes and bits, and the
//! registers. Block 0's input is set on row 0 itself.

use super::expr::{Rules, E};
use super::hash::{NF, NF_DUMMY};
use super::layout::*;
use stark8::Fp;

/// The window a block's input rule reads.
pub struct Win {
    pub lane: usize,
    pub c: usize,
}

impl Win {
    pub fn row(&self) -> usize {
        if self.c == 0 {
            0
        } else {
            input_row(self.c) - 1
        }
    }
    /// The block's input lane i.
    pub fn inp(&self, i: usize) -> E {
        let col = LANE[self.lane] + i;
        if self.c == 0 {
            E::Cur(col)
        } else {
            E::Next(col)
        }
    }
    /// The previous block's output lane i, on lane `lane`.
    pub fn out(&self, lane: usize, i: usize) -> E {
        assert!(self.c > 0, "block 0 has no previous output");
        E::Cur(LANE[lane] + i)
    }
    pub fn w(&self, lane: usize, i: usize) -> E {
        E::Cur(W[lane] + i)
    }
    pub fn cur(&self, col: usize) -> E {
        E::Cur(col)
    }
}

pub fn k(v: u64) -> E {
    E::c(Fp::new(v))
}

/// Set a block's eight input lanes.
pub fn input(r: &mut Rules, win: &Win, lanes: [E; 8]) {
    for (i, e) in lanes.into_iter().enumerate() {
        r.at(win.row(), win.inp(i).minus(e));
    }
}

/// A sponge's first absorption: the chunk, zeros, the tag, the length.
pub fn start(r: &mut Rules, win: &Win, tag: E, len: u64, chunk: [E; 4]) {
    let [a, b, c, d] = chunk;
    input(r, win, [a, b, c, d, k(0), k(0), tag, k(len)]);
}

/// A later absorption: the chunk over lanes 0..3, the rest carried.
pub fn absorb(r: &mut Rules, win: &Win, chunk: [E; 4]) {
    let [a, b, c, d] = chunk;
    let o = |i| win.out(win.lane, i);
    input(r, win, [a, b, c, d, o(4), o(5), o(6), o(7)]);
}

/// A tree level: (node ‖ sibling), or (sibling ‖ node) when the bit is set,
/// reading the sibling and bit of lane `wl`.
pub fn level(r: &mut Rules, win: &Win, node: [E; 4], wl: usize) {
    let b = win.cur(BIT[wl]);
    let s = |i| win.w(wl, i);
    let lo: [E; 4] = core::array::from_fn(|i| E::select(b.clone(), node[i].clone(), s(i)));
    let hi: [E; 4] = core::array::from_fn(|i| E::select(b.clone(), s(i), node[i].clone()));
    let [a, b0, c, d] = lo;
    let [e, f, g, h] = hi;
    input(r, win, [a, b0, c, d, e, f, g, h]);
}

/// The position accumulator on a level's load row: reset on the first.
pub fn accumulate(r: &mut Rules, win: &Win, al: usize, first: bool) {
    let (acc, wt, b) = (ACC[al], WT[al], E::Cur(BIT[al]));
    if first {
        r.at(win.row(), E::Next(acc).minus(b));
        r.at(win.row(), E::Next(wt).minus(k(2)));
    } else {
        r.at(
            win.row(),
            E::Next(acc).minus(E::Cur(acc).plus(b.times(E::Cur(wt)))),
        );
        r.at(win.row(), E::Next(wt).minus(E::Cur(wt).plus(E::Cur(wt))));
    }
}

/// Lanes 0..3 of block c's output on lane `lane` equal `want`, each scaled.
pub fn output_is(r: &mut Rules, lane: usize, c: usize, want: [E; 4], scale: Option<E>) {
    for (i, w) in want.into_iter().enumerate() {
        let d = E::Cur(LANE[lane] + i).minus(w);
        r.at(
            output_row(c),
            scale.clone().map_or(d.clone(), |s| s.times(d)),
        );
    }
}

/// A digest of four public words.
pub fn digest(words: &[u64], at: usize) -> [E; 4] {
    core::array::from_fn(|i| k(words[at + i]))
}

/// The register `col..col+4` as a chunk.
pub fn reg4(col: usize) -> [E; 4] {
    core::array::from_fn(|i| E::Cur(col + i))
}

/// A note's asset id: the transfer asset's (1 for the token, 0 for ETH)
/// for a note in it, ETH's 0 otherwise.
pub fn asset_id(words: &[u64], transfer: bool) -> u64 {
    // A 67th word, when present, stands for the id itself (`rules_with_id`).
    let id = match words.get(public::WORDS) {
        Some(&id) => id,
        None => words[public::ASSET..public::ASSET + 5]
            .iter()
            .any(|&x| x != 0) as u64,
    };
    if transfer {
        id
    } else {
        0
    }
}

/// The nullifier's tag: NF, or NF_DUMMY for a dummy.
pub fn nf_tag(d: E) -> E {
    E::select(d, k(NF), k(NF_DUMMY))
}
