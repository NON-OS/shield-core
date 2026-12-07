// NONOS Operating System (AGPL-3.0-or-later)

//! The v4 shielded transfer: a public pay queues a note, and each transfer
//! inserts up to four queued notes with its three outputs as one 8-leaf
//! subtree. Owner tags of four lanes, the asset in three limbs, 80 public
//! words; the columns, the expressions and the rule helpers are v3's.

pub mod air;
pub mod expr;
mod fill;
pub mod fixture;
pub mod hash;
pub mod insert;
pub mod layout;
pub mod nullify;
pub mod program;
pub mod spend;
pub mod trace;
pub mod tree;
pub mod values;
pub mod witness;

use crate::shield::expr::{Rules, E};
use crate::shield::program::k;
use alloc::vec::Vec;
use layout::public;

/// Whether the transfer asset is a token (1) or ETH (0). An 81st word,
/// when present, stands for the flag itself (`instantiate`).
pub fn token(words: &[u64]) -> u64 {
    match words.get(public::WORDS) {
        Some(&f) => f,
        None => words[public::ASSET..public::ASSET + 3]
            .iter()
            .any(|&x| x != 0) as u64,
    }
}

/// A note's asset limbs: the transfer asset's words, or ETH's zeros.
pub fn limbs(words: &[u64], transfer: bool) -> [E; 3] {
    core::array::from_fn(|i| {
        k(if transfer {
            words[public::ASSET + i]
        } else {
            0
        })
    })
}

/// A word's stand-in: distinct, nonzero, below 2^61, and equal to no
/// constant the rules use, so rules gathered on stand-ins have one shape
/// whatever the words.
pub fn stand_in(i: usize) -> u64 {
    (1 << 60) + ((i as u64 + 1) << 36) + 0x5A5A
}

/// The token flag's stand-in.
pub const FLAG_STAND_IN: u64 = (1 << 60) + 0x0123_4567;

/// Every row rule of the transfer whose public words are `words`.
pub fn rules(words: &[u64]) -> Rules {
    let mut r = Rules::default();
    for lane in 0..2 {
        spend::spend(&mut r, lane, words);
    }
    let o = layout::OUT_BLOCKS;
    nullify::commit(&mut r, 0, o[0], 0, words);
    nullify::commit(&mut r, 0, o[1], 1, words);
    nullify::commit(&mut r, 1, o[2], 2, words);
    insert::insert(&mut r, words);
    values::values(&mut r, words);
    values::bounds(&mut r, words);
    r
}

/// The rules gathered on stand-ins, so two equal words never merge two
/// rules, then each stand-in replaced by its word and the flag's by the
/// transfer asset's.
pub fn instantiate(words: &[u64]) -> (Vec<E>, Vec<Vec<usize>>, Vec<usize>) {
    let mut ins: Vec<u64> = (0..public::WORDS).map(stand_in).collect();
    ins.push(FLAG_STAND_IN);
    let r = rules(&ins);
    let (sets, which) = r.sets();
    let flag = token(words);
    let f = |v: u64| {
        if v == FLAG_STAND_IN {
            return flag;
        }
        (0..public::WORDS)
            .find(|&i| stand_in(i) == v)
            .map_or(v, |i| words[i])
    };
    let exprs = r.rules.iter().map(|(e, _)| e.map_consts(&f)).collect();
    (exprs, sets, which)
}
