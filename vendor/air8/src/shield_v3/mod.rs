// NONOS Operating System (AGPL-3.0-or-later)

//! The previous shielded transfer statement, a test fixture: its hashes, and the
//! AIR that proves one transfer.

pub mod air;
mod fill;
pub mod fixture;
pub mod hash;
pub mod layout;
pub mod nullify;
pub mod program;
pub mod spend;
pub mod trace;
pub mod witness;

use crate::shield::expr::{self, Rules};
use alloc::vec::Vec;

/// The rules with the transfer asset's id given rather than derived from
/// the words: a code generator passes stand-ins for both, to tell each
/// constant that comes from a word or the id from the rest.
pub fn rules_with_id(words: &[u64], id: u64) -> Rules {
    let mut w = words.to_vec();
    w.push(id);
    rules(&w)
}

/// A word's stand-in: distinct, nonzero, below 2^61, and equal to no
/// constant the rules use, so rules gathered on stand-ins have one shape
/// whatever the words.
pub fn stand_in(i: usize) -> u64 {
    (1 << 60) + ((i as u64 + 1) << 36) + 0x5A5A
}

/// The asset id's stand-in.
pub const ID_STAND_IN: u64 = (1 << 60) + 0x0123_4567;

/// The transfer's rules for `words`: gathered on stand-ins, so two equal
/// words never merge two rules, then each stand-in replaced by its word and
/// the id's by the asset's id.
pub fn instantiate(words: &[u64]) -> (Vec<expr::E>, Vec<Vec<usize>>, Vec<usize>) {
    let ins: Vec<u64> = (0..layout::public::WORDS).map(stand_in).collect();
    let r = rules_with_id(&ins, ID_STAND_IN);
    let (sets, which) = r.sets();
    let id = program::asset_id(words, true);
    let f = |v: u64| {
        if v == ID_STAND_IN {
            return id;
        }
        (0..layout::public::WORDS)
            .find(|&i| stand_in(i) == v)
            .map_or(v, |i| words[i])
    };
    let exprs = r.rules.iter().map(|(e, _)| e.map_consts(&f)).collect();
    (exprs, sets, which)
}

/// Every row rule of the transfer whose public words are `words`, gathered
/// as they come (`instantiate` is what the AIR uses).
pub fn rules(words: &[u64]) -> Rules {
    let mut r = Rules::default();
    for lane in 0..2 {
        spend::spend(&mut r, lane, words);
    }
    nullify::commit(&mut r, 0, layout::OUT_BLOCKS[0], 0, words);
    nullify::commit(&mut r, 0, layout::OUT_BLOCKS[1], 1, words);
    nullify::commit(&mut r, 1, layout::OUT_BLOCKS[2], 2, words);
    nullify::insert(&mut r, words);
    nullify::values(&mut r, words);
    r
}
