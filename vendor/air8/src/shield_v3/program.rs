// NONOS Operating System (AGPL-3.0-or-later)

//! The v3 rules' asset id; the helpers are `shield::program`'s.

pub use crate::shield::program::*;

use super::layout::public;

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
