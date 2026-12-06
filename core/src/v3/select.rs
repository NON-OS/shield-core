// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Which notes pay a private transfer. A transfer spends at most one note in its asset
//! (input 0) and one in ETH (input 1). A sender submits its own settle, so it pays no
//! submitter fee and input 1 is a dummy for a NOX payment. An ETH payment may spend two
//! ETH notes, both inputs then being ETH.

use super::scan::Owned;
use super::transfer::Held;

/// The inputs and the change (in the transfer asset, then in ETH) that pay `amount`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chosen {
    pub inputs: [Option<Held>; 2],
    pub change: [u64; 2],
}

/// The smallest note, or pair of ETH notes, that covers `amount` in asset `id`, from the
/// unspent notes `owned`.
pub fn choose(owned: &[Owned], id: u64, amount: u64) -> Option<Chosen> {
    let mut notes: Vec<Held> = owned.iter().filter(|o| o.asset_id == id).map(|o| o.held).collect();
    notes.sort_by_key(|h| h.v);
    if let Some(one) = notes.iter().find(|h| h.v >= amount) {
        return Some(Chosen {
            inputs: [Some(*one), None],
            change: [one.v.checked_sub(amount)?, 0],
        });
    }
    if id != 0 {
        return None;
    }
    let mut top = notes.iter().rev();
    let (a, b) = (top.next()?, top.next()?);
    let total = a.v.checked_add(b.v)?;
    (total >= amount)
        .then_some(Chosen { inputs: [Some(*a), Some(*b)], change: [total.checked_sub(amount)?, 0] })
}
