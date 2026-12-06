// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A wallet's view of the v3 pool, rebuilt from settled records alone, in order: the note
//! tree, every payment sealed to this wallet, every change note it made itself (found
//! through its outgoing seals), the nullifier of each, and which are spent. Nothing but
//! the records and the wallet's own keys is read.

use std::collections::HashSet;

use x_wing::DecapsulationKey;

use super::hashes::{asset_id, commit, keys, nullifier};
use super::record::{Record, HEADER, PAYMENT, SEAL};
use super::seal;
use super::transfer::Held;
use super::tree::Tree;
use crate::notes::xwing::Opened;

/// A note this wallet holds: its value, blinding and position, its asset id, and its
/// nullifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owned {
    pub held: Held,
    pub asset_id: u64,
    pub nullifier: [u8; 32],
}

impl core::fmt::Debug for Held {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Held(redacted)")
    }
}

impl PartialEq for Held {
    fn eq(&self, o: &Held) -> bool {
        self.v == o.v && self.rho == o.rho && self.pos == o.pos
    }
}

impl Eq for Held {}

/// The pool as this wallet sees it.
#[derive(Default)]
pub struct View {
    pub tree: Tree,
    pub owned: Vec<Owned>,
    pub spent: HashSet<[u8; 32]>,
}

impl View {
    /// The notes this wallet holds that no settled record has spent.
    pub fn unspent(&self) -> Vec<Owned> {
        self.owned.iter().filter(|o| !self.spent.contains(&o.nullifier)).copied().collect()
    }
}

/// Reads one more settled record into the view. A record that does not decode is not one
/// the pool accepted, and is refused.
pub fn read(view: &mut View, raw: &[u8], sk: &[u64; 4], dk: &DecapsulationKey) -> Option<()> {
    let rec = Record::decode(raw).ok()?;
    if u64::from(rec.insert_index) != view.tree.count() {
        return None;
    }
    let (nk, pk) = keys(sk);
    let base = u64::from(rec.insert_index).checked_mul(4)?;
    view.tree.insert(&rec.cm);
    view.spent.extend(rec.nf);
    let mut found = Vec::new();
    if let Opened::Note(o) = super::payment::open(rec.notes.get(..PAYMENT)?, dk, &rec.cm[0], &pk) {
        if o.value > 0 {
            found.push((Held { v: o.value, rho: o.blinding, pos: base }, o.asset_id, rec.cm[0]));
        }
    }
    let ovk = seal::ovk(&nk)?;
    let header: [u8; HEADER] = raw.get(..HEADER)?.try_into().ok()?;
    let blob: [u8; SEAL] = rec.notes.get(PAYMENT..)?.try_into().ok()?;
    if let Some(values) = seal::open(&seal::seal_key(&ovk, &header)?, &blob) {
        let [r1, r2] = seal::blindings(&ovk, &rec.nf[0], &rec.nf[1], &rec.cm[0])?;
        let change =
            [(values[1], r1, rec.asset, 1u64, rec.cm[1]), (values[2], r2, [0u8; 20], 2, rec.cm[2])];
        for (v, rho, asset, slot, cm) in change {
            if commit(&pk, v, &asset, &rho) == cm && v > 0 {
                found.push((Held { v, rho, pos: base.checked_add(slot)? }, asset_id(&asset), cm));
            }
        }
    }
    for (held, id, cm) in found {
        let nf = nullifier(&nk, &cm, held.pos);
        if !view.owned.iter().any(|o| o.nullifier == nf) {
            view.owned.push(Owned { held, asset_id: id, nullifier: nf });
        }
    }
    Some(())
}
