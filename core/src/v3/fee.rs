// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The v3 pool's protocol fee (`docs/v3/fee.md`): 0.3% of every public deposit and
//! withdrawal, none on a private transfer. Public amounts are whole units of 10^9 base
//! units, so the fee is exactly 3,000,000 base units a unit, with no rounding.

/// Base units in one unit of a public amount.
pub const UNIT: u128 = 1_000_000_000;
/// The fee on one unit, in base units: 10^9 * 30 / 10,000.
pub const FEE_PER_UNIT: u128 = 3_000_000;

/// The quote shown before the owner proves: what leaves the account, what the pool
/// keeps as its fee, and what the notes (a deposit) or the recipient (a withdrawal) get.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quote {
    pub pays: u128,
    pub fee: u128,
    pub receives: u128,
}

/// A deposit of `units`: the depositor pays the amount and its fee; the note holds the amount.
pub fn deposit(units: u64) -> Option<Quote> {
    let amount = u128::from(units).checked_mul(UNIT)?;
    let fee = u128::from(units).checked_mul(FEE_PER_UNIT)?;
    Some(Quote { pays: amount.checked_add(fee)?, fee, receives: amount })
}

/// A withdrawal of `units`: the note spends the amount; the recipient gets it less its fee.
pub fn withdrawal(units: u64) -> Option<Quote> {
    let amount = u128::from(units).checked_mul(UNIT)?;
    let fee = u128::from(units).checked_mul(FEE_PER_UNIT)?;
    Some(Quote { pays: amount, fee, receives: amount.checked_sub(fee)? })
}

/// A private transfer pays no protocol fee.
pub const PRIVATE_TRANSFER_FEE: u128 = 0;
