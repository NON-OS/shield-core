// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a withdrawal would give away by its amount and timing (NON-OS/L1-Shield,
//! `docs/v3/anonymity.md`, L-3). Deposits and withdrawals are public, so a withdrawal of
//! the amount just deposited, soon after, links the two. Before a withdrawal the wallet
//! shows: whether it matches one of the owner's recent deposits, how many transfers have
//! settled since that deposit (the anonymity set it hides in), a split into common amounts,
//! and a random delay. Amounts are in the pool's whole units.

use crate::entropy::fill;

/// A withdrawal within this long of a deposit is called recent: one day.
pub const RECENT_SECS: u64 = 86_400;
/// The shortest and longest random delay offered: one hour and one day.
pub const DELAY_MIN_SECS: u64 = 3_600;
pub const DELAY_MAX_SECS: u64 = 86_400;

/// A deposit the owner made: its amount, asset, time and the pool's transfer count once
/// it settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deposit {
    pub units: u64,
    pub asset_id: u64,
    pub at: u64,
    pub count: u64,
}

/// What the screen before a withdrawal shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Linkage {
    /// A deposit in the same asset within 1% of this amount.
    pub matches_amount: bool,
    /// A deposit in the same asset within `RECENT_SECS`.
    pub recent: bool,
    /// Transfers settled since the newest such deposit, or since the newest deposit in the
    /// asset when none matches; `None` with no deposit in the asset.
    pub anonymity_set: Option<u64>,
    /// The amount as common amounts (1, 2 or 5 times a power of ten, at least `floor`).
    pub split: Vec<u64>,
    /// What is left below `floor`, better kept in the pool than withdrawn as an odd amount.
    pub keep: u64,
}

/// Assess a withdrawal of `units` of `asset_id` at time `now`, with the pool at `count`
/// transfers, against the owner's `deposits`. `floor` is the smallest common amount.
pub fn assess(
    deposits: &[Deposit],
    asset_id: u64,
    units: u64,
    now: u64,
    count: u64,
    floor: u64,
) -> Linkage {
    let same: Vec<&Deposit> = deposits.iter().filter(|d| d.asset_id == asset_id).collect();
    let close = |d: &Deposit| units.abs_diff(d.units).saturating_mul(100) <= d.units;
    let recent = |d: &Deposit| now.saturating_sub(d.at) <= RECENT_SECS;
    let matched = same.iter().filter(|d| close(d)).max_by_key(|d| d.at);
    let newest = same.iter().max_by_key(|d| d.at);
    let since = matched.or(newest).map(|d| count.saturating_sub(d.count));
    let (split, keep) = split(units, floor);
    Linkage {
        matches_amount: matched.is_some(),
        recent: same.iter().any(|d| recent(d)),
        anonymity_set: since,
        split,
        keep,
    }
}

/// `units` as the largest common amounts first, none below `floor`, and the rest.
pub fn split(units: u64, floor: u64) -> (Vec<u64>, u64) {
    let mut left = units;
    let mut out = Vec::new();
    if floor == 0 {
        return (out, left);
    }
    while let Some(piece) = largest_common(left, floor) {
        out.push(piece);
        left = left.saturating_sub(piece);
    }
    (out, left)
}

/// The largest of 1, 2 or 5 times `floor` times a power of ten that is at most `units`.
fn largest_common(units: u64, floor: u64) -> Option<u64> {
    let mut best = None;
    let mut scale = floor;
    while scale <= units {
        for d in [1u64, 2, 5] {
            match scale.checked_mul(d) {
                Some(v) if v <= units => best = Some(v),
                _ => {}
            }
        }
        match scale.checked_mul(10) {
            Some(next) => scale = next,
            None => break,
        }
    }
    best
}

/// A delay drawn uniformly from one hour to one day, from eight random bytes.
pub fn delay_from(bytes: [u8; 8]) -> u64 {
    let span = u128::from(DELAY_MAX_SECS.saturating_sub(DELAY_MIN_SECS).saturating_add(1));
    let draw = u128::from(u64::from_le_bytes(bytes)).saturating_mul(span) >> 64;
    DELAY_MIN_SECS.saturating_add(u64::try_from(draw).unwrap_or(0))
}

/// A random delay from the platform's generator, or `None` if it fails.
pub fn random_delay() -> Option<u64> {
    let mut b = [0u8; 8];
    fill(&mut b).ok()?;
    Some(delay_from(b))
}

#[cfg(test)]
#[path = "linkage_test.rs"]
mod linkage_test;
