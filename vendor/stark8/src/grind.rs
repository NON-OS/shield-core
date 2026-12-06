// NONOS Operating System (AGPL-3.0-or-later)

//! The smallest nonce a grind accepts, searched on every core (feature
//! `std`). Each round gives every thread its own run of nonces and keeps the
//! least hit of the round, so the nonce found is the one the sequential
//! search finds and a proof's bytes do not depend on the core count.
//!
//! `NONOS_PROVER_THREADS` sets the thread count; by default, every core.

extern crate std;

use alloc::vec::Vec;

/// Nonces a thread tries a round: a few milliseconds of hashing.
const RUN: u64 = 1 << 14;

pub(crate) fn threads() -> u64 {
    std::env::var("NONOS_PROVER_THREADS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get() as u64))
}

/// The least n with `ok(n)`.
pub fn smallest(ok: impl Fn(u64) -> bool + Sync) -> u64 {
    let t = threads();
    let mut base = 0u64;
    loop {
        let hit = std::thread::scope(|s| {
            let runs: Vec<_> = (0..t)
                .map(|i| {
                    let ok = &ok;
                    let lo = base + i * RUN;
                    s.spawn(move || (lo..lo + RUN).find(|&n| ok(n)))
                })
                .collect();
            runs.into_iter()
                .filter_map(|h| h.join().ok().flatten())
                .min()
        });
        if let Some(n) = hit {
            return n;
        }
        base += t * RUN;
    }
}
