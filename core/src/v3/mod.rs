// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The v3 pool (NON-OS/L1-Shield, `contracts/vyper`, `docs/v3`): its record, the 66
//! public words a proof is checked against, the note hashes of the format 8 transfer
//! AIR, the sender's outgoing seal and change blindings, and the 0.3% protocol fee.
//! Every function here is held byte for byte to the pool's pinned vectors in `spec/v3`.

pub mod chain;
pub mod fee;
pub mod hashes;
pub mod linkage;
pub mod payment;
pub mod permit;
pub mod record;
pub mod route;
pub mod scan;
pub mod seal;
pub mod select;
pub mod settle;
pub mod transfer;
pub mod tree;

/// Goldilocks: p = 2^64 - 2^32 + 1.
pub const P: u64 = 0xFFFF_FFFF_0000_0001;

/// A 32-byte word as the pool stores it, from four limbs low first: BE64(l3)..BE64(l0).
pub fn to_word(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (chunk, limb) in out.chunks_exact_mut(8).zip(limbs.iter().rev()) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    out
}

/// The four limbs of a word, low first.
pub fn from_word(word: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (limb, chunk) in out.iter_mut().rev().zip(word.chunks_exact(8)) {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        *limb = u64::from_be_bytes(b);
    }
    out
}

/// True when every limb of a word is below p, the pool's canonical encoding.
pub fn canonical(word: &[u8; 32]) -> bool {
    from_word(word).iter().all(|&l| l < P)
}
