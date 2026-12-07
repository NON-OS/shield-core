// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The note hashes the format 8 transfer AIR proves, from NON-OS/STARKs' `air8`
//! (`vendor/air8/src/shield/hash.rs`): nk = H_NK(sk), pk = H_PK(nk),
//! cm = H_CM(pk, v, asset id, rho), nf = H_NF(nk, cm, position), and a dummy input's
//! nullifier H_NF_DUMMY(seed, 0^5). Words are the pool's 32-byte encoding.

use air8::shield_v3::hash;
use stark8::Fp;

use super::{from_word, to_word};

fn fp4(x: &[u64; 4]) -> [Fp; 4] {
    x.map(Fp::new)
}

fn u4(x: &[Fp; 4]) -> [u64; 4] {
    x.map(Fp::value)
}

/// The nullifier key and the holder tag of a spending secret.
pub fn keys(sk: &[u64; 4]) -> ([u64; 4], [u64; 4]) {
    let nk = hash::nk(&fp4(sk));
    let pk = hash::pk(&nk);
    (u4(&nk), u4(&pk))
}

/// The asset id inside a commitment: 0 for ETH (the zero address), 1 for the pool's token.
pub fn asset_id(asset: &[u8; 20]) -> u64 {
    u64::from(asset.iter().any(|&b| b != 0))
}

/// A note's commitment, as the pool stores it.
pub fn commit(pk: &[u64; 4], value: u64, asset: &[u8; 20], rho: &[u64; 4]) -> [u8; 32] {
    commit_id(pk, value, asset_id(asset), rho)
}

/// A note's commitment from its asset id (0 for ETH, 1 for the pool's token).
pub fn commit_id(pk: &[u64; 4], value: u64, id: u64, rho: &[u64; 4]) -> [u8; 32] {
    to_word(&u4(&hash::cm(value, id, &fp4(pk), &fp4(rho))))
}

/// The nullifier of the note `cm` at leaf `position` (4n + slot).
pub fn nullifier(nk: &[u64; 4], cm: &[u8; 32], position: u64) -> [u8; 32] {
    to_word(&u4(&hash::nf(&fp4(nk), &fp4(&from_word(cm)), position)))
}

/// A dummy input's nullifier.
pub fn dummy_nullifier(seed: &[u64; 4]) -> [u8; 32] {
    to_word(&u4(&hash::nf_dummy(&fp4(seed))))
}
