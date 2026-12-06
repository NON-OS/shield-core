// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The payment note a v3 record carries for its recipient: the 1,186-byte X-Wing blob of
//! `crate::notes::xwing` (ML-KEM-768 and X25519, then ChaCha20-Poly1305 of the 48-byte
//! opening, bound to the note's commitment as associated data). The opening holds the
//! value, the asset id and the blinding; the recipient's holder tag is its own. A blob
//! opens as a note only when it recomputes to its commitment under the v3 hash.

use x_wing::{DecapsulationKey, EncapsulationKey};

use super::hashes::commit_id;
use super::P;
use crate::error::CustodyError;
use crate::notes::xwing::{self, Opened, Opening, BLOB_LEN};

/// Seals a payment of `value` in asset `id` with blinding `rho` to the payee, bound to `cm`.
pub fn seal(
    value: u64,
    id: u64,
    rho: &[u64; 4],
    to: &EncapsulationKey,
    cm: &[u8; 32],
) -> Result<[u8; BLOB_LEN], CustodyError> {
    xwing::seal(&Opening { value, asset_id: id, blinding: *rho }, to, cm)
}

/// The payment in `blob` if it is a note to this payee (`dk`, holder tag `pk`) committing to `cm`.
pub fn open(blob: &[u8], dk: &DecapsulationKey, cm: &[u8; 32], pk: &[u64; 4]) -> Opened {
    xwing::open_with(blob, dk, cm, |o| {
        o.asset_id <= 1
            && o.blinding.iter().all(|&w| w < P)
            && commit_id(pk, o.value, o.asset_id, &o.blinding) == *cm
    })
}
