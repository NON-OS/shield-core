// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Settled records read back from the chain: the pool logs `Transfer(index, record)` with
//! the keccak256 of the record, and the record itself is in the settling transaction's
//! calldata. `record_of` takes that calldata, with or without a permit, and returns the
//! record only when it hashes to the event's value.

use sha3::{Digest, Keccak256};

use super::record::RECORD;

fn selector(sig: &[u8]) -> [u8; 4] {
    let h: [u8; 32] = Keccak256::digest(sig).into();
    h.get(..4).and_then(|s| s.try_into().ok()).unwrap_or([0; 4])
}

fn usize_at(data: &[u8], at: usize) -> Option<usize> {
    let w = data.get(at..at.checked_add(32)?)?;
    let (high, low) = w.split_at(24);
    if high.iter().any(|&b| b != 0) {
        return None;
    }
    usize::try_from(u64::from_be_bytes(low.try_into().ok()?)).ok()
}

/// The record a `settle` call carries, if its keccak256 is `logged`.
pub fn record_of(input: &[u8], logged: &[u8; 32]) -> Option<Vec<u8>> {
    let (sel, args) = input.split_at_checked(4)?;
    let plain = selector(b"settle(bytes,bytes,address)");
    let permit = selector(b"settle(bytes,bytes,address,(uint256,uint8,bytes32,bytes32))");
    if sel != plain && sel != permit {
        return None;
    }
    let at = usize_at(args, 0)?;
    let len = usize_at(args, at)?;
    if len != RECORD {
        return None;
    }
    let start = at.checked_add(32)?;
    let record = args.get(start..start.checked_add(len)?)?;
    let hash: [u8; 32] = Keccak256::digest(record).into();
    (hash == *logged).then(|| record.to_vec())
}
