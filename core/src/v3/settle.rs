// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The transaction a v3 user sends from its own account: `settle(record, proof, payee)`
//! on the pool, with the ETH a deposit must carry. No relayer or lander is in the path.

use sha3::{Digest, Keccak256};

use super::fee;
use super::permit::Permit;

/// The calldata of `settle(bytes,bytes,address)`.
pub fn calldata(record: &[u8], proof: &[u8], payee: &[u8; 20]) -> Option<Vec<u8>> {
    encode(b"settle(bytes,bytes,address)", record, proof, payee, None)
}

/// The calldata of `settle` with a permit for its token deposit, shielding a public NOX
/// balance in one transaction with no separate approval.
pub fn calldata_with_permit(
    record: &[u8],
    proof: &[u8],
    payee: &[u8; 20],
    permit: &Permit,
) -> Option<Vec<u8>> {
    encode(
        b"settle(bytes,bytes,address,(uint256,uint8,bytes32,bytes32))",
        record,
        proof,
        payee,
        Some(permit),
    )
}

fn encode(
    sig: &[u8],
    record: &[u8],
    proof: &[u8],
    payee: &[u8; 20],
    permit: Option<&Permit>,
) -> Option<Vec<u8>> {
    let selector: [u8; 32] = Keccak256::digest(sig).into();
    let padded = |n: usize| n.checked_add(31).map(|x| x & !31);
    let rec_words = padded(record.len())?;
    let head: usize = if permit.is_some() { 224 } else { 96 };
    let proof_at = head.checked_add(32)?.checked_add(rec_words)?;
    let mut out = Vec::with_capacity(
        proof_at.checked_add(32)?.checked_add(padded(proof.len())?)?.checked_add(4)?,
    );
    out.extend_from_slice(selector.get(..4)?);
    let word = |v: usize| {
        let mut w = [0u8; 32];
        if let Some(tail) = w.get_mut(24..) {
            tail.copy_from_slice(&(v as u64).to_be_bytes());
        }
        w
    };
    out.extend_from_slice(&word(head));
    out.extend_from_slice(&word(proof_at));
    let mut addr = [0u8; 32];
    addr.get_mut(12..)?.copy_from_slice(payee);
    out.extend_from_slice(&addr);
    if let Some(p) = permit {
        let mut deadline = [0u8; 32];
        deadline.get_mut(16..)?.copy_from_slice(&p.deadline.to_be_bytes());
        out.extend_from_slice(&deadline);
        out.extend_from_slice(&word(usize::from(p.v)));
        out.extend_from_slice(&p.r);
        out.extend_from_slice(&p.s);
    }
    for data in [record, proof] {
        out.extend_from_slice(&word(data.len()));
        out.extend_from_slice(data);
        out.resize(out.len().checked_add(padded(data.len())?.checked_sub(data.len())?)?, 0);
    }
    Some(out)
}

/// The ETH a settle sends: an ETH deposit of `units` pays the amount and its 0.3% fee;
/// every other settle sends none.
pub fn value(eth_deposit_units: Option<u64>) -> Option<u128> {
    match eth_deposit_units {
        Some(units) => fee::deposit(units).map(|q| q.pays),
        None => Some(0),
    }
}
