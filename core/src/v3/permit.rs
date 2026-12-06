// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The EIP-2612 permit a public NOX balance is shielded with in one transaction: the
//! owner signs `Permit(owner, spender, value, nonce, deadline)` under the token's own
//! domain (the live NOX token reads name "NONOS", version "1"), and `settle` carries it.

use k256::ecdsa::SigningKey;
use sha3::{Digest, Keccak256};

use crate::wallet::rewards::sign_link;

const DOMAIN: &[u8] =
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
const PERMIT: &[u8] =
    b"Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)";

/// A permit as `settle` takes it: deadline, v, r, s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Permit {
    pub deadline: u128,
    pub v: u8,
    pub r: [u8; 32],
    pub s: [u8; 32],
}

/// The token's domain: its name, version, chain and address.
pub struct Domain<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub chain_id: u64,
    pub token: [u8; 20],
}

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

fn word(n: u128) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.split_at_mut(16).1.copy_from_slice(&n.to_be_bytes());
    out
}

fn address(a: &[u8; 20]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.split_at_mut(12).1.copy_from_slice(a);
    out
}

/// The digest the owner signs.
pub fn digest(
    d: &Domain,
    owner: &[u8; 20],
    spender: &[u8; 20],
    value: u128,
    nonce: u128,
    deadline: u128,
) -> [u8; 32] {
    let domain = keccak(&[
        &keccak(&[DOMAIN]),
        &keccak(&[d.name.as_bytes()]),
        &keccak(&[d.version.as_bytes()]),
        &word(u128::from(d.chain_id)),
        &address(&d.token),
    ]);
    let body = keccak(&[
        &keccak(&[PERMIT]),
        &address(owner),
        &address(spender),
        &word(value),
        &word(nonce),
        &word(deadline),
    ]);
    keccak(&[b"\x19\x01", &domain, &body])
}

/// The permit `key` signs for `digest`.
pub fn sign(key: &SigningKey, digest: &[u8; 32], deadline: u128) -> Option<Permit> {
    let sig = sign_link(key, digest)?;
    let (rs, v) = sig.split_at(64);
    let (r, s) = rs.split_at(32);
    Some(Permit { deadline, v: *v.first()?, r: r.try_into().ok()?, s: s.try_into().ok()? })
}
