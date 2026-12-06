// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sender's outgoing seal and change blindings (`docs/v3/notes.md`, "Change and the
//! outgoing seal"):
//!
//! - ovk = HKDF-SHA256(nk as its 32-byte word, info "NONOS shield ovk v1");
//! - the change blindings: HKDF-SHA256(ovk, salt nf0 || nf1 || cm0, info "NONOS shield
//!   change v1"), 64 bytes, each 8-byte big-endian limb reduced mod p;
//! - the seal key: HKDF-SHA256(ovk, salt the record's whole 272-byte header, info
//!   "NONOS shield seal v1"), so a key repeats only with the same outputs;
//! - the seal: ChaCha20-Poly1305 under that key, nonce zero, over v0 || v1 || v2 || 0^8.

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use sha2::Sha256;

use super::record::{HEADER, SEAL};
use super::{to_word, P};

fn hkdf<const N: usize>(ikm: &[u8], salt: &[u8], info: &[u8]) -> Option<[u8; N]> {
    let salt = if salt.is_empty() { None } else { Some(salt) };
    let mut out = [0u8; N];
    Hkdf::<Sha256>::new(salt, ikm).expand(info, &mut out).ok()?;
    Some(out)
}

/// The outgoing key of the holder of `nk`.
pub fn ovk(nk: &[u64; 4]) -> Option<[u8; 32]> {
    hkdf(&to_word(nk), b"", b"NONOS shield ovk v1")
}

/// The two change blindings of a transfer, from the outgoing key and data the chain carries.
pub fn blindings(
    ovk: &[u8; 32],
    nf0: &[u8; 32],
    nf1: &[u8; 32],
    cm0: &[u8; 32],
) -> Option<[[u64; 4]; 2]> {
    let mut salt = [0u8; 96];
    for (dst, src) in salt.chunks_exact_mut(32).zip([nf0, nf1, cm0]) {
        dst.copy_from_slice(src);
    }
    let okm: [u8; 64] = hkdf(ovk, &salt, b"NONOS shield change v1")?;
    let mut out = [[0u64; 4]; 2];
    for (limb, chunk) in out.iter_mut().flatten().zip(okm.chunks_exact(8)) {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        *limb = u64::from_be_bytes(b).checked_rem(P)?;
    }
    Some(out)
}

/// The seal key of a record whose header is final.
pub fn seal_key(ovk: &[u8; 32], header: &[u8; HEADER]) -> Option<[u8; 32]> {
    hkdf(ovk, header, b"NONOS shield seal v1")
}

/// The 48-byte seal of the three output values: 32 bytes of ciphertext, then the tag.
pub fn seal(key: &[u8; 32], values: &[u64; 3]) -> Option<[u8; SEAL]> {
    let mut out = [0u8; SEAL];
    let (body, tag_slot) = out.split_at_mut_checked(32)?;
    for (dst, v) in body.chunks_exact_mut(8).zip(values) {
        dst.copy_from_slice(&v.to_be_bytes());
    }
    let tag = ChaCha20Poly1305::new(&(*key).into())
        .encrypt_inout_detached(&[0u8; 12].into(), b"", body.into())
        .ok()?;
    tag_slot.copy_from_slice(&tag);
    Some(out)
}

/// The three output values, or None when the seal is not under this key.
pub fn open(key: &[u8; 32], blob: &[u8; SEAL]) -> Option<[u64; 3]> {
    let (ct, tag) = blob.split_at_checked(32)?;
    let mut body = [0u8; 32];
    body.copy_from_slice(ct);
    let tag: [u8; 16] = tag.try_into().ok()?;
    ChaCha20Poly1305::new(&(*key).into())
        .decrypt_inout_detached(&[0u8; 12].into(), b"", body.as_mut_slice().into(), &tag.into())
        .ok()?;
    let (values, pad) = body.split_at_checked(24)?;
    if pad != [0u8; 8] {
        return None;
    }
    let mut out = [0u64; 3];
    for (v, chunk) in out.iter_mut().zip(values.chunks_exact(8)) {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        *v = u64::from_be_bytes(b);
    }
    Some(out)
}
