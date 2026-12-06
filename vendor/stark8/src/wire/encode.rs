// NONOS Operating System (AGPL-3.0-or-later)

//! Writing a proof.

use super::{MAGIC, VERSION};
use crate::fp::Fp;
use crate::fp3::Fp3;
use crate::stark::Proof;
use alloc::vec::Vec;

/// The bytes written, and each digest's length on the wire.
pub(super) struct W(pub(super) Vec<u8>, pub(super) usize);

impl W {
    pub(super) fn fp(&mut self, x: Fp) {
        self.0.extend_from_slice(&x.value().to_be_bytes());
    }
    pub(super) fn fp3(&mut self, x: &Fp3) {
        x.c.iter().for_each(|&c| self.fp(c));
    }
    pub(super) fn u64(&mut self, x: u64) {
        self.0.extend_from_slice(&x.to_be_bytes());
    }
    pub(super) fn digests(&mut self, ds: &[[u8; 32]]) {
        ds.iter()
            .for_each(|d| self.0.extend_from_slice(&d[..self.1]));
    }
}

pub fn encode(p: &Proof) -> Vec<u8> {
    let mut w = head(p, VERSION, 32);
    for ((t, c), o) in p.trace_rows.iter().zip(&p.comp_rows).zip(&p.fri.openings) {
        t.salt.iter().chain(&t.values).for_each(|&v| w.fp(v));
        w.digests(&t.path);
        c.salt.iter().chain(&c.values).for_each(|&v| w.fp(v));
        w.digests(&c.path);
        for layer in o {
            layer.salt.iter().for_each(|&v| w.fp(v));
            layer.values.iter().for_each(|x| w.fp3(x));
            w.digests(&layer.path);
        }
    }
    w.0
}

/// The magic, `version` and everything before the openings, each digest
/// written as its first `dig` bytes.
pub(super) fn head(p: &Proof, version: u8, dig: usize) -> W {
    let mut w = W(Vec::new(), dig);
    w.0.extend_from_slice(&MAGIC);
    w.0.push(version);
    w.digests(&[p.trace_root, p.comp_root]);
    p.trace_z
        .iter()
        .chain(&p.trace_gz)
        .chain(&p.comp_z)
        .for_each(|x| w.fp3(x));
    w.u64(p.deep_nonce);
    w.digests(&p.fri.roots);
    p.fri.commit_nonces.iter().for_each(|&n| w.u64(n));
    p.fri.last.iter().for_each(|x| w.fp3(x));
    w.u64(p.fri.query_nonce);
    w
}
