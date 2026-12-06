// NONOS Operating System (AGPL-3.0-or-later)

//! The format 8 wire encoding. Big-endian throughout, so an EVM reads a field
//! element with one load and one shift; a field element is its canonical u64, an F_p³ element its three coordinates, a digest its 32
//! bytes. The counts are not on the wire: they follow from the AIR and the
//! parameter set (`Shape`), so a reader knows every length before it reads.
//!
//! | part | bytes |
//! |---|---|
//! | magic `NOX8`, version 1 | 5 |
//! | trace root, composition root | 64 |
//! | trace at z, at gz; chunks at z | 24 (2w + k) |
//! | DEEP nonce | 8 |
//! | FRI roots, fold nonces | 40 L |
//! | last layer | 24 · 2^f |
//! | query nonce | 8 |
//! | per query: trace salt, row, path; composition salt, row, path | 32 + 8 w + 8 (3k + 3) + 2 paths |
//! | per query, per layer: salt, eight values, path | 16 + 192 + a path |
//!
//! A decoder refuses a wrong magic or version, a short or long input, and any
//! field element at or above p, so one proof has exactly one encoding.
//!
//! Version 2 (`compact`) sends each distinct opened leaf once and one
//! multiproof a tree in place of the per-query paths: the format 8
//! attestation proof falls from 112,677 bytes to about 65,800.

mod compact;
mod decode;
mod encode;

pub use compact::{decode_compact, encode_compact, COMPACT};
pub use decode::decode;
pub use encode::encode;

use crate::air::Air;
use crate::stark::{domain::Domains, Params};

pub const MAGIC: [u8; 4] = *b"NOX8";
pub const VERSION: u8 = 1;

/// Every count a proof's encoding depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub width: usize,
    pub chunks: usize,
    pub queries: usize,
    pub log_l: u32,
    pub folds: usize,
    pub last: usize,
    /// Every Merkle node groups 2^log_arity children.
    pub log_arity: u32,
}

impl Shape {
    /// The shape of a proof for `air` under `p`, if format 8 admits it.
    pub fn of<A: Air>(air: &A, p: &Params) -> Option<Shape> {
        let d: Domains = crate::stark::domains_of(air, p)?;
        let f = p.fri(&d);
        Some(Shape {
            width: air.width(),
            chunks: d.chunks,
            queries: p.queries,
            log_l: d.log_l(),
            folds: f.folds() as usize,
            last: 1 << f.last_log_degree(),
            log_arity: p.log_arity,
        })
    }

    /// The encoding's exact length.
    pub fn bytes(&self) -> usize {
        let (w, k, q, ln) = (self.width, self.chunks, self.queries, self.log_l as usize);
        let head = 5 + 64 + 24 * (2 * w + k) + 8 + 40 * self.folds + 24 * self.last + 8;
        let path = |depth: usize| 32 * crate::merkle::path_len(depth as u32, self.log_arity);
        let rows = 16 + 8 * w + 16 + 8 * (3 * k + 3) + 2 * path(ln);
        let fri: usize = (0..self.folds)
            .map(|l| 16 + 192 + path(ln - 3 - 3 * l))
            .sum();
        head + q * (rows + fri)
    }
}
