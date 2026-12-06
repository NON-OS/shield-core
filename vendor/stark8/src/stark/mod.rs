// NONOS Operating System (AGPL-3.0-or-later)

//! The format 8 STARK: commit the trace, batch the constraints by powers of α
//! into a composition split into chunks, commit the chunks, draw z, absorb the
//! claims at z and gz, grind, draw the DEEP coefficients (γ a column, shared by
//! z and gz, γ'' a chunk, then δ), and run FRI on the DEEP polynomial over L.

pub mod caps;
mod compose;
pub mod deep;
pub mod domain;
pub mod periodic;
mod prove;
pub mod replay;
pub mod rows;
pub mod rowsets;
pub mod salt;
mod verify;
pub mod zk;

pub use caps::FORMAT8;
pub(crate) use prove::domains_of;
pub use prove::{prove, prove_with, ProveError};
pub use verify::{verify, verify_with, Refusal};

use crate::air::Air;
use crate::fp3::Fp3;
use crate::hash::Challenger;
use crate::merkle::Digest;
use alloc::vec::Vec;
use domain::Domains;
use rows::RowOpening;

/// A parameter set: everything besides the AIR that fixes a proof's shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// log2 of the inverse rate.
    pub log_blowup: u32,
    pub queries: usize,
    pub query_grind: u32,
    pub commit_grind: u32,
    pub deep_grind: u32,
    /// The last FRI layer's degree is below 2^final_log at most.
    pub final_log: u32,
    /// Every Merkle node groups 2^log_arity children: 1 binary, 2 four-ary.
    pub log_arity: u32,
}

impl Params {
    /// The bytes that name this set in the transcript.
    pub fn identity(&self) -> [u8; 28] {
        let mut b = [0u8; 28];
        let v = [
            self.log_blowup,
            self.queries as u32,
            self.query_grind,
            self.commit_grind,
            self.deep_grind,
            self.final_log,
            self.log_arity,
        ];
        for (i, x) in v.iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes());
        }
        b
    }

    pub fn fri(&self, d: &Domains) -> crate::fri::Params {
        crate::fri::Params {
            log_n: d.log_l(),
            rate_bits: self.log_blowup,
            final_log: self.final_log,
            queries: self.queries,
            commit_grind: self.commit_grind,
            query_grind: self.query_grind,
            log_arity: self.log_arity,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub trace_root: Digest,
    pub comp_root: Digest,
    pub trace_z: Vec<Fp3>,
    pub trace_gz: Vec<Fp3>,
    pub comp_z: Vec<Fp3>,
    pub deep_nonce: u64,
    pub fri: crate::fri::Proof,
    /// Per query: the trace row and the composition row at its position.
    pub trace_rows: Vec<RowOpening>,
    pub comp_rows: Vec<RowOpening>,
}

/// The transcript as both sides start it: the protocol, the parameter set,
/// the AIR's shape and its statement.
pub(crate) fn start<A: Air, C: Challenger>(air: &A, p: &Params) -> C {
    let mut t = C::new(b"NONOS-STARK8");
    t.absorb(&p.identity());
    let shape = [
        air.width() as u64,
        air.log_rows() as u64,
        air.max_degree() as u64,
        air.constraints() as u64,
    ];
    t.absorb(
        &shape
            .iter()
            .flat_map(|v| v.to_be_bytes())
            .collect::<Vec<u8>>(),
    );
    t.absorb(&air.statement());
    t.absorb_digest(&periodic_digest(air));
    if let Some(d) = rowsets::digest(air) {
        t.absorb_digest(&d);
    }
    t
}

/// One digest of every periodic column's values, in order: what binds a proof
/// to its round constants and selectors, and what an on-chain verifier holds
/// as a constant instead of rehashing the columns.
pub fn periodic_digest<A: Air>(air: &A) -> Digest {
    let mut k = crate::keccak::Keccak::default();
    for col in air.periodic() {
        k.update(&(col.len() as u64).to_be_bytes());
        for v in col {
            k.update(&v.value().to_be_bytes());
        }
    }
    k.finalize()
}

/// Powers α^0 .. α^(count-1).
pub(crate) fn powers(alpha: Fp3, count: usize) -> Vec<Fp3> {
    let mut v = Vec::with_capacity(count);
    let mut x = Fp3::ONE;
    for _ in 0..count {
        v.push(x);
        x = x * alpha;
    }
    v
}

/// Draw z outside H and L: z^n ≠ 1 and (z/s)^N ≠ 1. Each fails with
/// probability below 2^-150; both sides redraw identically.
pub(crate) fn draw_z<C: Challenger>(t: &mut C, d: &Domains) -> Fp3 {
    let s_inv = domain::SHIFT.inv();
    loop {
        let z = t.draw_fp3();
        if z.pow(d.n() as u64) != Fp3::ONE && z.scale(s_inv).pow(1u64 << d.log_l()) != Fp3::ONE {
            return z;
        }
    }
}
