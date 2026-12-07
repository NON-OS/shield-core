// NONOS Operating System (AGPL-3.0-or-later)

//! What the prover knows, and the 80 public words it gives.

use super::hash::{cm, nf, nf_dummy, nk, node, pk, tag, Asset, Digest, ETH};
use super::layout::{public, DEPTH, INSERT_DEPTH, QUEUE, SUB_HEIGHT};
pub use crate::shield::tree::{sparse, walk};
use alloc::vec::Vec;
use stark8::Fp;

/// An input: a note at a position with its path, or a dummy with a seed.
#[derive(Clone, Debug)]
pub struct Input {
    pub dummy: bool,
    pub v: u64,
    /// The owner tag's blinding: t = H_T(pk, r).
    pub r: Digest,
    pub pos: u64,
    pub siblings: Vec<Digest>,
    pub seed: Digest,
}

/// An output: its owner's tag and its value.
#[derive(Clone, Copy, Debug)]
pub struct Output {
    pub t: Digest,
    pub v: u64,
}

#[derive(Clone, Debug)]
pub struct Witness {
    pub sk: Digest,
    pub asset: Asset,
    pub inputs: [Input; 2],
    pub outputs: [Output; 3],
    /// The inserted subtree's index and the 29 siblings above it.
    pub n: u64,
    pub insert_siblings: Vec<Digest>,
    /// The queue leaves the pool hands this transfer, zero past its count.
    pub queue: [Digest; QUEUE],
    /// The public words the circuit only binds (their offsets set here).
    pub bound: Vec<(usize, u64)>,
    pub fee: u64,
    pub tip: u64,
    pub amount_in: u64,
    pub amount_out: u64,
}

impl Witness {
    pub fn nk(&self) -> Digest {
        nk(&self.sk)
    }

    /// The asset of input or output slot `transfer`: the transfer asset's
    /// for input 0 and outputs 0 and 1, ETH's otherwise.
    fn asset_of(&self, transfer: bool) -> Asset {
        if transfer {
            self.asset
        } else {
            ETH
        }
    }

    /// Input i's owner tag, under the spender's key.
    pub fn tag_in(&self, i: usize) -> Digest {
        tag(&pk(&self.nk()), &self.inputs[i].r)
    }

    pub fn cm_in(&self, i: usize) -> Digest {
        cm(&self.tag_in(i), self.inputs[i].v, &self.asset_of(i == 0))
    }

    pub fn cm_out(&self, j: usize) -> Digest {
        let o = &self.outputs[j];
        cm(&o.t, o.v, &self.asset_of(j < 2))
    }

    pub fn nf(&self, i: usize) -> Digest {
        let x = &self.inputs[i];
        if x.dummy {
            nf_dummy(&x.seed)
        } else {
            nf(&self.nk(), &self.cm_in(i), x.pos)
        }
    }

    /// The subtree [q0, q1, q2, q3, o0, o1, o2, 0]'s root.
    pub fn subtree(&self) -> Digest {
        let q = &self.queue;
        let o = |j| self.cm_out(j);
        let left = node(&node(&q[0], &q[1]), &node(&q[2], &q[3]));
        let right = node(&node(&o(0), &o(1)), &node(&o(2), &[Fp::ZERO; 4]));
        node(&left, &right)
    }

    /// The 80 public words this witness proves, R_mem from input 0 (or 1
    /// when 0 is a dummy).
    pub fn words(&self) -> Vec<u64> {
        let mut w = alloc::vec![0u64; public::WORDS];
        let mut put = |at: usize, d: &[Fp]| {
            d.iter()
                .enumerate()
                .for_each(|(i, x)| w[at + i] = x.value());
        };
        let real = if self.inputs[0].dummy { 1 } else { 0 };
        let x = &self.inputs[real];
        put(
            public::R_MEM,
            &walk(self.cm_in(real), x.pos, &x.siblings[..DEPTH]),
        );
        let empty = stark8::poseidon2::zeros(SUB_HEIGHT)[SUB_HEIGHT];
        let sib = &self.insert_siblings[..INSERT_DEPTH];
        put(public::R_OLD, &walk(empty, self.n, sib));
        put(public::R_NEW, &walk(self.subtree(), self.n, sib));
        for i in 0..2 {
            put(public::NF[i], &self.nf(i));
        }
        for j in 0..3 {
            put(public::CM[j], &self.cm_out(j));
        }
        for (j, q) in self.queue.iter().enumerate() {
            put(public::Q[j], q);
        }
        put(public::ASSET, &self.asset);
        w[public::N] = self.n;
        w[public::FEE] = self.fee;
        w[public::TIP] = self.tip;
        w[public::AMOUNT_IN] = self.amount_in;
        w[public::AMOUNT_OUT] = self.amount_out;
        self.bound.iter().for_each(|&(i, v)| w[i] = v);
        w
    }
}
