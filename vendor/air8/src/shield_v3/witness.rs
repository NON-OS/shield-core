// NONOS Operating System (AGPL-3.0-or-later)

//! What the prover knows, and the public words it gives.

use super::hash::{cm, id_of, nf, nf_dummy, nk, node, pk, Asset, Digest};
use super::layout::{public, DEPTH, INSERT_DEPTH};
pub use crate::shield::tree::{sparse, walk};
use alloc::vec::Vec;
use stark8::Fp;

/// An input: a note at a position with its path, or a dummy with a seed.
#[derive(Clone, Debug)]
pub struct Input {
    pub dummy: bool,
    pub v: u64,
    pub rho: Digest,
    pub pos: u64,
    pub siblings: Vec<Digest>,
    pub seed: Digest,
}

/// An output: its holder tag, value and blinding.
#[derive(Clone, Copy, Debug)]
pub struct Output {
    pub pk: Digest,
    pub v: u64,
    pub rho: Digest,
}

#[derive(Clone, Debug)]
pub struct Witness {
    pub sk: Digest,
    pub asset: Asset,
    pub inputs: [Input; 2],
    pub outputs: [Output; 3],
    /// The insert's index (a 4-leaf subtree) and the 30 siblings above it.
    pub n: u64,
    pub insert_siblings: Vec<Digest>,
    /// The public words the circuit only binds: chain, pool, payee,
    /// counterparty, the ciphertext's hash (their offsets set from these).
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

    /// Input i's commitment: in the transfer asset for input 0, ETH for 1.
    pub fn cm_in(&self, i: usize) -> Digest {
        let id = if i == 0 { id_of(&self.asset) } else { 0 };
        cm(self.inputs[i].v, id, &pk(&self.nk()), &self.inputs[i].rho)
    }

    pub fn cm_out(&self, j: usize) -> Digest {
        let o = &self.outputs[j];
        let id = if j < 2 { id_of(&self.asset) } else { 0 };
        cm(o.v, id, &o.pk, &o.rho)
    }

    pub fn nf(&self, i: usize) -> Digest {
        let x = &self.inputs[i];
        if x.dummy {
            nf_dummy(&x.seed)
        } else {
            nf(&self.nk(), &self.cm_in(i), x.pos)
        }
    }

    /// The subtree [cm0, cm1, cm2, 0]'s root.
    pub fn subtree(&self) -> Digest {
        let z = [Fp::ZERO; 4];
        node(
            &node(&self.cm_out(0), &self.cm_out(1)),
            &node(&self.cm_out(2), &z),
        )
    }

    /// The 66 public words this witness proves, R_mem from input 0 (or 1
    /// when 0 is a dummy).
    pub fn words(&self) -> Vec<u64> {
        let mut w = alloc::vec![0u64; public::WORDS];
        let mut put = |at: usize, d: &Digest| {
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
        let empty = stark8::poseidon2::zeros(2)[2];
        let sib = &self.insert_siblings[..INSERT_DEPTH];
        put(public::R_OLD, &walk(empty, self.n, sib));
        put(public::R_NEW, &walk(self.subtree(), self.n, sib));
        for i in 0..2 {
            put(public::NF[i], &self.nf(i));
        }
        for j in 0..3 {
            put(public::CM[j], &self.cm_out(j));
        }
        put(
            public::ASSET,
            &[self.asset[0], self.asset[1], self.asset[2], self.asset[3]],
        );
        w[public::ASSET + 4] = self.asset[4].value();
        w[public::N] = self.n;
        w[public::FEE] = self.fee;
        w[public::TIP] = self.tip;
        w[public::AMOUNT_IN] = self.amount_in;
        w[public::AMOUNT_OUT] = self.amount_out;
        self.bound.iter().for_each(|&(i, v)| w[i] = v);
        w
    }
}
