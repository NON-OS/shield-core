// NONOS Operating System (AGPL-3.0-or-later)

//! The transfer AIR. Transitions on every row: each lane's Poseidon2 step
//! (`p2`), the registers held, the accumulators held off load rows, every
//! bit boolean, a dummy's value zero, and the range check's doubling. The
//! rest is row rules (`program`, `nullify`): what each block takes in and
//! what its output must be.

use super::layout::*;
use crate::shield::air::{boundaries, periodic, transitions, TRANSITIONS};
use crate::shield::expr::E;
use alloc::vec::Vec;
use stark8::air::{Air, Boundary};
use stark8::field::Field;
use stark8::Fp;

pub struct TransferAir {
    pub words: Vec<u64>,
    exprs: Vec<E>,
    sets: Vec<Vec<usize>>,
    which: Vec<usize>,
}

impl TransferAir {
    /// The AIR for the 66 public words; None if any is not below p, or the
    /// fee, tip or a public amount is not below 2^61 (`VALUE_LIMIT`).
    pub fn new(words: &[u64]) -> Option<TransferAir> {
        let amounts = [
            public::FEE,
            public::TIP,
            public::AMOUNT_IN,
            public::AMOUNT_OUT,
        ];
        let ok = words.len() == public::WORDS
            && words.iter().all(|&w| w < stark8::fp::P)
            && amounts.iter().all(|&i| words[i] < VALUE_LIMIT);
        if !ok {
            return None;
        }
        Some(Self::rules_for(words, words))
    }

    /// The AIR for `words` with the asset id forced to `id` whatever words
    /// 48 to 52 say: a dishonest prover's, for tests that a proof made under
    /// the wrong id is refused by the AIR `new` builds.
    pub fn with_forced_id(words: &[u64], id: u64) -> Option<TransferAir> {
        let air = Self::new(words)?;
        let mut w = words.to_vec();
        w.push(id);
        Some(Self::rules_for(&air.words, &w))
    }

    fn rules_for(words: &[u64], rule_words: &[u64]) -> TransferAir {
        let (exprs, sets, which) = super::instantiate(rule_words);
        TransferAir {
            words: words.to_vec(),
            exprs,
            sets,
            which,
        }
    }
}

impl Air for TransferAir {
    fn width(&self) -> usize {
        COLUMNS
    }
    fn log_rows(&self) -> u32 {
        LOG_ROWS
    }
    fn max_degree(&self) -> usize {
        8
    }
    fn constraints(&self) -> usize {
        TRANSITIONS
    }
    fn eval<F: Field>(&self, cur: &[F], next: &[F], per: &[F], out: &mut [F]) {
        transitions(cur, next, per, out)
    }
    fn periodic(&self) -> Vec<Vec<Fp>> {
        periodic()
    }
    fn row_sets(&self) -> Vec<Vec<usize>> {
        self.sets.clone()
    }
    fn row_constraints(&self) -> Vec<usize> {
        self.which.clone()
    }
    fn eval_rows<F: Field>(&self, cur: &[F], next: &[F], _: &[F], out: &mut [F]) {
        for (o, e) in out.iter_mut().zip(&self.exprs) {
            *o = e.eval(cur, next);
        }
    }
    fn boundaries(&self) -> Vec<Boundary> {
        boundaries()
    }
    fn statement(&self) -> Vec<u8> {
        let mut s = b"NONOS-TRANSFER-8".to_vec();
        s.extend(self.words.iter().flat_map(|w| w.to_be_bytes()));
        s
    }
}
