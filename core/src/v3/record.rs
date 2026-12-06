// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The v3 record (`docs/v3/spec.md`): a packed 272-byte header of fourteen big-endian
//! fields, then 1,234 bytes of ciphertext (the 1,186-byte payment and the 48-byte
//! outgoing seal). `decode` refuses every byte string the pool would refuse for its
//! shape, and the 66 public words are built exactly as the pool builds them.

use super::{canonical, from_word};

pub const HEADER: usize = 272;
pub const PAYMENT: usize = 1186;
pub const SEAL: usize = 48;
pub const NOTES: usize = PAYMENT + SEAL;
pub const RECORD: usize = HEADER + NOTES;
pub const VALUE_LIMIT: u64 = 1 << 61;
pub const INDEX_LIMIT: u32 = 1 << 30;
pub const PUB: usize = 66;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub insert_index: u32,
    pub root_index: u32,
    pub new_root: [u8; 32],
    pub nf: [[u8; 32]; 2],
    pub cm: [[u8; 32]; 3],
    pub relay: u64,
    pub tip: u64,
    pub asset: [u8; 20],
    pub amount_in: u64,
    pub amount_out: u64,
    pub counterparty: [u8; 20],
    pub notes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    Length,
    IndexRange,
    ValueRange,
    FieldWord,
    BothWays,
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], RecordError> {
        let (head, rest) = self.0.split_at_checked(N).ok_or(RecordError::Length)?;
        self.0 = rest;
        head.try_into().map_err(|_| RecordError::Length)
    }
    fn index(&mut self) -> Result<u32, RecordError> {
        let v = u32::from_be_bytes(self.take()?);
        if v < INDEX_LIMIT {
            Ok(v)
        } else {
            Err(RecordError::IndexRange)
        }
    }
    fn value(&mut self) -> Result<u64, RecordError> {
        let v = u64::from_be_bytes(self.take()?);
        if v < VALUE_LIMIT {
            Ok(v)
        } else {
            Err(RecordError::ValueRange)
        }
    }
    fn word(&mut self) -> Result<[u8; 32], RecordError> {
        let w: [u8; 32] = self.take()?;
        if canonical(&w) {
            Ok(w)
        } else {
            Err(RecordError::FieldWord)
        }
    }
}

impl Record {
    /// The fields of a record, refused as the pool refuses it.
    pub fn decode(raw: &[u8]) -> Result<Record, RecordError> {
        if raw.len() != RECORD {
            return Err(RecordError::Length);
        }
        let mut r = Reader(raw);
        let rec = Record {
            insert_index: r.index()?,
            root_index: r.index()?,
            new_root: r.word()?,
            nf: [r.word()?, r.word()?],
            cm: [r.word()?, r.word()?, r.word()?],
            relay: r.value()?,
            tip: r.value()?,
            asset: r.take()?,
            amount_in: r.value()?,
            amount_out: r.value()?,
            counterparty: r.take()?,
            notes: r.0.to_vec(),
        };
        if rec.amount_in != 0 && rec.amount_out != 0 {
            return Err(RecordError::BothWays);
        }
        Ok(rec)
    }

    /// The bytes the pool reads; the inverse of `decode` on every record it accepts.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::with_capacity(RECORD);
        out.extend_from_slice(&self.insert_index.to_be_bytes());
        out.extend_from_slice(&self.root_index.to_be_bytes());
        for w in [&self.new_root, &self.nf[0], &self.nf[1], &self.cm[0], &self.cm[1], &self.cm[2]] {
            out.extend_from_slice(w);
        }
        out.extend_from_slice(&self.relay.to_be_bytes());
        out.extend_from_slice(&self.tip.to_be_bytes());
        out.extend_from_slice(&self.asset);
        out.extend_from_slice(&self.amount_in.to_be_bytes());
        out.extend_from_slice(&self.amount_out.to_be_bytes());
        out.extend_from_slice(&self.counterparty);
        out.extend_from_slice(&self.notes);
        Record::decode(&out)?;
        Ok(out)
    }
}

fn limbs32<const K: usize>(bytes: &[u8]) -> [u64; K] {
    let mut out = [0u64; K];
    for (limb, chunk) in out.iter_mut().zip(bytes.rchunks(4)) {
        let mut b = [0u8; 4];
        let start = b.len().saturating_sub(chunk.len());
        if let Some(dst) = b.get_mut(start..) {
            dst.copy_from_slice(chunk);
        }
        *limb = u64::from(u32::from_be_bytes(b));
    }
    out
}

/// The 66 public words, in the pool's order: chain id, pool, payee, R_old, R_mem, R', n,
/// nf0, nf1, cm0, cm1, cm2, relay, tip, amount in, amount out, asset, counterparty, and c,
/// the keccak256 of the ciphertext. Digests as four 64-bit limbs, addresses and c as
/// 32-bit limbs, all low first.
pub fn public_words(
    rec: &Record,
    chain_id: u64,
    pool: &[u8; 20],
    payee: &[u8; 20],
    r_old: &[u8; 32],
    r_mem: &[u8; 32],
    c: &[u8; 32],
) -> Vec<u64> {
    let mut w = Vec::with_capacity(PUB);
    w.push(chain_id);
    w.extend(limbs32::<5>(pool));
    w.extend(limbs32::<5>(payee));
    for d in [r_old, r_mem, &rec.new_root] {
        w.extend(from_word(d));
    }
    w.push(u64::from(rec.insert_index));
    for d in rec.nf.iter().chain(rec.cm.iter()) {
        w.extend(from_word(d));
    }
    w.extend([rec.relay, rec.tip, rec.amount_in, rec.amount_out]);
    w.extend(limbs32::<5>(&rec.asset));
    w.extend(limbs32::<5>(&rec.counterparty));
    w.extend(limbs32::<8>(c));
    w
}
