// NONOS Operating System (AGPL-3.0-or-later)

//! The v3 note's commitment and asset id; the other hashes are
//! `shield::hash`'s.

pub use crate::shield::hash::{
    nf, nf_dummy, nk, node, pk, sponge, Digest, CM, NF, NF_DUMMY, NK, PK,
};
use stark8::Fp;

/// A note's asset as five 32-bit limbs, low first: an address, or zero for ETH.
pub type Asset = [Fp; 5];

/// A note's commitment: holder tag, value, asset id (0 ETH, 1 the pool's
/// token), blinding. The holder tag comes first, so the circuit absorbs it
/// straight from the permutation that computed it.
pub fn cm(v: u64, id: u64, pk: &Digest, rho: &Digest) -> Digest {
    let mut x = pk.to_vec();
    x.push(Fp::new(v));
    x.push(Fp::new(id));
    x.extend_from_slice(rho);
    sponge(CM, &x)
}

/// The asset id of a record's asset words: 0 for ETH (all zero), 1 for the
/// pool's token (the pool refuses any other).
pub fn id_of(asset: &Asset) -> u64 {
    asset.iter().any(|&a| a != Fp::ZERO) as u64
}
