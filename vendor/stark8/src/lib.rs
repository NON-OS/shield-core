// NONOS Operating System (AGPL-3.0-or-later)

//! The format 8 engine. Challenges are drawn from the cubic extension of
//! Goldilocks, about 2^192 elements, which lifts every FRI and DEEP round past
//! 100 provable bits (`stark_params`). The composition quotient is split into
//! chunks of the trace's degree, so the committed domain is the trace length
//! times the blowup whatever the constraint degree.
//!
//! `no_std` + `alloc`: the verifier links into a kernel and a bootloader.

#![no_std]

extern crate alloc;

pub mod air;
pub mod field;
pub mod fp;
pub mod fp3;
pub mod fri;
#[cfg(feature = "std")]
pub mod grind;
pub mod par;
pub mod hash;
pub mod keccak;
pub mod merkle;
pub mod multiproof;
pub mod ntt;
pub mod poseidon2;
pub mod stark;
pub mod transcript;
pub mod wire;

pub use fp::Fp;
pub use fp3::Fp3;
