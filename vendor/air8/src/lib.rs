// NONOS Operating System (AGPL-3.0-or-later)

//! The format 8 circuits. Each states the same thing its format 7 circuit
//! states, over the same hash, and is laid out for the format 8 engine: a trace
//! as short as the computation, constraints of any degree, round constants and
//! selectors as periodic columns.

#![no_std]

extern crate alloc;

pub mod attest;
pub mod p2;
pub mod poseidon;
pub mod shield;
pub mod shield_v3;
