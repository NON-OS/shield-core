# stark8

The format 8 STARK engine: Goldilocks with challenges from its cubic extension (about 2^192
elements), a composition split into chunks of the trace's degree, radix-8 FRI, and Keccak or
Poseidon2 commitments. `no_std` with `alloc` and no dependencies: the verifier links into a kernel
and a bootloader.

| path | what it holds |
|---|---|
| `fp.rs`, `fp3.rs`, `field.rs`, `ntt.rs` | Goldilocks, F_p^3 = F_p[X]/(X^3 - 2), the transform |
| `keccak.rs`, `merkle.rs`, `multiproof/`, `hash/` | Keccak-256, Merkle trees, multiproofs, the hash interface |
| `transcript.rs`, `grind.rs` | the Fiat-Shamir chain; the least-nonce grind search |
| `fri/` | radix-8 FRI: commit, fold, query |
| `stark/` | domains, caps, composition, masks, salts, DEEP, prover, verifier, replay |
| `wire/` | the version 1 and version 2 (compact) encodings |
| `par.rs` | the prover's data parallelism |
| `air.rs` | the `Air` trait every statement implements |

The protocol is [docs/01](../docs/01-protocol.md); its soundness is 100.39 summed bits at the format 8
caps (`stark_params`) and 100.69 at T1, and its DEEP batch's assumption is [docs/03](../docs/03-soundness.md)
section 3.4.

## Features

`std` (alias `parallel`) runs the prover on every core: grinds, commitments, quotient, DEEP over L
and Merkle levels. `NONOS_PROVER_THREADS` sets the thread count. A proof's bytes do not depend on
it. Without features the crate is `no_std`.

## Build and test

    cargo test --release -p stark8
    cargo build --release -p stark8 --lib --target x86_64-unknown-none
