# air8

The format 8 circuits, each an `stark8::air::Air`: the trace as short as the computation,
constraints of any degree, round constants and selectors as periodic columns.

| path | statement |
|---|---|
| `shield/` | the transfer (docs/02): notes with four-lane owner tags and a three-limb asset, nullifiers, the pool tree with queued public pays, value balance; 80 public words |
| `shield_v3/` | the previous transfer statement, kept only as a fixture for the pool's v3 tests |
| `attest/` | the attestation of a measured image (kernel, capsule, bootloader slots); nine words |
| `p2/` | the Poseidon2 permutation and Merkle paths as rows |
| `poseidon.rs` | the attestation AIR's Poseidon |

## Binaries (`src/bin`)

| binary | writes |
|---|---|
| `emit_transfer8` | `spec/transfer8`: a pinned transfer proof, its words and known answers |
| `emit_attest8`, `emit_kat8` | `spec/attest8`: three pinned attestation proofs and their known answers |
| `emit_evm8` | `spec/evm8` and `evm/src/Attest8Constants.sol`: the on-chain measurement set |
| `emit_shield`, `emit_poseidon2` | hash and tree vectors |
| `emit_vyper_transfer` | `evm/vyper/transfer_rules.vy`: the transfer AIR's tables for the Vyper verifier |
| `bench_attest8` | prover time and memory for an attestation |

## Build and test

    cargo test --release -p air8
