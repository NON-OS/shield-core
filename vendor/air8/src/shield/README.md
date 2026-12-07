# air8/src/shield

The transfer statement as a format 8 AIR (`TransferAir`): the spender's notes and keys, nullifiers,
membership in the pool tree, output commitments and the value balance, over 66 public words.

| file | role |
|---|---|
| `air.rs`, `expr.rs`, `program.rs`, `layout.rs` | the constraints, their expression form and the column layout |
| `trace.rs`, `fill.rs`, `witness.rs` | the witness and the trace it fills |
| `hash.rs`, `tree.rs`, `nullify.rs`, `spend.rs` | the Poseidon hash, the pool tree, nullifiers, the spend |
| `fixture.rs` | the example transfer the pinned proofs use |
