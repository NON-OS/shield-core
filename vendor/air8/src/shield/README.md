# air8/src/shield

The transfer statement ([docs/02](../../../docs/02-statements.md)): two inputs, three outputs,
up to four queued public pays inserted with the outputs as one 8-leaf subtree, owner tags of four
lanes, the asset in three limbs, each input's position bound; 80 public words.

| file | role |
|---|---|
| `air.rs`, `layout.rs`, `mod.rs` | the AIR and its transitions, the columns, block schedule and public words, the rules gathered |
| `expr.rs`, `program.rs` | row rules as expressions, and the helpers that load a block's input and check its output |
| `spend.rs`, `nullify.rs`, `insert.rs`, `values.rs` | the rules: spends, nullifiers and outputs, the subtree and insert, values and bounds |
| `hash.rs`, `tree.rs` | the note scheme's hashes and the pool tree, natively |
| `witness.rs`, `trace.rs`, `fill.rs` | the witness and the trace it fills |
| `fixture.rs` | the example transfer, and `place` for tests that build their own tree |
