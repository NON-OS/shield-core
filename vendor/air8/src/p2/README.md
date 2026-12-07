# air8/src/p2

Poseidon2 (`stark8::poseidon2`) as AIR rows, one permutation every 32 rows: the initial external
linear layer, four external rounds, 22 internal rounds, four terminal external rounds. `rows.rs`
lays out the permutation, `path.rs` a Merkle path of permutations; `air8/tests/p2.rs` and
`p2_path.rs` hold them to the native permutation.
