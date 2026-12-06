# v3 pool vectors

Copied unchanged from NON-OS/L1-Shield, `test/vyper/vectors`, where the
pool's own tests pin them. `core/tests/v3_vectors.rs` holds `core/src/v3`
to every one byte for byte.

| File | Source in L1-Shield | SHA-256 |
|---|---|---|
| `shield_record.json` | `shield_record.json`: records and their 66 public words | `74516be6752db2a8aa3c535db149e621173a4ed4a6bff270479e999e6122de91` |
| `shield_seal.json` | `shield_seal.json`: outgoing key, change blindings, seal key and seal | `6a5ce561eb184c3d2fe2b415a0be36fd87c7f96687134ed2be192e4f3e84442f` |
| `shield_notes.json` | `shield/vectors.json`, itself NON-OS/STARKs `spec/shield/vectors.json` at `91b28b6`: nk, pk, cm, nf and dummy nullifiers | `2f3dd127eb8b9bddb6851f7a4745589ba87ee4920291b2b6594aa5a5b2b86684` |
