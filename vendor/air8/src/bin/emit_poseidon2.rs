// NONOS Operating System (AGPL-3.0-or-later)
//! Poseidon2 (Goldilocks, width 8) for a second implementation: its constants
//! and known answers.
//!
//!     emit_poseidon2 <out-dir>
//!
//! `constants.txt`: `ext0 <round> <lane> <v>`, `int <round> <v>`,
//! `ext1 <round> <lane> <v>` and `diag <lane> <v>` lines. `vectors.json`:
//! permutations in and out, compressions, and the empty tree's node at every
//! height to 32, the last of which is EMPTY_ROOT.

use stark8::poseidon2::constants::{DIAG, EXTERNAL_FINAL, EXTERNAL_INITIAL, INTERNAL};
use stark8::poseidon2::{compress, permute, zeros};
use stark8::Fp;
use std::fmt::Write;

fn list(v: &[Fp]) -> String {
    let s: Vec<String> = v.iter().map(|x| x.value().to_string()).collect();
    format!("[{}]", s.join(", "))
}

fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: emit_poseidon2 <out-dir>");
        std::process::exit(2)
    });
    let mut c = String::new();
    for (name, rounds) in [("ext0", &EXTERNAL_INITIAL), ("ext1", &EXTERNAL_FINAL)] {
        for (r, row) in rounds.iter().enumerate() {
            for (i, v) in row.iter().enumerate() {
                let _ = writeln!(c, "{name} {r} {i} {}", v.value());
            }
        }
    }
    INTERNAL.iter().enumerate().for_each(|(r, v)| {
        let _ = writeln!(c, "int {r} {}", v.value());
    });
    DIAG.iter().enumerate().for_each(|(i, v)| {
        let _ = writeln!(c, "diag {i} {}", v.value());
    });
    let m = stark8::fp::P - 1;
    let ins: [[u64; 8]; 4] = [
        [0; 8],
        [0, 1, 2, 3, 4, 5, 6, 7],
        [m; 8],
        [1 << 63, 7, m, 0, 42, 1 << 32, 3, 9],
    ];
    let mut perms = Vec::new();
    for i in ins {
        let x = i.map(Fp::new);
        perms.push(format!(
            "{{\"in\": {}, \"out\": {}}}",
            list(&x),
            list(&permute(x))
        ));
    }
    let mut comps = Vec::new();
    for (l, r) in [([1u64, 2, 3, 4], [5u64, 6, 7, 8]), ([m; 4], [0; 4])] {
        let (l, r) = (l.map(Fp::new), r.map(Fp::new));
        comps.push(format!(
            "{{\"l\": {}, \"r\": {}, \"out\": {}}}",
            list(&l),
            list(&r),
            list(&compress(&l, &r))
        ));
    }
    let z = zeros(32);
    let zs: Vec<String> = z.iter().map(|n| list(n)).collect();
    let json = format!(
        "{{\n  \"permute\": [\n    {}\n  ],\n  \"compress\": [\n    {}\n  ],\n  \"zeros\": [\n    {}\n  ],\n  \"empty_root_height_32\": {}\n}}\n",
        perms.join(",\n    "),
        comps.join(",\n    "),
        zs.join(",\n    "),
        list(&z[32])
    );
    std::fs::create_dir_all(&out)
        .and_then(|_| std::fs::write(format!("{out}/constants.txt"), c))
        .and_then(|_| std::fs::write(format!("{out}/vectors.json"), json))
        .unwrap_or_else(|e| panic!("{out}: {e}"));
}
