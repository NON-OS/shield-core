// NONOS Operating System (AGPL-3.0-or-later)
//! Known answers for the note scheme's hashes:
//!
//!     emit_shield <out-dir>
//!
//! writes `vectors.json`: notes (sk, v, asset id, rho, pos and the nk, pk, cm,
//! nf they give) and dummy nullifiers, every element a canonical integer.

use air8::shield::hash::{cm, nf, nf_dummy, nk, pk, Digest};
use stark8::Fp;

fn list(v: &[Fp]) -> String {
    let s: Vec<String> = v.iter().map(|x| x.value().to_string()).collect();
    format!("[{}]", s.join(", "))
}

fn d(a: [u64; 4]) -> Digest {
    a.map(Fp::new)
}

fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: emit_shield <out-dir>");
        std::process::exit(2)
    });
    let m = stark8::fp::P - 1;
    let notes: [(Digest, u64, u64, Digest, u64); 3] = [
        (d([1, 2, 3, 4]), 0, 0, d([5, 6, 7, 8]), 0),
        (
            d([m, m - 1, 7, 1 << 40]),
            (1 << 61) - 1,
            1,
            d([9, m, 11, 12]),
            (1 << 32) - 1,
        ),
        (
            d([42, 0, 0, 1]),
            1_000_000_000,
            1,
            d([0, 0, 0, 0]),
            4 * 77 + 2,
        ),
    ];
    let mut rows = Vec::new();
    for (sk, v, a, rho, pos) in notes {
        let (k, p) = (nk(&sk), pk(&nk(&sk)));
        let c = cm(v, a, &p, &rho);
        rows.push(format!(
            "{{\"sk\": {}, \"v\": {v}, \"id\": {a}, \"rho\": {}, \"pos\": {pos}, \"nk\": {}, \"pk\": {}, \"cm\": {}, \"nf\": {}}}",
            list(&sk), list(&rho), list(&k), list(&p), list(&c), list(&nf(&k, &c, pos))
        ));
    }
    let dummies: Vec<String> = [d([0, 0, 0, 0]), d([3, 1, 4, 1])]
        .iter()
        .map(|s| format!("{{\"seed\": {}, \"nf\": {}}}", list(s), list(&nf_dummy(s))))
        .collect();
    let json = format!(
        "{{\n  \"notes\": [\n    {}\n  ],\n  \"dummies\": [\n    {}\n  ]\n}}\n",
        rows.join(",\n    "),
        dummies.join(",\n    ")
    );
    std::fs::create_dir_all(&out)
        .and_then(|_| std::fs::write(format!("{out}/vectors.json"), json))
        .unwrap_or_else(|e| panic!("{out}: {e}"));
}
