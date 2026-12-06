// NONOS Operating System (AGPL-3.0-or-later)
//! The verifier's parameter set and caps are the constants file's.

use stark8::stark::caps::{
    MAX_CONSTRAINTS, MAX_DEGREE, MAX_LOG_DOMAIN, MAX_LOG_ROWS, MAX_ROW_SET_ROWS,
};
use stark8::stark::FORMAT8;
use stark8::{fp::P, Fp, Fp3};

fn get(k: &str) -> u64 {
    include_str!("../../spec/format8/params.txt")
        .lines()
        .filter_map(|l| l.split_once('='))
        .find(|(key, _)| key.trim() == k)
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or_else(|| panic!("{k}"))
}

#[test]
fn the_verifier_holds_the_constants_file() {
    assert_eq!(get("modulus"), P);
    assert_eq!(get("ext_degree"), Fp3::ONE.c.len() as u64);
    let x = Fp3::new(Fp::ZERO, Fp::ONE, Fp::ZERO);
    assert_eq!(x * x * x, Fp3::from_base(Fp::new(get("ext_nonresidue"))));
    assert_eq!(get("fold_log"), stark8::fri::FOLD_LOG as u64);
    assert_eq!(get("log_blowup"), FORMAT8.log_blowup as u64);
    assert_eq!(get("queries"), FORMAT8.queries as u64);
    assert_eq!(get("query_grind"), FORMAT8.query_grind as u64);
    assert_eq!(get("commit_grind"), FORMAT8.commit_grind as u64);
    assert_eq!(get("deep_grind"), FORMAT8.deep_grind as u64);
    assert_eq!(get("final_log"), FORMAT8.final_log as u64);
    assert_eq!(get("merkle_log_arity"), FORMAT8.log_arity as u64);
    assert_eq!(get("max_log_domain"), MAX_LOG_DOMAIN as u64);
    assert_eq!(get("max_log_rows"), MAX_LOG_ROWS as u64);
    assert_eq!(get("max_degree"), MAX_DEGREE as u64);
    assert_eq!(get("max_constraints"), MAX_CONSTRAINTS as u64);
    assert_eq!(get("max_row_set_rows"), MAX_ROW_SET_ROWS as u64);
}
