/*
 * A test asserts by panicking, so the lints that forbid it are off here.
 */
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use super::{assess, delay_from, split, Deposit, DELAY_MAX_SECS, DELAY_MIN_SECS, RECENT_SECS};

const NOW: u64 = 1_800_000_000;

fn deposit(units: u64, asset_id: u64, ago: u64, count: u64) -> Deposit {
    Deposit { units, asset_id, at: NOW - ago, count }
}

#[test]
fn the_same_amount_soon_after_is_flagged_with_its_anonymity_set() {
    let deps = [deposit(1_000, 0, 600, 40)];
    let l = assess(&deps, 0, 1_000, NOW, 52, 10);
    assert!(l.matches_amount && l.recent);
    assert_eq!(l.anonymity_set, Some(12));
}

#[test]
fn within_one_percent_matches_and_beyond_does_not() {
    let deps = [deposit(1_000, 0, RECENT_SECS + 1, 0)];
    assert!(assess(&deps, 0, 1_010, NOW, 5, 10).matches_amount);
    assert!(assess(&deps, 0, 990, NOW, 5, 10).matches_amount);
    let l = assess(&deps, 0, 1_011, NOW, 5, 10);
    assert!(!l.matches_amount && !l.recent);
    assert_eq!(l.anonymity_set, Some(5));
}

#[test]
fn another_asset_is_not_a_match() {
    let deps = [deposit(1_000, 1, 60, 0)];
    let l = assess(&deps, 0, 1_000, NOW, 9, 10);
    assert!(!l.matches_amount && !l.recent);
    assert_eq!(l.anonymity_set, None);
}

#[test]
fn the_split_is_common_amounts_and_the_rest_stays() {
    assert_eq!(split(1_234, 10), (vec![1_000, 200, 20, 10], 4));
    assert_eq!(split(70, 10), (vec![50, 20], 0));
    assert_eq!(split(9, 10), (vec![], 9));
    assert_eq!(split(u64::MAX, 1).0.iter().sum::<u64>() + split(u64::MAX, 1).1, u64::MAX);
    assert_eq!(split(5, 0), (vec![], 5));
}

#[test]
fn every_piece_is_one_two_or_five_times_a_power_of_ten() {
    for units in [1u64, 7, 99, 123_456_789, 10u64.pow(18) + 3] {
        let (pieces, keep) = split(units, 1);
        assert_eq!(pieces.iter().sum::<u64>() + keep, units);
        assert_eq!(keep, 0);
        for p in pieces {
            let mut m = p;
            while m % 10 == 0 {
                m /= 10;
            }
            assert!([1, 2, 5].contains(&m), "{p}");
        }
    }
}

#[test]
fn a_delay_is_between_one_hour_and_one_day() {
    assert_eq!(delay_from([0; 8]), DELAY_MIN_SECS);
    assert_eq!(delay_from([0xff; 8]), DELAY_MAX_SECS);
    for b in 0..=255u8 {
        let d = delay_from([b, 7, b, 1, b, 9, b, b]);
        assert!((DELAY_MIN_SECS..=DELAY_MAX_SECS).contains(&d));
    }
    assert!(super::random_delay().is_some());
}
