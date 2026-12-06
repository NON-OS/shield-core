// Tests assert by panicking and print what they read, so those lints are off here only.
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unwrap_used
)]

//! The v3 pool's record, public words, note hashes and outgoing seal against the
//! vectors the pool pins (NON-OS/L1-Shield `test/vyper/vectors`, copied to `spec/v3`
//! with their SHA-256 in `spec/v3/README.md`), and the 0.3% fee quote.

use nox_shield_core::v3::record::{
    public_words, Record, RecordError, HEADER, RECORD, SEAL, VALUE_LIMIT,
};
use nox_shield_core::v3::{fee, hashes, seal, to_word};
use serde_json::Value;
use sha3::{Digest, Keccak256};

fn load(name: &str) -> Value {
    let path = format!("{}/../spec/v3/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("json")
}

fn hex<const N: usize>(v: &Value) -> [u8; N] {
    let s = v.as_str().expect("hex");
    let b: Vec<u8> =
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
    b.try_into().expect("length")
}

fn bytes(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn u64s<const N: usize>(v: &Value) -> [u64; N] {
    let a: Vec<u64> =
        v.as_array().expect("array").iter().map(|x| x.as_u64().expect("u64")).collect();
    a.try_into().expect("length")
}

#[test]
fn records_and_public_words_match_the_pool() {
    let v = load("shield_record.json");
    assert_eq!(v["record_bytes"].as_u64(), Some(RECORD as u64));
    let pool: [u8; 20] = hex(&v["pool"]);
    let cases = v["cases"].as_object().expect("cases");
    assert!(cases.len() >= 4);
    for (name, c) in cases {
        let raw = bytes(&c["record"]);
        let rec = Record::decode(&raw).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(rec.encode().expect("encodes"), raw, "{name}");
        let ct: [u8; 32] = Keccak256::digest(&rec.notes).into();
        let words = public_words(
            &rec,
            c["chain_id"].as_u64().unwrap(),
            &pool,
            &hex(&c["payee"]),
            &hex(&c["r_old"]),
            &hex(&c["r_mem"]),
            &ct,
        );
        let want: Vec<u64> = c["public_words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap().parse().unwrap())
            .collect();
        assert_eq!(words, want, "{name}");
    }
}

#[test]
fn records_the_pool_refuses_are_refused() {
    let v = load("shield_record.json");
    let good = bytes(&v["cases"]["transfer"]["record"]);
    let at = |off: usize, val: &[u8]| {
        let mut r = good.clone();
        r[off..off + val.len()].copy_from_slice(val);
        Record::decode(&r)
    };
    assert_eq!(Record::decode(&good[..RECORD - 1]), Err(RecordError::Length));
    assert_eq!(at(0, &(1u32 << 30).to_be_bytes()), Err(RecordError::IndexRange));
    assert_eq!(at(200, &VALUE_LIMIT.to_be_bytes()), Err(RecordError::ValueRange));
    assert_eq!(at(8, &u64::MAX.to_be_bytes()), Err(RecordError::FieldWord));
    let both = at(236, &1u64.to_be_bytes()).and_then(|_| {
        let mut r = good.clone();
        r[236..244].copy_from_slice(&1u64.to_be_bytes());
        r[244..252].copy_from_slice(&1u64.to_be_bytes());
        Record::decode(&r)
    });
    assert_eq!(both, Err(RecordError::BothWays));
}

#[test]
fn note_hashes_match_the_transfer_air() {
    let v = load("shield_notes.json");
    for c in v["notes"].as_array().unwrap() {
        let (nk, pk) = hashes::keys(&u64s(&c["sk"]));
        assert_eq!((nk, pk), (u64s(&c["nk"]), u64s(&c["pk"])));
        let mut asset = [0u8; 20];
        asset[19] = c["id"].as_u64().unwrap() as u8;
        let cm = hashes::commit(&pk, c["v"].as_u64().unwrap(), &asset, &u64s(&c["rho"]));
        assert_eq!(cm, to_word(&u64s(&c["cm"])));
        assert_eq!(
            hashes::nullifier(&nk, &cm, c["pos"].as_u64().unwrap()),
            to_word(&u64s(&c["nf"]))
        );
    }
    for c in v["dummies"].as_array().unwrap() {
        assert_eq!(hashes::dummy_nullifier(&u64s(&c["seed"])), to_word(&u64s(&c["nf"])));
    }
}

#[test]
fn the_outgoing_seal_matches_the_pool_model() {
    let v = load("shield_seal.json");
    assert_eq!(v["seal_bytes"].as_u64(), Some(SEAL as u64));
    for c in v["cases"].as_array().unwrap() {
        let ovk = seal::ovk(&u64s(&c["nk"])).unwrap();
        assert_eq!(ovk, hex::<32>(&c["ovk"]));
        let [r1, r2] =
            seal::blindings(&ovk, &hex(&c["nf0"]), &hex(&c["nf1"]), &hex(&c["cm0"])).unwrap();
        assert_eq!((r1, r2), (u64s(&c["rho1"]), u64s(&c["rho2"])));
        let header: [u8; HEADER] = hex(&c["header"]);
        let key = seal::seal_key(&ovk, &header).unwrap();
        assert_eq!(key, hex::<32>(&c["seal_key"]));
        let values = u64s::<3>(&c["values"]);
        let sealed = seal::seal(&key, &values).unwrap();
        assert_eq!(sealed, hex::<SEAL>(&c["seal"]));
        assert_eq!(seal::open(&key, &sealed), Some(values));
        let mut bad = sealed;
        bad[0] ^= 1;
        assert_eq!(seal::open(&key, &bad), None);
    }
}

#[test]
fn the_fee_is_three_per_thousand_on_public_amounts_only() {
    let d = fee::deposit(1_000).unwrap();
    assert_eq!((d.pays, d.fee, d.receives), (1_003_000_000_000, 3_000_000_000, 1_000_000_000_000));
    let w = fee::withdrawal(1_000).unwrap();
    assert_eq!((w.pays, w.fee, w.receives), (1_000_000_000_000, 3_000_000_000, 997_000_000_000));
    for units in [1u64, 7, 1 << 40, VALUE_LIMIT - 1] {
        let d = fee::deposit(units).unwrap();
        assert_eq!(d.fee * 1000, 3 * d.receives);
        let w = fee::withdrawal(units).unwrap();
        assert_eq!(w.fee * 1000, 3 * w.pays);
    }
    assert_eq!(fee::PRIVATE_TRANSFER_FEE, 0);
}

#[test]
fn the_permit_digest_is_eip712s_for_the_live_token() {
    use nox_shield_core::v3::permit::{digest, sign, Domain};
    // The live NOX token's domain, read from its eip712Domain(): "NONOS", "1", chain 1.
    let token: [u8; 20] = hex(&Value::from("0a26c80be4e060e688d7c23addb92cbb5d2c9eca"));
    let d = Domain { name: "NONOS", version: "1", chain_id: 1, token };
    let got = digest(&d, &[0x11; 20], &[0x22; 20], 1_003_000_000_000, 5, 1 << 40);
    // eth_account's encode_typed_data for the same message.
    let want: [u8; 32] =
        hex(&Value::from("8dd596b8a6f5af21d35aa2c426a0a2ba083f4077a282a8960161c6b104ef18a4"));
    assert_eq!(got, want);
    let key = k256::ecdsa::SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
    let p = sign(&key, &got, 1 << 40).unwrap();
    let mut sig = [0u8; 65];
    sig[..32].copy_from_slice(&p.r);
    sig[32..64].copy_from_slice(&p.s);
    sig[64] = p.v;
    assert!(nox_shield_core::wallet::rewards::signer(&got, &sig).is_some());
    let call =
        nox_shield_core::v3::settle::calldata_with_permit(&[1; 1506], &[2; 100], &[3; 20], &p)
            .unwrap();
    assert_eq!(call.len(), 4 + 7 * 32 + 32 + 1536 + 32 + 128);
}
