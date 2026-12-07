# Accepted advisories

`cargo deny check` and `cargo audit` fail the build on any advisory that is not listed here. Each
accepted advisory has the same entry in `deny.toml` and `.cargo/audit.toml` (one exception, below),
a reason that says why it cannot be reached in this wallet, the change that removes it, and a date
by which the entry is reviewed again. On that date the entry is either removed, because the fix has
landed, or renewed with a new date and the reason it still holds.

## Accepted

| Advisory | Crate and path | Why it is not reachable | Removed by | Review by |
|---|---|---|---|---|
| RUSTSEC-2023-0071 | `rsa`, through Arti | Tor verifies relay signatures with public keys only; no RSA private key exists in the wallet | an `rsa` release with constant-time decryption | 2027-03-06 |
| RUSTSEC-2024-0436 | `paste`, through Arti's `fs-mistrust` | a compile-time macro; none of it is in the binary | Arti dropping `paste` | 2027-03-06 |
| RUSTSEC-2026-0620 | `curve25519-dalek` 4.1.3, through `x25519-dalek` and Arti | the AVX-512 backend only, which stable Rust never selects; the phones are ARM | a `curve25519-dalek` 4.x release with the fix, or Arti on 5.x | 2027-03-06 |
| RUSTSEC-2026-0459 | `libsqlite3-sys` 0.37, through Arti's directory cache | needs a crafted database and log pair inside the app's private storage | the Arti release on `rusqlite` 0.41 | 2027-03-06 |

## The signer and RUSTSEC-2026-0387

The account signer is `k256` 0.14.0, on `crypto-bigint` 0.7, which RUSTSEC-2026-0387 does not
affect. `Cargo.lock` lists `crypto-bigint` 0.5 only as an optional dependency of the p256, p384 and
p521 features of Arti's ssh-key fork, which no build enables (`cargo tree -i crypto-bigint@0.5.5
--target all` prints nothing). `cargo deny` reads the built graph and needs no entry; `cargo audit`
reads every lockfile entry, so `.cargo/audit.toml` lists RUSTSEC-2026-0387 with that reason and a
review date of 2027-03-06. Every signature vector pinned against Foundry (`cast wallet sign`) and
every permit digest is checked on each run of the suite.

Status of every other claim: [20-security-status.md](20-security-status.md).
