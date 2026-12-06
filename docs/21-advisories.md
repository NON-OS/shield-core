# Accepted advisories and tracked fixes

`cargo deny check` and `cargo audit` fail the build on any advisory that is not listed here. Each
accepted advisory has the same entry in `deny.toml` and `.cargo/audit.toml`, a reason that says why
it cannot be reached in this wallet, the change that removes it, and a date by which the entry is
reviewed again. On that date the entry is either removed, because the fix has landed, or renewed
with a new date and the reason it still holds.

## Accepted

| Advisory | Crate and path | Why it is not reachable | Removed by | Review by |
|---|---|---|---|---|
| RUSTSEC-2023-0071 | `rsa`, through Arti | Tor verifies relay signatures with public keys only; no RSA private key exists in the wallet | an `rsa` release with constant-time decryption | 2027-03-06 |
| RUSTSEC-2024-0436 | `paste`, through Arti's `fs-mistrust` | a compile-time macro; none of it is in the binary | Arti dropping `paste` | 2027-03-06 |
| RUSTSEC-2026-0620 | `curve25519-dalek` 4.1.3, through `x25519-dalek` and Arti | the AVX-512 backend only, which stable Rust never selects; the phones are ARM | a `curve25519-dalek` 4.x release with the fix, or Arti on 5.x | 2027-03-06 |
| RUSTSEC-2026-0387 | `crypto-bigint` 0.5.5, through `k256` 0.13 | exploitable only by an observer timing the device's own signing | the `k256` 0.14 migration below | 2027-01-15 |
| RUSTSEC-2026-0459 | `libsqlite3-sys` 0.37, through Arti's directory cache | needs a crafted database and log pair inside the app's private storage | the Arti release on `rusqlite` 0.41 | 2027-03-06 |

## Tracked: the k256 0.14 migration

| What | State | Target |
|---|---|---|
| Move the account signer from `k256` 0.13.4 to 0.14, which brings `crypto-bigint` 0.6 and closes RUSTSEC-2026-0387 | open | merged to main by 2027-01-15 |

The signer is the one place in the wallet where a timing difference meets a long-lived secret, so
this migration is scheduled ahead of the other reviews. It touches `core/src/evm` (transaction and
EIP-712 signing) and `core/src/wallet/rewards` (the link signature). It is done when:

- `k256` is pinned at a 0.14 release in the workspace `Cargo.toml`, and `crypto-bigint` 0.5 is no
  longer in `Cargo.lock`;
- every signature vector pinned against Foundry (`cast wallet sign`) and every permit digest is
  unchanged byte for byte;
- RUSTSEC-2026-0387 is removed from `deny.toml` and `.cargo/audit.toml`, and both checks pass.

Status of every other claim: [20-security-status.md](20-security-status.md).
