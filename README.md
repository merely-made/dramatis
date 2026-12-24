# dramatis

Experimental identity and secret-custody tier of the Merely stack. *Dramatis
personae*: the persons of the drama, both you and the other participants.

## Workspace

| Crate | Path | Holds |
| --- | --- | --- |
| `personae` | [`identity/crates/personae`](identity/crates/personae) | Master keypair, per-protocol derivation, sealed records, carry model, and issuing |
| `insigne` | [`identity/crates/insigne`](identity/crates/insigne) | Portable proof data (typed keys, delegation certificates, revocations, attestations) and `verify` checks |
| `notochord` | [`identity/crates/notochord`](identity/crates/notochord) | Owner-controlled session admission: delegation chains, owner policy, and revocation ledger |
| `gaz`, `gazette` | [`crates/gaz`](crates/gaz), [`crates/gazette`](crates/gazette) | Stored contacts (anchored records, petnames, endpoint trust, kith and kin) and WebFinger directory intake |
| `dramatis` | [`crates/dramatis`](crates/dramatis) | Portable identity views, intents, and receipts facade pinned by consumers |
| `sporran` | [`crates/sporran`](crates/sporran) | On-disk persona wallet over `personae::carry`, device grants/pairing, and wallet-sealed Muniment backend |
| `castellan` | [`crates/castellan`](crates/castellan) | Secret vault, unlock ladder, SSH CA/CRL, and wallet seeds (linked only by custodian/resident, never apps) |
| `castellan-client`, `custody-wire` | [`crates/castellan-client`](crates/castellan-client), [`crates/custody-wire`](crates/custody-wire) | Application-side custody/identity client (over Armillary's `ostiary`) and local authenticated custody wire protocol |
| `djinn-custodian` | [`crates/djinn-custodian`](crates/djinn-custodian) | Independently launched custody daemon, installers, and native host |
| `dramatis-resident` | [`crates/dramatis-resident`](crates/dramatis-resident) | Identity startup, public read models, and scoped custody service for host residents |
| `dramatis-surface` | [`crates/dramatis-surface`](crates/dramatis-surface) | Roster, vault lock, and passphrase cards/forms mounted by host panes (such as `graphshell-dramatis-pane`) |

## Architecture and boundaries

`djinn-custodian` holds Castellan's vault and wallet as a separate process;
[Graphshell](https://github.com/merely-made/graphshell)'s `mere-resident`
reaches it over `custody-wire`, and applications talk to the resident through
[Armillary](https://github.com/merely-made/armillary)'s `ostiary` door
contract. Dramatis has zero git dependencies on Mere or Graphshell (taking
projection contracts from crates.io). Consumers in one build graph pull
`dramatis.git` on `main` so `personae` types share a single identity. See
[`design_docs/DOC_README.md`](design_docs/DOC_README.md).

## Build and check

```sh
cargo test --workspace
cargo test --manifest-path identity/Cargo.toml --workspace
```

Builds on stable Rust (`rust-toolchain.toml`, MSRV 1.97.1). `Cargo.lock` is
untracked (`house resolved show <commit>`); enable commit hooks with
`prek install` and run `prek run --all-files`.

## License

[MPL-2.0](LICENSE).

---

*This readme is periodically refreshed with an automated workflow. I edit as needed but take it with a grain of salt!*
