# castellan

**Castellan**, Djinn's secret-custody component.

A castellan holds a keep in trust for its lord: custody without ownership, and
the office of the gate. This crate is that keeper for your keys. It
holds secret custody inside djinn (release, signing, presentation). It has no screens: the
secret-free views live in `dramatis::view` (dramatis repo plan, ruling D24),
and the persona UI is `dramatis-surface` (here), which a host presents as a pane.
Applications call djinn's custody route. Only `djinn-custodian` links castellan
in production, and in-process test hosts may; Mere's and Turnstone's `deny.toml`
enforce it. It stays its own crate so the custody code keeps that dependency
boundary.

The vocabulary it keeps, per the dramatis tier model:

- **the secrets**: the vault's keys and the wallet's seeds. Never presented,
  only exercised. Stored credentials belong to KeePassXC (custody D14); the
  catalog this crate once kept was exported and removed.
- **insigne**: the proofs. Graded presentations of identity a persona hands
  out, from a bare handle to signed cross-attestations. Made to be shown; what
  lands in someone else's gaz.

The boundaries are the point: not [personae](https://crates.io/crates/personae)
(the faces and public identity vocabulary), and not
[gaz](https://crates.io/crates/gaz) or gazette (which keep and find the other
players; castellan guards and presents you). Castellan issues a persona's
public presentation and gazette announces it (ruled 2026-09-30), so the port
that holds secrets never grows a public listener.

Lives in the [dramatis](https://github.com/merely-made/dramatis) workspace at
`crates/castellan`.

## State

**2026-10-10, DR-C:** `personae-vault` is now a graphshell client. Install it
with `cargo install --path ports/graphshell --bin personae-vault` from Turnstone.
It accepts `--app-endpoint` and `--profile`; vault location and unlocking belong
to djinn. Command implementations run against djinn's already-open storage,
within its lock boundary. Private slots never cross this terminal route.
`profiles` reads the public roster even while Locked; identity-bound commands
report pending when djinn is absent or Locked.

Implemented:

- The Freedesktop Secret Service adapter was removed on 2026-11-14 (owner:
  "Seems to me like there are bespoke solutions for secret service and why
  would we need to be that if they exist and are easy to work with."); it is
  in git history. Apps keep the platform's keyring.
- The SSH agent was removed on 2026-12-05 (custody D14 A). Login keys live in the
  OS's own OpenSSH agent; castellan still issues SSH certificates and the
  revocation list.
- The Reticulum station derivation that began here is `personae::reticulum`
  now, and the station grant policy `sporran::station_grant` (DR-C, D17).
- feature `keeper` — moved home from graphshell where it first grew: `view`
  (re-exports `dramatis::view` and loads the public carry lane) and `authority`
  (`PersonaeHost`, the resident keeper that holds the vault, the CA and the wallet).

For private mutable slots, `PersonaeHost::sealed_backend(persona, backend)`
loads the wallet epoch and supplies Sporran's `WalletSealedBackend`. An absent
carry root or epoch returns `PermissionDenied`. There is no cleartext fallback.
The host still chooses the Muniment backend, codec, and persona-to-scope mapping.
The Gaz receipt at `tests/sealed_contacts.rs` uses JSON and postcard books,
real redb reopening, and retained-proof rechecking. Keys stay visible, epoch
history must be supplied for old records, and replay of an authenticated value
at its original key is outside this adapter's freshness guarantee.

The address-intake receipt at `tests/sealed_webfinger_intake.rs` also composes
Gazette's supplied WebFinger adapter with this backend. JSON/postcard reopen and
replay preserve private names, notes, Kin, address trust/usage and root/device
artifacts. Fresh claims start Unverified; a new contact requires the host's
LocalId. The receipt proves native sealed composition and persona isolation;
live resolver transport and application contact UI remain separate work.

Djinn composes custody and serves the application route. Graphshell renders
the public models and sends intents to djinn. The intent wire strings keep
their `castellan.*` values for now; renaming the wire vocabulary is
a separate decision.

## License

MPL-2.0
