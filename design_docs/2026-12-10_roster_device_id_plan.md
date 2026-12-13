# This machine's roster device id through custody

**Status:** 2026-12-12: supplier landed; Graphshell checked; Turnstone synthesis blocked in dependency resolution. RD-D1 ruled
2026-12-12 (the roster record's id). The Turnstone visit adapter is tracked in the synthesis plan.

## 1. Why

Turnstone stamps each visit with a device id (Turnstone synthesis plan D43, 2026-12-10: "a
visit's device id is the roster's, saved in Turnstone's profile after the first unlock"). Its
consumer is the `RosterDevice` trait in `repos/turnstone/src/trail_memory/device_id.rs` (on the
`synthesis-merge` branch, worktree `Code/worktrees/turnstone-synthesis`):

```rust
// as it stands in Turnstone; illustrative here
pub(crate) trait RosterDevice {
    /// Never prompts, unlocks or creates a device identity; `None` while custody is
    /// locked, when no device is enrolled, or on any failure.
    fn roster_device_id(&self) -> Option<String>;
}
```

No custody call answers this today:

- `DeviceCarrierKey`, `DeviceAgreementKey`, `DeviceAuthorKey`, `DeviceAuthorSign`,
  `ReleaseEpochKeys` and `PublishDeviceEntries` mint `identity/local-device.json` when given a
  `device_label` (`djinn-custodian/src/wallet.rs`, `local_device`), and none returns the id.
- `Documents` answers `tag`, a one-way per-persona tag (`device_tag`), not the id.
- `WalletPublic` answers the whole roster but not which record is this machine's.

This plan adds one read-only call that answers this machine's id in the wallet's device roster.

## 2. Decisions

- **RD-D1 (Mark, 2026-12-12: "Its roster record's id"):** which record is "this machine's".
  On a paired (second) machine, `install_remote_auth_enrollment_bundle_inner` upserts the local
  identity into the roster, so `LocalDeviceIdentity::device_id` is a roster id. On the first
  machine it is not: `ensure_wallet_state` writes a roster record with a fresh `DeviceId::new()`,
  `DeviceMode::Copy` and the wallet seed's public key, and no local identity
  (`castellan/src/custody/wallet/bootstrap.rs`; its test asserts the local identity is absent). A
  local identity minted there later by a device-key call gets another random id the roster never
  lists. Ruled: answer, in order, (a) the local identity's id when the roster lists it;
  (b) when this root holds the wallet seed and exactly one roster record is `DeviceMode::Copy`
  with the seed's public key, that record's id; (c) otherwise none. The alternatives: (a) only,
  so the first machine answers none and its visits keep Turnstone's placeholder; or the local
  identity's id whether listed or not, which is not a roster id and which peers never see.
- **RD-D2 (this plan):** while locked the call is refused `locked`, like every other call that
  needs the vault open, rather than answering none. The id is read from sealed records
  (`local-device.json`, the identity seed), so a locked answer could not tell "none" from
  "can't see". Turnstone's implementation of `RosterDevice` maps every refusal to `None`, so the
  trait's contract holds.
- **RD-D3 (this plan):** the call is in the public-records class: admitted by the same
  `Grant::Snapshot` as `WalletPublic` and `Documents`, with no consent and no prompt. The id is
  public (peers see it in the roster).
- **RD-D4 (this plan):** no wallet, no roster, or no matching record answers none, not a
  refusal. Storage failures stay refusals.

## 3. Names

All new; nothing renamed.

| Layer | Crate and file | New item |
|---|---|---|
| Declaration | `repos/armillary/crates/ostiary/src/declaration.rs` | `CustodyOperation::RosterDeviceId`, wire name `"roster_device_id"` |
| App wire | `crates/castellan-client/src/custody.rs` | `CustodyCall::RosterDeviceId` (unit variant, tag `roster_device_id`); `CustodyAnswer::RosterDeviceId { device_id: Option<Uuid> }` |
| App client | `crates/castellan-client/src/custody_client/` | `CustodyClient::roster_device_id()` and `BlockingCustodyClient::roster_device_id()`, both `-> Result<Option<Uuid>, CustodyRefusal>` |
| Custodian wire | `crates/custody-wire/src/contract.rs` | `Operation::RosterDeviceId {}` (braces, per the `Status {}` note); `Answer::RosterDeviceId { device_id: Option<String> }` |
| Custodian | `crates/djinn-custodian/src/wallet/` and `host/` | `wallet::roster_device_id(root) -> Result<Option<DeviceId>, Refusal>`; `HostCustody::roster_device_id()` |
| Resident | `crates/dramatis-resident/src/custody_host.rs` | `ResidentCustody::roster_device_id(&self, wallet_root: &Path) -> Result<Option<Uuid>, CustodyRefusal>`, implemented in `in_process.rs` and `remote/` |

## 4. Phases

Commit order: phase 1 in Armillary, pushed to `main`, before the Dramatis phases (Dramatis
resolves Armillary's `main` fresh; locks are untracked, D139). Every touched Rust file stays at or
under 600 lines (`line-ceiling.toml`) by a responsibility split, never a new exception. Files
already at the edge: ostiary `declaration.rs` (600), castellan-client `custody.rs` (598),
custody-wire `contract.rs` (590), dramatis-resident `custody_host/remote/resident.rs` (590).

### Phase 1: the operation (Armillary, ostiary)

Add `CustodyOperation::RosterDeviceId` with a doc line ("This machine's id in the wallet's device
roster; public, never mints") and its `name()` arm. `declaration.rs` is at 600 lines: move
`CustodyOperation` and its `impl` into `declaration/operation.rs`, re-exported from
`declaration`, so the public path `ostiary::declaration::CustodyOperation` is unchanged.

Done when: ostiary's tests pass, including a new row
`(CustodyOperation::RosterDeviceId, "roster_device_id")` in the name table in
`declaration/tests.rs`; a declaration naming `roster_device_id` parses; `declaration.rs` and the
new module are each under 600 lines; Armillary's `main` is pushed.

### Phase 2: the custodian answers it (djinn-custodian, custody-wire)

1. `custody-wire`: add `Operation::RosterDeviceId {}` and `Answer::RosterDeviceId { device_id:
   Option<String> }` (UUID text, as `RevokeDevice` carries it). Keep `contract.rs` under 600 by
   moving a self-contained group (for example `UnassociatedAction` and the payload types) into a
   sibling module, re-exported.
2. `djinn-custodian/src/wallet/device.rs` (or a new `wallet/roster.rs`):
   `pub fn roster_device_id(root: &Path) -> Result<Option<DeviceId>, Refusal>` doing RD-D1's
   lookup with `castellan::custody::wallet::load_local_device_identity`,
   `sporran::wallet_store::load_device_roster` and `castellan::custody::wallet::load_identity_seed`.
   It must not call `ensure_local_device_identity` or `local_device(root, Some(_))`, and must
   write nothing. A sealed file that does not open is `locked`, as `local_device` treats it.
   Zeroize the local identity's seed and the identity seed after use.
3. `host.rs` (or `host/device.rs`): `HostCustody::roster_device_id()` = `self.unlocked()?`, then
   the wallet function over `self.wallet()`; `no-wallet` answers `Ok(None)` (RD-D4).
4. `core/admission/approval.rs`: admit `Operation::RosterDeviceId {}` with
   `self.coarse(principal, |g| matches!(g, Grant::Snapshot), ("roster-device-id", …))`.
   Do **not** add it to the locked-allowed list in `core/admission.rs`: the general locked check
   refuses it (RD-D2).
5. `core/actions.rs`: answer it from the host, mapping the id to text.

Done when these tests pass, in a new `src/tests/roster_device_tests.rs` registered beside
`device_key_tests.rs`, each driving the operation through the custodian harness
(`super::h2_tests::{answer, base, config, vault, wallet}`) unless noted:

- **Locked:** a wallet root with a local identity, vault locked: refused `locked`; the bytes of
  `identity/local-device.json` and the roster file are unchanged.
- **Unenrolled, no wallet:** an empty data root, unlocked: `device_id: None`, and no
  `local-device.json` exists afterwards.
- **Unenrolled, pending:** a root with a local identity (`ensure_local_device_identity`) and no
  seed or roster (the `DelegatedPending` state): `None`.
- **Enrolled, first machine:** `ensure_wallet_state` root: the id of the roster's single `Copy`
  record.
- **Enrolled, first machine, later local identity:** as above, then a device-key call with a
  label mints a local identity: still the `Copy` record's id, not the local one.
- **Enrolled, second machine:** a root whose roster lists the local identity (via
  `sporran::wallet_grant::upsert_local_remote_auth_record`, or an existing pairing fixture): the
  local identity's id.
- **Never mints:** across every case above, `local-device.json` exists afterwards only where it
  existed before (a wallet-level unit test may cover this directly).
- **Never prompts:** a principal holding only `Grant::Snapshot` is answered without a consent
  petition; a principal without it is refused.
- custody-wire: `Operation::RosterDeviceId {}` and the answer round-trip through serde, and an
  extra field is refused (`deny_unknown_fields`).

### Phase 3: apps can ask (castellan-client, dramatis-resident)

1. `castellan-client/src/custody.rs`: add `CustodyCall::RosterDeviceId` (doc: "This machine's id
   in the wallet's device roster. Never mints a device identity and never prompts; Locked while
   locked; none with no wallet or no record for this machine."), its `operation()` arm,
   `answers_as_profile` stays false, and `CustodyAnswer::RosterDeviceId { device_id:
   Option<Uuid> }`. Keep the file under 600 by moving `EpochKeyRequest`, `ReleasedEpochKey`,
   `StationGrantRequest` and `ReleasedSecret` (or `admitted_by`) into a submodule, re-exported.
2. Client methods in a new `custody_client/roster.rs` (or beside `documents.rs`), async and
   blocking, expecting `CustodyAnswer::RosterDeviceId`.
3. `dramatis-resident`: `ResidentCustody::roster_device_id` (no default body). In-process:
   `djinn_custodian::wallet::roster_device_id` after the `is_locked` check. Remote: a call with
   `Operation::RosterDeviceId {}` under `NONINTERACTIVE`, in `custody_host/remote/devices.rs`
   (not `resident.rs`, which is at 590). Route `CustodyCall::RosterDeviceId` in `custody.rs`,
   checking `unlocked(keeper)?` first, and add its `call_name` arm.
4. Grep the family for exhaustive matches on `CustodyOperation`, `CustodyCall`, `CustodyAnswer`
   and `custody_wire::Operation`/`Answer` (Graphshell, Mere, Knot, Distillery, Turnstone) and add
   arms where the new variants break a build.

Done when:

- castellan-client: `CustodyCall::RosterDeviceId.operation() == CustodyOperation::RosterDeviceId`;
  it serializes as `{"call":"roster_device_id"}`; `admitted_by` refuses it `Undeclared` without
  the declaration and `NotGranted` without the grant.
- dramatis-resident, in `tests/` beside `device_keys.rs` (reusing its `custodian` and
  `authority` helpers): **locked** answers `CustodyRefusal::Locked`; **unenrolled** answers
  `None`; **enrolled** answers the id the roster holds for this machine; none of the three
  creates `local-device.json`. Run against the remote host if the helpers drive one, else the
  in-process host.
- `cargo test` passes for ostiary, custody-wire, djinn-custodian, castellan-client and
  dramatis-resident; `cargo check` passes for Graphshell and the Turnstone `synthesis-merge`
  worktree against the pushed `main`s; every touched file is under 600 lines.

## 5. Not in this plan

- Turnstone's `RosterDevice` implementation over `BlockingCustodyClient::roster_device_id`
  (mapping `Err` and `None` to `None`, `Some(uuid)` to its text), and `roster_device_id` in
  Turnstone's app declaration and grant. That is the synthesis merge's follow-on.
- Giving the first machine a local identity that the roster lists (reconciling the `Copy` record
  with `local-device.json`). RD-D1's lookup works without it; if Mark wants one id per machine
  across both kinds, that is its own plan.

## 6. Findings

- 2026-12-10: the custody route crosses five layers for one call: ostiary `CustodyOperation`
  (Armillary), castellan-client `CustodyCall`/`CustodyAnswer`, dramatis-resident
  `ResidentCustody` (in-process and remote hosts), custody-wire `Operation`/`Answer`, and
  djinn-custodian's admission, actions and host (`Documents` follows that path end to end).
- 2026-12-10: on a seed-copy machine the roster's record and `local-device.json` hold different
  random ids (`castellan/src/custody/wallet/bootstrap.rs`, `ensure_wallet_state`); on a paired
  machine they agree (`castellan/src/custody/wallet/enroll.rs`,
  `install_remote_auth_enrollment_bundle_inner`). Hence RD-D1.
- 2026-12-10: `local-device.json` and the identity seed are sealed records; both read as absent
  while locked (`castellan/src/custody/wallet/devices.rs`, `load_local_device_identity`).
- 2026-12-12: the ordinary sealed readers can create an OS unlock root in AutoOs mode. The roster
  lookup uses the existing-only readers in Castellan; it distinguishes a missing record, an
  unopened store, and a storage error without opening any new local unlock root.

## 7. Progress

- 2026-12-10: plan written.
- 2026-12-12: RD-D1 ruled as recommended.
- 2026-12-12: Phase 1 landed in Armillary: ostiary declares and parses the read-only call.
- 2026-12-12: Phases 2 and 3 implemented: the custodian resolves the roster id, and the resident
  and both app clients serve the new call through their existing admission paths. Tests cover
  lock, grant, no mutation, Copy ambiguity, and membership precedence.
- 2026-12-12: Graphshell's hosted `mere-resident` checks with the released supplier. The
  Turnstone synthesis workspace still asks for `graphshell-host/presentation-editor`, which its
  resolved Graphshell does not expose. The same resolution error occurs before refreshing
  either supplier. The synthesis consumer is not yet qualified.
