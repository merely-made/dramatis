# Custody: isolation, the vault lock's open work and the parked Secret Service design

**Status:** 2026-10-28: cut from `2026-10-21_custody_isolation_and_security_hardening_plan.md`, `2026-10-05_vault_lock_plan.md` and
`2026-10-08_secret_service_plan.md`, with lane L4 of `repos/mere/design_docs/mere_docs/implementation_strategy/2026-10-20_ownership_repair_plan.md` and the resident's custody tiers from
`2026-08-20_device_resident_consolidation_plan.md`, archived in `repos/mere/design_docs/archive_docs/2026-10-28/`. H1 and H2 of custody isolation are
on main: `djinn-custodian` is a separate process behind one authenticated contract (`custody-wire`) with Linux, macOS and
Windows launchers, it holds Castellan's resident host, the wallet, the credential catalog and the SSH agent, and a
production Djinn links no castellan. C04 and C07 are repaired. Gated: Hocket adoption is stopped; no deployment installs a
custodian for daily use until the Linux and signed-macOS receiving runs (wallet at-rest check included) pass, and the
Windows o-pc run is the Windows qualification. The vault lock's L1 to L4 landed; deployment is Mark's step. Open: H1 to H4
remainders, the closing of ruling 44, ruling 91, the Q040 to Q052 repairs, lane L4, and the Secret
Service, parked by SS8.

**Ownership, 2026-11-03:** this plan follows `crates/djinn-custodian` and
`crates/custody-wire` into Dramatis (dramatis_repo D14). Mere retains resident
composition and client integration. Historical sources and receipts retain
their Mere paths. Repository extraction does not qualify deployment on a new OS.
The wallet store and station-grant policy are now Sporran's.

**Update, 2026-11-04:** the one-week policy applies fleet-wide to all already
authorized work. The custodian's configurable absolute unlocked lifetime is
implemented and tested. The portable root/device enrollment and remote-approval
proof gate, durable enrollment and consent execution are implemented at supplier
scope. O-PC/T-PC now share the pinned root and T-PC's signed approval grant.
Live network consent, Hello timeout cleanup, settings UI, P2P routing and remote opening remain open.
Remaining receiving follows the [fleet rollout](2026-11-05_fleet_custody_rollout_plan.md); installed native cohorts remain separate.

**Update, 2026-12-23:** O-PC runs the custodian under the owner's account for daily use (H0). The November
service is stopped and disabled there, not removed. H0 waits on Linux and macOS.

**For:** making the custodian the only production owner of Castellan custody and proving it with enforcement evidence, and
finishing what the lock left. Opened by Mark's request of 2026-10-21 for a security-boundary audit beginning with custody
isolation, his 2026-10-26 ruling that custody isolation is live work and a macOS-only approach is insufficient, and the
lock's origin (2026-10-04, finding that the vault never locks: "we need to be able to lock the vault lmao. Otherwise it's
just a big room").
Not here:
- extraction, receiving cohorts and observation and action gates: `repos/mere/design_docs/mere_docs/implementation_strategy/2026-10-28_family_promotion_plan.md`; the pairing
  ceremony, SSH host certificates and the resident's Linux launcher (the rules here must compose with them):
  `repos/mere/design_docs/mere_docs/implementation_strategy/2026-10-28_device_pairing_plan.md`; the Djinn update resident: `repos/mere/design_docs/mere_docs/implementation_strategy/2026-10-28_family_update_resident_plan.md`; the
  publication service a confined worker serves: `repos/mere/design_docs/mere_docs/implementation_strategy/2026-10-28_site_publication_plan.md`;
- the dramatis repo plan's work (facade, D5, the keeper feature split, the pairing QR and compared code of dramatis_repo
  D16 (2026-11-14; the present derivation is not a PAKE), copy-mode export, sibling repins),
  the chatelaine CXF plan's P4 import and V4 item types, and the pinned threat statement and tier architecture (owning-repo
  follow-up, no competing copy here); the public client `2026-10-11_dramatis_app_plan.md`;
- ownership-repair lanes L1 to L3, L5 and L6 and the audit routing: `repos/mere/design_docs/mere_docs/implementation_strategy/2026-10-28_graph_semantics_plan.md` (L1) and
  `repos/mere/design_docs/mere_docs/implementation_strategy/2026-10-28_source_audit_repairs_plan.md`; inference lock behaviour: `repos/mere/design_docs/mere_docs/implementation_strategy/2026-10-28_resident_inference_plan.md`.

Receipts from this plan's runs go to `archive_docs/<date>/`, never into this
plan (DOC_POLICY §8). Evidence that matters is a test in the repository or a
line in Findings.

## Constraints

- **Evidence classes.** Every claim is source-confirmed, executed (a retained synthetic diagnostic) or needs testing;
  reproducing unsafe behaviour is not a passing gate. Source review, ordinary suites and this plan alone do not justify
  calling the product hardened; software tests are not physical-sleep, debugger-resistance or power-loss evidence.
  Source: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-21_custody_isolation_and_security_hardening_plan.md:25-35,864-878`.
- **The custodian is the only production owner of Castellan custody**, with no new repo or second store. Vault, wallet and
  credential formats and derivation identities survive; each direct opening has one replacement path and no in-process
  fallback when IPC fails. Authentication, operation permission and human consent are three separate decisions; custody
  verifies principal facts itself, never a forwarded app name. Custody keeps vault bootstrap, wallet, credential and
  freshness keys, root operations, SSH policy and native authentication and consent; rendering, model execution, sync
  protocols and document processing stay outside; no general network listener, shell command or arbitrary file-reading API
  in custody. Source: same file `:305-352`.
- **Two separate enforcement controls.** Worker confinement keeps a compromised parser, compute or ingress worker from vault
  or blob-root files and other processes. Custodian protection keeps an unrelated, unsandboxed desktop-account application
  from the storage key, unlocked memory or a substituted launch. A missing mechanism fails activation of the protected
  mode and never selects an unconfined sibling or weaker sealing. Defaults: macOS App Sandbox XPC workers and a launchd
  LaunchAgent in an administrator-owned signed bundle (macOS 14 or later) sealing files under a data-protection Keychain
  envelope with the custodian's own access group; Linux Landlock ABI 6 or newer, seccomp and `no_new_privs` in a launcher,
  and a systemd system service under a dedicated non-login UID with state outside the desktop home; Windows AppContainer
  workers, and an SCM service under a virtual service account with a CNG wrapping key restricted to it. TPM enrollment and
  Secure Enclave backing are separate optional decisions, not completed work. Source: same file `:354-416`.
- **Signing-authority gate (H1-F1).** An unrelated process in the receiving login must be unable to use the release
  signing key unattended. Users install signed releases into their existing login and join a mesh with their existing
  identity. Release signing belongs to the publisher. Separate accounts were the control in an earlier security test;
  a publisher that also runs Djinn can use another boundary if it passes the same unattended-signing control.
  Source: same file `:204,418-435`.
- **Session approval.** Opening the vault starts the owner's session. A local session grant covers its stated scope
  until lock, expiry or generation change. Approval applies to requests already waiting under that grant as well as
  requests arriving afterward. A separate confirmation is reserved for an action that the policy explicitly treats
  as a separate decision, such as issuing a root identity signature. The prompt must name the scope being approved.
- **Launch, principal and storage rules.** Djinn connects to custody and never spawns it, chooses its executable,
  configuration or key location, supplies its environment or inherits its secret handles; no caller-selected command,
  `DYLD_*` or `LD_*`, DLL search path or writable plugin or configuration; updates are a separate trusted signed path.
  Unattended app authority goes only to an independently identifiable installed service or container principal; PID,
  pathname, AppId or a forwarded label never grants scope. Local sealing covers wallet, credential and epoch material,
  wrappers and every automatic-unlock or recovery copy; migration is transactional (verify the sealed reopen, then retire
  unsealed copies, and test old backups as retained authority); a downgrade, missing Keychain item, key ACL failure or
  outage leaves custody locked. Source: same file `:437-469`.
- **Deny by default, with independent consent.** Policy binds principal, profile or persona, operation, key namespace,
  target, session generation and consent, rechecked at commitment. `AsProfile` and a persona UUID request scope and never
  grant it; the global releasable-salt permission becomes per-principal grants. Only a separately authorized trusted-consent
  channel resolves a pending operation; `confirmed=true` is never consent. Current unlock is a native custody prompt by default;
  a terminal unlock is a documented exception over a separately authorized, mutually authenticated channel with zeroized
  buffers. Continuous key release is a per-consumer exception with exact derivation, lifetime and rotation limits.
  Native message boxes are not a secure attention sequence: where presence is required the custodian validates the OS
  presence result. Source: same file `:486-507,594-597`.
- **Lock, revocation and failure.** Operations, leases and approvals bind to a monotonic generation under a unique custodian
  start; a later Unlocked never revives old authority. Admission closes as lock begins, approvals are invalidated, private
  operations drain or cancel, and secrets are rechecked before delivery. Memory locked, consumers drained and restart
  barrier durable are reported separately; marker persistence failure keeps the memory lock and returns explicit
  degradation. Custodian loss means identity pending, with no fallback or unattended reopen. Source: same file `:509-532`.
- **Budgets and hygiene.** Bound connections, requests, pending decisions, queue bytes, decoded fields, imports,
  derivations, deadlines and holder drain, with a reserved lock and status path; never truncate an operation to meet a
  budget or blindly retry a mutation after an ambiguous disconnect. Fixture limits to measure before production settings:
  1 MiB frame, eight connections (two per principal), sixteen queued operations and 8 MiB queued, one active consent
  prompt, 5 s handshake, 30 s noninteractive deadline, 120 s consent expiry, 5 s drain. Secret-bearing framing uses
  clearing buffers on success, error, cancellation and reallocation. Source: same file `:534-557,585-592`.
- **Three authority tiers.** (1) the independent Castellan custodian; (2) a private-data and blob owner (exact stores, domain
  writer material, leases, document admission) protected like tier 1 with its own service identity; (3) confined workers
  (ingress, compute, publication, import) on one shared launcher, manifest and IPC family, with no vault or blob-root
  paths. Djinn is a coordination client: no vault opening, no launch or update authority, no widening of a worker manifest.
  Order follows exposure: custody and launcher, then configured peer and browser ingress (skippable where proved
  disabled), then compute, then loopback publication; no worker starts merely for having a role. One GPU and library owner
  serves inference and training; the whole `BlobStore` never crosses to a worker. For sync, transport is split from
  domain admission and decryption where the protocol allows opaque bytes; where it needs graph plaintext or signing the
  admitted domain is isolated and its authority stated. Import results are untrusted typed candidates rechecked by
  custody; the SSH signing adapter stays with custody initially. One user-facing resident does not require all authorities
  to share an address space; existing data, identities, store locks and resource ownership survive. Source: same file
  `:599-698`; `repos/mere/design_docs/archive_docs/2026-10-28/2026-08-20_device_resident_consolidation_plan.md:87-96`.
- **Controls to preserve:** empty or master salts and unknown derivations refuse; SSH rechecks lock after approval;
  quarantine consent belongs to the resident; passphrase replacement requires current credentials. Source:
  `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-21_custody_isolation_and_security_hardening_plan.md:117-135`.
- **The lock's standing rulings** (vault lock numbering). 7: residents with lock enabled never read `PERSONAE_PASSPHRASE`
  (62: every passphrase-vault resident starts locked; 89: library openers that read it are removed). 15, 81: pandect's wallets
  follow the lock once D8 lands and stay vault-unaware until then. 23, 35, 36: Turnstone, Knot and the graphshell app
  follow the resident's lock, and once the dramatis repo plan's D5 lands "following the resident" means Djinn answers
  Locked. 17, 22: djinn hosts the agent, the standalone `personae-agent` retires after pairing D2, and macOS joins with D2.
  21: other platforms' unlock methods come later behind the same interface. 42: Linux starts locked and prompts (amended
  by 91). 87: Secret Service serving is its own plan. Source:
  `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-05_vault_lock_plan.md:287-291,329-333,346-351,367-394,534-543,743-753,942-949,1023-1033,1047-1058`.
- **Lane rules for L4.** Only Mark numbers rulings; a lane stops at forks and brings the copied owner decisions to him with
  code evidence; one worktree per lane and at most three cargo builds at once; a dated successor receipt per lane updates
  register status and the sealed registers are never edited; custody code uses maintained libraries and standards only.
  Source: `repos/mere/design_docs/mere_docs/implementation_strategy/2026-10-20_ownership_repair_plan.md:57-72,190-196`.

## Decisions

### custody D1. Unlock controls and authorized device approval (2026-11-04)

Mark answered **"Agreed."** to these interface controls:

- Lock after N minutes idle.
- Stay unlocked for N minutes/hours, or until explicitly locked.
- Whether screen lock and sleep also lock the vault.
- Which devices may approve unlocks for this device.

This adopts the preceding clarification: approval may come from another device
authorized under the owner's root identity, scoped to Dramatis custody. The
fleet decision names O-PC as its roster root; that relationship does not prove
every vault key is derived from O-PC or grant unlock authority by itself.
OS-session unlock remains a separate capability.

Links: area custody · plans VL-U · summary Expose configurable vault unlock duration, lock triggers and authorized remote approval.

### custody D2. One-week vault timers and remote grants (2026-11-04)

Mark requested **"We should set the djinn auth expiry and timeout to be a week"**
and clarified **"Both vault timers and remote grants"**. The selected policy is:

- Maximum elapsed unlocked duration: one week, including during active use.
- Idle-lock timeout: one week since activity, distinct from elapsed duration.
- Lifetime for newly issued remote authorization grants: one week from issue.

One week is **604,800 seconds / 10,080 minutes**. Keep all three settings
configurable. Existing independently enabled screen-lock and sleep triggers,
explicit lock and revocation may end access sooner. An existing signed grant
keeps its signed expiry; renewal/reissue requires its authorized issuer and
must not silently extend that grant or confer vault-unlock permission.

Implementation status: the resident's `lock.toml` supports the idle setting.
The custodian now enforces configurable elapsed duration; installed receiving
and remote vault-unlock issuance remain VL-U work. Remote device-grant issuance requires an
explicit `expires_at_ms`; its host needs to apply this selected lifetime.
Production preference does not set test duration: use injected clocks or
explicitly isolated short-lived fixtures for boundary and expiry controls.

Links: area custody · amends custody D1 · plans VL-U · summary Select configurable one-week unlock duration, idle timeout and remote-grant lifetime.

### custody D3. Fleet-wide authorization for existing work (2026-11-04)

Mark clarified **"The week is for all of the tasks, not just this one"** and
wants to renew authorization at the end of a week rather than after keyboard
inactivity. Apply the selected week to the entire configured fleet and all
already approved work, not a relay-specific exception. Existing scopes and
revocation still apply; authorization does not grow merely because it lasts
longer. Short I/O, shutdown and consent-prompt deadlines remain separate.

Treat elapsed authorization as a fixed deadline, not a sliding activity window.
Deploy and verify finite expiry before removing earlier lock triggers that
would otherwise interrupt that work. Distinguish a saved setting, an active
resident reload, a compatible custodian deployment and a tested weekly boundary.
Do not claim unreachable computers were updated. Test fault/expiry controls in
isolated custody fixtures so the battery does not revoke the fleet's real work.

Links: area custody · refines custody D2 · plans VL-U · summary Apply the week to existing authorized work throughout the fleet.

### custody D4. Root-persona approval across networks (2026-11-04)

While coordinating with the remote-controls lane, Mark requested **"we also
want to be able to do these prompts from root personas across networks, and
that's a part of it."** Apply this to the fleet-wide authorization in D3.
Root personas and explicitly enrolled devices may approve custody operations
within their grants. Native OS administrator/presence mechanisms need their
own supported bridge; a signed custody approval does not replace them.

Links: area custody · refines custody D1 · draws on custody D3 · plans VL-U · summary Support root-persona custody approval across networks with separate native OS gates.

### custody D5. The wallet seed at rest (2026-11-14)

Mark answered the cut study's F5 and F6 (`Code/testing/engine-split/cut_study_dramatis_custody.md`
section F) with **"Refuse; never write or read raw"**: saving without a sealed store is an error, a
sealed-read failure is an error, and an existing raw file is migrated only by an explicit command
once a sealed store exists. Platforms without a sealed store cannot hold a wallet until one is
provided.

Implementation status: built 2026-11-14 (`castellan::custody::wallet::at_rest`); whether it is
on main is in the dated note under H2.

Links: area custody · plans H2 · summary Wallet secrets are never written or read raw; a raw legacy file is migrated only by an explicit command.

### custody D6. Maintained primitives, not our own (2026-11-14)

Mark answered the cut study's own-math finding with **"Replace all five"**: the hand-written
primitives give way to maintained equivalents, existing vectors passing unchanged, under the
standing rule **"We should remain strictly consumers, not forking standards."** Two of the five
are in this repository, the OTP compare and the personae freshness-MAC compare (study F8); both
now call `constant_time_eq` (2026-11-14). The other three are in other repositories.

Links: area custody · summary Replace hand-written cryptographic compares with constant_time_eq; consume standards, never fork them.

### custody D7. TOTP only, on totp-rs (2026-11-14)

Mark answered the OTP study (`Code/testing/engine-split/study_dramatis_stores_pairing_otp.md`
Part 3, with `research_unlock_pairing_totp.md` Part 3) with **"TOTP only, on totp-rs"**: code
generation moves to `totp-rs`; HOTP and the Steam variant are removed, while stored items of those
kinds stay readable and exportable but are not generated; our generator math and Steam HMAC go; the
RFC 6238 vectors stay as a test against the crate; the release and admission machinery stays as it is
until a screen exists. His reasoning: **"i'd pick one path, totp, and just do that. isn't that the
normal way to do it? why would we need steam guard and hotp?"** and **"if that itself is a minefield
of vulnerabilities, i guess i'd hope to use an existing crate."** It applies D6's standing rule.

Implementation status (2026-11-14, branch `totp-rs`): castellan's `Otp` is a TOTP generator over
`totp-rs` 6.0.0 (features `alloc`, `zeroize`), and the RFC 6238 Appendix B vectors pass against it for
all three hashes. HOTP and Steam Guard items still import (otpauth `hotp` URIs, Steam
`shared_secret`), list, review and keep their sealed bytes, including an HOTP counter; releasing one
returns `OtpError::TotpOnly`. Our otpauth parser stays: `totp-rs` refuses `hotp` URIs and accepts
duplicate parameters, 7 digits, an empty label and an empty issuer, which ours refuses. Castellan's
direct `hmac` and `sha1` dependencies left. Open for the owner: 9- and 10-digit items, which CXF admits
(ruling 68's 6 to 10), are stored but not generated, because `totp-rs` builds 6 to 8 digits and
panics at 10.

Links: area custody · draws on custody D6 · plans H4, VL-Q, VL-E · summary Generate TOTP codes only, through totp-rs; HOTP and Steam Guard items stay stored but generate no code.

### custody D8. The padlock: the wallet root as a COSE_Encrypt profile (2026-11-14)

Mark set the design with **"use dpapi, keychain, secret service; wrap root with passphrase across
all, so you unlock (OS) a padlock (us). then we can do stuff like 2factor, pins, biometrics,
passphrases for that padlock"**, asked for a published standard rather than a format of our own
(**"If one of these fits, the slot file stops being 'our own format that needs our own spec and
vectors' and becomes a profile of a published standard with existing test vectors."**) and chose
the container, **"COSE_Encrypt"**. He then answered the draft profile's open points
(`Code/testing/engine-split/padlock_cose_profile_draft.md`): content **"ChaCha20-Poly1305"**;
version in a **"Protected content-type label"**, `mere.padlock/1`; passphrase slot **"AES key wrap
+ private Argon2 labels"**; Argon2 **"RFC 9106's second set: 64 MiB, 3 passes, 4 lanes"** as default
and floor, ceiling **"1 GiB"** with passes and lanes at most 16; **"NFC, for vault and padlock
together"**; binding **"Existing sealed records must open"**; Windows **"User-scope DPAPI now,
service-account key later"**; slot list **"No: standard COSE only"**; rotation **"Explicit 'rotate
root', offered with removal"**; unknown slots **"Skip it and keep it"**; migration **"An explicit
command"**. Tag 96, the size bounds (16 KiB, 16 slots, 2048-byte OS blob), an empty
external_aad, the file location and the deferred recovery KDF are driver defaults he was told of
and did not change. It applies D6's standing rule.

The specification is [the padlock profile](2026-11-14_padlock_profile.md), with its
[vectors and conformance](2026-11-14_padlock_profile_vectors.md); its § 6 is the full record.

Implementation status (2026-11-14): phase 1 on main: `castellan::custody::padlock` (strict reader,
create, unlock with a caller-supplied verifier, add and remove slot, passphrase and generic KEK
slots, foreign slots kept byte for byte), the published-vector tests, and the profile's vectors
produced by an independent Python implementation and matched byte for byte. Phase 2 is custody
D9's step one (below): the wallet's root under the padlock, with its file writer, binding check,
Windows DPAPI slot, migration command and slot management; the macOS slot is the existing
Keychain envelope holding a KEK; the Linux Secret Service slot waits for a Linux check. The vault's
move to NFC is withdrawn from phase 2: it is step two's. In Prompt mode the padlock's passphrase
is, for now, its own, beside the vault's; step two unifies them. The lane floor came back to the owner, who answered **"Floor on memory
and passes only"** (2026-11-14): at least 64 MiB and 3 passes, 1 to 16 lanes; the writer still
defaults to 4.

Links: area custody · draws on custody D5, custody D6 · plans H2, VL-91 · summary The wallet root is the content of a COSE_Encrypt profile whose slots unlock it: passphrase (NFC, Argon2id, A256KW) and OS-held KEKs.

### custody D9. One padlock for all, in two steps (2026-11-14)

Step 0 of the padlock's phase 2 found three key hierarchies, not one:
- **The wallet's local root**: one random 32-byte key that keys the wallet's local sealed store
  (`crates/castellan/src/custody/wallet/secrets.rs:79-112` on `ac7d31d`), held by DPAPI on
  Windows or the macOS envelope (`<data_root>/identity/vault-root.auto.json`). Under it: the
  identity seed (`secrets.rs:146-176`, `:251-263`), the delegated-device identity
  (`devices.rs:26-81`) and, for a wallet without a seed, the persona secret records
  (`secrets.rs:133-143`). The other persona secrets are under a key derived from the seed
  (`secrets.rs:115-127`) and do not depend on the local root.
- **The custodian's vault**, `vault.json` (`PassphraseEncryptedStorage`): its records sealed
  under an Argon2id key of the passphrase and the file's salt, with no random root
  (`passphrase_storage.rs:86-104`), opened beside a separate wallet data root
  (`djinn-custodian/src/bin/djinn-custodian.rs:153`, `:333-358`).
- **The resident's OS-rooted vault** (`SealedProfileStorage`): its own DPAPI root
  `<vault>/auto-unlock-root.json` (`sealed_profile_storage.rs:57`, `:100-126`) with an optional
  passphrase wrap (`passphrase_root.rs:19-28`); custodian adoption copies it into `vault.json`
  (`djinn-custodian/src/adoption.rs:49-101`).

Mark answered **"One padlock for all, in two steps"**: **"Step one now: the wallet's root goes
under the padlock and the held seed fix lands. Step two after: both vaults take their key from
the same padlock root (a derived key each, the way the wallet already derives its persona keys
from the seed), moved by an explicit migration that re-seals the vault's records. One
passphrase, one set of unlock methods, three hierarchies become one. Step two changes the
vault's stored format, so I bring it to you as its own design with its migration and tests before
any code."**

Step one: the padlock's root is the wallet's local root, a straight substitution in every
startup mode. `AutoOs` tries the padlock's OS slot at start; `Prompt` and `Locked` open nothing
until the user unlocks with a passphrase slot (or explicitly with the OS slot), and the root is
then held for the session. The vaults are not changed, coupled or migrated: in `Prompt` mode the
padlock's passphrase is its own, beside the vault's, and no prompt tries one typed text against
both. Step two is a separate design: a derived key per vault from the padlock root, and an
explicit migration that re-seals each vault's records.

Implementation status (2026-11-14, step one): `castellan::custody::wallet` resolves the local
root through the padlock (`root.rs`), writes it through a verified file layer
(`padlock_file.rs`), and keeps a legacy root working until `migrate_wallet_root_to_padlock`;
`castellan::custody::os_kek` is the OS-KEK seam (DPAPI on Windows, the host's provider
elsewhere, a per-data-root override for tests); `djinn-custodian wallet-root` is the owner's
command (slots, migrate, add-passphrase, add-os, change-passphrase, remove). D5's held commits
(`37a0e63`, `8ef26b0`) land with it. Rotate root is specified, not built: re-sealing several
records under a new root with crash consistency needs machinery the tree lacks.

Adoption (2026-11-14): the owner answered **"Adopt with a passphrase, or refuse"**:
`adopt --data-from DIR --passphrase stdin` creates the custodian's padlock with a passphrase
slot, seals the adopted raw seed under it with read-back, and only then retires the source;
without a passphrase on a store-less custodian adopt is refused naming the flag, and nothing
changes on either side; **"The wallet is never left adopted but unusable."** Built as
`djinn_custodian::wallet::adopt_wallet`, with `wallet-root --action seal-legacy` as the route
out for raw secrets already adopted.

Links: area custody · refines custody D8 · draws on custody D5 · plans H2, VL-91 · summary The wallet's local root is the padlock's root now; both vaults derive their keys from it in a second, separately designed step.

### custody D10. A wallet is adopted beside a catalog, and a catalog beside a wallet (2026-12-04)

Shown that O-PC's custodian held a credential catalog and no wallet, and that `adopt --data-from`
could not bring Signalman's wallet in beside it (Findings, 2026-12-04), the owner: "Fix adopt in
Dramatis", over moving the catalog aside by hand and over giving Djinn a new wallet.

- A wallet (`identity/` and each persona's manifest and epoch bridge) and a credential catalog
  (`castellan/`) share no path. A data root that holds one takes the other.
- A second wallet or a second catalog is still refused, whether or not any path is shared, and the
  refusal names which is already held.
- What the root held before is not compared with the source, cleared on a restart or a failed
  seal, or counted among the adopted files.

### custody D11. The custodian runs under the owner, authorized by the owner (2026-12-04)

O-PC's custodian ran as `NT SERVICE\djinn-custodian`, from the "Defaults" sentence under
Constraints, which no ruling stood behind. Its cost on 2026-12-04: every install, adoption and
restart needed elevation, and an adopted wallet whose root was sealed by the owner's DPAPI could
not be opened by the service (Findings, 2026-12-04). Shown this, the owner: **"Have i ever
accepted the idea of a separate user account for this service? Does any service on any of my
computers do that?"**, **"I've told you not to do this multiple times"**, and **"Think about any
other service like this. Would they have their own account running? Or would they run as the user
that authorized the fucking account?"**

- On every OS the custodian is a process under the account of the user who owns the vault, as
  ssh-agent, gpg-agent and a password manager's agent are. No dedicated UID, virtual service
  account or system service.
- The wording is the model. The owner, correcting "runs as the user": **"That is not the authority
  model in any OS. The authority model is under the user. You are not running as the user. You're
  not sufficing for the user. You do not have the user's authority. You're running under the user,
  authorized by the user."** The custodian holds what the owner has authorized (an unlock, a
  grant, a consent) and nothing by virtue of the account it sits in.
- Its state lives in the owner's profile, under the owner's own file permissions. Installing,
  adopting and restarting need no elevation.
- The OS slot of the padlock is the owner's own store (user-scope DPAPI, the login Keychain, the
  session's Secret Service). D8's "service-account key later" has no account left to serve.
- Worker confinement (the other half of "Two separate enforcement controls") is unchanged.
- What this gives up, knowingly: the OS no longer keeps another program in the owner's login from
  the vault's files, which stay encrypted at rest, or from the unlocked custodian's memory.

Two forks, answered the same day:
- How it starts: **"Djinn starts it on demand"**. Djinn launches the custodian when it first needs
  it and reuses a running one, as gpg-agent is started. Nothing is registered with a service
  manager and nothing needs elevation.
- The fleet updater's own accounts (`_djinnupdates` and its Linux counterpart): **"Yes, remove
  them"**. How an update arrives is custody D13: not by a system of ours.

The fleet rollout plan's D11 follow-up had already recorded the same answer for login accounts
("the separate login used in that test is not a product requirement") without carrying it to the
custodian's service account.

Links: area custody · contradicts the Constraints "Defaults" (service accounts), custody D8 OP 11 · refines fleet rollout D11 · plans H1, H2 · summary The custodian runs under the owner's account on every OS, with the authority the owner gives it; no separate account.

### custody D12. Step two's answers (2026-12-04)

D9 asked that step two come back as a design. The owner's answers to its forks:
- Which vaults move: **"Every vault.json"**. A vault is `vault.json` plus a padlock file; format
  v2 is read only by the migration and by `adopt --from`.
- The old v2 file after migration: **"Remove once proven"**, that is once the new file is
  written, synced and reopened to the same master key.
- A store written by redb 2 (`remote-approval.redb` under an installed custodian): **"Teach
  muniment to migrate"**, in Eidetic.

Links: area custody · refines custody D9 · plans H2 · summary Every vault.json moves under a padlock, the old file goes once the new one is proven, and muniment migrates redb-2 stores.

### custody D13. No update system and no accounts of our own; established standards, used as intended (2026-12-04)

After D11 the work turned to a replacement update route (an owner-account receiver, then a
pulled signed feed). The owner stopped it: **"we don't have to build all of this fucking
piping"**, **"You're just grinding on a vertical for no reason"**, **"I don't think anybody
should be making hidden accounts"**, **"It's like trying to build a postal service to deliver a
package"**, **"I am one guy. I don't need to make a fucking fleet enterprise management
layer"**. And, on the docs: **"we are not doing this weird bespoke approach. We are going to
rely upon established standards as intended for these simple tasks, not overengineer replacement
implementations. Plenty of other things to do, just trying to follow the standards, such that we
don't need to make work out of nothing"**.

- Dramatis carries no update route. A crate of ours in this territory is **"basically an
  adapter"** over an existing tool. A generic layer of our own is justified only where it spans
  several open protocols, as Murm does over p2panda and its carriers.
- No account, key, sudoers rule or sshd configuration is made for updates or for a service.
- Deleted from this repository on 2026-12-04, after the tag `save-2026-12-04`: the upgrade
  adapters (`upgrade-linux.py`, `upgrade-macos.py`), the updater enrolment, redirect and
  replacement scripts for Linux and macOS with their tests, the fleet sign, send and operator
  scripts, the Windows policy-update and restore scripts, and the two installers that create a
  separate account (`install-linux.sh` with its system units and polkit action,
  `install-windows.ps1`). `install-macos.sh` stays: it installs into the owner's own login.
  Luggage itself is deleted from Eidetic (`eidetic:fleet-facts D7`) and the resident's upgrade
  crate from Graphshell (`graphshell:long-runs D90`).
- Not ruled: which tool carries an update. The owner asked for updates over Reticulum on the
  local mesh, pulled from a git source, and named places to look, none chosen: `rngit` and
  `rnsh`, and how MeshChatX, iroh, I2P, Yggdrasil and Tor projects do it.
- Not done by this ruling: removing what is already installed on fleet machines (the
  `djinn-updates` and `_djinnupdates` accounts, their receivers, sudoers and sshd drop-ins, the
  `djinn-custodian-USER` accounts and units, O-PC's `NT SERVICE\djinn-custodian`). The owner's
  word comes first.

Links: area custody · contradicts custody D3 (its update route), fleet rollout D10 · refines custody D11 · plans H0 · summary No update system and no accounts of our own: established tools used as intended, thin adapters at most; the push route and the separate-account installers are deleted.

### custody D14. Custody against established standards: the eight answers (2026-12-04)

D13 asked that each part of H0 be checked against the established tool that already does its job.
The assessment is `2026-12-04_custody_standards_plan.md`; Mark answered its eight forks:
- Fleet SSH: **"Stock OpenSSH agent"**. The OS agent holds the login key; the vault lock no longer
  gates SSH; our agent and the `ssh-agent-lib` fork go.
- Certificates: **"Thin adapter"**, writing OpenSSH certificate files.
- Resident start-up: **"Your unlock is the consent"**; per-operation consent for root signatures.
- Remote approval: **"Withdraw it"**.
- Credential manager: **"KeePassXC"**; ours retires.
- Locked starts: **"Keep locked starts"**.
- Installed leftovers: **"Remove once access works"**, host by host, shown to Mark first.
- Custodian: **"D11 shape, no service"**.

Links: area custody · refines custody D11, custody D13 · contradicts custody D1 (remote approval) · plans H0 · summary The fleet SSH key moves to the OS agent, remote approval and our credential manager go, the CA becomes an adapter, unlock is the resident's consent.

### custody D15. The ssh-agent-lib fork waits for upstream's release (2026-12-04)

D14's first answer said the fork goes with our agent. Asked whether `ssh-key` should return to
stable 0.6, which would retire the fork and the release candidate at once, Mark: **"Wait on the
fork until the release."** His aim, stated just before: "I don't mind using SSH agent live. I just
don't want to own a fork of cryptographic and security sensitive code ... There's no reason for
me to be the guy making a cryptographic protocol."
- `ssh-key` stays on the 0.7 candidate; nothing is ported back to 0.6.
- `mark-ik/ssh-agent-lib` stays as it is, patch-only, and retires on its own `FORK.md`'s
  condition: upstream releasing ssh-agent-lib on `ssh-key` 0.7. It is not retired or replaced
  ahead of that.
- *Measured:* the fork differs from upstream `v0.6.0` in 12 files; the source change is about 12
  lines in `src/proto/privatekey.rs` and `src/proto/extension/message.rs`, the rest tests,
  examples and the lockfile. It holds no protocol, key-handling or encoding logic of ours.
- *My reading, to be judged:* the fork stops being a reason for or against D14's first answer.
  Whether code of ours serves or speaks the agent protocol stays D14's question.

Links: area custody · refines custody D14 · summary The ssh-agent-lib fork and the ssh-key 0.7 candidate stay until upstream releases on ssh-key 0.7; nothing is ported back to 0.6.

### custody D16. The agent protocol, the address, client authority and remote unlock (2026-12-04)

Put to Mark as five conflicts between D14, earlier rulings and a proposal that the custodian
serve keys over the ssh-agent protocol (one agent, sign and never release, a key per device).
- The agent protocol: **"Using an established and standard protocol is the preference."** He
  rejected the either-or it was put as ("why are you saying this shape of implementation or
  nothing?") and asked what serving fleet login from it costs. Where the fleet login key lives
  stays D14's first answer until he rules again.
- Whom peers address: **"Persona"**. Vault lock ruling 92 applies unchanged: the transport
  address is the persona's derived key. A key per device with a persona attestation is not taken.
- Client authority: **"I don't think that 'custodian runs as owner' is correct framing.
  'Custodian runs under owner,' perhaps. Clients remain subject to distinctions of authority
  typical of all software. Grant ledgers and whatnot, yes or no, do not necessitate anything
  pretending to be the user or clients using the same user authority; that's just lazily refusing
  to isolate processes above the device management layer (the open standards)."** This rejects
  the standards plan §4's inference that under D11 every client is one same-user principal that
  cannot be told apart. *Read:* `djinn-custodian/src/policy.rs:93` matches a peer by Unix UID,
  Windows SID, Windows image path or macOS code signature; Linux has the UID alone.
- A locked host with nobody at it: **"Just unlock with ssh"**. It is unlocked by logging in over
  SSH. This settles locked starts and withdrawn remote approval against the standards plan §9's
  unattended-restart condition. *Read:* the wire has `Operation::Unlock`; `djinn --unlock` reaches
  it over the app door, which a start still waiting on custody has not built, and a start with no
  terminal and no native box fails (`dramatis-resident/src/startup_vault.rs:138`).
- Not ruled: "Sign, never release sounds fine. Drawbacks?" The drawbacks were asked for.

Links: area custody · refines custody D11, custody D14 · summary A standard agent protocol is preferred; peers address the persona; clients are isolated and told apart, not folded into the owner; a locked host is unlocked over SSH.

### custody D17. The author key stops doubling as the carrier address (2026-12-04)

D16 left "sign, never release" unruled and its drawbacks asked for. The cost found: a carrier
needs its key released (iroh holds the seed for the endpoint's life), and where the carrier key is
the author key, that release hands out the log-signing key. Asked "Should the author key stop
doubling as the carrier address, so that sign-only covers authorship?", Mark: **"Yes."**
- This contradicts vault lock ruling 92 ("Reuse the mesh author key"), which the question named,
  and D16's line that ruling 92 applies unchanged. D16's **"Persona"** stands.
- *Read, where the two are one key today:* Distillery (`MESH_AUTHOR_SALT`, `installed.rs:276`;
  `mesh/src/directory.rs:44` and `mesh_host/courier.rs:49` treat an author key as a transport
  address); Graphshell personal sync (`personal_graph_identity_salt`, the writer salt Mere's
  `pandect/src/personal_sync.rs:663` checks, binds the transport at `personal_sync_host.rs:211`);
  Graphshell carriage (`carriage_identity_salt`, `carriage_host.rs:173`). Murm already keeps a
  carrier key apart from the author (`b"murm-carrier"`, `murm/src/lib.rs:298`). Knot binds its
  transport from a `signing_seed` (`resident/operations.rs:171`); whether that seed also signs its
  operations was not checked.
- *My reading, to be judged:* the carrier address stays a key derived under the persona, at a
  salt of its own, so D16's answer holds; an author is then resolved to its address by a
  master-signed attestation, the lookup ruling 92 removed.
- Not ruled: which salt the carrier key takes, which of the repos above change, and the signing
  rule itself (sign by default, release only carrier keys and key agreement).
- *Corrected the same day:* `b"murm-carrier"` is in a test (`murm/src/lib.rs:297-300`); Murm has
  no carrier salt in production, and D18's card cited it as existing practice. Knot's seed was
  then traced: it signs Knot's operations and binds its transport, and is already per device
  (`knot-editor/src/startup.rs:43-45, 123-124`). The work is `2026-12-04_persona_document_plan.md`.

Links: area custody · refines custody D16 · contradicts mere:vault lock ruling 92 · summary The author key is no longer the carrier address, so releasing a carrier key does not release a log-signing key.

### custody D18. The carrier salt, D17's reach and the signing rule (2026-12-04)

D17's three open forks, put to Mark as cards.
- Carrier salt: **"One per persona (Recommended)"**. One carrier key for everything a persona
  carries, the shape Murm's `murm-carrier` has; an author is found by a master-signed attestation
  naming its carrier key. The cost put with it: the same address appears in every mesh, so a
  persona's meshes can be linked. Not taken: a salt per mesh or graph; a choice by profile.
- Reach: **"Everywhere it doubles (Recommended)"**: Distillery, Graphshell personal sync and
  carriage, Mere's pandect, and Knot if tracing shows it doubles.
- Signing rule: **"Rule it now (Recommended)"**. Custody signs by default and releases only
  carrier keys and key-agreement secrets; every other `Release` and `Derive` caller moves to a
  signing operation. This closes D16's unruled line.
- *Not checked when asked:* the key-agreement call sites; Knot's `signing_seed`; whether two
  devices of one persona can hold one carrier address on iroh at the same time.

Links: area custody · refines custody D16, custody D17 · summary One carrier key per persona, split from the author key everywhere the two are one; custody signs by default and releases only carrier keys and key-agreement secrets.

### custody D19. A key per device under the persona, in a persona-signed DID document (2026-12-04)

D18's carrier answer put one key on every device of a persona, so two machines online together
would claim one iroh address. Mark asked whether this was being done "in like a normal way that
makes sense, or ... something weird and handwritten", then: "why does that mean that every device
has to use the same carrier key as opposed to using some other keys that have relation to the
main key, and then that relation is maybe itself replicated around the stack? ... this is the
type of thing that like people have done before." Two recommendations were put: each device has
its own carrier key and the persona signs a record listing them; that record is a DID document,
with SSH certificates kept for login. Mark: **"Okay, I can accept those 2 recommendations. They
seem pretty normal. Pretty not hand-rolled."**
- Peers still address the persona (D16's **"Persona"**); the persona's document resolves to its
  devices' addresses. D16 put "persona" and "a key per device" as opposites; that framing was
  mine and wrong, and D16's line "a key per device with a persona attestation is not taken" no
  longer holds.
- D18's "One per persona" narrows to one persona address resolving to per-device carrier keys.
- The DID document lists keys by purpose (signing, key agreement) and service endpoints, one per
  device per carrier. *My reading, to be judged:* it takes over what `DerivedKeyAttestation`
  does between an author and its address.
- Not ruled: the DID method (how the document is found and updated), the library it comes from,
  and whether a device's carrier key is derived under the persona or made on the device.
- *Said from memory when asked, not checked:* that iroh keeps one discovery record per key; the
  cited precedents (Keybase, Matrix cross-signing, Signal, p2panda's device groups).

Links: area custody · refines custody D17, custody D18 · contradicts custody D16 (a key per device not taken) · summary Each device has its own carrier key; a persona-signed DID document lists a persona's keys by purpose and its devices' addresses; SSH certificates stay for login.

### custody D20. D14 in code: the forks a step plan found (2026-12-05)

A read-only step plan for D14 (`Code/testing/dramatis/d14-code/plan.md`, against Dramatis
`aaa1e95`, Graphshell `98c554d1`, Turnstone `0b28ea82`; Graphshell has since moved to `c4108e27`,
so its `djinn.rs` line numbers are stale) found twelve forks; Mark answered them as
cards.
- Custodian lifetime: **"Outlives resident, SSH unlock"**. Djinn starts it on demand, detached;
  it stays up until logout or lock, so resident restarts find it unlocked. D16's "Just unlock
  with ssh" is a terminal unlock in Djinn's own binary, speaking `Operation::Unlock` to the
  custodian directly (Mark, asked whose consent it records: **"Djinn sends it"**), so the
  unlocker and the resident are one principal on every OS; the custodian gets no unlock command
  of its own. *Read:* `install-macos.sh:92-93` matches Djinn as `com.merely.djinn` and the
  custodian's helper separately, so an unlock sent by another binary would consent for the
  wrong principal there. A resident start with no box or terminal waits with
  identity pending instead of failing.
- Fleet key: **"New key per machine"**. `ssh-keygen` on each operator machine; the persona CA
  certifies its public key (`mint --key FILE.pub`); no private key leaves the vault.
- Vault SSH slots: **remove all of it**, coordinated with the persona-document session (Mark:
  "I'm ok with 1, but coordinate with the p2mere architecture mapping agent"). SSH key slots
  (castellan `ssh_slot`, mod id `ssh`), their vault commands, `Operation::ImportSshKey`, the SSH
  intents and views, and Graphshell's SSH picker go. The vault's generic slot mechanism
  (`personae/src/vault.rs` `ProtocolKey`, `IdentitySlot`) and the CA's own face and KRL slots
  (`ssh_face.rs`, `ssh_krl.rs`) stay. That session's review found no collision with the persona
  document work: nothing there stores a key in an SSH slot.
- Decision C's mechanism: **"Unlock counts as consent"**. A successful unlock records consent for
  that generation on the unlocking principal's per-generation grants; root signing stays
  per-operation.
- Telling principals apart: answered twice the same day with different cards (**"Both: sandbox
  IDs + exe"** here, **"By user; apps at the door"** to the persona-document session), then
  settled as **"Door now, sandbox IDs later"**. On Linux and Windows the custodian matches by user;
  apps are told apart by their declarations at Djinn's door, which is built; a program under the
  owner's login that skips the door and speaks to the custodian directly gets what Djinn gets,
  the gap D11 accepted. The same-user refusal applies only where the OS identifies the program
  (macOS signatures today). Matchers for OS-held app identities (MSIX package family, macOS code
  signature, Flatpak app ID) are added in the custodian as their own step once apps are packaged.
  Not taken now: executable-path matching for unpackaged programs.
- The root-signature prompt: **"Prompt in-process"**. The custodian shows the OS prompt itself;
  the logon helper, the Windows image matcher and the channel consent mode go. A custodian
  started from SSH has no desktop and refuses root signatures there, so a headless host has no
  approver for a root signature: the opposite of D4, which D14's withdrawal of remote approval
  already gave up.
- Item export: **"Bitwarden JSON"**, a one-time writer over chatelaine's kinds that Mark runs;
  the plaintext file's handling is his.
- Agent fields: **"Drop and bump schema"** in `ResidentStatusV1` and the installed client file.
- Test walls: **"Keep the walls"**; djinn-testkit's refusal of the system agent pipe and the
  user's `SSH_AUTH_SOCK` becomes the check that no process of ours binds them.
- Adoption: **"Keep moving until exported"**; the `castellan/` bytes keep moving until the export
  has run on every host holding items.
- Signing-approval chain: **"Remove and edit outside repos"**. `personae::signing`, castellan's
  broker, the approve and deny surface, the SIGNING intents and the custodian's per-use SSH signing
  petitions (`petition_signing`, `Deferred::Signing`) go; consent on other signatures (root,
  derived, device; persona document D6, D30's lease key) is untouched. In
  `castellan/src/authority/profiles.rs` only the SIGNING arm goes; `sign_with_master` and the
  `PersonaMasters` impl (persona document phase R) stay. Cleromancy, Knot and Armillary are
  edited to match.
- The SSH certificate: answered twice (**"Named sign grant"** here, **"Custodian mints it"** to the
  persona-document session), settled as **"Custodian mints it"**. A new custody operation: given
  a public key, the custodian builds and signs the certificate itself and holds it to its limits
  (at most 12 h, named principals); the authority's key never leaves, so `ssh-key` stays in the
  custodian. *Read:* `personae/src/ssh_ca.rs:146-152` takes the derived seed out of the provider
  today, which through the custodian would be a release; this replaces that path. Persona
  document D33 lists the authority's key in the persona document.
- The agent protocol (D16's preference), after Mark asked what is lost: **"yep"** to "Remove it,
  and have Djinn rewrite the certificate file on each unlock?" (the file is minted as above). No ssh-agent server of ours
  remains; fleet login is the OS agent's, which is the standard protocol (D16); our stack signs
  through custody-wire (D18). What is given up: the agent's on-the-fly certificates (replaced by
  Djinn writing a certificate file of at most 12 h on each unlock), lock-gated SSH (already
  given up by D14), and a protocol base for a persona agent face (in history; a later ruling if
  persona-signed git or login is wanted). `ssh-agent-lib` leaves every manifest ahead of
  upstream's release, which narrows D15 to an unused repository, left as D15 says; it also ends the
  failed fresh resolve the persona document plan records (the fork does not build against
  `ssh-encoding` 0.4.0-rc.2).
- *Corrections the plan found:* the resident's `custody_host/remote*` (1,048 lines) is its client
  of the custodian, not remote approval; the resident's remote-approval code is the
  `djinn-approval` bin (317 lines), so the standards plan's 1,240 overstates it. The resident's
  120 s consent wait is `custody_wire::limits::CONSENT`, not `synthetic.rs`. Castellan's `keeper`
  feature pulls in `agent`, so the certificate commands need a feature of their own. No item
  export existed; CXF is import only.

Links: area custody · refines custody D14, custody D15, custody D16, custody D18, persona document D26 (after the export the data root holds no catalog), persona document D33 · contradicts custody D4, custody D12 (the `remote-approval.redb` migration) · plans H0 · summary The custodian outlives the resident and Djinn unlocks it over SSH; the custodian mints each operator machine's certificate; principals are told apart at Djinn's door for now; slots, remote approval, the signing chain and our agent go; unlock is consent per generation.

### custody D21. D14 in code: answers after the step plan (2026-12-05 to 2026-12-06)

The lanes and the persona-document session's reviews raised these; Mark answered each as a card.
- Locked restart: **"Rewrite to lock via Djinn"**. Graphshell's `locked_restart` test locks
  through Djinn's own lock command; the testkit's `ssh_client` helpers and the guard's own-agent
  exception go. Terminal lock: **"Add `djinn --lock`"** (intent `djinn.resident/lock-v1` on the
  resident control route, beside `--unlock`); `ssh-add -x` was the only terminal lock and left
  with the agent.
- `ssh-key`: **"Fresh resolve after A"**. Once `ssh-agent-lib` left a repository's graph, its
  untracked lock resolved fresh onto `ssh-key` 0.7.0 and `ssh-encoding` 0.4.x.
- Host certificates: **"Setting, default 365 days"** (`mint-host --days N`), the setting kept in
  **"the CA's state slot"** beside the KRL ledger (`ca --host-days N`), not on `FacePolicy`.
  Certificate minting takes **"Optional profile, like Sign"**.
- Export: **"Tag it, then delete"**; base32 through **"data-encoding"**, the passphrase read
  with `rpassword`. The pushed tag `save-credential-export` (b94b7f9) predates those fixes, so
  **"New tag at 73fdacb"**: `save-credential-export-fixed` is the build the export runs from.
- A retired grant: **"Refuse, with a named message"**. An installed policy granting
  `"operation": "credentials"` fails to parse, naming the retired operation and saying to
  reinstall the policy from the template.
- The in-process consent mode is named **"prompt"** (`"consent": "prompt"`), and the custody
  wire's version goes to 2 (**"Bump it"**): the helper's `Decide`, `Petition` and `Decided`
  left the contract.
- Linux prompts: **"Restore .policy, opt-in sudo"**. The polkit action
  `com.merely.djinn.custody.petition` is declared by a file Mark installs once per host with one
  `sudo install` line, written under the service-era name `com.merely.djinn.custody.policy` so it
  overwrites the old file. `setup` asks polkit (`pkaction`) whether the action is declared and
  writes `"polkit"` or `"deny"`; rerunning it after the install **"flips deny to polkit"** in an
  existing config and touches nothing else. On hosts still running the service-era custodian
  the swap waits: **"With each host's move"**, after that host's old service is stopped, since
  the old file's owner annotation is what lets the old custodian check another uid's subject.
  *Measured (T-PC, S-PC, polkit 127):* a check on the caller's own uid needs no annotation, so
  the old file serves both custodians until then.
- A late unlock under another profile: **"Stay pending, report it"**, carried as **"Field on the
  vault view"**. When a resident started locked is unlocked later and the custodian holds a
  different profile than `--profile` asked for, identity stays pending and `VaultView` carries
  `profile_mismatch {held, wanted}`; the lock reads as the custodian reports it.
- The client file: **"Record it, keep the model"**. With the root-owned install gone, the client
  file is the owner's own and `DJINN_CUSTODIAN_HOME` can move it. On Linux and Windows the
  resident accepts any server running as the owner, so a program in the owner's login can stand
  in for the custodian and receive the vault passphrase the resident sends on unlock; macOS
  checks the server's code signature. This adds to D11's "what this gives up": the passphrase,
  which outlasts a lock and opens the files at rest, is within reach of the owner's other
  programs, as under ssh-agent and pinentry.

Links: area custody · refines custody D11, custody D20 · plans H0 · summary Answers found while building D14: Djinn locks and unlocks from the terminal, host certificates default to 365 days in the CA's slot, the export runs from save-credential-export-fixed, the consent mode is named prompt with wire version 2, Linux prompts need a polkit file installed once, a late unlock under another profile stays pending, and the owner's other programs can reach the passphrase on Linux and Windows.

### custody D22. D14 against the standards path: what was cut or replaced (2026-12-06)

Mark, after H3 was built: **"Adhere to the standards path. Ask the fable thread for an adversarial
review. Implement the recommendations but again, don't handmake a security posture that is
difficult to maintain. That's almost worse than no security."** The persona-document session
reviewed Dramatis and Graphshell as built; its findings and Mark's answers:
- Linux prompts (a measured defect): polkit refuses request details from a caller that is neither
  root nor the action's owner (T-PC, S-PC, polkit 127), and the service-era owner annotation is
  gone, so every Linux prompt would have refused. **"Drop details"**: one shared action file; the
  Linux dialog shows its fixed message and cannot name the request, unlike Hello and the Mac
  prompt.
- How the custodian asks polkit: the review's first fix kept a helper forked before confinement
  so `pkcheck` could run. Mark: **"Let's not kludge our way to a solution. Research the
  problem."** The research (`Code/testing/dramatis/d14-code/polkit-under-confinement.md`) found
  every daemon checked (systemd's hostnamed, libvirt after CVE-2013-4311, fwupd) calls
  `CheckAuthorization` over D-Bus. **"zbus_polkit, connect first"**: the custodian connects the
  system bus before Landlock confinement and asks through `zbus_polkit`, with the requester's
  pidfd and uid as the subject (polkit 124 and later; it refuses closed otherwise); the helper,
  its channel, the `pkcheck` exec and the `/proc` start-time read are gone. Requests from SSH:
  **"No, refuse over SSH"** (polkit's `allow_any` stays `no`), as D20 says of a headless host.
- The Linux sandbox: Landlock through raw syscalls and a hand-kept seccomp allowlist of about 75
  calls, which ssh-agent and gpg-agent do without. **"Drop the allowlist"**: Landlock through the
  `landlock` crate (protected mode requires ABI 6 and full enforcement), `harden()` kept,
  seccomp deleted.
- Djinn's grants: `setup` copied a template into the owner's file once, so a later salt reached
  no installed custodian. **"In the binary"**: the custodian carries Djinn's grants; the owner's
  file keeps the vault, lifetime, owner and extra principals. **"Entries; 'djinn' gets
  built-ins"**: the `djinn` entry takes the built-ins and is refused if it carries grants;
  others carry their own; on the Mac the installer writes Djinn's signed matcher without grants.
  The Linux consent mode is read from polkit at start. This supersedes D21's **"flips deny to
  polkit"** and **"Refuse, with a named message"**: the flip and the retired-grant refusal are
  gone with the copy.
- Device keys: the shipped grants had none, so a real Djinn was refused them. **"Include, per
  generation"** and **"Any label; the door decides"**: an any-label rule, valid only in device
  grants, since Djinn's door already limits each app to its declared labels.
- The client file on Linux and Windows: everything in it is derivable, so the client side is
  derived (the socket under the root; the pipe named from the owner's SID and the root, kept as
  **"Keep the root hash"** so test and second roots do not collide). The Mac keeps its file for
  the signing identity. D21's exposure stands: `DJINN_CUSTODIAN_HOME` redirects it as
  `SSH_AUTH_SOCK` and `GNUPGHOME` do.
- KRL: the custodian no longer writes files or runs `ssh-keygen` from `PATH`; it serves the spec
  and refuses `--out`, and the caller compiles it with `ssh-keygen -k`.
- The profile-mismatch guard (D21) is a correctness check in an honest client, not a security
  control: the custodian does not enforce it and another program in the owner's login skips it.
  It is not to grow.
- The old-form refusals (`place::old_form`, `check_config`, the `agent` key check, the refusal of
  a file carrying `consent` or Djinn's grants) go once the host cleanup has run on the last host.
- Kept as on the path: the launcher measured against gpg-agent's on-demand start (detached,
  breakaway with a fallback, the log truncated per launch), the owner-only directory with a
  restrictive umask around bind (ssh-agent's practice), peer identity from the OS, the Windows
  mitigation policies and the Mac's hardened runtime, minting through `ssh-key`, and the custody
  wire (no cross-platform standard carries it).
- At this review Linux had only been type-checked. See H0 for the subsequent protected
  process run. Hello from the detached Windows custodian remains unverified.

Links: area custody · refines custody D11, custody D20 · contradicts custody D21 (the deny-to-polkit flip and the retired-grant refusal) · plans H0 · summary Reviewed against the standards path: polkit over D-Bus with no details and no SSH approval, Landlock through the maintained crate with the seccomp allowlist gone, Djinn's grants in the binary with device keys for any door-declared label, the client side derived on Linux and Windows, and the KRL compiled by the caller.

### custody D23. Djinn tells apps where the wallet folder is (2026-12-23)

*Read:* while its station is open, Signalman rereads its own station pass from the wallet folder
(Retinue, `crates/station-custody/src/lease.rs`, through `load_active` in
`sporran/src/station_grant/mod.rs`). It takes the folder from Djinn's status and leaves the station
pending when the status names none (`apps/signalman-desktop/src/station.rs`). Custody returns a pass
when it issues one; no call reads the current one back. A Djinn whose custodian is a separate
process has named none: the code's reason was that such a custodian holds the wallet itself, and
`d7843b3` (2026-12-05) made that the only behaviour and tested it. No ruling was found behind it;
persona document D24 says where the wallet lives and that hosts pass no path.
Asked whether to **"have Djinn tell apps where the wallet folder is"**, Mark: **"yep"**.
- The resident's status names the folder for a separate custodian, as it does for in-process
  custody. The custodian's own configuration names the vault, and the wallet is beside it
  (`dramatis-resident/src/custodian.rs`, `wallet_beside`).
- Naming it gives an app no new access: since D11 the folder is the owner's, at a fixed place.
- Persona document D32 stands: Knot takes its persona from custody's open profile and opens no
  wallet file. Its remark that an app cannot read an installed custodian's wallet stopped being
  true with D11.
- Not taken: a custody call that reads the pass back, so that Signalman never opens the folder.
  It would change Armillary, Dramatis and Retinue.

Links: area custody · draws on custody D11, persona document D24, persona document D32 · plans H0 · summary Djinn's status names the wallet folder to apps when the custodian is a separate process too.

## Phases

### H0. The custodian under the owner's account (custody D11 to D13)
The owner process and its derived endpoint are implemented. Djinn's on-demand
launcher lives in `graphshell/host/ports/mere-resident/src/custodian_launch.rs`.
On 2026-12-12 the protected binary passed on Linux with a disposable owner
profile. On 2026-12-23 O-PC switched to it for daily use (Progress).
- What D11 and D12 settle: the custodian is a process under the owner's account, started by Djinn
  on demand, its state in the owner's profile, nothing elevated; every `vault.json` moves under a
  padlock; the old file goes once the new one is proven; muniment migrates a redb-2 store.
- What D13 adds: before anything here is built, each part is checked against the established
  tool or standard that already does that job (an agent started on demand under the user, as
  ssh-agent and gpg-agent are; the OS's own per-user secret store), and ours is the adapter. The
  assessment is `2026-12-04_custody_standards_plan.md` (D14); D20 settles its forks in code. No update or move machinery is designed here.
- Done when: on O-PC the custodian runs under the owner's account with no service installed,
  nothing in install or adopt asks for elevation, one passphrase opens the vault and the adopted
  wallet, and Signalman's station opens on the T114 at COM10 (this said COM7 until 2026-12-23, when
  the Heltec there was found set up as a node; D20 drops the `remote-approval.redb` condition);
  Linux and macOS pass the same on a fleet host each; the docs say so.
- O-PC, 2026-12-23: met, except that the disabled service is still installed as the way back.
- Needs: the assessment above; Eidetic (muniment); Graphshell's resident (it starts the custodian).
- Rulings: custody D9, D11, D12, D13, D14, D16, D20, D21, D22
- Docs that still describe the separate account: Constraints "Defaults", H1, the fleet rollout
  plan's recipes. The custodian README marks its own.

### H0a. One padlock for the wallet and vaults: migration for review (2026-12-13)

**Proposed, not implemented.** D9 chooses one root; D12 covers every
`vault.json` and retires an old file only after proof. The transition below
is for review before changing storage. It does not authorize migrating an
installed profile. The [padlock profile](2026-11-14_padlock_profile.md)
§§3–5 governs the container, its slots, strict decoding, limits and unlock
modes. The [persona plan](2026-12-04_persona_document_plan.md) D21–D26,
D37, D41 and D97 governs identities, carry, publication and device naming.
See the [standards review](2026-12-04_custody_standards_plan.md#54-vault-storage-unlock-and-the-padlock)
for why the vault formats converge.

**What broke.** On T-PC a production Djinn launched a detached custodian
for an isolated account directory. The Linux owner had a fresh passphrase
vault and no OS wallet store. Init could make the profile, but could not
seal the wallet seed. Unlock retried the record and pairing then asked for
a listed key from a persona absent in the wallet. Repeating the vault
passphrase cannot open an independent wallet. Until the migration, report
the missing sealed store, keep the profile usable, and refuse the dependent
operation. Do not try one password against both stores.

**Verified diagnostic, 2026-12-13.** With the local Dramatis and Armillary
sources, two production `djinn --pairing-facts` invocations against a
disposable T-PC home reached the same owner process. Only the first asked
for the vault passphrase. Both refused pairing and named the unopened
sealed wallet store; neither wrote a raw seed. The protected process test
also checks that this status contains neither the passphrase nor the
profile path. This is a passing refusal, not a successful enrollment.

**Owners and records.** Castellan owns the reader, writer, migration and
in-memory unlock session. Only the custodian initiates them; Djinn and apps
continue to request operations. The wallet location is
`personae::wallet_dir(vault_dir)`, not the application's data root. The
credential catalog stays where D26 puts it.

- Keep `identity/wallet-root.padlock` and the wallet's existing root and
  sealed records. Open a present wallet only after checking its binding to
  the seed or delegated device as in §4.9. Reuse the published slot grammar.
  For a new wallet, create and reopen the user's chosen slot before writing
  the first secret. An absent OS service is not a working slot.
- Proposed `vault.json` v3: a JSON envelope
  `{version:3, vault_id, kind, profiles, index_tag}`. Use a fresh random
  16-byte vault id, retained on subsequent writes. Kind identifies the
  custodian or resident source namespace. Each profile retains its exact
  string id and the existing serialized profile as plaintext *inside* the
  authenticated record. Reuse the profile AEAD, fresh nonce per write.
  Derive separate keys with the existing BLAKE3 derivation primitive,
  distinct fixed contexts for v3 profile records and the v3 index, and
  input `padlock_root || vault_id || kind_byte`. Bind version, kind, vault
  id and length-delimited profile id as authenticated data. Authenticate
  the complete sorted id/nonce/ciphertext index as well, including an empty
  vault. Never take the kind or expected id solely from an untrusted record:
  bind them in the wallet's sealed inventory. Reject duplicate fields, ids,
  unknown versions, wrong lengths and excess input before deriving keys.
  Reuse §5 limits for the padlock only; size the vault reader against the
  existing vault inventory before changing admission.
- Keep the existing wallet record-key domains, persona UUIDs, carried keys,
  device ids, epoch keys, delegated enrollments and roster revocations.
  A profile whose master is elsewhere stays that way. A device label is
  not an identity. Carry an old persona only where D25 makes the match
  unambiguous. An unresolved match stops conversion of that owner without
  inventing a fresh identity. A slot change rewraps the root; root rotation
  remains the separate §4.5 operation.

**Explicit conversion, under one exclusive owner lock.**

1. Inventory source paths, versions and content hashes before any write.
   Parse passphrase v1/v2 with the old reader and its original byte rules;
   read the OS-rooted resident's profile files through its own opener.
   The old prompt and the target slot prompt are distinct. Require all
   sources to open; refuse conflicting records, unusable OS credentials,
   raw legacy secrets without the §4.8 adoption path, or a pre-existing
   destination belonging to another owner. Ordinary startup must not
   silently convert a vault.
2. Stage beside each destination. If a wallet exists, preserve its verified
   root. If only a legacy wallet root exists use §4.8; if no wallet exists
   establish the padlock and sealed wallet there first. Re-seal **every**
   profile under the new keys. Build a sealed inventory with the expected
   vault ids and digests. A private, versioned migration journal records
   only a transaction id, source and destination digests, relative file
   names and state. Sync and reopen staged records before publication.
3. Verify with a new reader and fresh unlock, independent of session keys.
   Compare the full profile set, fields, master public keys and custody
   modes, persona and device ids, document keys, epochs and revocations.
   Check one formerly readable sealed payload per applicable key family.
   A keyless enrolled profile must still refuse master signing. Refuse
   source drift before publication. Never log key bytes or passphrases.
4. Use the existing atomic-file writer for each file, with publication
   barriers on the containing directory. Do not mistake several renames
   for one atomic commit. Keep the old bytes available until the installed
   set passes the same fresh-reader checks. Make the new inventory the
   commit point. If publication is uncertain, freeze writes and recover
   under the owner lock. Only after proof remove the verified old files
   per D12, including migration-only copies; verify each still matches its
   source hash. Never remove unrelated files or an OS item still in use.
5. Recovery must be idempotent. Before commit, the intact old set remains
   authoritative; resume staging or roll back only transaction-owned
   changes. After commit, resume verification and retirement, never fall
   back to a stale writable vault. A missing, mixed or foreign set stays
   closed with a diagnostic identifying the phase. Normal lock revokes
   access to all derived storage keys and clears the session root. Existing
   retained door-key exceptions do not gain wallet access.

**Acceptance before adoption.** On synthetic profiles, exercise fresh
Linux without an OS store, DPAPI, signed Keychain, OS-only, passphrase-only
and mixed slots. Include empty and multi-profile vaults, held and delegated
masters, a previously adopted wallet, ambiguous carry, v1/v2 and OS-backed
sources, non-ASCII passphrases, wrong keys, missing records, reordered and
swapped records, tampered metadata and interrupted replacement. Inject
failure and kill the process at every durable boundary, including after
commit and during retirement. Reopen twice; require one complete owner,
unchanged source bytes on refusal, stable identity and no extra padlock.
Exercise fresh enrollment, unlock, lock, restart, roster lookup, signed
domain write and a paired read through production clients. A locked writer
must add nothing. Run the existing padlock vectors and both successful
and refused slot changes. Process termination does not establish physical
power-loss behavior. Record each platform separately. A live rollout
requires separate authorization.

**Review questions.** Confirm the v3 envelope and authenticated inventory
versus keeping the two physical layouts with separate derived keys. Confirm
whether an interrupted pre-commit conversion should resume automatically
after explicit unlock or wait for an explicit retry. Neither choice changes
the D12 proof required before source retirement.

### H1. Enforced custody boundary and adversarial vertical slice
The portable custodian and its contract are on main with the H1 negative controls in CI-runnable tests; the macOS synthetic
fixture passes in a separate non-admin account and fails in the signing account (the H1-F1 control). Open: receiving runs
on each OS (the custodian README lists the steps); the macOS data-protection Keychain envelope (in the portable binary since 2026-11-14 as source; its signed native run is open); the
Windows CNG wrapping key; the Windows presence channel (a logon helper, built, never run); the shared confined-worker
launcher and manifest with a hostile-worker fixture, sandboxing active before parsing, and T05, T07 and T10 against
malicious workers and an unrelated same-user app; retiring the source vault and its copies transactionally after `adopt`;
isolating hostile import parsing before it is admitted to the production custody path. Not established by the macOS
fixture: copied or relaunched signed bundles, altered bundle resources, cross-account Keychain API variants,
signed-update replacement; memory residue, crash durability, physical sleep, logout and reboot, resource exhaustion.
- Done when: the installed OS denies worker and unrelated desktop-app extraction, replacement and self-approval while
  authorized operations and sealed cold reopen succeed; W1 and W2's unsafe assertions fail after repair; a socket-only
  implementation cannot pass; a failed platform mechanism blocks that protected deployment.
- Needs: the unattended-signing refusal (H1-F1) on publisher machines that also receive releases; the Linux,
  signed-macOS and Windows receiving hosts.
- Rulings: -
- From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-21_custody_isolation_and_security_hardening_plan.md:296-303,705-769`

### H2. Complete authority and consumer migration (remainder and production gate)
Implemented 2026-10-26: every Djinn vault use goes through `ResidentCustody`, whose only production implementation is a
client of the custodian; the in-process host lives only under the test feature `in-process-custody`. Open: the tier-2
private-data and blob owner with only the operations its first worker needs, then the shared worker baseline for enabled
ingress, compute and loopback publication, one GPU and library owner, whole-`BlobStore` handoffs removed (corpus-isolation
claims wait on it); qualification of the trusted authentication helpers and the terminal-unlock exception (T01, T02, T04);
publishing each raw-key exception with its peer and rotation consequence. Standing gaps: `publish_grant_carriage` has no
production caller and needs disclosure of roster, grants and wrapped epoch records plus an act in custody first; the
in-process and receipt hosts still read a wallet directly; on macOS the custodian and Djinn share an account, so the wallet
move changes holder, not file access, and the wallet's seed is sealed under the data-protection Keychain envelope (source and
synthetic, 2026-11-14); the Windows wallet is DPAPI-sealed; the Linux credential catalog must move into the
custodian's state directory; consent is polkit once per generation on Linux, a code-signed LocalAuthentication helper on macOS
(source and synthetic, 2026-11-14; the signed run is open, fleet_custody_rollout F2) and a same-user helper on Windows, type-checked only; the custodian now links Castellan's keeper and CXF code, the SSH
agent, tokio, pandect and graph-kernel (H4's dependency review); hostile CXF parsing runs inside the custodian, so import
isolation is a custodian-surface item.
- Note (2026-11-14, custody D5): wallet secrets are never written or read raw. The seed, the delegated-device identity,
  the private-epoch bridges and the remote-auth wrapping keys save only into a sealed store (none: `NoSealedStore`,
  nothing written) and load only from one (a sealed-read failure is returned; a raw file is `LegacyRaw`). The implicit
  re-seal on load is gone; `migrate_legacy_wallet_secrets` is the only migration, and `djinn-custodian adopt-data` with
  an envelope calls it. On Linux, on macOS without the envelope, and in Prompt or Locked mode no store exists, so no
  wallet can be created there until one is provided. Committed on branch `seed-at-rest`; held off main until the
  consumers on those platforms (graphshell mere-resident, knot-editor tests) are ready.
- Done when: one authority holds roots and epochs; golden identity, derivation, stored-content and cold-reopen checks
  preserve data and public keys; no broad implicit grant replaces the old global allowlist. Production enablement waits
  on the Linux receiving run (README steps 1 to 8), the signed macOS receiving run, the wallet's at-rest step on Linux
  and the Windows o-pc run (consent helper, DPAPI-to-passphrase adoption, agent pipe).
- Note (2026-11-14, custody D8): the sealed-store providers become slots of one padlock
  ([profile](2026-11-14_padlock_profile.md)): DPAPI, the Keychain envelope and a Secret Service
  item each hold a random KEK that unwraps the wallet root's CEK, beside a passphrase slot. Phase 1
  (the platform-independent container) is on main; the providers keep their current roles until
  phase 2 wires the padlock and migrates by an explicit command.
- Needs: H1 launch identity per OS
- Rulings: -
- From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-21_custody_isolation_and_security_hardening_plan.md:771-851,897-898,1037-1041`; `repos/mere/design_docs/archive_docs/2026-10-28/2026-08-20_device_resident_consolidation_plan.md:87-96`

### H3. Lifecycle and remaining platform acceptance
- Done when: generation-aware invalidation, bounded drain and durable marker outcomes are executed (T02, T03, T09); native
  macOS lock, suspend and idle sources report truthful coverage and are requalified apart from Linux and Windows (T06);
  H1 enforcement is rerun on each additional platform and signed update or recovery path, verifying exact service accounts,
  entitlements, key ACLs, helper and UI presence, and process and device restrictions (T05, T07); separate OS receipts
  establish the advertised guarantees, and missing platform restrictions stay unqualified.
- Needs: H1 and H2 (the source's phase order)
- Rulings: -
- From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-21_custody_isolation_and_security_hardening_plan.md:853-866`

### H4. Hostile input and independent review
- Note (2026-11-14, custody D7): OTP release generates TOTP only, through `totp-rs`. An HOTP or Steam Guard item's
  release is refused with `OtpError::TotpOnly` and changes no record, so no HOTP counter advances; the release and
  admission machinery is otherwise unchanged. The dependency review gains `totp-rs` and loses castellan's direct
  `hmac` and `sha1`.
- Done when: budgets and responsive lock and status are enforced and measured (T08); import, quarantine, authentication,
  replacement, OTP exact-session release and enabled epoch and history behaviours are requalified; dependency, advisory
  and independent protocol and platform review is done on the final bounded custodian, exact features and signed
  artifacts; every finding and test has evidence, an explicit accepted limit or an unqualified deployment.
- Needs: H1 to H3 (the source's phase order)
- Rulings: -
- From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-21_custody_isolation_and_security_hardening_plan.md:868-878`

### Hocket adoption (stopped)
Hocket seals its identity under the desktop user's OS key, which the custodian's account cannot open, and adopting it in
Djinn would reopen a vault in Djinn. Moving it needs Hocket's identity re-enveloped for custody, an identity-format
change. With a custodian Djinn refuses the adoption (a test build adopts in-process). Hocket's return-to-own-identity path
is intentionally unbuilt, no caller having asked.
- Done when: not set; the re-enveloping is an identity-format change that needs its own ruling.
- Needs: H2
- Rulings: -
- From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-21_custody_isolation_and_security_hardening_plan.md:5,806`; `repos/mere/design_docs/archive_docs/2026-10-28/2026-07-03_archived_plan_tails_plan.md:765-766`

### VL-44. Close ruling 44: Distillery's transport key
Built 2026-10-09 under rulings 92 to 97: the transport identity is the mesh author key as a `DerivedKeypair`; the
master-taking constructors sit behind a `test-identity` feature turned on only in dev-dependencies; the lookups address
mesh authors with a negative control that a master-bound transport is refused; no rebind while locked. Still to do: the
Fedora gate with the lane on and locked by the real trigger, the push, and knot-editor and Turnstone turning on
`test-identity` in their next repins (a sibling can name the feature only once its pinned mere revision has it).
- Done when: the Fedora gate passes with the lane on and locked by the real trigger; the change is pushed; both siblings
  enable the feature in the repin commit that would otherwise break their tests.
- Needs: -
- Rulings: vault lock 44, 92, 93, 94, 95, 96, 97
- From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-05_vault_lock_plan.md:4-8,550-558,1095-1143,2097-2149`

### VL-91. Linux root in the OS keyring
Ruled 2026-10-09: Linux gets an auto-unlock root held in the desktop's Secret Service, so it unlocks at login like Windows,
replacing ruling 42's ask-once-per-login. Built only after its own assessment of the client library, the persisted lock
and the threat statement's Linux at-rest line. No progress entry exists.
- Done when: the assessment is recorded and the root is built; see the first open question.
- Needs: its own assessment
- Rulings: vault lock 91, 42
- 2026-12-24: wanted for T-PC, where login is to connect the machine and open no app's data
  ([machine joining D6](2026-12-24_machine_joining_plan.md)).
- From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-05_vault_lock_plan.md:534-543,1080-1093`

### VL-W. Pandect's wallets (D8)
The lock does not reach pandect's wallet store: wallets stay vault-unaware until the dramatis repo plan's D8 moves wallet
secrets into castellan, and their unattended reopen after a restart is a recorded gap that D8 closes.
- Done when: the lock relocks the wallet stores once D8 lands (ruling 15); the unattended-reopen gap is closed.
- Needs: dramatis repo plan D8 (DR-B)
- Rulings: vault lock 15, 81
- From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-05_vault_lock_plan.md:6-8,329-333,383-386,942-949,2038-2041`

### VL-Q. Repairs not made: Q040 to Q052 and their neighbours
Found by the 2026-10-16 authority audit and left for a separate pass. Each is repaired with a regression or recorded with
the reason it stays.
- Q040: CXF imports a one-byte decoded OTP seed as a normal Vault item and accepts a petition that approval then refuses;
  quarantine review accepts any nonempty seed; share the generator's admission across import, review and exercise,
  preserving unsupported source material. Q041: an SSH import with an invalid comment fails with zero items but has bound
  the destination namespace to a profile; preflight and failure receipts must include ownership records. Q042: deleting
  one of two collections sharing an OTP item leaves the other dangling; decide shared membership against destructive
  collection ownership first.
- Note (2026-11-14, custody D7): "the generator" in Q040 is now castellan's TOTP-only `Otp` over `totp-rs`. Its
  admission is a seed of at least 16 bytes, 6 to 8 digits and a nonzero period; HOTP and Steam Guard items are admitted
  to storage and review but never to generation. Q040 itself is unrepaired.
- Q043: the SSH-agent startup helper and the shared app and browser helper unlink a Unix endpoint after NotFound or
  ConnectionRefused without checking socket type, owner or inode; unify cleanup ownership. Q044: `listening` and `ready`
  are emitted before the app and browser doors bind; add bind-ready acknowledgments. Q045: the identity endpoint's
  `bytes_for` reads through for any hash despite the rule that knowing a hash is insufficient; define one resource
  authorization owner (disclosed dependencies, accepted transfers, cached content, grant retirement) before repairing.
  Q046: a blob over 64 MiB empties the eviction queue and is inserted despite the cache budget; choose refusal or uncached
  serving. Q047: an accepted transfer decision sits in a shared in-memory vector though its comment promises durability;
  distinguish a queued gesture, durable acceptance and completed delivery.
- Q049: daemon shutdown does not clear the route catalog (a strong-reference cycle with the reservoir factory). Q050:
  reopening an existing group session skips the pre-key publish retry; retry on missing durable lane evidence rather than
  minting again. Q052: the Knot residue classifier intersects allocation size classes, subtracts baselines and collapses
  multiplicity, so it has false negatives; prove ownership from more than allocation sizes.
- Neighbours: the resident also writes dial hints, so settings need whole-operation ownership, and `save` deletes the current
  file before a fallible rename; a carriage purge does not recheck a renewed lease and indexes retractions after the
  publications; group-session, bundle and key-transition failure paths need post-commit qualification; bundle export skips
  the full refresh evaluator; enrollment can leave partial writes; removing local certificates issues no signed revocation;
  passphrase format V1 substitutions before upgrade are undetectable; no address-containment evaluator exists
  (`FacePolicy::attenuates` checks principal and action sets only); CXF namespace-binding ordering and Linux D-Bus prompt
  and publication order need qualification; the directory receipt's "about 10 to 18 s" claim is not compared numerically.
- Done when: each item has a regression or a recorded reason; the full-source audit of Castellan, Pandect and Djinn is
  completed and older graph findings are revalidated against the merged design.
- Needs: -
- Rulings: -
- From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-05_vault_lock_plan.md:2156,2176-2190,2209-2236,2250-2406,2416-2448`

### VL-U. Unlock settings and approval from authorized devices (in progress)

Dramatis owns policy and custody enforcement; Djinn presents settings and
requests. Show the four agreed controls per target device, plus its current
lock state and the active unlock deadline or absence of a duration limit.
Keep inactivity and elapsed unlock duration distinct. Configured idle,
screen-lock and sleep triggers continue to apply independently of a duration
limit. Settings changes use the custodian's authorized configuration path;
protected deployments must not acquire a writable-client policy bypass.
The custodian's `max_unlocked_seconds` defaults to 604800; explicit owner-policy
`null` permits indefinite duration. A successful unlock fixes the deadline;
activity, reconnect and duplicate unlock do not renew it. Timer expiry locks,
advances the generation and invalidates cached/pending consent. A calendar
bound also covers suspended time; backwards clock movement fails closed.
The configured I/O ticker and in-flight completion remain bounded separately.
The selected finite duration, idle timeout and new remote-grant lifetime are
one week each (custody D2); display each separately and allow configuration.

Any device explicitly authorized under the owner's root may approve a target
vault unlock after authentication on the approving device. Derivation proofs
or signed delegation establish identity; a revocable permission separately
authorizes the target, vault/profile and operation. Mere pairing, graph-write
permission or a transport key does not authorize custody unlock. Bind each
approval to the target custodian instance, current generation, fresh request
and selected duration; recheck permission and revocation before opening.
Approval travels through an authenticated channel available while the target
vault is locked, without depending on SSH credentials held in that vault.

The target storage backend must explicitly support remote-authorized opening.
A local-presence-only envelope requires a reviewed alternative before this
flow can work; identity association alone cannot decrypt it. Keep unsupported
targets locked and explain the missing capability in the interface.

Implementation slices, in order:

1. **Portable enrollment and proof gate (implemented; source/synthetic).**
   `custody-wire::remote_approval` carries public request/proof records and
   constructs ordinary Insigne delegation statements. A protected root pin
   plus explicit action permission is required; root association alone is
   insufficient. `djinn_custodian::remote_approval::ApprovalGate` validates a
   root's enrollment, direct root-persona approval or an enrolled device's
   one-request approval through Notochord's `validate_chain` and the current
   authoritative revocation ledger. Profile/target, instance/generation,
   petition/digest, nonce, selected duration and request expiry are bound.
   The request uses the existing short consent deadline; it never slides a
   signed weekly grant. An unlock result is capped at the grant's remaining
   lifetime. Verification has no vault/SSH dependency and causes no unlock.
2. **Durable enrollment and consent execution (implemented; source/in-process).**
   Optional protected `remote_approval` policy is disabled by default. Owner
   setup exclusively initializes `remote-approval.redb` under the existing
   protected vault directory; startup refuses absent/corrupt state or changed
   root/target/profile pins. Muniment/redb commits public signed enrollments
   and withdrawals transactionally, including withdrawals arriving before
   enrollment. History survives narrower owner settings without granting use.
   Core's host API verifies the registered grant and current ledger, then
   rechecks the exact active petition, requester permission, generation and
   expiry under one mutable custody owner. Petition identity is fresh even
   when a caller repeats its request id. Per-operation approval is one-use;
   per-generation remote consent has a distinct revocation-bound cache that
   re-reads storage and never renews the original vault/grant deadline.
   Executed controls cover derived-key release and per-use SSH signing.
   The operator setup UI, approving-host native signing admission and remote
   storage-opening backend remain open. The passphrase backend explicitly
   refuses approval-only unlock; native OS elevation is a separate mechanism.
3. **Network route and O-PC/T-PC receiving (in progress).** First carrier:
   pinned SSH to `djinn-approval relay`, with independent root/target/profile
   pins and a separately granted public-only custody operation. SSH server
   keys are outside target custody; the approver supplies login authority.
   Both targets pin O-PC/default; T-PC's signed one-week consent grant is
   registered on O-PC. O-PC uses direct root authority on T-PC, without a
   redundant device grant. Native network-consent execution, resident P2P
   integration and independent-uplink reconnect remain open. Controls
   cover wrong root, bare pairing, wrong scope, replay, revocation during a
   pending request, restart, fixed expiry and backend refusal. Expand to the
   configured fleet only after this two-device gate. The target never sends
   secret operation results to the relay, only to its original local requester.

- Done when: all four settings persist through restart and display the policy
  the custodian enforces; finite duration expires during active use; indefinite
  duration does not suppress separately enabled lock triggers; authorized
  approval opens exactly the requested vault for the selected duration.
  Controls refuse an unrelated root, a paired device without unlock permission,
  revoked permission, wrong target/profile, replay, expired request, stale
  generation or a restarted custodian. Exercise lock and revocation during a
  pending approval. Test the one-week boundaries with injected time and verify
  explicitly configured shorter fixture lifetimes. Retain one real two-device receipt and separate receipts
  for each supported storage backend; unsupported backends stay unqualified.
- Needs: root-bound device authorization, a locked-state approval channel,
  backend support and Djinn's settings/approval surface.
  The requested fleet is O-PC, T-PC, Q-PC, S-PC, Y-PC, iMac-M4 and X-PC;
  verify root-bound enrollment before calling remote approval fleet-ready.
- Receipts: focused policy and negative-control results plus the two-device
  and backend summaries in this plan's archived receipt file; 100 MB total
  retained-byte cap. Exploration retains compact summaries only.

### VL-E. Attended steps, deployment and the environment passphrase
Deployment of the lock to the installed resident is Mark's step, as are a real Windows Hello prompt and the native terminal
prompt. Not verified: the wire sign refusal against the real `ssh` binary. `Unlock::from_env()` remains in
`personae-agent`, `personae-vault`, graphshell's `profile.rs` and the web-extension smoke host (ruling 89 removed the
library openers; the two personae binaries were not restated), and those binaries stay out of scope until pairing D2.
macOS has no AutoOs backend. The L1 to L4 receipts are limited by raw key copies, state-only lock watching, marker
persistence failure and missing macOS native event hooks. Lock and unlock follow-through and non-Windows startup unlock
backends are owned here, as are V5 sync (no replicated `IdentityStorage` exists), V3's follow-ons (a passphrase prompt,
`generate`, a ShortTtl relock) and OTP's code presentation, admitted approval surface and credential replication between
persona devices, all unbuilt.
- Note (2026-11-14, custody D7): OTP's code presentation shows TOTP codes only; HOTP and Steam Guard items have no code
  to present.
- Done when: the source sets none; each is a recorded receipt or a decision.
- Needs: pairing D2 for the personae binaries and macOS
- Rulings: vault lock 7, 17, 21, 22, 89
- From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-05_vault_lock_plan.md:4-6,13-18,1188,1389-1397,1493,1623-1625,1683-1690`; `repos/mere/design_docs/archive_docs/2026-10-28/2026-07-03_archived_plan_tails_plan.md:1140-1142,1153-1158,1175-1178`

### L4. Custody lifetimes (ownership repair)
Castellan, pandect, cambium and Djinn, after the audit's custody repairs landed; the process boundary is this plan's, the
lifetimes inside it are the lane's (15 findings and 16 candidates). Its acceptance questions: can retrying an acknowledged operation apply it twice or skip it (an interrupted identity adoption moves the
device identity and skips the remaining personas on retry, Q021; Q050; Q047; epoch-revocation idempotence is the repaired
control), and can a permission revoked during deferred work still be used when the effect occurs (the shared host loop
pushes notices before its only authority check, Q060 and A056; a revoke cannot interrupt an in-flight event wait in
Signalman, Q418; a leased result or expired lease still publishes, Q201 and Q219). The lane first reads its slice of the
registers, lists the owner decisions copied today with the single owner each should have, and brings that list to Mark
before code.
- Done when: every finding in the slice is repaired with a test or re-documented with the reason it stays; the duplicated
  implementations in its authority entries are reduced to one owner or recorded as deliberately separate, the owner named
  in the code's documentation; the touched crates pass their gates in the worktree with pins holding; a dated successor
  receipt updates register status and the lane's Progress entry names it.
- Needs: the lane's first register read and question round with Mark
- Rulings: -
- From: `repos/mere/design_docs/mere_docs/implementation_strategy/2026-10-20_ownership_repair_plan.md:45,57-72,89-91,155-171`

### SS. Secret Service for Djinn (parked by SS8)
Parked: apps keep the platform keyring, Djinn serves no Secret Service, and its own items (chatelaine's keychain, SSH keys,
OTP) stay in its vault under tier invariant 13. SS5 to SS7 stay as the design for when an app needs Djinn's lock. The
design: the resident serves castellan's Secret Service 0.2 on the user's real session bus under a bus name of its own while
gnome-keyring keeps `org.freedesktop.secrets` (SS5); libsecret apps are routed by a `SECRET_SERVICE_BUS_NAME` override in
their `.desktop` file, a reversible step that moves that app's items with a report (SS6); hardcoded clients stay on
gnome-keyring; any same-user caller may act and each item records its creating executable (SS7); the service is served
locked and empty before the first unlock so `Unlock` gets the native Prompt (SS2); a client `Lock` locks the whole vault;
the Flatpak portal backend is out of scope (SS4). A future adapter needs the same custody authorization and OS gates.
Building waits on the pairing plan's D2 launcher. Unowned watch items: Fedora 45 plans to replace gnome-keyring with
`oo7-daemon` (a one-way data migration; the ThinkPad is on Fedora 44 with no oo7); whether gnome-keyring allows its name to
be replaced was never answered; both host seams (`SecretServiceAccessPolicy`, `SecretServiceVault`) are traits with test
implementations only; the ThinkPad's `login` collection read unlocked after `loginctl lock-session` and suspend, which is why
SS8 parked the plan.
- Removed (2026-11-14): castellan's Secret Service implementation (`secret_service/`, its Linux receipt, the
  `secret-service` feature and its `zbus` dependency) left the tree. The owner: "Seems to me like there are bespoke
  solutions for secret service and why would we need to be that if they exist and are easy to work with." and "Eh, it's
  all in git history. If needed, it'll be there." Kept, because they are stored formats: chatelaine's
  `CredentialKind::Secret` and secret metadata, and castellan's `Payload::Secret`, which CXF import also writes.
- Done when: S1: Djinn enables castellan's `secret-service` feature on Linux, a production `SecretServiceAccessPolicy`
  binds callers, a `SecretServiceVault` sits on Djinn's lock coordinator and native prompt with `prompt_unlock` on a
  blocking thread, the service starts after the first unlock and survives lock and unlock, and a receipt on the real session
  bus under a test name with `secret-tool` leaves gnome-keyring untouched. S2: Djinn serves under its own bus name, routing
  an app is reversible and moves its items, each item records its creating executable, and the check of which process holds
  `org.freedesktop.secrets` reports it. S3: a Djinn user unit starts the resident at logon. S4: on the ThinkPad
  `secret-tool` and a GNOME app store, read, lock and unlock through Djinn, a client `Lock` locks the whole vault, and the
  threat statement and tier architecture name the service.
- Needs: SS8 reversed by an app needing Djinn's lock; `repos/mere/design_docs/mere_docs/implementation_strategy/2026-10-28_device_pairing_plan.md` D2 for the Linux launcher
- Rulings: SS1 to SS8; vault lock 10, 66, 67, 68, 69, 87
- From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-08_secret_service_plan.md:4-17,45-65,67-99,134-215`; `repos/mere/design_docs/archive_docs/2026-10-28/2026-07-03_archived_plan_tails_plan.md:1153-1156`

## Open questions

- custody D13: which established tool carries an update to an installed custodian and resident,
  and what thin adapter it needs. Unassessed; `rngit` on Windows and its fit with the Rust
  Reticulum stack are unverified.
- custody D13: what is still installed on fleet machines from the withdrawn design (updater
  accounts, receivers, sudoers and sshd drop-ins, service accounts and units) and when it goes.
- H0: when O-PC's November service, its consent task, its binaries and its state go. They are disabled
  and kept as the way back until Mark says so.
- VL-U: which existing native storage backends can accept remote approval, and
  which require an additional protected opening method? How should an
  authenticated remote work session affect the configurable idle timer?
  These implementation choices remain open; the four controls are agreed.
- How does ruling 91 (a Linux auto-unlock root in the desktop's Secret Service, unlocked by PAM for the session) sit with the
  custodian's Linux design (a dedicated service UID with root-owned configuration and state outside the desktop home,
  passphrase AEAD inside it, polkit consent per generation)? Ruling 91 predates that design and its assessment is unmade.
  From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-05_vault_lock_plan.md:1080-1093`; `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-21_custody_isolation_and_security_hardening_plan.md:373,822-825`
  Note (2026-11-14, custody D8): the padlock fixes only the shape of a Linux slot (a
  `secsvc/…` KEK slot beside a passphrase slot); whether Linux gets one is still this question.
  Note (2026-11-14, custody D9): the Secret Service slot written for the padlock serves a desktop
  session only. A custodian running as a system service under its own UID has no session bus, so
  it cannot reach it; there the passphrase slot is the way in. This question stays open.
- Is ruling 44 landed? The vault lock status says the hard switch landed on 2026-10-09, while the build entry lists the
  Fedora gate, the push and the sibling repins as still to do. From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-05_vault_lock_plan.md:4-8,2145-2149`
- Does H2's move of the wallet and credential catalog into the custodian's data root close the gap ruling 81 left for D8, or
  is D8 (castellan taking the wallet's secrets) still needed? From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-05_vault_lock_plan.md:942-949`; `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-21_custody_isolation_and_security_hardening_plan.md:807-819`
- Is Q052 repaired? The ownership repair plan records it repaired on the unmerged branch `l6/misleading-success`, while
  the vault lock plan lists it as not repaired. From: `repos/mere/design_docs/mere_docs/implementation_strategy/2026-10-20_ownership_repair_plan.md:427-435`; `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-05_vault_lock_plan.md:2423-2448`
- Which of V3's follow-ons remain: a passphrase prompt, `generate`, a ShortTtl relock? Later records show a native
  passphrase prompt (the lock's L2 and L3), an in-Djinn Ed25519 generation command and ShortTtl idle expiry in the approval
  broker. From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-07-03_archived_plan_tails_plan.md:1141-1142`
- Where does the Flatpak portal backend gap (`org.freedesktop.impl.portal.Secret`), recorded to be revisited after S4, live
  now that S4 is parked? From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-08_secret_service_plan.md:154-156`
- Which launcher does the Linux resident use? The Secret Service plan says Djinn has no Linux launcher beyond the Windows
  installer, while the pairing plan records a systemd user unit on s-pc and the custodian ships its own system service.
  From: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-08_secret_service_plan.md:56-57`; `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-02_device_pairing_by_key_plan.md:55-62`

## Findings

- 2026-11-04 (source/in-process): `core/remote.rs` now commits root/device
  consent through the shared petition barrier; `remote_approval/storage.rs`
  persists signed public authority and `runtime.rs` rechecks cached authority.
  The host API adds no wire operation, network listener or opening credential.
  Store ACL protection uses the installed custodian parent; whole-database
  administrator rollback and additional OS receiving remain unqualified.

- 2026-11-04 (source-confirmed at `0c59e2d`): the remote proof gate reuses Insigne's signed
  certificate/attenuation grammar and Notochord's chain/revocation checks.
  `crates/djinn-custodian/src/remote_approval.rs` is not wired to `Core`, the
  driver or a network route. Passing proof tests therefore proves neither
  native presence nor remote vault opening; no fleet enrollment was performed.

- 2026-10-21 (source-confirmed; the sources record a repair for C04 and C07 only): C01 root custody shared Djinn's address
  space; C02 any same-user client can claim an allowed AppId, which routes and does not identify; C03 release policy is a
  global salt and source allowlist, `AsProfile` opens a named profile without an app-to-profile grant, and the
  administrative acts (`ChooseProfile`, `CreateProfile`, `IssueStationGrant`, `RevokeDevice`) lacked a principal policy;
  C05 a released key can be copied and used after lock; C06 `WatchLock` exposes state, not a monotonic generation; C08 macOS
  has no native screen-lock or suspend source and unknown idle locks after the timeout; C09 the hello does not authenticate a
  pinned custodian and terminal unlock sends a passphrase over the control route; C10 the SSH agent supplies no
  authenticated requester facts and Session-tier keys skip per-request approval; C11 accept loops have no shared admission
  budget or handshake deadline and CXF commands read caller-named files before parsing; C12 memory and process protection
  is platform-dependent; C13 secret-bearing IPC uses ordinary buffers, `serde_json` and base64 copies and `PayloadBytes` has
  no clearing `Drop`. Source: `repos/mere/design_docs/archive_docs/2026-10-28/2026-10-21_custody_isolation_and_security_hardening_plan.md:95-115`.
- 2026-10-21: witnesses W1 to W4 assert the current weaknesses on purpose (a released key outlives lock; an admitted
  ordinary client approves a per-use SSH signature; lock reports success without a persistent marker; a delayed observer
  cannot learn of an intervening lock) and must fail at the unsafe assertion after repair while authorized controls
  succeed. Source: same file `:141-142,157-162`.
- 2026-10-21: the experiments owed. T01 a fake custodian is rejected before any secret is sent; T02 delivery held across
  lock, profile switch and revocation; T03 a suspended watcher across lock and restart must reauthorize; T04 SSH pending
  and cached approval across lock, expiry, policy change and forwarding (proposed default: invalidate on lock or generation
  change); T05 wrong user, app, profile, operation, namespace, target and UI role over each real transport; T06 real macOS
  lock, sleep, logout, reboot and crash restart; T07 same-user debugger, memory, root-file and helper-replacement attacks
  and dump policy, with a tracking-allocator positive control for IPC buffers; T08 malformed, oversized and replayed
  frames, floods and stalled holders; T09 crashes at every marker and passphrase-replacement boundary, power loss, old
  backups and freshness-ledger rollback; T10 a malicious-worker fixture cannot read roots, approve itself or restart into
  unattended authority. Source: same file `:164-175`.
- 2026-10-26: the ThinkPad refused SSH, so the custodian README's Linux receiving steps are unverified. Djinn's
  `embedded_reservoir_validation` test `recorded_situation_and_weather_survive_three_owners_and_refuse_tamper` fails the
  same way on plain main. The two broker tests and `custodian_resident` build socket paths from `TMPDIR` and fail on macOS
  with its default (`SUN_LEN`); run them with a short `TMPDIR`. Source: same file `:956-957,995-997,1027-1028,1032-1035`.
- 2026-10-22: a passing macOS primitive fixture authorizes no real-consumer migration; a production deployment preserves
  the signing and runtime account separation and repeats qualification with the actual custodian and consumer packages.
  Source: same file `:289-295`.

- 2026-12-04 (runtime, O-PC, and source at `ef90a65`): Signalman asked Djinn for custody and was
  told the wallet was absent. The custodian's data root held two catalog files
  (`castellan\profiles\default\...`) and nothing under `identity\` or `personas\`; the
  installed custodian (built 2026-11-04) refused `adopt --data-from` of Signalman's August wallet
  with "already holds a wallet or credential catalog". The source since `989cd80` did worse on the
  same case: `prior_state` read every held file the source lacked as one the source had retired,
  so a catalog alone made it skip the copy, and `adopt` printed "adopted N files" and told the
  owner to remove the remaining copies, which were the only ones. The source was left whole.
  D10's change judges only the kinds being brought, and treats a held file the source lacks as
  retired only when the root also holds every file the source still has
  (`src/wallet/adopt.rs`, `adopt_sealed.rs`, `src/tests/adopt_beside_tests.rs`). Not shown: the
  rebuilt custodian adopting on O-PC, and whether the service opens a wallet whose root is the
  owner's `vault-root.auto.json` before `wallet-root --action migrate`.

- 2026-12-04, the separate account. O-PC's installed custodian (2026-11-04 build) took the
  adopted wallet's eleven files and reported no wallet key once unlocked: the wallet's root is
  `vault-root.auto.json`, sealed by the owner's DPAPI, and the service runs as
  `NT SERVICE\djinn-custodian`. Read from `host.rs` `wallet_public_key` and castellan's
  `os_kek.rs`; the failure itself was seen only as Signalman's "the wallet is Locked or absent".
  `wallet-root --action migrate` would not have helped: its OS slot is DPAPI under whoever runs
  it. The account traces to the "Defaults" sentence, carried from Mere's hardening plan of
  2026-10-21 with the installer (`b4bce8b`); no ruling stood behind it (custody D11).
- 2026-12-04, redb. A custodian built from `13ba873` stopped at `start: remote-store-open`. The
  installed build links redb 2.6.3 and muniment 0.2.1; a fresh resolve gives redb 4.6.0 and
  muniment 0.3.0, which refuses redb-2 files. Versions read from the two executables' strings;
  the file itself was not read.

- 2026-12-23, H0, O-PC. What stood between the November service and a current pair on Windows.
  - *Startup.* A pipe read begun just after `shutdown_both` waited for good
    (`crates/custody-wire/src/transport/windows.rs`): `CancelIoEx` ends only what is already under
    way. Djinn opens and drops a client at every start to see whether a custodian answers
    (graphshell `custodian_launch.rs`, `reachable`), so it hung there. Fixed in `bea191f`.
  - *Adoption.* `adopt --from` flushed its staged copy through a read-only handle, which Windows
    refuses. The adoption tests were Unix-only. Fixed in `3607afa`, with a test that runs the binary
    on all three systems (`crates/djinn-custodian/tests/adopt.rs`).
  - *Old station passes.* A `device.cert` from before mere D239 holds its fields in declaration
    order. `load_carry_view` (`crates/castellan/src/view.rs`) fails whole on one, so the custodian's
    snapshot, Djinn's identity screens and its SSH certificate fail with it. The switch set one
    aside and Signalman was issued another for the same device. No reader was added.
  - *Wallet folder.* `RemoteHost` named none, so Signalman left its station identity pending
    (retinue `apps/signalman-desktop/src/station.rs`). Djinn names it since `b4b00c8` (D23).
  - *Permissions.* Djinn asked the owner only about an application it had no entry for (graphshell
    `door/app_broker.rs`). One that had outgrown its entry was refused without asking, as Turnstone,
    Signalman, Isocosm and Woodshed had. They were left out of the new settings, so each asks again.
    Graphshell `3d96d72f`, which is not in this build, also asks about an added route.
  - *Priority.* Task Scheduler starts a task below normal priority by default, and the custodian
    inherits it from Djinn. With other builds filling the processor, Djinn took 18 to 20 s to answer
    and a custody call passed its deadline. O-PC's task now starts at normal (5). Graphshell's
    `install-windows.ps1` took the default (7) until its `86e7aeaf`, which also installs the
    custodian.
  - *Lifetime.* The task's job forbids breakaway, so there the custodian should outlive Djinn's
    restarts but not the task or the sign-in (`custodian-ends-with-session` in Djinn's events).
    On 2026-12-25 it outlived Djinn's forced restart on O-PC. The rest was not exercised.
  - *Station radio.* A station needs a board on the `modem` channel. A V4 on its `node` channel does
    not acknowledge the host's radio profile, and the station fails with "did not report radio
    profile acknowledgement" (retinue `crates/tulle/src/direct_phy_serial/pump.rs`).

## Progress

- 2026-10-28: cut from the custody isolation, vault lock and Secret Service plans, with lane L4 of the ownership repair
  plan and the device resident plan's custody tiers; nothing new landed.

- 2026-11-03: custodian repository extraction is complete (dramatis_repo D14).
  The process, wire client, station-grant policy and native harness have their
  source homes in Dramatis. The Windows suite retains its two baseline
  OS-vault adoption failures; portable independence and Mere integration do
  not close this plan's deployment, signed receiving or operating-system gates.

- 2026-11-04: recorded the agreed unlock interface and root-authorized device
  approval as custody D1 and planned phase VL-U. Documentation only; runtime
  behavior and installed policies have not changed.
- 2026-11-04: custody D2 selects one week for elapsed unlock, idle and new remote
  grants. Applied the supported idle setting to O-PC's active resident; the
  other controls retain their explicit implementation and deployment gates.
- 2026-11-04: custody D3 makes the week fleet-wide for existing approved work.
  Implemented absolute custodian expiry and controls for renewal, sleep/clock
  changes and pending approval. Fleet receiving status is in the receipt.
- 2026-11-04: custody D4 coordinates root-persona prompts across networks.
  Added portable enrollment/approval records and a bounded target verifier
  with fixed-week and adversarial controls. Core execution, protected durable
  enrollment, a locked-state route and real O-PC/T-PC receiving remain open.
- 2026-11-04: O-PC's first extracted weekly receiver stopped after startup.
  Restored the exact previous executable and policy with a sustained Running
  check. Recovered four previously qualified Windows receiving fixes from
  Mere's historical custodian lane into their current Dramatis owners.
  The corrected receiver then passed native install, unlock and existing-key
  SSH to all seven remote fleet hosts. O-PC enforces the fixed week and its
  resident reloaded week-long idle with session/suspend locks disabled.
  Other hosts retain older residents: saved week-long idle is verified, but
  their absolute-expiry deployment and root-persona remote prompts remain open.
- 2026-11-04: integrated durable root/device enrollment and signed withdrawals
  with exact-petition remote consent, revocation-bound caching and duplicate-id
  refusal. This source slice leaves installed receiver binaries unchanged;
  network routing, approving UI and remote opening remain separate gates.
- 2026-11-04: added the public-only wire bridge, bounded pinned-SSH carrier,
  native delegation signer and explicit administrator activation tooling.
  Native O-PC activation, locked-state route and root self-enrollment passed.
  Both native unlocks, O-PC's signing guard and shared-root approval trust passed.
  Live network-consent execution and storage-opening integration remain open.
  T-PC also reloaded weekly idle with screen-lock/suspend triggers disabled after finite custody expiry was deployed.
- 2026-11-14: the macOS consent channel and data-protection Keychain envelope that
  H1 and H2 listed as outstanding are built as source with synthetic tests (rollout
  plan D11 and its Findings). Native Keychain and LocalAuthentication behaviour and
  the signed receiving run remain open.
- 2026-11-14: custody D7: castellan's OTP codes are TOTP only, generated by `totp-rs`; HOTP and
  Steam Guard generation and our HMAC and truncation code are gone, their stored items kept.
- 2026-12-04: custody D10: `adopt --data-from` carries a wallet into a root that holds only a catalog, and the reverse; a held
  catalog is no longer read as a finished adoption (Findings). Source and synthetic tests only; O-PC's custodian is not rebuilt.
- 2026-12-04: custody D11, D12 and D13 recorded. Deleted under D13: the push route (upgrade adapters,
  updater enrolment, fleet sign, send and operator scripts), the Windows policy-update and restore
  scripts, and the Linux and Windows installers with the system units. Nothing was built or run for
  it; no fleet machine was changed. H0 is unbuilt.
- 2026-12-06: D14 in Dramatis (custody D20, D21): the ssh agent, vault SSH slots, the signing-approval
  chain and remote approval are gone; the custodian mints user and host certificates; unlock is consent
  per generation; the credential catalog, its exporter (kept at tag save-credential-export-fixed) and
  chatelaine are gone; the custodian runs without a service manager under owner-profile paths with an
  in-process prompt; a resident started locked waits for Djinn's unlock. Synthetic tests only; no fleet
  machine changed. Graphshell's Djinn launcher, terminal unlock and certificate file are not built yet.
- 2026-12-06: custody D22 in Dramatis: polkit over D-Bus (`zbus_polkit`) without details, Landlock through
  the `landlock` crate with seccomp and the polkit helper gone, Djinn's grants in the binary with device keys,
  the client side derived on Linux and Windows, the KRL served as a spec. Type-checked on Linux, not run.
- 2026-12-12, H0, T-PC (Fedora 45). The Linux driver and process tests now check
  the wire's `Secrets` answer. The built-in policy releases Woodshed's session
  sealing secret and refuses the retired mesh author's key. With fresh profiles
  the custodian passed 135 library, one envelope and ten process tests, including
  adoption, disconnect and restart. The separately selected protected run
  started locked, enforced Landlock, unlocked, signed a lease, minted and
  checked an SSH certificate, refused an unattended delegation request
  (`consent-denied`) and locked again. An attended approval was not exercised.
  The owner requested isolated verification only. O-PC still uses the November
  service; installed profiles, settings and services were left alone.
- 2026-12-23, H0, O-PC. Switched from the November service to a Djinn and custodian built from main, both
  running as the owner. The vault and the wallet with its four personas were backed up, then adopted; one
  passphrase entry opens both. Install and adopt asked for no elevation; stopping the service and
  copying its state out did. Lock, unlock and the SSH certificate work. A Turnstone built on
  2026-12-22 opens the profile. Signalman was issued a station pass and its station opens on the T114
  at COM10. The service, its consent task, binaries and state are disabled and kept. Linux and macOS
  have not switched.
- 2026-12-25, H0, O-PC. Djinn moved to graphshell `42fa51cb`; the custodian of `3607afa` stays, so the
  persona document has no `shared-data` key there yet. This Djinn makes its own door key and doesn't use
  the custodian's `djinn-door` rule; the build it replaced, kept as the way back, does.
