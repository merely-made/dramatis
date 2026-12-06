# Djinn custodian

Status: H2 implemented, and since D14 H1 the custodian runs under the owner's account with no service manager. A production Djinn reaches the custodian and nothing else: Djinn links no castellan, opens no vault and opens no wallet file. An existing wallet moves into the custodian's state directory with `adopt --data-from`. The Linux and Windows builds type-check and run their library tests; the qualification steps below are still to run on those hosts. The in-process Windows Hello prompt and the OS-vault adoption are type-checked only. Production enablement waits on those runs and on the gaps in the [plan](../../design_docs/2026-10-28_custody_plan.md).

**2026-12-05 (custody D11, D20; D14 H1).** The custodian is a process under the owner's account, started by Djinn on demand and detached, so it outlives the resident. It binds its own endpoint, derived from the owner's account and the root under the owner's profile (`custody_wire::place`): nothing is registered with a service manager and nothing needs elevation. The Windows service and event-log code, the Linux systemd socket activation, the macOS launchd listener and the consent helper are gone. The custodian asks the owner itself (polkit, Windows Hello or macOS LocalAuthentication) and refuses a root signature where it has no desktop. Dramatis has no update system or account of its own: established tools used as intended (D13).

`djinn-custodian` is the independently launched process that opens Djinn's Castellan vault (custody isolation plan, §5). Only this process does the following:
- unlocks the vault and locks it;
- signs with its root or a root-derived key;
- derives epoch keys from the wallet and seals retained payloads;
- holds the credential catalog until it is exported (X2);
- answers SSH agent requests;
- releases reviewed derived keys, each with the root's attestation.

Djinn and every other client go through [`custody-wire`](../custody-wire) over authenticated local IPC and never link castellan.

## Shape

- [`custody-wire`](../custody-wire) implements the §5.6 contract once:
  - the peer principal comes from the OS connection: `SO_PEERCRED`, `getpeereid`, the macOS audit-token code signature, or the named-pipe token SID; a hello carries only a version and a nonce;
  - a session opens with the server instance, lock generation, granted scopes and limits;
  - each operation is typed and names its request id and expected generation;
  - consent decisions are made by the custodian's own prompt, for one digest, request and generation;
  - outcomes are typed, and a lost connection is `Unknown`;
  - lock and revocation are monotonic facts.

  Frames keep the Graphshell door's wire format, and their buffers clear on drop. The client verifies the custodian's OS identity before it sends a hello. H2 adds typed operations for the following:
  - derived keys of the persona or wallet root, attestations, derived signatures and public keys;
  - the public read model, profile intents, passphrase change, SSH import and vault commands;
  - wallet epochs, station grants and device revocation;
  - the wallet's public records, the persona index and the device roster, answerable while locked to a `snapshot` grant;
  - retained payloads;
  - the credential catalog.
- [`policy`](src/policy.rs): installed, deny-by-default, per-principal grants for profile, operation, namespace and consent.
  - A principal matched only by the desktop user's uid or SID cannot sign or release unattended outside declared development mode.
  - The `djinn-door` rule names exactly the open profile's two door keys, so every other `mere.graphshell` delegation key stays sign-only.
  - Djinn's grants live in the binary ([`policy::djinn_grants`](src/policy/djinn.rs)). The principal named `djinn` takes them; `custodian.json` never states them. On Linux and Windows `djinn` is implied from `owner`; on macOS the installer writes its signed matcher. Other entries are the owner's, each with its own grants. A file whose `djinn` entry carries grants, or that has a `consent` field, is in an old form: it is refused by name and left as it is, so move it aside and rerun `djinn-custodian setup`.
- [`host`](src/host.rs): Djinn's real passphrase vault behind Castellan's `PersonaeHost`.
  - Every start is locked. The first unlock builds the host on the configured or remembered profile and claims the credential catalog; later unlocks reopen it. A changed identity is refused.
  - Owner configuration `max_unlocked_seconds` defaults to 604800 (one week); `null` explicitly permits indefinite unlock. Activity, reconnect and duplicate unlock do not extend the fixed deadline. Expiry locks and invalidates the generation's approvals. A calendar fence covers sleep and rejects clock rollback because [Rust Instant suspend accounting varies by platform](https://doc.rust-lang.org/std/time/struct.Instant.html). Fleet deployment and native receiving remain separately qualified. Existing Windows installations can use [the bounded update script](../../support/update-week-policy-windows.ps1) with the reviewed binary hash; it preserves grants, backs up the existing files and requires native administrator elevation.
  - Nothing mints a profile, and an OS-sealed (DPAPI) vault must be migrated first (`adopt`, below).
- [`wallet`](src/wallet.rs): the wallet's acts and its public records, moved from Djinn unchanged in effect. The epoch derivation is pinned by a test against the epoch read directly. [`wallet::adopt`](src/wallet/adopt.rs) lists the wallet's files and carries them into a data root: same relative paths, same bytes, proved to open to the same wallet before the source copies go.
- [`agent`](src/agent.rs) (Unix) and [`agent_pipe`](src/agent_pipe.rs) (Windows): the SSH agent. Its socket or pipe admits only the owner (uid, or the client process's token SID), and only once the vault has opened. Per-use approvals become consent petitions.
- [`consent`](src/consent.rs), [`platform::hello`](src/platform/hello.rs) (Windows) and [`platform::macos::consent`](src/platform/macos/consent.rs): the prompts the custodian runs in its own session, as polkit `auth_self` on Linux, Windows Hello and macOS LocalAuthentication. A custodian with no desktop refuses.
- [`client_file`](src/client_file.rs) and [`setup`](src/setup.rs): the macOS client file and the old forms refused, and `djinn-custodian setup`, which writes the owner's configuration under `custody_wire::place`. A file in an old form (a service install's) is refused by name and left as it is.
- [`platform::macos::envelope`](src/platform/macos/envelope.rs) with Castellan's `AutoUnlockRootProvider`: the macOS data-protection Keychain envelope. The wallet's identity seed (and with it the records sealed under it) is sealed under a 32-byte root kept in a Keychain item, not a file; a missing item, entitlement or backend leaves the wallet locked and never mints a replacement.
- [`adoption`](src/adoption.rs): copies the profiles of Djinn's OS-rooted Windows vault into the custodian's passphrase vault.
- [`core`](src/core.rs): the state machine without I/O, driven by [`driver`](src/driver.rs) over any listener. Lock, unlock and revocation each advance one generation, cancel pending petitions and broadcast a fact. A lock reports separately whether memory locked, the drain finished and the barrier persisted.
- [`delegation`](src/delegation.rs): the signing consumer for Graphshell (`mere.graphshell`). It decodes an insigne delegation certificate or revocation, rebuilds it byte-for-byte, then checks the audience, the issuer and the scope key before signing inside custody.
- [`platform`](src/platform): one launcher, peer check and confinement recipe per OS.
- [`fixture`](src/fixture.rs) (feature `fixture`, never installed): a custodian served from a test's thread over a new synthetic vault, for Djinn's test suites and receipt hosts.

The `synthetic` module is the 2026-10-22 core behind the signed macOS receiving fixture's C ABI (`native-host`), kept so that harness still builds.

## Running

The consent mode is read at each start, not stored: Windows Hello and macOS LocalAuthentication are the `prompt` mode; on Linux the custodian asks polkit (`/usr/bin/pkaction --action-id com.merely.djinn.custody.petition`) whether the custody action is declared. Exit 0 means `polkit`; anything else means every petition is refused. `setup` prints the one-line install step when the action is not declared. A host still running the service-era custodian keeps its old action file, with the owner annotation the old custodian needs, until that install is removed; the step writes the same file name, so run it on such a host only with that host's move.

```sh
sudo install -m 644 crates/djinn-custodian/packaging/linux/com.merely.djinn.custody.policy.in /usr/share/polkit-1/actions/com.merely.djinn.custody.policy
```

```sh
djinn-custodian [--config PATH]                                     # serve the derived endpoint (macOS: the client file's)
djinn-custodian setup                                               # write the owner's configuration (Linux, Windows)
djinn-custodian init  [--config PATH]                               # new vault; passphrase twice on stdin
djinn-custodian adopt [--config PATH] --from DJINN-VAULT-DIR        # copy and reopen to the same identity
djinn-custodian adopt [--config PATH] --data-from DJINN-DATA-ROOT [--passphrase stdin]  # carry the wallet, then remove the copies there
djinn-custodian wallet-files --data-root DIR                        # the wallet's files, NUL-separated
djinn-custodian envelope-check [--config PATH]                      # macOS: the Keychain envelope's round trip
djinn-custodian wallet-root [--config PATH] --action ACTION         # the wallet's padlock (below)
```

Without `--config` the owner's configuration is read from `custody_wire::place::config_file`. The root is `%LOCALAPPDATA%/Merely/djinn-custodian` on Windows, `~/Library/Application Support/Merely/djinn-custodian` on macOS and `$XDG_STATE_HOME/djinn-custodian` (else `~/.local/state/djinn-custodian`) on Linux; `DJINN_CUSTODIAN_HOME` names another root.

### The wallet's padlock

The wallet's local root lives in `<data_root>/identity/wallet-root.padlock` (the [padlock profile](../../design_docs/2026-11-14_padlock_profile.md), custody D8 and D9). Its slots are the ways to open it: an OS slot (DPAPI on Windows, the Keychain envelope on macOS) and passphrase slots. Passphrases are read from stdin, never the command line.

```sh
djinn-custodian wallet-root --config PATH --action slots                              # kid and kind of each slot
djinn-custodian wallet-root --config PATH --action create                             # first run, no OS slot: passphrase twice
djinn-custodian wallet-root --config PATH --action migrate [--passphrase stdin]       # legacy root -> padlock, once
djinn-custodian wallet-root --config PATH --action seal-legacy [--with passphrase]    # raw legacy secrets -> sealed
djinn-custodian wallet-root --config PATH --action add-passphrase [--with passphrase] # new passphrase twice
djinn-custodian wallet-root --config PATH --action add-os [--with passphrase]
djinn-custodian wallet-root --config PATH --action change-passphrase                  # old, then new twice
djinn-custodian wallet-root --config PATH --action remove --kid KID
```

- **Windows.** A new wallet gets a padlock with a user-scope DPAPI slot. An existing wallet keeps its `vault-root.auto.json` until `--action migrate`, run as the owner; it moves the same root under a padlock, proves the wallet's records open under it, and only then removes the old file. Add a passphrase slot so the wallet can also open in `Prompt` mode.
- **macOS.** The same, with the KEK of the OS slot held as an item of the custodian's Keychain envelope; run in the owner's login session from the installed bundle, as for `envelope-check`.
- **Adopting a wallet with raw legacy secrets** (a seed Djinn kept as 32 raw bytes, from before custody D5): `adopt --data-from` seals them on the way, under the OS store or the envelope where there is one. Where there is none (Linux), it needs `--passphrase stdin`: a new padlock passphrase, typed twice, after any vault passphrase. It makes the custodian's padlock with that passphrase slot, seals each raw secret and reads it back, and only then removes Djinn's copies. Without the flag it refuses before copying anything. The wallet is never left adopted but unusable; a run killed part-way is finished or started again by running it again.
- **Raw secrets already in the custodian** (an adoption by an older custodian, or a wallet copied by hand): `wallet-root --action create`, then `--action seal-legacy --with passphrase` (or `--with os` where there is an OS store).
- **Linux.** No OS slot is wired. `--action create` makes a passphrase-only padlock, which `wallet-root` actions open. The serving custodian has no wire operation yet to unlock the wallet with a passphrase (a custody-wire change, not built), so on Linux the served wallet stays locked, as it did before the padlock.
- The padlock's passphrase is the padlock's, not the vault's: `init` and `adopt` set the vault's, and nothing tries one against the other. Step two of custody D9 joins them.
- Removing a slot is not revocation: a copy of the padlock file taken before still opens with it.

`adopt` takes either kind of Djinn vault. A passphrase vault (`vault.json`) is copied as it is and keeps its passphrase on stdin. A Windows OS-rooted vault (`auto-unlock-root.json`, no `vault.json`) can be opened only by its owner's own logon, so `adopt` runs as the owner, with the custodian stopped, refuses when the current user's SID is not `owner.windows_sid`, reads a new passphrase twice from stdin and writes every profile into a new passphrase vault, with the roster choice. It then proves the copy opens to the same profile and master public key. If Djinn left its persisted lock, unlock Djinn once first.

`--socket PATH` binds a Unix socket other than the derived endpoint. Installer: [macOS](install-macos.sh), run as the owner. The Linux and Windows installers, which made a separate account, are deleted (custody D13); on those hosts `djinn-custodian setup` writes the owner's configuration. Djinn finds the custodian by that file (`dramatis_resident::custodian::installed_path`) and derives the rest: the Unix socket `custody.sock` under the root, or the pipe `djinn-custodian-<owner SID>-<root hash>` (`custody_wire::place::derived_endpoint`), with the caller's own account as the server it expects. macOS keeps a client file, since its server is told by code signature. A Djinn harness build (`passphrase-fd`) never reads either. It reaches only a custodian named with `--custodian FILE`.

A start with no native box and no terminal to unlock with waits with identity pending: the resident gets the locked host. The owner unlocks with Djinn's own unlock command, which speaks `Operation::Unlock` to the custodian and so is the same principal as the resident. The custodian has no unlock command of its own.

### Revocation lists

The `krl` vault command serves the revocation spec as text and writes nothing (`--out` is refused with a message saying so): the custodian runs no program and creates no file. The caller compiles it on its own side. Save the spec and the CA's public key (the line `ca` prints for TrustedUserCAKeys), then run `ssh-keygen -k -s ca.pub -f revoked.krl spec.txt` and name `revoked.krl` in the host's `RevokedKeys`.

## Platform recipes and qualification

The custodian is the owner's own process on every OS. Its qualification on Linux and Windows is still to run on those hosts.

| OS | Launch and identity | Confinement before input | Verified here | Still to run on that host |
| --- | --- | --- | --- | --- |
| Linux | A process of the owner, started by Djinn. It binds its own 0600 socket under `$XDG_STATE_HOME/djinn-custodian`, and clients expect the owner's uid. | `no_new_privs`, not dumpable, `RLIMIT_CORE` 0, and Landlock through the `landlock` crate, applied while the process has one thread. Landlock ABI 6 is required in protected mode and the run refuses unless it is fully enforced: state read-write, config read-only, no exec, no TCP, abstract sockets and signals scoped, and pathname socket lookups denied where the kernel has ABI 9. There is no syscall filter. polkit `auth_self` consent is a `CheckAuthorization` call over D-Bus (`zbus_polkit`) on a system-bus socket connected before confinement. Its subject is the requester's `SO_PEERPIDFD` process handle and uid, with no details, and a deadline sends `CancelCheckAuthorization`. It needs polkit 124 and a kernel with `SO_PEERPIDFD` (6.5); with neither, no pidfd, no agent in the session or a lost bus it refuses. | `x86_64-unknown-linux-gnu` type-check of the crate and its tests | Linux steps (confinement, polkit prompt, a start from an SSH login) |
| macOS | A process of the owner, started by Djinn from the signed bundle (`djinn-custodian.app`), or at login by an optional user LaunchAgent. It binds its own 0600 socket under `~/Library/Application Support/Merely/djinn-custodian`. Both ends of the custody socket identify each other by team and identifier through the socket's audit token. | Deny-attach and no core files. Protected mode refuses to run without a valid hardened-runtime signature lacking `get-task-allow`, and without the data-protection Keychain envelope (the wallet's sealing root is a Keychain item under the bundle's access group). Consent is the custodian's own LocalAuthentication prompt. | Process, socket and H2 tests; the unsigned negative control for signed peers; the envelope's seal, refusal and downgrade controls with an in-memory root provider | Signed install and receiving run (macOS steps); the native Keychain item and LocalAuthentication prompt on a signed host |
| Windows | A process of the owner, started by Djinn, serving the pipe named `djinn-custodian-<owner SID>` under the pipe namespace. The pipe's protected DACL admits only the owner, and the client requires the owner's SID as the pipe server. Consent is the custodian's own Windows Hello prompt, made in the owner's desktop session; with no visible window station (a start from an SSH logon) it refuses. | Extension points, dynamic code, and remote or low-label image loads disabled. Whether Windows Hello's prompt runs under those policies is for the Windows run to show. | `x86_64-pc-windows-gnu` type-check of the crate and its tests. The policy and adoption copy run on macOS against Windows-shaped peers. | Windows steps below (o-pc) |

**macOS** (install into the vault owner's existing login):
1. Obtain the signed release from the publisher. To produce a release, the publisher runs `build-macos.sh IDENTITY TEAM PROFILE OUT-DIR` on its signing host. The script builds `djinn-custodian.app` with identifier `com.merely.djinn.custodian`, hardened runtime, the `TEAM.com.merely.djinn.custodian` Keychain access group and a matching Developer ID profile. The publisher signs Djinn as `com.merely.djinn`.
2. From the vault owner's login, run `./install-macos.sh SIGNED-APP TEAM DJINN_TEAM SERVER_CERT_SHA1 DJINN_CERT_SHA1`, with no `sudo`. The installer verifies the signatures, hardened runtime, entitlement and absence of `get-task-allow`. It writes the bundle, the owner's configuration (the `djinn` entry's signed matcher, no grants) and client file and an optional user LaunchAgent (not loaded) under the owner's `~/Library`. It leaves existing files and vault data in place.

The custodian's signed principals and the client file's server expectation carry
`certificate_sha1` alongside the team and identifier. The native transport observes
the peer's leaf certificate through its audit token, and both admission checks
require the configured certificate. A different Apple signing key from the same
team cannot substitute for the release key on the custody connection. Protected Keychain configurations
refuse signed principals without a certificate pin. Development signing keys can
remain with Xcode. On publisher machines that also run Djinn, H1-F1 checks
whether an unrelated process can use the release key unattended. That check
applies to the publisher's signing setup. Installing a release or joining the
mesh uses the person's existing login and the publisher's signed release.

This pins custody connections. The data-protection Keychain separately admits
applications through provisioned access groups. A developer team's ability to
issue another profile for that group is not removed by a socket certificate
pin. Treat profile issuance as a separate signing authority when assessing H1.

An installation made by an earlier build (root-owned files under `/Library`, a
second consent agent, a client file with an `agent` field, a configuration with
`"consent": "channel"`) is not read: this build refuses each by name and leaves
it as it is. Run the installer for the new shape and `adopt` the vault, and keep
the prior installation until native consent passes.

3. In USER's own login session first run `djinn-custodian envelope-check --config ...` from the installed bundle: it stores, reads back and removes a throwaway Keychain item under the custodian's group, so a missing provisioning profile or entitlement shows here and not at the first wallet. Then run the printed `init` or `adopt --from VAULT-DIR --data-from DJINN-DATA-ROOT`. The Keychain item is opened only by the signed bundle with its access group, so the binary run from anywhere else never touches the item. Adopting a legacy wallet seals its raw identity seed under the envelope before Djinn's copy is removed.
4. Check there that a production `djinn` reaches the custodian, that other principals are denied, that a killed custodian leaves the identity pending, and that `djinn` does not link castellan (the removed Linux recipe's steps 3, 4, 6 and 7, in history). An unsigned or differently signed peer must be refused at both ends. Also check, as USER: the unsigned or ad hoc copy of the binary gets no Keychain item (`OSStatus -34018` or `-25300`), `security find-generic-password` finds no item under the custodian's group, and the identity seed file is no longer 32 raw bytes.
5. Consent: after an unlock, use a grant. The system's own authentication dialog (Touch ID or the account password) must name the principal and the operation. Approving once per generation must succeed; cancel and a timeout must refuse; a custodian started with no GUI login must refuse.

The consent prompt is LocalAuthentication's `deviceOwnerAuthentication`, the macOS counterpart of polkit's `auth_self` and Windows Hello: the OS validates presence and a message box is never consent. It runs in the custodian's own process, so no other process of the owner stands between the dialog and the decision.

## Negative controls and H2 tests (CI, no GUI)

The controls are in these files:
- [`src/tests.rs`](src/tests.rs), [`src/tests/driver_tests.rs`](src/tests/driver_tests.rs), [`src/tests/h2_tests.rs`](src/tests/h2_tests.rs), [`src/tests/wallet_tests.rs`](src/tests/wallet_tests.rs) and [`tests/process.rs`](tests/process.rs);
- on Djinn's side, [`custodian_client`](../tests/custodian_client.rs), [`quarantine_review`](../tests/quarantine_review.rs) and [`cxf_import`](../tests/cxf_import.rs);
- [`custodian_resident`](../tests/custodian_resident.rs), which runs the real resident and is ignored by default.

They cover:
- a wrong profile, an adjacent namespace, a mislabelled audience and an arbitrary-bytes signing oracle, each refused;
- a decision with the wrong digest, request or generation is refused, and one petition takes one decision;
- a lock during a pending petition invalidates it, and a barrier failure degrades the lock without unlocking;
- a stale instance or generation is refused, and revocation closes sessions and refuses readmission;
- the handshake deadline, connection budgets and consent expiry;
- custodian loss is `Unknown`, and a restart is locked with a fresh instance;
- adoption keeps the identity and leaves the source untouched;
- an adopted wallet is byte for byte the original: the seed's public key, the epoch derivations (public-only, bound and unbound), the persona index and the roster are identical across a cold reopen, the custodian's files are `0600` in `0700` directories, and nothing of the wallet or catalog stays in Djinn's root, though Djinn's own files do;
- an adoption that cannot proceed changes nothing: no wallet, an occupied custodian root, an overlap, a symlink, a copy that cannot be made, and a source file that changed after it was carried;
- the wallet's public records are disclosed over the wire while locked and only to a `snapshot` grant, with no seed or secret file in the answer, and a custodian process serves them from an adopted wallet;
- the custodian with no flags binds the endpoint derived from the root, `setup` writes the owner's files once and keeps them, and a service-era configuration is refused by name;
- Djinn never falls back to a vault of its own when the custodian is locked or gone;
- each H2 operation answers from the vault or wallet opened directly, and is refused without its grant or while locked;
- the epoch derivation is the one Djinn made;
- the door rule releases exactly the open profile's door keys, and Djinn's own door function agrees with it;
- a start with no box and no terminal returns the locked host inside the non-interactive limit, and an unlock from another process opens it ([`dramatis-resident/tests/locked_start.rs`](../dramatis-resident/tests/locked_start.rs));
- a sealed-record vault round-trips into a passphrase vault with its slots and roster choice, and an existing vault is never replaced ([`src/adoption.rs`](src/adoption.rs));
- Djinn's lock holders forget their keys on a custodian lock and re-derive through it on unlock;
- quarantine review and CXF import go through the custodian's catalog behind Djinn's native consent.

Landlock confinement needs a Linux host, so it is checked there (the Linux steps above): a protected start refuses unless Landlock is fully enforced, and unrelated files and config writes stay denied. Linux confines the vault and optional data root separately, without
granting their common parent.
