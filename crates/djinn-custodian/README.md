# Djinn custodian

Status: H2 implemented. The custodian holds Castellan's resident host, the wallet, the credential catalog and the SSH agent, and a production Djinn reaches all of them through it: Djinn links no castellan, opens no vault and opens no wallet file. An existing wallet and catalog move into the custodian's state directory with `adopt --data-from`. The H1 and H2 tests pass on macOS. Linux and Windows builds type-check; their qualification steps below are still to run on those hosts. Everything Windows-specific (the consent helper, the OS-vault adoption and the agent pipe) is type-checked only: the Windows steps below, on o-pc, are its qualification. Production enablement waits on those runs and on the gaps in the [plan](../../design_docs/2026-10-28_custody_plan.md).

`djinn-custodian` is the independently launched process that opens Djinn's Castellan vault (custody isolation plan, §5). Only this process does the following:
- unlocks the vault and locks it;
- signs with its root or a root-derived key;
- derives epoch keys from the wallet and seals retained payloads;
- reviews and imports credentials;
- answers SSH agent requests;
- releases reviewed derived keys, each with the root's attestation.

Djinn and every other client go through [`custody-wire`](../custody-wire) over authenticated local IPC and never link castellan.

## Shape

- [`custody-wire`](../custody-wire) implements the §5.6 contract once:
  - the peer principal comes from the OS connection: `SO_PEERCRED`, `getpeereid`, the macOS audit-token code signature, or the named-pipe token SID; a hello carries only a version and a nonce;
  - a session opens with the server instance, lock generation, granted scopes and limits;
  - each operation is typed and names its request id and expected generation;
  - consent decisions are accepted only from the trusted channel, for one digest, request and generation;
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
  - A principal matched only by the desktop user's uid or SID cannot sign or release unattended, or act as the consent channel, outside declared development mode.
    The one exception is Windows' `windows-image` matcher, which pins the consent helper to the installed executable and allows it a status grant only.
  - The `djinn-door` rule names exactly the open profile's two door keys, so every other `mere.graphshell` delegation key stays sign-only.
  - Djinn's installed grants are one template, [`packaging/djinn-grants.json.in`](packaging/djinn-grants.json.in), with the consent filled in per OS.
- [`host`](src/host.rs): Djinn's real passphrase vault behind Castellan's `PersonaeHost`.
  - Every start is locked. The first unlock builds the host on the configured or remembered profile and claims the credential catalog; later unlocks reopen it. A changed identity is refused.
  - Owner configuration `max_unlocked_seconds` defaults to 604800 (one week); `null` explicitly permits indefinite unlock. Activity, reconnect and duplicate unlock do not extend the fixed deadline. Expiry locks and invalidates the generation's approvals. A calendar fence covers sleep and rejects clock rollback because [Rust Instant suspend accounting varies by platform](https://doc.rust-lang.org/std/time/struct.Instant.html). Fleet deployment and native receiving remain separately qualified. Existing Windows installations can use [the bounded update script](../../support/update-week-policy-windows.ps1) with the reviewed binary hash; it preserves grants, backs up the existing files and requires native administrator elevation.
  - Nothing mints a profile, and an OS-sealed (DPAPI) vault must be migrated first (`adopt`, below).
- [`wallet`](src/wallet.rs) and [`credentials`](src/credentials.rs): the wallet's acts, its public records and the credential catalog's operations, moved from Djinn unchanged in effect. The epoch derivation is pinned by a test against the epoch read directly. [`wallet::adopt`](src/wallet/adopt.rs) lists the wallet's files and carries them into a data root: same relative paths, same bytes, proved to open to the same wallet before the source copies go.
- [`agent`](src/agent.rs) (Unix) and [`agent_pipe`](src/agent_pipe.rs) (Windows): the SSH agent. Its socket or pipe admits only the owner (uid, or the client process's token SID), and only once the vault has opened. Per-use approvals become consent petitions.
- [`helper`](src/helper.rs), [`platform::hello`](src/platform/hello.rs) (Windows) and [`platform::macos::consent`](src/platform/macos/consent.rs): the consent channel. `djinn-custodian consent` runs in the owner's session and puts each petition to the owner through Windows Hello, or on macOS through LocalAuthentication; see the platform rows below.
- [`platform::macos::envelope`](src/platform/macos/envelope.rs) with Castellan's `AutoUnlockRootProvider`: the macOS data-protection Keychain envelope. The wallet's identity seed (and with it the records sealed under it) is sealed under a 32-byte root kept in a Keychain item, not a file; a missing item, entitlement or backend leaves the wallet locked and never mints a replacement.
- [`adoption`](src/adoption.rs): copies the profiles of Djinn's OS-rooted Windows vault into the custodian's passphrase vault.
- [`core`](src/core.rs): the state machine without I/O, driven by [`driver`](src/driver.rs) over any listener. Lock, unlock and revocation each advance one generation, cancel pending petitions and broadcast a fact. A lock reports separately whether memory locked, the drain finished and the barrier persisted.
- [`delegation`](src/delegation.rs): the signing consumer for Graphshell (`mere.graphshell`). It decodes an insigne delegation certificate or revocation, rebuilds it byte-for-byte, then checks the audience, the issuer and the scope key before signing inside custody.
- [`platform`](src/platform): one launcher, peer check and confinement recipe per OS.
- [`fixture`](src/fixture.rs) (feature `fixture`, never installed): a custodian served from a test's thread over a new synthetic vault, for Djinn's test suites and receipt hosts.

The `synthetic` module is the 2026-10-22 core behind the signed macOS receiving fixture's C ABI (`native-host`), kept so that harness still builds.

## Running

```sh
djinn-custodian --config /etc/djinn-custodian/USER.json            # listeners from systemd/launchd
djinn-custodian init  --config PATH                                 # new vault; passphrase twice on stdin
djinn-custodian adopt --config PATH --from DJINN-VAULT-DIR          # copy and reopen to the same identity
djinn-custodian adopt --config PATH --data-from DJINN-DATA-ROOT [--passphrase stdin]  # carry the wallet and catalog, then remove the copies there
djinn-custodian wallet-files --data-root DIR                        # the wallet's and catalog's files, NUL-separated
djinn-custodian envelope-check --config PATH                        # macOS: the Keychain envelope's round trip
djinn-custodian consent --client PATH                               # Windows and macOS: the consent helper
djinn-custodian wallet-root --config PATH --action ACTION           # the wallet's padlock (below)
```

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
- **Linux.** No OS slot is wired: the custodian runs as a system service with no session bus. `--action create` makes a passphrase-only padlock, which `wallet-root` actions open. The serving custodian has no wire operation yet to unlock the wallet with a passphrase (a custody-wire change, not built), so on Linux the served wallet stays locked, as it did before the padlock.
- The padlock's passphrase is the padlock's, not the vault's: `init` and `adopt` set the vault's, and nothing tries one against the other. Step two of custody D9 joins them.
- Removing a slot is not revocation: a copy of the padlock file taken before still opens with it.

`adopt` takes either kind of Djinn vault. A passphrase vault (`vault.json`) is copied as it is and keeps its passphrase on stdin. A Windows OS-rooted vault (`auto-unlock-root.json`, no `vault.json`) can be opened only by its owner's own logon, so `adopt` runs as the owner from an elevated prompt with the service stopped, refuses when the current user's SID is not `owner.windows_sid`, reads a new passphrase twice from stdin and writes every profile into a new passphrase vault, with the roster choice. It then proves the copy opens to the same profile and master public key. If Djinn left its persisted lock, unlock Djinn once first.

`--socket PATH` binds the custody socket directly, plus `vault.agent_endpoint` when configured. It is refused outside development mode. Installers: [Linux](install-linux.sh), [macOS](install-macos.sh), [Windows](install-windows.ps1). Djinn finds an installed custodian through a client file the desktop user cannot write (`djinn::custodian::installed_path`); the file also names the agent socket for Djinn's status. A Djinn harness build (`passphrase-fd`) never reads the installed file. It reaches only a custodian named with `--custodian FILE`.

### Upgrade an installed Linux custodian

On O-PC, run [the fleet signing command](../../support/sign-djinn-fleet-release.ps1)
against the package, generate `luggage.json` with `luggage-manifest`, then run
the same signing command against the manifest. The Windows user profile on O-PC
holds the dedicated publisher's private key and its DPAPI-protected passphrase.
Enroll only the publisher's public key in the target's Luggage policy.

The pilot uses a separate SSH update key held by the O-PC Djinn agent. If
the resident key-creation command is unavailable, run
[the local OpenSSH import helper](../../support/new-djinn-fleet-operator.ps1)
in an O-PC terminal. Give the target administrator the resulting
`operator.pub` along with the receiver, upgrade adapter, local policies,
and checked SHA-256 list.
[The enrollment script](packaging/linux/enroll-fleet-updater.sh) takes the
staging directory and the SHA-256 of that list. It installs the dedicated
`djinn-updates` account and checks the effective OpenSSH configuration
before reloading sshd. Run it once as the target administrator to create the
empty protected feed.

The account serves every Luggage product through one dispatcher (Graphshell's
long-runs plan, D38). Its forced command runs the receiver with `--policies
/etc/luggage/products.d --default djinn`. Each product's policy is listed there
as `<product>.json`. The custodian's entry links to `/etc/luggage/djinn.json`,
so its lock and feed stay where they were. A client names a product as its SSH
command. The send command below names none, so it reaches the custodian. For a
host enrolled before the dispatcher, first install a receiver that takes
`--policies` with the replacement command below. Then run
[the redirect command](packaging/linux/redirect-fleet-updater.sh) as
administrator with that receiver's SHA-256 (macOS:
[packaging/macos/redirect-fleet-updater.sh](packaging/macos/redirect-fleet-updater.sh)).
It lists the custodian, switches sudo and sshd to the dispatcher, checks the
effective configuration, and restores the old command if any step fails.

For an enrolled host with the original digest-only receiver, run
[the receiver replacement command](packaging/linux/replace-fleet-receiver.sh)
as administrator with the verified replacement and the old and new SHA-256
digests. It takes the updater lock, swaps the executable atomically, and
retains the previous executable for recovery.

On O-PC, install the Windows `luggage-ssh-publish.exe` in
`%LOCALAPPDATA%\Djinn\bin`. The [send command](../../support/send-djinn-fleet-release.ps1)
publishes the signed bundle and triggers installation from PowerShell 7.4 or later.

```powershell
./support/send-djinn-fleet-release.ps1 -Device S-PC -ReleaseDirectory $releaseDirectory -OperatorPublicKey $operatorPublicKey
```

Pass each enrolled SSH host alias in `-Device` to run the same signed
release across multiple machines.

Install [the upgrade adapter](upgrade-linux.py) as
`/usr/local/libexec/djinn-custodian-upgrade`, owned by root and executable.
Point the target's Luggage policy at that path. The administrator writes
`/etc/djinn-custodian/upgrade.json` with the owner, baseline release version
and SHA-256 of the exact installed binary.

```json
{
  "owner": "markik",
  "baseline_version": "0.0.1",
  "baseline_sha256": "<SHA-256 of /usr/local/libexec/djinn-custodian>"
}
```

Luggage verifies the signed manifest and artifact for
`djinn-custodian-linux-x86_64` before handing the raw ELF on stdin to
`install VERSION`. The adapter accepts a single configured custodian instance
with an active service and socket. It preserves the existing executable's
SELinux label and uses the existing unit to start the replacement as the
custodian service account. Success requires the new executable inode in the
running process and the original relay authority and identity from
`djinn-approval relay`. A failed or interrupted swap restores the previous
binary. The adapter retains one previous binary in
`/usr/local/libexec/.djinn-custodian-upgrade/`.

This route is for binary upgrades compatible with the installed unit,
client, helper, and on-disk format. The separate [custody plan](../../design_docs/2026-10-28_custody_plan.md)
covers vault and wallet migrations. A service restart can leave the vault
locked. The owner can unlock through Djinn after the service is healthy.

### Upgrade an installed macOS custodian

Build the bundle from the signing login with `DJINN_CUSTODIAN_ONLY=1` and set
`DJINN_BUNDLE_VERSION` to the release version. Package `djinn-custodian.app`
at the root of a gzip tar archive. Sign the archive and its Luggage manifest
on O-PC using the fleet signing command above. The Intel target is
`djinn-custodian-macos-x86_64`, with the `external` format.

The [macOS enrollment script](packaging/macos/enroll-fleet-updater.sh) uses the
same staged files and SHA-256 list as Linux, with the
[macOS adapter](upgrade-macos.py) as `djinn-custodian-upgrade`. Its `upgrade.json`
names the GUI owner, Developer ID team, architecture and certificate SHA-1
in `owner`, `team`, `arch` and `certificate_sha1`. The script installs the
hidden `_djinnupdates` service account with the restricted public-key command.
Select it with `-User _djinnupdates` and pass the archive name with
`-ArtifactName` to the O-PC send command.

The adapter verifies the Developer ID signature, signed bundle version and
Keychain entitlement, exchanges the bundle atomically and restarts the
launchd jobs in the owner's GUI domain. A failed start restores the previous
bundle. The owner can unlock in Djinn once launchd is healthy.

The installers point `vault.data_root` at the custodian's own state directory, so a wallet and catalog created there are the custodian's alone, and Djinn gets the wallet's public records (the persona index and the device roster) through the `WalletPublic` operation rather than from a file.

`adopt --data-from DIR` moves an existing wallet and catalog out of Djinn's data root (the directory holding `identity/` and `castellan/`). `--from` and `--data-from` may be given together or alone. `--data-from` carries every file of the wallet, secret and public, and the catalog, byte for byte at the same relative paths. It checks that the copy holds the same seed, persona index, roster and manifests, then removes the copies in `DIR`. It refuses a root that already holds what it brings (a second wallet, or a second catalog), an overlap, and any symlink; a root that holds only a catalog takes a wallet, and one that holds only a wallet takes a catalog, with what was there left as it is (custody D10). If a copy cannot be removed, or changed after it was carried, it stays, adopt names it and exits non-zero. Pass the owner's data root as the last installer argument: `install-linux.sh USER BINARY [DJINN-VAULT-DIR|-] [DJINN-DATA-ROOT]`. The macOS installer moves no data; run `adopt --data-from` in the owner's own login session afterwards (macOS steps below).

## Platform recipes and qualification

| OS | Launch and identity | Confinement before input | Verified here | Still to run on that host |
| --- | --- | --- | --- | --- |
| Linux | systemd system service `djinn-custodian@USER` under account `djinn-custodian-USER`. It is socket-activated: pid 1 owns the 0600 sockets `custody` and `agent` (`djinn-custodian-agent@USER.socket`), so clients expect uid 0. State lives in `/var/lib/djinn-custodian/USER`. | `no_new_privs`, not dumpable, `RLIMIT_CORE` 0, Landlock and a seccomp allowlist. Landlock ABI 6 is required in protected mode: state read-write, config read-only, no exec, no TCP, abstract sockets and signals scoped. polkit `auth_self` consent runs from a helper forked before confinement. The agent's runtime starts after confinement. | `x86_64-unknown-linux-gnu` type-check of the crate and its tests (`ring`'s C under a stub compiler; nothing linked) | Linux steps 1–8 below |
| macOS | launchd agent adopting its launchd sockets `custody` and `agent`, from a signed bundle (`djinn-custodian.app`). Both ends of the custody socket identify each other by team and identifier through the socket's audit token. Consent is a second launchd agent, the same program signed as `com.merely.djinn.custodian.consent`, admitted as the channel by that signature. | Deny-attach and no core files. Protected mode refuses to run without a valid hardened-runtime signature lacking `get-task-allow`, and without the data-protection Keychain envelope (the wallet's sealing root is a Keychain item under the bundle's access group, opened only from the root-owned installation). | Process, socket and H2 tests; the unsigned negative control for signed peers; the signed-helper channel over real sockets with signature-shaped peers; the envelope's seal, refusal and downgrade controls with an in-memory root provider | Signed install and receiving run (macOS steps); the native Keychain item and LocalAuthentication prompt on a signed host |
| Windows | SCM service under `NT SERVICE\djinn-custodian` on pipe `\\.\pipe\djinn-custodian-<owner SID>`. The pipe's protected DACL admits only the owner, and the client requires the service SID as the pipe server. The SSH agent has its own pipe, `\\.\pipe\djinn-custodian-<owner SID>-agent` (or `vault.agent_endpoint`), with the same DACL; a connection is admitted only from the owner's token and once the vault has opened. Consent comes from a helper (`djinn-custodian consent`) that the installer registers to run as the owner at logon. The policy matches it by the installed executable's path (`windows-image`) and lets it decide petitions and nothing else. It asks the owner through Windows Hello, and any unavailability, cancel or error is a refusal. | Extension points, dynamic code, and remote or low-label image loads disabled (the service only; the helper is not confined) | `x86_64-pc-windows-gnu` type-check of the crate and its tests (as for Linux). The policy, helper loop, reconnect and adoption copy run on macOS against Windows-shaped peers. | Windows steps below (o-pc) |

**Linux** (on the Fedora ThinkPad, kernel with Landlock ABI ≥ 6):
1. Build there: `cargo +1.99.1 test --locked -p djinn-custodian -p custody-wire`, then Djinn's `custodian_client`, `quarantine_review` and `cxf_import` tests. The process tests run unconfined there; confinement runs in development (logging) mode.
2. Install: `sudo ./install-linux.sh markik target/release/djinn-custodian ~/.local/share/djinn/vault ~/.local/share/mere` (the last argument is the directory holding `identity/` and `castellan/`: the family root `~/.local/share/mere`, or Djinn's own data root if `--data-root` named one; `djinn-custodian wallet-files --data-root DIR` lists what a directory holds. The owner's account pipes those files to the custodian's account, which removes its staged copy after proving them, then the owner removes the originals). Check that `systemctl status djinn-custodian@markik.socket djinn-custodian-agent@markik.socket` both listen.
3. Start once with `"development": true` in `/etc/djinn-custodian/markik.json`. Run the production `djinn` (default features) and exercise:
   - start and unlock, door admission and personal sync;
   - a Knot reopen after lock, a payload seal and a quarantine review;
   - `ssh-add -L` with `SSH_AUTH_SOCK=/run/djinn-custodian/markik-agent.sock`.

   Read `journalctl -k | grep audit` for any seccomp `SECCOMP_RET_LOG` hits, and add only the calls that were really needed. Then turn development off and repeat with the filter enforcing.
4. As `markik`, each of these must be denied:
   - reading `/var/lib/djinn-custodian/markik`;
   - `ptrace` on the custodian, and reading its `/proc/PID/mem`;
   - connecting to either socket as another user;
   - squatting a socket path;
   - replacing the units or the config.
5. polkit consent:
   - each grant Djinn uses prompts once per generation, and a guest delegation prompts every time;
   - a per-use SSH key prompts on each signature;
   - cancel must refuse;
   - each prompt must name the requesting process.

   Count the prompts after an unlock and record them; that count is the cost of the same-user posture.
6. Kill the custodian. Djinn must report the identity pending, with its holders locked and its doors refusing new sessions. After a restart the custodian must be locked with a fresh instance.
7. Confirm that `djinn` (default features) does not link castellan: `cargo tree --locked -p mere-resident -e normal -i castellan` from Mere must fail.
8. Check the wallet at rest. Before the install, note Djinn's wallet public key, a persona UUID, and one epoch-derived result (a Knot reopen). After it:
   - Djinn's data root holds no `identity/` and no `castellan/`, and no `private-epoch-bridge.json` or `wallet.json` under `personas/*/`;
   - `/var/lib/djinn-custodian/markik/data` holds them, each file `0600` in `0700` directories, and step 4 denies `markik` reading it;
   - after the unlock, Djinn's status shows the same wallet public key and persona, the resident reservoir opens that persona (it takes the sole persona from the custodian), and the Knot reopen and payload unseal of step 3 still read the content made before the move;
   - `systemctl stop djinn-custodian@markik.socket` followed by a restart reproduces all of it from the custodian's files alone.

**macOS** (install into the vault owner's existing login):
1. Obtain the signed release from the publisher. To produce a release, the publisher runs `build-macos.sh IDENTITY TEAM PROFILE OUT-DIR` on its signing host. The script builds `djinn-custodian.app` with identifier `com.merely.djinn.custodian`, hardened runtime, the `TEAM.com.merely.djinn.custodian` Keychain access group and a matching Developer ID profile. It also builds the consent helper as `com.merely.djinn.custodian.consent` without entitlements. The publisher signs Djinn as `com.merely.djinn`.
2. From the vault owner's login, run `sudo ./install-macos.sh USER SIGNED-APP SIGNED-HELPER TEAM DJINN_TEAM SERVER_CERT_SHA1 DJINN_CERT_SHA1`, with `USER` set to that login. The installer verifies the signatures, hardened runtime, entitlement and absence of `get-task-allow`. It installs root-owned files, the consent channel, Djinn's grants and the two launchd agents. It leaves vault data in place.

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

When migrating an existing installation, replace the custodian, consent helper,
resident, client file and custodian policy together. Older clients reject the
new field, and the new protected custodian rejects an unpinned policy. Preserve
the vault and credential data, and retain a rollback of the prior cohort and
policies until native consent and SSH identity continuity pass.

`packaging/macos/replace-fleet-cohort.py STAGE CHECKSUM_SHA256` performs that
administrator migration. STAGE contains `cohort.tar.gz` (the app, helper and
resident), the new `djinn-custodian-upgrade` adapter and `SHA256SUMS` naming
those two files. Pin the checksum list's digest in the administrator launcher.
The script verifies the release certificate, architecture, profile and advancing
bundle version, saves a compressed rollback, and preserves existing grants and
vault data. It restores the prior cohort if configuration validation or restart
fails. After native consent and identity checks, `replace-fleet-cohort.py accept`
records acceptance and clears that generated rollback. Normal app updates then
continue through the protected Luggage feed.

3. In USER's own login session first run `djinn-custodian envelope-check --config ...` from the installed bundle: it stores, reads back and removes a throwaway Keychain item under the custodian's group, so a missing provisioning profile or entitlement shows here and not at the first wallet. Then run the printed `init` or `adopt --from VAULT-DIR --data-from DJINN-DATA-ROOT`. The custodian opens the Keychain only from the root-owned installation, so the binary run from anywhere else, or with another configuration, never touches the item. Adopting a legacy wallet seals its raw identity seed under the envelope before Djinn's copy is removed.
4. Repeat Linux steps 3, 4, 6 and 7 there. An unsigned or differently signed peer must be refused at both ends. Also check, as USER: the unsigned or ad hoc copy of the binary gets no Keychain item (`OSStatus -34018` or `-25300`), `security find-generic-password` finds no item under the custodian's group, and the identity seed file is no longer 32 raw bytes.
5. Consent: after an unlock, use a grant. The system's own authentication dialog (Touch ID or the account password) must name the principal and the operation. Approving once per generation must succeed; cancel and a timeout must refuse; with `djinn-custodian-consent` stopped, a petition must wait and then refuse, and the agent must come back after logout and login. A copy of the helper signed with another identifier must not be admitted as the channel.

The consent channel is LocalAuthentication's `deviceOwnerAuthentication`, the macOS counterpart of polkit's `auth_self` and Windows Hello: the OS validates presence and a message box is never consent. The helper is a code-signed principal, not "some process of the user": another process of the owner can run the installed helper but cannot answer for it. What it shares with Windows is the same-user posture of its dialog host, which the receiving run must record.

**Windows** (o-pc):
1. Run `cargo +1.99.1 test --locked -p djinn-custodian -p custody-wire`, then `.\install-windows.ps1 -User mark_ -Binary target\release\djinn-custodian.exe`.
2. Check that `sc.exe qsidtype djinn-custodian` reports unrestricted, and that `icacls` on the state directory admits only the service SID, SYSTEM and Administrators.
3. As the user, the state files and the service configuration must be unreadable and unwritable. A second local account must not open either pipe, and Djinn must refuse a pipe served by any other process. Djinn must also connect at all: the service identifies a client by opening its process (`OpenProcess` for query rights, then its token and image path), which the owner's default process ACL may refuse to a virtual service account. If it does, `accept` fails and no client is admitted; the token SID can then be read by impersonating the client at identification level, but its image has no such route, so the helper's image pin needs another source.
4. Adopt Djinn's vault. Close Djinn, unlock it once, stop the service, and from an elevated prompt of the owner's own account run `djinn-custodian.exe adopt --config C:\ProgramData\djinn-custodian\custodian.json --from <Djinn vault dir>` with the new passphrase twice. It must print the profile and master Djinn showed before. Another account, or an administrator other than the owner, must be refused. Re-run the `icacls` line for the state directory, then `Start-Service djinn-custodian` and `Start-ScheduledTask -TaskName djinn-custodian-consent`.
5. Consent helper:
   - `Get-Process djinn-custodian` must show the helper running as the owner, not as SYSTEM or the service; it must come back after logoff and logon, and after the service restarts.
   - Unlock Djinn and use a grant: Windows Hello must prompt, naming the principal and the operation (the petition carries no requesting process). Approving must succeed once per generation; cancelling, a wrong PIN until retries run out, and Hello turned off must each refuse.
   - Copy the executable elsewhere and start it as the owner with `consent --client ...`: the custodian must not admit it as the channel (it says so on its stderr; started from a shell it keeps that console, started by the task it has none). Check that the Hello dialog comes to the front over a full-screen app, since its owner is a one-pixel tool window parked off the screen.
   - Count the prompts after an unlock and record them: that count is the cost of the same-user posture.
6. Agent: with `$env:SSH_AUTH_SOCK = '\\.\pipe\djinn-custodian-<owner SID>-agent'` (or `IdentityAgent` in `ssh_config`; Win32-OpenSSH's `ssh.exe` reads the variable as a pipe name), `ssh-add -L` must list the vault's keys once unlocked and nothing before. A per-use key must prompt Hello on each signature. A second account must not connect, and the agent must keep serving after a client disconnects.
7. Kill the service. Djinn must report the identity pending, and the helper must reconnect without a restart once the service is back.

The helper is not an OS-held identity. It is the same-user posture of a polkit authentication agent: the policy admits the owner's process whose executable is the installed one, which the installer leaves writable only by administrators. Another process of the owner can still attach to it, or start the executable under its own environment, so the helper must be checked at step 5 and recorded, not assumed. A Windows presence channel the owner's other processes cannot reach waits for the CNG envelope.

## Negative controls and H2 tests (CI, no GUI)

The controls are in these files:
- [`src/tests.rs`](src/tests.rs), [`src/tests/driver_tests.rs`](src/tests/driver_tests.rs), [`src/tests/h2_tests.rs`](src/tests/h2_tests.rs), [`src/tests/wallet_tests.rs`](src/tests/wallet_tests.rs) and [`tests/process.rs`](tests/process.rs);
- on Djinn's side, [`custodian_client`](../tests/custodian_client.rs), [`quarantine_review`](../tests/quarantine_review.rs) and [`cxf_import`](../tests/cxf_import.rs);
- [`custodian_resident`](../tests/custodian_resident.rs), which runs the real resident and is ignored by default.

They cover:
- a wrong profile, an adjacent namespace, a mislabelled audience and an arbitrary-bytes signing oracle, each refused;
- forged approval fields, self-approval and petitions with the wrong digest, request or generation, each refused;
- a lock during a pending petition invalidates it, and a barrier failure degrades the lock without unlocking;
- a stale instance or generation is refused, and revocation closes sessions and refuses readmission;
- the handshake deadline, connection budgets and consent expiry;
- custodian loss is `Unknown`, and a restart is locked with a fresh instance;
- adoption keeps the identity and leaves the source untouched;
- an adopted wallet is byte for byte the original: the seed's public key, the epoch derivations (public-only, bound and unbound), the persona index and the roster are identical across a cold reopen, the custodian's files are `0600` in `0700` directories, and nothing of the wallet or catalog stays in Djinn's root, though Djinn's own files do;
- an adoption that cannot proceed changes nothing: no wallet, an occupied custodian root, an overlap, a symlink, a copy that cannot be made, and a source file that changed after it was carried;
- the wallet's public records are disclosed over the wire while locked and only to a `snapshot` grant, with no seed or secret file in the answer, and a custodian process serves them from an adopted wallet;
- a protected custodian refuses a self-bound socket;
- Djinn never falls back to a vault of its own when the custodian is locked or gone;
- each H2 operation answers from the vault or wallet opened directly, and is refused without its grant or while locked;
- the epoch derivation is the one Djinn made;
- the door rule releases exactly the open profile's door keys, and Djinn's own door function agrees with it;
- per-use SSH signing is petitioned to the consent channel, and a denial reaches the waiting client at once;
- a `windows-image` consent channel is validated (absolute path, status grant only, never the account alone) and matched ahead of the account's own rule, and another image of the same user is an ordinary requester ([`src/tests.rs`](src/tests.rs));
- the Windows helper, over real sockets with Windows-shaped peers ([`src/helper/tests.rs`](src/helper/tests.rs)):
  - it is petitioned for each release, and neither the requester nor another image of the same user can decide it;
  - an approval releases, a refusal is final, and consent lasts a generation;
  - a session not admitted as the channel is not served, and a lost custodian ends the loop;
  - it connects again until admitted and reports a failure streak once;
- a sealed-record vault round-trips into a passphrase vault with its slots and roster choice, and an existing vault is never replaced ([`src/adoption.rs`](src/adoption.rs));
- Djinn's lock holders forget their keys on a custodian lock and re-derive through it on unlock;
- quarantine review and CXF import go through the custodian's catalog behind Djinn's native consent.

## Remote consent and enrollment (host API)

Remote approval is disabled unless protected service configuration contains
`remote_approval`: an `ApprovalPolicy` with `root` (Notochord `TrustedRoot`),
`target` public identity, exact `profile`, permitted `actions`, and configurable
`max_grant_seconds` / `max_unlock_seconds` (one week by default). The profile
must equal `vault.profile`, and its unlock limit cannot exceed the vault's.
`consent: deny` remains deny. Channel mode can queue remote approval when its
native helper is absent, provided the explicit remote consent policy applies.

Owner setup calls `remote_approval::storage::EnrollmentStore::initialize`
inside the existing OS-protected vault directory. This creates
`remote-approval.redb` exclusively; service startup only opens existing state.
An administrator can run `djinn-custodian remote-init --config PATH` under
the custody account; initialization is never a client command or fallback.
The database contains public root pins, signed enrollments and signed
withdrawals, with one exclusive database owner and transactional writes.
Missing/corrupt state or mismatched root/target/profile refuses activation.
Unix ownership/mode and indirect-path checks supplement the host's protection;
Windows directory ACL enforcement remains the installed host's responsibility.

The host calls `Core::enroll_remote_device` with the pinned root's signed
certificate, then reads `remote_petition` and calls `request_remote_consent`
for that exact request/digest. The approving custodian signs the returned
statement under the remote-approval delegation audience after its admitted
owner action; it releases no root seed. `approve_remote_consent` verifies the
proof and current stored revocations, then rechecks the petition's existing
requester permission at the serialized commit barrier. Revocation is persisted
through `revoke_remote_device`; duplicate delivery does not advance generation.
Each queued petition has a fresh identity even if client request ids repeat.

Per-operation consent remains one-use. Per-generation consent has its own
revocation-bound cache, capped by the signed grant and existing vault session;
using it never renews either deadline. Storage is re-read on each cache use.
History survives narrower settings without becoming renewed permission.
Budgets are 1 MiB per state record, 256 enrollments and 1024 withdrawals;
the store refuses growth beyond them rather than evicting authority history.
Restoring the whole database from an old administrator snapshot is outside
these rollback checks; the live handle detects revision regression.

The separately granted `remote-approval-bridge` operation carries only typed
public state, challenges, signed enrollments, withdrawals and approval proofs.
It can run while locked and returns only a public acknowledgement; the
original admitted requester receives any result through its own session.
`djinn-approval relay` exposes this bounded route over stdin/stdout;
`support/remote-approval.py` connects over existing strictly pinned SSH aliases
and independently checks configured root/target/profile pins. SSH server keys
live outside the target vault; the approving device must be able to log in.
This is the first network carrier, not resident P2P discovery or routing.
The local `djinn-approval` signer uses only the remote-approval delegation
audience through custody's native consent. It displays the public statement;
no seed or derived signing key is exported. Protected setup must explicitly
grant signing and bridge access. Use `validate-config --config PATH` before
activation and initialize storage as its eventual custody account.
`remote-check --config PATH` verifies existing signed storage under that account
without creating or resetting it; failed first activation can resume explicitly.
Root signatures and signatures in the remote-approval delegation audience
require native consent. Remote consent never authorizes new enrollments or
signing another approval, including through its per-generation cache.

On Linux the agent uses already-permitted `fcntl` to enable nonblocking I/O,
keeping arbitrary `ioctl` requests outside the seccomp allowlist. The opt-in
native gate `cargo test -p djinn-custodian --test linux_agent_confinement -- --ignored`
checks the agent worker under required Landlock and seccomp, using a synthetic
vault in a child process. Library-only gates do not qualify that startup path.
The native gate also opens a synthetic vault with a separate credential data
root. Omitting that root reproduces `vault-storage`; granting exactly the
configured root permits unlock while unrelated files and config writes stay
denied. Linux confines the vault and optional data root separately, without
granting their common parent.

This route does not approve OS elevation.
`request_remote_unlock` explicitly refuses the current passphrase-only opening
backend. O-PC/T-PC native trust receiving is qualified: both pin O-PC/default,
T-PC's one-week device grant is stored on O-PC, and O-PC uses its direct root
authority on T-PC. Root authority needs no duplicate device enrollment.
Live network-consent execution, resident P2P routing and approval-only storage
opening remain separate qualification. Enrollment alone does not prove them.
