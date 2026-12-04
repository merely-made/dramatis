# Custody against established standards

**Status:** 2026-12-04: assessed, and Mark's answers recorded as custody D14 (section 8). The
assessment custody D13 asks for before H0 is built. No code, host or service was touched by it.

**For:** deciding, component by component, which parts of the Dramatis custody stack are ours
to keep, which become thin adapters over an existing tool, and which go. The test is
long-runs D90 and custody D13, in the owner's words: "A crate of ours in this territory is a thin
adapter over an existing tool; a generic layer of our own is justified only where it spans
several open protocols, as Murm does."

**Audit base:** Dramatis `d8908f9` (custody D13), Graphshell `origin/main` `bf1dadfa`, Eidetic
`87f9abb`, Mere working tree of 2026-12-04.

**Evidence classes.** *Measured*: counted or run here. *Read*: seen in source or a doc, with a
path. *Web*: checked on the web on 2026-12-04, sources at the foot. *Inferred*: my reading, to be
judged. Line counts are `.rs` files; "non-test" excludes files whose path names test, fixture or
synthetic, so inline `#[cfg(test)]` modules still count and non-test figures are upper bounds.

---

## 1. Verdict

About 62,000 of Dramatis' 90,000 Rust lines are non-test (*measured*). Most of that is not a
re-implementation: personae's derivation, the wallet, insigne, notochord, gaz and the padlock
either hold what is specific to this stack or already consume a published standard (COSE,
JSContact, CXF, `did:key`, OpenSSH certificates, RFC 6238 through `totp-rs`). The
re-implementation is concentrated, and it sits exactly where today's failures came from. We serve
our own SSH agent, which is why a forked `ssh-agent-lib` exists at all. That agent answers only
while the persona vault is unlocked, and every start is locked by design, so a resident restart
takes fleet SSH down with it. Around it we built a service-account custodian, a same-user
principal policy and per-generation consent that a headless start cannot satisfy, and a
cross-host approval route that itself rides SSH. OpenSSH's agents, OpenSSH certificates, the OS
key stores and the OS presence prompts already do those jobs, and are maintained by people who
have done this for decades. The recorded reasons for building them do not hold: the first agent
plan compared password managers, never OpenSSH's own agent, and its motivating problem was a
disabled Windows agent service. Replacing the SSH agent, collapsing the custodian to an
on-demand process under the owner, and decoupling fleet login from the persona vault removes
roughly 5,000 to 7,000 lines (*inferred*) and moves the SSH security profile to OpenSSH and the
OS vendors. The update path is already ruled and deleted (D90, D13).

## 2. Component table

Owned lines are non-test (*measured*). Verdicts are recommendations, not rulings.

| Component | Job | Owned lines | Established tool | Stack-specific remainder | Verdict |
|---|---|---|---|---|---|
| SSH agent: castellan `custody/agent*`, `ssh_sign`, `ssh_slot`, `personae-agent` bin; custodian `agent.rs`, `agent_pipe.rs` | serve vault-held SSH keys over the agent protocol | ~1,690 | OpenSSH `ssh-agent`; Windows OpenSSH Authentication Agent service; `gcr-ssh-agent`; FIDO2 `-sk` keys | none for fleet login | **replace** |
| `mark-ik/ssh-agent-lib` fork | agent protocol types on ssh-key 0.7 RC | fork, not counted | upstream `ssh-agent-lib` 0.6 on ssh-key 0.6, or no agent library at all | none | **replace** (retire with the agent) |
| SSH CA: personae `ssh_ca`, `ssh_face`, `ssh_krl`, `enroll`; castellan `vault_commands/certs.rs` and siblings | mint OpenSSH user certificates from persona delegations, faces as principals, KRL | ~1,730 | OpenSSH certificates and KRLs (`ssh-keygen -s`, `-k`); step-ca | delegation-to-certificate projection | **thin to an adapter** |
| Vault storage and unlock: castellan `vault*`, passphrase and sealed storages, startup unlock, `os_kek`, auto-unlock provider | three key hierarchies, OS and passphrase unlock | ~4,120 | DPAPI / Credential Manager, macOS Keychain, Secret Service (`keyring` crate) | one root for persona material | **thin to an adapter** under the padlock |
| Padlock: castellan `custody/padlock` | multi-slot root, COSE_Encrypt profile | ~960 | COSE_Encrypt (RFC 9052) is the standard; LUKS-style key slots; age does not fit (below) | the profile itself | **keep** |
| Wallet: castellan `custody/wallet`, sporran, personae `carry`, custodian `wallet/`, `adoption.rs` | persona wallet, device grants, epochs, sealing | ~11,780 | none covers this shape; grants could be W3C VC or UCAN | persona wallet and device grants | **keep** |
| Credential manager: castellan `cxf`, `otp`, `items`; chatelaine | password, TOTP and token items, CXF import | ~6,940 | KeePassXC, Bitwarden, 1Password; CXF and RFC 6238 already consumed | items under the persona root | **keep** (decision E) |
| Custodian process: `djinn-custodian` core, driver, host, bin | separate process owning custody | ~3,750 | gpg-agent / ssh-agent pattern: an agent under the user, started on demand | the custody operations | **thin** (D11 shape, no service) |
| Custodian service launchers: `platform/`, `helper/` | SCM service, systemd system units, launchd, confinement | ~1,360 | none needed under D11; OS prompts kept as adapters | consent prompt calls | **thin to an adapter** |
| Consent policy: custodian `policy`, `consent`, petition queue | per-principal grants, same-user refusal, per-generation consent | ~2,970 (with core) | polkit `auth_self`, Windows Hello, LocalAuthentication, used directly | which operations ask | **thin to an adapter** (decision C) |
| Remote approval: custodian `remote_approval`, `core/remote`; resident `custody_host`; `support/*.py` | approve another host's consent over SSH | ~3,040 | none; OS prompt on that host, or unlock over an SSH or `rnsh` session | none found | **replace** (decision D) |
| custody-wire | authenticated local IPC to the custodian | ~2,380 | OS peer credentials are the standard part; no standard custody IPC | lock generation, typed outcomes | **thin** with the custodian |
| castellan authority, lock, broker, roster | lock barrier, holder hooks, approval broker | ~3,130 | OS session lock signals; `ssh-agent -t`, `ssh-add -x` | locking derived keys held by the resident | **thin** |
| dramatis-resident | resident's custody client, startup vault | ~4,650 (1,240 of it remote approval) | none | client of custody | **thin** |
| castellan-client | app calls over Djinn's door | ~2,500 | none for app grants | app grants | **keep** |
| dramatis-surface | roster, review, lock as host cards | ~1,180 | none | Cambium projection | **keep** |
| personae (rest) | master key, BLAKE3 derivation, sealed records, Reticulum derivation | ~2,640 | HKDF / BLAKE3 `derive_key` are the primitives used | the persona root | **keep** |
| insigne | typed keys, delegation certificates, attestations | ~1,580 | W3C VC Data Integrity, UCAN, ZCAP-LD; `did:key` already used | delegation grammar across SSH, Reticulum, did:key, WebFinger | **keep** (spans protocols) |
| notochord | session admission, delegation-chain evaluation | ~3,160 | none for this policy | admission across Murm carriers | **keep** (spans protocols) |
| gaz | contacts | ~3,410 | JSContact (RFC 9553), already used; CardDAV | anchors, per-endpoint trust | **keep** |
| gazette | directory, resolution | ~750 | WebFinger, DID resolution, already used | composition | **keep** |
| dramatis | public vocabulary | ~1,220 | none | contract | **keep** |
| Update path (Luggage, upgrade crate, adapters, accounts) | push updates to hosts | deleted: 11,049 lines across three commits | ruled open (D90, D13) | none | **deleted** (§3) |

## 3. The update path: ruled

Long-runs D90 and custody D13 (2026-12-04) withdrew it: "we are not doing this weird bespoke
approach ... not overengineer replacement implementations". Graphshell `df4c9427` deleted 4,135
lines, Eidetic `87f9abb` 4,042 (Luggage), Dramatis `d8908f9` 2,872 (*measured*: 11,049, tests and
docs included; the other session's "about 9,000" is in range). Which tool carries updates is open
and is assessed by the other session's survey (rngit and rnsh, Syncthing's and Tor Browser's
signed-manifest pattern, package managers). One caution for that survey: rngit is young and the
Reticulum manual calls it "not extensively tested" (the survey's claim, unverified here), so it
should not count as established by default against a signed manifest over HTTPS with a pinned key.

What D90 and D13 leave in place on hosts (*read*, custody D13 and the long-runs open questions;
not checked on any host): the `djinn-updates` and `_djinnupdates` accounts, their receivers,
sudoers rules and sshd drop-ins; the `djinn-custodian-USER` accounts with their systemd units and
polkit action; O-PC's `NT SERVICE\djinn-custodian`; the SELinux `bin_t` fcontext rule of fleet
rollout D2 on T-PC and Y-PC. They are named in decision G.

## 4. How the vault lock gates fleet SSH today

*Read*, with paths:
- Djinn and the custodian bind the agent endpoint. On Windows that is OpenSSH's own pipe,
  `\\.\pipe\openssh-ssh-agent` (`castellan/src/authority.rs:73`, Graphshell
  `mere-resident/src/bin/djinn.rs:70`), with the stock agent service left disabled (2026-07-22
  agent plan, V2). In a production build the custodian serves it (`djinn.rs:1062`).
- The custodian admits an agent connection only once the vault is open
  (`djinn-custodian/src/agent.rs:79-88`). Castellan's agent lists no identities and refuses every
  signature while locked (`castellan/src/custody/agent.rs:45-52`).
- Every vault starts locked, "independently of marker presence", and reopening needs a native
  unlock "even after an ordinary restart" (castellan custodian integration, C07).
- So a restart of the process holding the agent ends fleet SSH until someone unlocks at that
  machine. That is O-PC on 2026-12-04, working as designed.

The S-PC failure, *read* plus *inferred*:
- A same-user principal cannot sign or release unattended outside development mode
  (`djinn-custodian/src/policy.rs:463-470`, `:480-486`). Djinn's grants therefore carry consent,
  once per lock generation.
- A petition stays answerable for `custody_wire::limits::CONSENT`, 120 s
  (`custody-wire/src/lib.rs:65`), then settles as `consent-expired` (`djinn-custodian/src/core.rs:459`).
- A restarted resident asks again, nobody is at S-PC's screen, the petition expires after about
  two minutes, and a health check waiting on the resident times out. The rollback restarts the
  resident and meets the same wait. The code matches the reported sequence; the S-PC logs were not
  read here.

The structural point (*inferred*): custody D11 moved the custodian under the owner's account, so
every client is now a same-user principal. The policy's distinction between "the resident" and
"some other process of the owner" rested on a separate UID. Under D11 it can no longer be
enforced on Linux or Windows, only on macOS by code signature, yet it still forces a human prompt
on every new generation.

Custody D16 rejects this inference: the custodian runs under the owner, and clients are isolated
and told apart by the OS's own means. *Inferred:* that leaves Linux, where the policy matches on the UID alone, as the gap.

## 5. Components

Each section: what it does; the established tool; what is ours alone; whether the recorded reason
holds; what moving costs.

### 5.1 The SSH agent

1. **Today.** Castellan's `VaultAgent` implements `ssh_agent_lib::agent::Session` over vault
   `ssh` slots (`custody/agent.rs`, 501 lines; signing in `ssh_sign.rs`, slots in `ssh_slot.rs`).
   The custodian serves it on a Unix socket or Windows pipe gated on the owner's UID and an open
   vault (`agent.rs`, `agent_pipe.rs`, 233 lines). It supports Ed25519, ECDSA P-256/P-384 and RSA,
   `session-bind@openssh.com`, `ssh-add -x` as a whole-vault lock, and refuses `-X`. About 1,690
   non-test lines (*measured*).
2. **Established.** OpenSSH's `ssh-agent` on Linux and macOS, with `-t` lifetimes, `-c`
   confirmation through `ssh-askpass`, `-h` destination constraints (OpenSSH 8.9) and `-x`/`-X`
   locking (*web*, ssh-add(1)). On Windows, the OpenSSH Authentication Agent service on the very
   pipe we bind; it keeps added keys per user in the registry under the user's security context,
   and they survive reboot (*web*, Microsoft docs and Win32-OpenSSH reports; DPAPI as the mechanism
   is not confirmed by a primary source). `gcr-ssh-agent` is already Y-PC's session agent
   (fleet rollout Findings, 2026-11-05). FIDO2 `ecdsa-sk`/`ed25519-sk` keys put presence in
   hardware; on Windows, Windows Hello as the authenticator is partial and reported unreliable
   (*web*). KeePassXC's pattern adds keys to the system agent on unlock and removes them on lock,
   on Windows too (*web*). None of these cover: a key that is derived from the persona root and
   never exists as a file.
3. **Ours alone.** Nothing for fleet login. The one candidate is a key derived from the persona
   master; a derived key can be exported once and handed to the stock agent.
4. **Reason recorded.** The 2026-07-22 agent plan: "the Windows ssh-agent service is disabled",
   a key sat in plaintext, and "plaintext at rest is not acceptable". Its "Landscape (why build,
   not adopt)" weighs Vaultwarden, ripasso, kbs2 and estash, all password stores. It never weighs
   OpenSSH's own agent, which is what was disabled and which stores keys without a plaintext file.
   The differentiators it names (P2P vault sync, an approval policy the user controls) are
   deferred or became the consent machinery that blocked S-PC. The 2026-08-10 brief's "no
   equivalent exists with this shape" was true of the persona model, not of serving SSH keys.
   The reason does not hold.
5. **Cost.** Removed: the agent session, signing adapters, slot import path, both custodian
   listeners, the `personae-agent` bin, and the agent tests (castellan's `authority/tests`,
   `authority_lock_tests`, `custody/agent/tests`, the Linux agent confinement test). Kept: nothing
   of the protocol. Keys that move: the live SSH slots (Mark, ruling 20 of the chatelaine plan:
   "the only real stuff is personae and using it to ssh into my thinkpad and imacs") must be
   exported once into the stock agent or replaced by new keys enrolled on each host; an export
   command is not built (*read*: "copy-mode export" is open in the dramatis repo plan). Hosts:
   O-PC enables the Windows agent service once (an elevated OS setting, not an account of ours)
   and Djinn stops binding its pipe; T-PC, Y-PC, S-PC use `ssh-agent` or `gcr-ssh-agent`; Q-PC and
   the M4 use macOS `ssh-agent` with the login Keychain. Security profile afterwards: OpenSSH and
   Microsoft's Win32-OpenSSH, and the OS vendors.

### 5.2 The ssh-agent-lib fork

1. **Today.** `djinn-custodian` takes `ssh-agent-lib` from `mark-ik/ssh-agent-lib` branch `main`
   (`djinn-custodian/Cargo.toml`): upstream v0.6.0 plus the move to ssh-key 0.7 (commit `8d8b4c7`).
   ssh-key is on `0.7.0-rc.12` in castellan, personae, djinn-custodian and dramatis-resident.
2. **Established.** Upstream `ssh-agent-lib` 0.6.0 depends on ssh-key 0.6 (*web*, docs.rs); no
   upstream release on ssh-key 0.7 was found. With 5.1, no agent library is needed at all.
3. **Ours alone.** Nothing.
4. **Reason recorded.** Mark, 2026-11-13: "Take the release candidate", and "Fork ssh-agent-lib
   now" (commit `8d8b4c7`), under engine-split D144 ("unafraid to patch or fork"), to clear 19
   `deny.toml` skips of the RustCrypto 0.10 generation. The built system followed the ruling.
   Two things undercut it since: one-version D16 (2026-11-28) moved the RustCrypto SSH crates to
   the watch list, so clearing their duplicates is no longer a reason to fork, and D16 asks that
   each existing fork be listed "with why it exists and what retires it"; no such entry for this
   fork was found in the one-version plan. And the fork exists only because we serve an agent.
   An RC dependency in the one place where Mark said "I am not fucking with encryption regimes"
   (ruling 55) is the riskiest place to carry one. Today's breakage is that risk arriving.
5. **Cost.** Retiring it with 5.1 costs nothing further. If the agent stays (decision A, option
   4), the fork stays and tracks every ssh-key RC until upstream releases.

### 5.3 SSH certificates and the CA

1. **Today.** personae `ssh_ca.rs` mints OpenSSH user certificates from a
   `SignedDelegationCertificate`, faces become principals (`ssh_face.rs`), revocations fold to a
   KRL (`ssh_krl.rs`); castellan's `vault_commands/certs.rs` runs the ceremonies. About 1,730
   non-test lines with the castellan commands (*measured*). Host certificates were never built,
   and the KRL deploy stops at printed instructions (SSH CA plan, correction of 2026-10-02).
2. **Established.** OpenSSH certificates are the standard and we already emit them through
   `ssh-key`. `ssh-keygen -s` signs, `-k` builds KRLs, `TrustedUserCAKeys`, `@cert-authority` and
   `RevokedKeys` consume them. step-ca runs a CA with short-lived user certificates and host
   certificates (*web*).
3. **Ours alone.** The projection: a persona delegation rendered as a certificate, faces as
   principals, revocation keyed on a device serial. This passes D90's test as an adapter: it
   turns our delegation grammar into OpenSSH's format and stops there.
4. **Reason recorded.** "Every machine pair costs an `authorized_keys` enrollment ... every first
   contact costs a TOFU host-key prompt" (SSH CA plan). That holds, and OpenSSH certificates are
   the right answer to it. What does not hold is serving the certificate from our own agent: a
   certificate file beside a key is loaded by `ssh-add` into any stock agent.
5. **Cost.** Kept: minting and KRL rendering. Changed: the output is a certificate file handed
   to the stock agent instead of an agent response. The CA key stays derived from the master. No
   host changes beyond what enrollment already wrote.

### 5.4 Vault storage, unlock and the padlock

1. **Today.** Three key hierarchies (custody D9, step 0): the wallet's local root, the
   custodian's `vault.json` under Argon2id, and the resident's DPAPI-rooted
   `SealedProfileStorage`. About 4,120 non-test lines of storage and unlock, and 960 of padlock
   (*measured*). D9 step two and D12 already rule that every `vault.json` moves under one padlock.
2. **Established.** The OS stores: DPAPI and Credential Manager, macOS Keychain, Secret Service
   (libsecret, GNOME Keyring, KWallet, `oo7`). The `keyring` crate fronts all three. For the
   passphrase path, COSE_Encrypt with key-wrap recipients is a published standard and the padlock
   is a profile of it with vectors. age does not fit the padlock's job: its scrypt passphrase
   stanza must be the only recipient, so one file cannot open by passphrase or by an OS slot
   (age specification; *inferred* from the spec as I know it, not re-read today). LUKS key
   slots are the closest established model and are disk-level.
3. **Ours alone.** One root that every persona key derives from. That is the stack.
4. **Reason recorded.** Custody D8: "use dpapi, keychain, secret service; wrap root with
   passphrase across all, so you unlock (OS) a padlock (us)", and "a profile of a published
   standard with existing test vectors". That holds, and the built padlock follows it. What does
   not hold is keeping three hierarchies and two vault formats beside it; D9 already says so.
5. **Cost.** Removed after D12's migration: `PassphraseEncryptedStorage` as a separate format, the
   resident's own DPAPI root, the legacy wallet root. Kept: the padlock and its OS slots. Data that
   moves: each `vault.json` re-sealed under the padlock (ruled, D12). Hosts: every host with a
   vault (O-PC, T-PC, S-PC, R-PC, Y-PC, X-PC by the rollout's account). Security profile: the OS
   stores and COSE as a standard; the profile and its vectors stay ours.

### 5.5 The custodian process and its launchers

1. **Today.** `djinn-custodian` is a separate process holding the vault, wallet, credential
   catalog, delegation signing and the SSH agent (custodian integration, H2). Its platform code
   runs it as an SCM service, a socket-activated systemd system service under
   `djinn-custodian-USER` with Landlock and seccomp, or a launchd agent with a signed consent
   helper (`platform/`, `helper/`, about 1,360 non-test lines). H0 records that the Rust "still
   has the separate-account shape" although its Linux and Windows installers were deleted.
2. **Established.** An agent process under the user, started on demand, is itself the
   established pattern (gpg-agent, ssh-agent, KeePassXC's and 1Password's agents). The OS
   supervisors (systemd user units with `Restart=`, a logon task, launchd) are the established
   ways to keep one alive, and none needs an account of ours.
3. **Ours alone.** The custody operations themselves: open, unlock, lock, root and derived
   signing, wallet release. Not the process model.
4. **Reason recorded.** The custodian integration doc: "Neither a crate boundary nor six
   unconfined processes would establish these controls", meaning App Sandbox, hardened runtime,
   a protected Keychain group, a separate UID. D11 removed the separate UID ("Have i ever accepted
   the idea of a separate user account for this service? ... I've told you not to do this multiple
   times"), and records that the service account came from a "Defaults" sentence "which no ruling
   stood behind". With the owner's UID, the process boundary still keeps secrets out of the
   74,000-line resident and its network listeners (*measured*: Graphshell `mere-resident`, all
   `.rs`), which is a real reason. The service, confinement-before-input and protected-install
   machinery no longer has one on Linux and Windows. macOS's Keychain access group still needs a
   signed binary (fleet rollout D8, D11).
5. **Cost.** Removed: the SCM dispatcher, the systemd system-unit expectations, the service SID
   checks, the root-ownership check on the client file. Kept: the process, started by Djinn on
   demand (D11's ruling), and the OS prompt calls. Hosts: O-PC loses `NT SERVICE\djinn-custodian`;
   Linux hosts lose `djinn-custodian-USER` and its units and polkit action. Security profile: the
   OS user boundary, as for every agent under the user.

### 5.6 Consent and unlock

1. **Today.** Policy is per principal with `Consent::{None, PerGeneration, PerOperation}`
   (`policy.rs:242`). Same-user principals may not sign or release unattended outside development
   mode (`policy.rs:463-486`). Petitions queue one at a time and expire after 120 s. Consent comes
   from polkit `auth_self` on Linux, Windows Hello then passphrase on Windows, LocalAuthentication
   through a signed helper on macOS. Unlock happens only on the resident's own surface. About 2,970
   non-test lines with the core (*measured*).
2. **Established.** The presence prompts are the established part, and we already call them:
   polkit, Windows Hello (`UserConsentVerifier`), LocalAuthentication. `ssh-add -c` with
   `ssh-askpass` is OpenSSH's per-use confirmation. Password managers ask once at unlock and then
   act, with optional per-item confirmation (KeePassXC, 1Password). `systemd-ask-password` and
   `pinentry` are the established ways to ask for a passphrase from a terminal or a session.
3. **Ours alone.** Which operations count as root signing and must ask every time. That is a
   short list, and a setting, as D1 already asks.
4. **Reason recorded.** The custody plan's constraint: "Authentication, operation permission and
   human consent are three separate decisions". Sound in principle. In practice, per-generation
   consent for the resident's own start-up releases turned a restart into a prompt, and with D11
   the principal distinction the policy enforces no longer exists outside macOS. The one-week
   rulings (D2, D3: "The week is for all of the tasks") show the owner wants unattended operation
   once he has authorized it; the built policy asks again at every generation. The reason does
   not hold for the resident's own releases.
5. **Cost.** Removed: the same-user refusal and per-generation consent for the resident, the
   petition queue's role in start-up. Kept: the OS prompt calls, per-operation consent for root
   signatures, the lock and its deadlines. No data moves.

### 5.7 Remote approval

1. **Today.** A root persona's device approves another host's custody petition: the custodian's
   `remote_approval` and `core/remote`, the resident's `custody_host/remote`, and
   `support/remote-approval.py` ("Public custody approval over owner-pinned SSH and the local
   custody bridge"). About 3,040 lines with the scripts (*measured*).
2. **Established.** No established tool approves an agent's prompt on another machine; password
   managers approve logins between devices, not local operations. The established ways to act on
   a remote machine are to log in to it (SSH, `rnsh`) and answer its own prompt or terminal
   passphrase request.
3. **Ours alone.** The grant format, which reuses insigne. Nothing else.
4. **Reason recorded.** Custody D4: "we also want to be able to do these prompts from root personas
   across networks". The wish is Mark's and stands. The route is circular: it rides SSH, and SSH
   rides the agent the petition is gating. On S-PC it did not answer the consent that blocked the
   update. The reason holds as a want; the built route does not serve it.
5. **Cost.** Removed: about 3,040 lines and the `remote-approval.redb` store (D12's muniment
   migration then has nothing to migrate). Hosts: O-PC and T-PC hold the pinned root and T-PC's
   grant (custody plan, 2026-11-04 update). Decision D.

### 5.8 custody-wire

1. **Today.** The one IPC contract to the custodian: OS peer credentials (`SO_PEERCRED`,
   `getpeereid`, pipe SID), versioned sessions, lock generations, typed outcomes, bounded frames.
   About 2,380 non-test lines (*measured*); the Windows transport is 439.
2. **Established.** Peer credentials are the OS standard and are used. There is no standard
   custody IPC; the agent protocol (RFC 9987 by the 2026-08-10 brief's correction, not re-checked)
   covers SSH signing only. SSHSIG (`ssh-keygen -Y sign`) signs arbitrary data through an agent,
   but with its own namespace framing, so it does not replace delegation signing.
3. **Ours alone.** Generations and typed outcomes for the operations in 5.5.
4. **Reason recorded.** "The custody contract (§5.6), implemented once". Holds while the
   custodian is a separate process.
5. **Cost.** Shrinks with the operations it carries (no agent, no remote approval, no same-user
   policy fields). Kept as the contract.

### 5.9 The resident's custody client: dramatis-resident

1. **Today.** The resident's client of custody, its startup vault ladder, the `djinn-approval`
   bin and the remote-approval host. About 4,650 non-test lines, 1,240 of them remote approval
   (*measured*).
2. **Established.** None for the client role.
3. **Ours alone.** The resident's identity composition.
4. **Reason recorded.** Holds for the client; not for the remote host (5.7).
5. **Cost.** Loses the remote host and the agent wiring.

### 5.10 castellan's authority, lock and broker

1. **Today.** `ResidentLock` with holder hooks, the approval broker with its 120 s decision
   timeout, roster, review. About 3,130 non-test lines (*measured*).
2. **Established.** The OS session lock and suspend signals; `ssh-agent -t`. Nothing covers
   dropping derived keys held in other components of our own process.
3. **Ours alone.** Locking every holder of a derived key together (threat statement §2).
4. **Reason recorded.** "We need to be able to lock the vault lmao. Otherwise it's just a big
   room" (2026-10-04). Holds for persona material. It should not reach fleet login (decision A).
5. **Cost.** The broker loses the SSH approval path; the lock stays.

### 5.11 The wallet: castellan wallet, sporran, personae carry

1. **Today.** A persona's wallet: records, device grants and pairing, revocation and epochs,
   Muniment sealing. About 11,780 non-test lines across the four places (*measured*).
2. **Established.** No tool holds a persona wallet with derived device grants. Device grants
   resemble W3C Verifiable Credentials or UCAN delegations; pairing uses vodozemac's SAS
   (dramatis_repo D16). Storage could sit under the OS store via the padlock.
3. **Ours alone.** Most of it. It spans Murm carriers, Moot and Distillery.
4. **Reason recorded.** Holds.
5. **Cost.** None proposed beyond the padlock root (D9).

### 5.12 The credential manager: castellan cxf, otp, items; chatelaine

1. **Today.** Password, TOTP and token items with a secret-free taxonomy, CXF import, release
   and admission. About 6,940 non-test lines (*measured*). TOTP generation is `totp-rs`
   (custody D7); CXF types are Bitwarden's crate, diffed against the CDDL (chatelaine ruling 19).
2. **Established.** KeePassXC, Bitwarden and 1Password do this job whole, with browser fill,
   SSH agent and passkeys. CXF is the FIDO Alliance interchange standard and is consumed.
3. **Ours alone.** Items under the persona root and its lock, released to granted apps.
4. **Reason recorded.** The 2026-08-10 brief: the agent pattern "generalizes to passwords, 2FA
   codes, keys, tokens, and a wallet". Product scope, not a re-implementation of a protocol; it
   consumes the standards that exist. Against it: ruling 20 says the only real data was personae
   and SSH. Decision E puts it to Mark rather than cutting it.
5. **Cost.** None if kept.

### 5.13 personae, insigne, notochord, gaz, gazette, dramatis, dramatis-surface, castellan-client

- **personae** (about 2,640 non-test lines outside SSH, carry and sealed records): the master
  key, BLAKE3 `derive_key` derivation, Reticulum station derivation. Ours, on maintained
  primitives. Its Reticulum derivation is what an `rnsh` or `rngit` allow-list would name, so it
  is already the adapter a Reticulum update or remote-command tool would need.
- **insigne** (1,580): typed keys in `did:key` form, delegation certificates with their own
  canonical signing bytes. W3C VC Data Integrity, UCAN and ZCAP-LD cover delegation; the engine
  split's credential proofs already chose "our own thin verifier" following W3C Data Integrity.
  Insigne passes D90's multi-protocol test (SSH certificates, Reticulum, `did:key`, WebFinger).
  Whether its certificate format should become a VC profile is a fair question, not asked here.
- **notochord** (3,160): session admission across Murm's carriers. Passes the multi-protocol test.
- **gaz** (3,410): contacts, exchanged as JSContact (RFC 9553). Ours plus a standard.
- **gazette** (750): WebFinger and DID resolution. A thin composition.
- **dramatis** (1,220), **dramatis-surface** (1,180), **castellan-client** (2,500): the public
  vocabulary, the host projection and the app-grant route. Ours; nothing established covers app
  grants over Djinn's door.

## 6. Earlier rulings on this concern, and whether the build followed

| When | Mark's words | Followed? |
|---|---|---|
| 2026-07-22 (agent plan) | plaintext at rest "is not acceptable" (the plan's paraphrase) | The goal, yes. The means, no: the stock agent that met it was left disabled and its pipe taken. |
| 2026-10-01 (chatelaine ruling 20) | "I think the only real stuff is personae and using it to ssh into my thinkpad and imacs" | Partly: OTP and Secret Service data made a clean break; the SSH need kept growing our own machinery around it. |
| 2026-10-04 (ruling 55, and the memory note's refinement) | "We should remain strictly consumers, not forking standards"; "I am much more comfortable implementing a standard than making my own implementation. We should rely on the wisdom of people who have done this longer than a year." | Read narrowly as crypto math: D6, D7 and D8 followed it. Not applied to the agent, the custodian's process model or the update route. |
| 2026-10-30 (house-style D7) | "Happy to use existing development systems that satisfy the requirements i've outlined, if possible" | Applied to dev tooling (prek), not carried to custody. |
| 2026-11-05 (fleet rollout D9) | "you take terrible advantage using up the storage and permissions. not respectful" | A complaint about footprint on a host; the accounts and installs kept spreading on others. |
| 2026-11-13 (commit `8d8b4c7`) | "Take the release candidate", "Fork ssh-agent-lib now" | Followed. D16 later removed the duplicate-clearing reason. |
| 2026-12-04 (custody D11) | "Have i ever accepted the idea of a separate user account for this service? ... I've told you not to do this multiple times" | No: service accounts came from an unruled "Defaults" sentence. |
| 2026-12-04 (D90, D13) | "we are not doing this weird bespoke approach"; "I am one guy. I don't need to make a fucking fleet enterprise management layer" | The ruling this doc applies. |

*Inferred:* the pattern is consistent. Each ruling was applied to the case in front of it and not
carried to the neighbouring layer, and each alternative study compared us with peers of the
thing being built (password managers, Bitwarden's crate, RustCrypto releases), not with the
established tool that already did the job on the machine.

## 7. What replacing X forces on Y

- **SSH agent to OpenSSH** forces: the fork's retirement; Djinn and the custodian stop binding
  `\\.\pipe\openssh-ssh-agent` and the Unix agent socket; SSH slots exported once or keys
  replaced and re-enrolled; personae's CA emits certificate files instead of agent responses;
  `ssh-add -x` stops locking the vault; castellan's broker loses its SSH approval path; the
  `in-process-custody` agent path in `djinn.rs` and its receipt endpoints go.
- **Fleet login off the vault lock** forces: a decision on what protects the fleet key (OS login,
  FIDO2 touch, or our resident loading it into the stock agent); the threat statement's §2 claim
  that locking drops every secret narrows to persona material; remote approval loses the case it
  was built for.
- **Custodian under the owner without a service** (D11, ruled) forces: the same-user policy
  rules to change or development mode to become the norm; per-generation consent for the
  resident to go or start-up to stop waiting on it; the platform service code to go; O-PC's
  service and the Linux accounts to be removed from hosts.
- **Remote approval removed** forces: D12's redb-2 migration to drop that store; O-PC and T-PC's
  pinned grants to be retired; custody D4's want to be met by logging in to the host.
- **Vault hierarchies collapsed** (D12, ruled) forces nothing new here.
- **Update path** (ruled) forces the host cleanup in decision G.

## 8. Decisions (custody D14, Mark, 2026-12-04)

Asked as two card rounds with the evidence in sections 4 to 7; answers in Mark's words.

- **A. The fleet SSH login key: "Stock OpenSSH agent (Recommended)".** The OS's own agent holds
  it (Windows OpenSSH Authentication Agent, ssh-agent or gcr-ssh-agent on Linux, the macOS
  agent), unlocked by the OS login. The persona vault lock no longer gates SSH. Our agent and
  the `mark-ik/ssh-agent-lib` fork go. Custody D15 refines this: the fork waits for upstream's
  release on `ssh-key` 0.7 and is not retired ahead of it.
- **B. Certificates: "Thin adapter (Recommended)".** Personae's CA stays as a small adapter that
  writes OpenSSH certificate files for `ssh-add` and `TrustedUserCAKeys`; host certificates and
  revocation-list deploy are finished with OpenSSH's own directives. step-ca was explained
  (a CA server to run) and not chosen.
- **C. Resident start-up consent: "Your unlock is the consent (Recommended)".** Unlocking the
  vault releases what the resident needs; per-operation consent remains only for root
  signatures. The same-user refusal no longer applies to the resident's own releases.
- **D. Remote approval: "Withdraw it (Recommended)",** after Mark asked for its risks and
  standing. It was characterized as a real need met elsewhere by established tools (push
  approval, Clevis/Tang network-bound unlock, a passphrase prompt over SSH), while ours is an
  unpublished protocol of our own on the highest-value target, invites approve-without-looking,
  and rides the SSH it gates. A remote host is unlocked by logging in and answering its prompt
  there; unattended unlock, if wanted later, takes an established mechanism.
- **E. The credential manager: "KeePassXC (Recommended)",** after Mark asked whether it is cross
  platform and well understood, how it compares, and whether its GPL blocks our integrations.
  Ours (castellan cxf, otp, items; chatelaine) retires. Our programs reach KeePassXC as a separate
  program, which leaves their MPL-2.0 untouched: its browser-integration protocol (Turnstone
  autofill), Secret Service on Linux, or the KDBX file through the MIT `keepass` crate. Items
  move over by export. The persona vault keeps persona material only.
- **F. Starting locked: "Keep locked starts (Recommended)".** The vault still starts locked and
  the owner's unlock releases persona material; SSH is unaffected after A.
- **G. Installed leftovers: "Remove once access works (Recommended)".** On each host, what the
  withdrawn designs installed goes once the replacement SSH access (A) works there. Each host is
  inventoried and shown to Mark before removal; sudo and elevated steps stay his.
- **H. The custodian process: "D11 shape, no service (Recommended)".** A per-user process started
  on demand, as custody D11 rules; the system-service launchers, their accounts and units go.

## 9. Done-conditions for the move

Conditions, not steps:
- From O-PC, an SSH login to every reachable fleet host succeeds after O-PC reboots, with no
  Dramatis or Djinn process running, under decision A's option.
- No manifest in the family names `mark-ik/ssh-agent-lib`, or Mark has ruled to keep it.
- No process of ours binds `\\.\pipe\openssh-ssh-agent` or sets `SSH_AUTH_SOCK`, under decision A's
  first three options.
- A resident restart on any host completes and answers `--resident-status` with nobody at the
  screen, within the noninteractive deadline (30 s, `custody_wire::limits::NONINTERACTIVE`).
- No fleet host has an account, sudoers rule, sshd drop-in, polkit action, SELinux fcontext rule,
  systemd system unit or Windows service installed by the withdrawn designs, under decision G.
- The custodian runs under the owner's account on each OS with no service registered and no
  elevation in install or adopt (H0, unchanged).
- No remote-approval route, store or grant remains in Dramatis (decision D).
- No credential-manager store of ours remains; Turnstone and the apps that need credentials reach
  KeePassXC through its browser protocol, Secret Service or the KDBX file (decision E).
- Each Dramatis crate's README names the established tool its custody role adapts, or states that
  none exists and why, and its owned line count is re-measured.
- The vault threat statement says what the lock covers after decision A and F, and who maintains
  the security of each part: OpenSSH and the OS vendors for SSH and the OS stores, Dramatis for
  the persona root, padlock, wallet, delegation grammar and admission.

## 10. Findings

- 2026-12-04: Dramatis is 90,092 lines of Rust, about 62,360 non-test (*measured*, file-name
  filter). Graphshell's `mere-resident` is 74,487 lines of Rust (*measured*).
- 2026-12-04: the update path's deletions total 11,049 lines over Graphshell `df4c9427`, Eidetic
  `87f9abb` and Dramatis `d8908f9` (*measured*, `git show --shortstat`).
- 2026-12-04: `policy.rs:463-486` refuses unattended sign, release and custody grants to a
  same-user principal outside development mode; `CONSENT` is 120 s (*read*).
- 2026-12-04: the 2026-07-22 agent plan's landscape weighs password stores only, and its
  motivating case was a disabled Windows OpenSSH agent service (*read*,
  `repos/mere/design_docs/archive_docs/2026-10-06_completed_plans/2026-07-22_identity-vault-ssh-agent_plan.md`).

## Sources

Code and docs, by path in the sections above. Web, read 2026-12-04:
- [OpenSSH ssh-add(1)](https://man.openbsd.org/ssh-add) and [agent restriction](https://www.openssh.com/agent-restrict.html)
- [Microsoft: key-based authentication in OpenSSH for Windows](https://learn.microsoft.com/windows-server/administration/openssh/openssh_keymanagement); [Win32-OpenSSH issue 1487](https://github.com/PowerShell/Win32-OpenSSH/issues/1487) on keys persisting
- [Win32-OpenSSH issue 2408](https://github.com/PowerShell/Win32-OpenSSH/issues/2408) and [a FIDO on Windows guide](https://gist.github.com/daemonhorn/a6af1b76457b2c10b8058d0a2c919bc3)
- [KeePassXC SSH agent docs](https://github.com/keepassxreboot/keepassxc/blob/develop/docs/topics/SSHAgent.adoc)
- [ssh-agent-lib 0.6.0 manifest](https://docs.rs/crate/ssh-agent-lib/0.6.0/source/Cargo.toml.orig); [ssh-agent-lib repository](https://github.com/wiktor-k/ssh-agent-lib)
- [step-ca SSH tutorial](https://smallstep.com/docs/tutorials/ssh-certificate-login/)
