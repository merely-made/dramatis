# Joining machines: one persona, several computers, permissions that can be passed on

**Status:** 2027-01-01: ruled (section 5) and cleared to build: "Hey, I'm down. Go for it." J1 is
built, J2's disposable restore passed and J3's rules are mostly built in fixtures (section 7). J5 and J6
are under way; J4 has pieces nothing calls; J7 to J9 are not begun (section 4, 2027-01-01). This work has
not changed a live installation or joined a machine.

**For:** Mark's computers reaching each other's data. "the point is remote, mutual access". Another
machine joins his persona, then each reads and changes what the other holds. T-PC is the first. This
is the design behind D5 of the pairing plan
(`repos/graphshell/design_docs/graphshell_docs/implementation_strategy/2026-10-28_device_pairing_plan.md`)
and the app side of phase E in the [persona document plan](2026-12-04_persona_document_plan.md).

Not here: reaching a machine on another network (pairing plan D6), SSH trust (D3, D4), a phone app,
an identity without Djinn ([its own plan](2026-12-24_identity_without_djinn_plan.md)).

## 1. What stands in the way today

*Read* in the code on 2026-12-24, at Dramatis `bfc8213`, Graphshell `b38411b2`, Armillary `bfc1742`.

- **A joined machine can't sign.** It holds no master key (persona document D41). Three places accept
  only a key the master proved: Djinn's app door (`retained_keys` in dramatis-resident), synced domain
  edits (`CustodyWriter`, `DomainSigner`), and friend permissions (`friend-reads`, chain depth 0). No
  ruling chose that; they predate the signed device list.
- **Permissions can't be passed on.** `notochord::validate_chain` checks longer chains, but each link's
  signer still needs an attestation from the master.
- **No screen joins a machine.** Custody can carry a pairing; the pairing messages have no route
  between two machines, and no app shows them.
- **Two device lists.** Djinn's settings hold `paired_devices` beside the persona document's list.
- **T-PC has no custodian.** `install-linux.sh` doesn't install one.

## 2. The design

### Three keys, three jobs

| Key | Where | What it does |
|---|---|---|
| Recovery (12 words) | on no computer | names the persona; can replace the root (persona document D110) |
| Root | the first machine's custodian | signs the device list and the first permission |
| Machine | each machine's own custodian | signs that machine's edits, and any permission it passes on |

Every machine writes only as itself. No secret that can act for another machine leaves the machine it
was made on.

### When an edit is accepted

A receiving machine takes an edit only if all four hold:

1. **Listed.** The signer is in the newest device list the receiver holds.
2. **Allowed.** A Meadowcap permission chain reaches the signer and covers the place and time of the edit.
3. **In date.** The permission's end date has not passed on the receiver's own clock when the edit
   *arrives*. Meadowcap compares its dates only with the date written inside the edit, so a removed
   machine could back-date; *measured*, section 4.
4. **Listed all the way.** Every link in the chain held by one of Mark's machines is on the list too,
   and the first link always goes to one of them. A copied space key alone then gives a thief nothing.

An edit that fails only 3 is held by its writer and offered again after renewal. An edit already
accepted stays.

### Permissions

Meadowcap, checked by a trimmed copy of the authors' library. Its terms map as follows; the mapping is
ours, since our edits are p2panda operations and not Willow entries.

| Meadowcap | Here |
|---|---|
| namespace (owned) | one persona's shared data, under a **space key** kept in the root machine's custodian |
| subspace | the author key that wrote the edit: a machine's, or one of its apps' |
| path | app, then kind of data: `turnstone/sessions` |
| time range | start of membership to the end date |
| read and write | two permissions, as Meadowcap has them |

- The space key is its own key: Willow's parameters make a key an owner only when its last bit is 1,
  which half of all keys fail, so a persona's root can't be used directly. Custody makes keys until one
  fits.
- T-PC's default: read everything; write everything, as itself. Its permission names no writer, since it
  must be able to pass part on to its apps' keys. "As itself" holds because a permission only serves the
  key it was given to.
- Passing on: a machine signs a narrower permission for another key with its machine key. Friends'
  reading permissions and Gemot's scoped ones move to the same form.
- Limits we add: a longest chain (the library sets none), and a refusal from a locked custodian handled
  before the library is called, since it panics when a signer fails.

`notochord::permits` (feature `permits`), as built:

```rust
pub fn open_space(space: Key, access: Access, holder: Key) -> Result<Unsigned, PermitFault>;
impl Permit { pub fn narrow(&self, reach: &Reach, holder: Key) -> Result<Unsigned, PermitFault>; }
impl Unsigned { pub fn message(&self) -> &[u8]; pub fn signed(self, signature: [u8; 64]) -> Result<Permit, PermitFault>; }

pub fn admit_edit(edit: &Edit, permit: &Permit, machines: &impl Machines, rules: Rules, now_ms: u64) -> Result<(), Refused>;
pub fn admit_reader(reader: Key, permit: &Permit, machines: &impl Machines, rules: Rules, now_ms: u64) -> Result<Reach, Refused>;
pub enum Refused {
    NoSharedData, OtherData, WrongAccess, NotTheHolder, TooManyHolders, NotListed(usize),
    OutsidePlace, OtherWriter, OutsideDates, NotBegun, Ended,
}
```

- Custody signs `message()` and hands the signature back, so a locked or refusing custodian never meets
  the library.
- `Rules` holds the longest chain (five holders) and how many of the last holders may be off the list:
  none for Mark's machines, one for a friend, who then can't pass anything further.
- The space key is listed in the persona document as the purpose key `shared-data`.

In custody, as built: one operation, `SharedDataPermit { persona, device_label, label, write }`, answered
with a permission over all of the data for the asking machine's own author key. It needs an open vault that
holds the main key, and the same grant as signing with that label. The space key comes from the main key
under a salt no other operation will use (`djinn-custodian/src/wallet/shared_data.rs`), counted up until
Meadowcap takes the key as an owner. Every other permission is narrowed from this one, signed with
`DeviceAuthorSign`.

In Djinn, as built (`mere-resident/src/sync/shared_data.rs`):

- A permission travels as its own record in the personal graph (`PersonalGraphEvent::GivePermit`), in the
  clear with nothing beside it. That record is also what D13 asks for: every machine can list what passed
  through a given one (`GraphPermits::through`).
- The main machine takes its own two (read, write) from custody. It gives every other listed machine two
  over everything, dated from a day before, since clocks differ. It renews one that has less than two
  thirds of its time left, when that machine is connected, with the reach it had.
- `sync.permission_days` in Djinn's settings sets how long one lasts; 30 if unset.
- An arriving edit is judged by the list, then by the writer's permission at its place: the app that owns
  the data, then its kind. Djinn's own review and history lanes are `mere/document-review` and
  `mere/document-history`.
- An edit names its date in its signed header, in the clear, because a permission's dates are checked
  before the edit can be read.
- **Held and judged again (D16):** a writer no list names and none of whose edits are here; a listed
  writer whose permission hasn't arrived, hasn't begun or has ended. Judged when documents or permissions
  arrive, and each hour. At most 1,024 edits or 64 MB wait in one log.
- **Refused at once:** a writer that was listed and isn't now, a device or place that doesn't match, a
  date outside the permission's, no date, and the main key's word.
- A persona whose document lists no `shared-data` key is taken as before, by its list alone.
- A machine's own edit is never held: it is taken or refused as it is made.

### Renewal and removal

- Permissions last 30 days, a setting. When a machine meets the root machine, and is still listed, it
  is given a fresh one. Nothing is asked.
- Removal signs a list without the machine and changes the reading keys, as custody already does
  (persona document D50, D67). What the machine wrote before stays; anything of its that arrives later is left
  out (D74, extended from graphs to every app's synced data). A machine that hasn't heard stops at the
  end date.
- What a removed machine already read can't be taken back.

### Logging in, and opening an app

Mark, after choosing between unlock methods: logging in should connect the machine, "I don't think that
everything should be open just from that", and each app is authorised in turn, with Firefox as the model.

| Step | Firefox | Here |
|---|---|---|
| Join | the signed-in computer shows a QR code; both screens confirm | the same, plus the compared code (dramatis_repo D16) |
| What the machine gets | its own tokens and the keys for the scopes it asked for, never the password | its own machine key and permissions, never the root |
| An app asks | a consent screen; one key per scope | Djinn's consent dialog; the keys that app declared |
| See and remove | "Connected services" | the identity pane's list of machines and apps |

So there are two states where today there is one:

- **Connected**, from logging in: the machine is on the mesh under its own key and sealed data can move.
  No app's data is readable.
- **Open for an app**, from Mark's approval of that app: the keys that app declared, and no others.

Built already: the consent dialog, the per-app list of keys, and refusal of a key an app wasn't given
(`ostiary` `AppGrant`, `AppAuthority`). To build:

- Sharing must be encrypted whenever a machine is joined. `sync.encrypted` is off by default today, and
  one key opens every app's data. Each app's data gets its own key, so Djinn can pass a closed app's edits
  along without reading them (D10).
- An approval must name a program the system can recognise (D8). On Windows it holds the program's file
  location. **On Linux it holds nothing: once an app is approved, any program can use its name.** First, the
  consent dialog records the program and Djinn starts it with a one-time handle. Then the apps are
  packaged, and the custodian checks the identity the system vouches for. Until then a program that skips
  the door gets what Djinn gets.
- An approval lasts until Mark removes it; a setting per app asks again at each login (D9).
- The approvals move from Djinn's settings into Dramatis's record. Djinn asks; Dramatis decides.

Firefox has a limit of its own: without a Primary Password, whoever copies two files from the profile
reads the saved logins, and with one it asks once per session.

### Unlocking

- **O-PC:** Windows Hello alone.
- **T-PC:** logging in, through the desktop's Secret Service (vault lock ruling 91, [custody plan](2026-10-28_custody_plan.md)
  VL-91). It opens the connected state only.
- The 12 words are for recovery, never daily use. The passphrase stays as a second way in.
- Scanning with a phone is wanted and comes later: it needs either a phone app of ours or a phone's
  passkey, and I found no tested case of a desktop program getting a key from a phone's passkey.

### Where it lives

| Piece | Repository |
|---|---|
| Rules, permissions, device list, approvals, the joining pane | Dramatis (`personae`, `insigne`, `notochord`, `dramatis-surface`, custodian) |
| The trimmed library | a fork of `willow_rs`, its own repository |
| Carrying opaque pairing messages: nearby list, and a ticket by QR or text | Murm, behind a trait `dramatis-surface` owns, wired in Graphshell's `dramatis-pane` |
| Checking edits of app data on arrival | Eidetic's stickleback and Mere's pandect, calling Dramatis |
| Asking and carrying | Djinn (Graphshell) |

Dramatis depends on no Mere crate.

## 3. Parts and their done-conditions

- **J1. Permission library.** The trimmed copy passes the published vectors, builds for the web, and
  Dramatis's wrapper has tests for each `Refused` case, back-dating included. **Done 2026-12-24.**
- **J2. A persona with recovery words.** Made on O-PC with Mark writing down the words; restoring from
  them is run once on a throwaway vault first. The old persona is kept.
  Not while O-PC's Djinn is being replaced: that install stops Djinn and copies the vault as its way back.
  Djinn's shared store there is off, and was never on (checked by the install session, 2026-12-24).
- **J3. Signing as a machine.** A machine without the root opens the app door, writes synced edits and
  passes on a narrower permission; each is refused once the machine is off the list. The secrets that
  persona document D93 releases are examined for a joined machine. A machine records what it passes on, and
  another machine can give the same person a permission of its own (D13). An edit that arrives before its
  writer's documents is held, no app reads it, and it is taken once they arrive (D16).
  On a joined machine, each also shown refused once the machine is off the list: a Gemini site sees the
  same login (D18); a friend's file it makes is checked and filed under the persona (D19); a shared place is
  opened, founded and written to (D20); a login made in another program is brought in and used on both
  (D25); a document version is kept, and the other machine's is read; co-op and remote search invitations
  are taken; Djinn starts with `inference` configured (D2). Each new invitation made there asks once, a no
  leaves none made, and work under a valid one doesn't ask (D27).
- **J4. Connected, then open.** After login and before any approval, no app's data can be read, and
  sealed data still moves, for closed apps too. An approved app gets its own keys only. On Linux and
  Windows a second program using its name at the door is refused. An app set to ask at each login asks.
  Search and the timeline show an app's data only while that app is approved there (D15).
- **J5. The joining pane.** Two machines join by the nearby list and by a ticket pasted as text (D52),
  with the code compared and both sides asked. Djinn carries the messages (D50). A wrong code fails. The
  joined machine's custody holds every epoch the main machine keeps, and opens what was sealed before it
  joined (D21, D22).
- **J6. One device list.** Djinn's `paired_devices` is gone and nothing reads it. A settings file that
  still names it loads. Each machine's name reaches the persona's other machines sealed (D51).
- **J7. T-PC.** The Linux installer installs the custodian. T-PC joins with Mark answering; an edit in an
  app in use crosses each way.
- **J8. Removal.** T-PC is removed and access stops both ways, a back-dated edit included; then it joins
  again. The removal lists who loses access through it, and one kept from that list still has it (D13).
  A machine that joins after a removal takes the removed one's edits up to it and none later (D17). Each
  machine that stays gets the new epoch through Djinn, the removed one doesn't, and an app still opens
  what it sealed before the removal (D21). A new epoch asked for by hand reaches them the same way (D26).
  T-PC's former persona is listed for Mark and deleted on his yes.

- **J9. Packaged apps.** Each app ships as a Flatpak on Linux and an MSIX package on Windows, and the custodian
  admits an app by the identity the system gives it. A program outside a package that asks the
  custodian directly is refused. J7 and J8 don't wait for this.

J3 needs J1; J7 needs J2 to J6; J8 needs J7; J9 needs J4.

## 4. Findings

- **2027-01-01, what the code has for J4 to J9.** Read, not run, at Dramatis `e980702`, Graphshell
  `6eb3121ca`, Armillary `c91f918`, Murm `27698c4`.
  - *J5.* Custody runs the whole join: `PairingStep` `Open`, `Answer`, `Accept`, `Reveal`, `Confirm`,
    `Install`, `Cancel` (`custody-wire/src/pairing.rs`, `djinn-custodian/src/host/pairing.rs`). It compares
    a code of three groups of four digits, and `Confirm` asks each time (`core/pairing.rs`). A ticket that
    asks for `private.read` brings every kept epoch (D22). Apps can declare the seven steps (`ostiary`
    `CustodyOperation`). `dramatis-surface` has no joining card and one trait, `Custody`. Murm's tickets
    are addresses; nothing carries a join. Djinn's pairing is flags that edit its settings
    (`mere-resident/src/pairing.rs`, `bin/djinn.rs`).
  - *J6.* `sync.paired_devices` does not decide who is let in. The door takes a machine whose presented
    documents are listed under a root in the roster and whose carrier key is in its device document
    (`mere-resident/src/sync/personal_door.rs`, Murm `transport/src/directory/door.rs`). The list decides
    who is dialled (`seed_peers`, `seed_peer_hints`), who may fetch blobs and counts as an own device
    (`replace_readers`, `is_own_device`), whose prekey is relayed, and what the device card shows. mDNS by
    itself dials nobody. Other machines' documents are `PresentDevice` records in the graph's store, read
    before any connection by `graph_writers` (Mere `pandect/src/personal_sync/writers.rs`), for machines
    that have presented at least once. So the list can go: peers follow that directory, a join supplies
    the first address, and the last address becomes a cache.
  - *J6, a trap.* `SyncSettings` refuses unknown fields, so a settings file that still names
    `paired_devices` has to be read and the field dropped, or Djinn won't start after the update.
  - *J8.* Nothing in Djinn notices a newer list while running. The door's own directory starts empty and is
    not given this machine's list, so a removed machine that presents its old documents is let in until
    some peer presents the newer list. `RetireReader` names the shared root, so it can't remove one machine
    of a persona. No caller carries `make_refresh` or `install_refresh`. Custody has no new epoch on
    request (D26), no removal note (D17, D41) and no list of who loses access (D13).
  - *J4.* `dramatis-resident/src/approvals.rs` has no caller outside its tests. The consent dialog writes
    Djinn's settings (`mere-resident/src/applications.rs`, `OwnerConsent::decide`) and makes no Linux pin.
    Armillary's `watch_launch` and `identify_launched` have no caller outside tests. `sync.encrypted` is off
    by default and one key group covers every app's data in the personal graph (`sync/personal_seals.rs`).
    `search_owner_records` checks persona and custody, not approved apps.
  - *J7.* Graphshell's `install-linux.sh` installs Djinn and the vault client. Djinn starts a custodian it
    finds beside its own binary (`custodian_launch.rs`); the script puts none there.
  - *J9.* No Flatpak or MSIX files. The custodian matches a caller by uid, Windows SID or macOS signature.
  - *J3.* Review proposals and draft edits sign with a key the main key vouches for
    (Mere `pandect/src/document/review/signed.rs`, `paired.rs`). The main key still names a person in 20
    places in Djinn and 14 in Turnstone.

- **2026-12-29, machine signatures and a stable vault name.** The resident now uses the
  persona for the vault binding and the current signing root for a friend's permission.
  The friend's file carries the grant, the one machine certificate and the signed root
  statement when present. An expired co-op invitation for the same guest can already be replaced
  in `coop/access.rs`. The paired check exercises that path including a refusal. The
  browser's existing native connection by itself does not authorize a contact write (D40).

- **2026-12-28, imported logins.** The site can identify a certificate rather than its public key.
  Custody now checks the original pair and distinguishes certificates even when the signing key is
  the same. Only an app allowed to receive that site's secret may bring in or open a pair (D31).
  Looking up a legacy derived key can now wake the carrier to pass its first copy.
- **2026-12-28, co-op.** Graphshell's move to several guests already separates them and replaces
  an expired grant for the same guest in `coop/access.rs`. D30 needs the one-question and refusal
  checks on that path. A signed co-op withdrawal now asks on a machine without the main key (D29).

- **2026-12-24, the library** (`willow25` 0.8.0, `willow_rs` `3281b8c`; vectors `0c6d078`).
  - All 450 good files accepted and re-encoded identically; all 1,486 bad ones refused. 478,727 damaged
    inputs: no crash, no forged permission; 15 were a chain cut back to an earlier valid link.
  - A permission covering 40 to 10 days ago accepted an edit made today and dated 11 days ago.
  - A separate key holder can sign for it. If that holder refuses, `try_delegate` panics.
  - Trimmed (two dependencies and the storage module out, `ed25519-dalek` 2 to 3): a 24-line change, the
    same vectors pass, it builds for `wasm32-unknown-unknown`, 97 packages in place of 136.
  - RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3) needs a nightly compiler and AVX-512; the move to 5.1.0
    clears it.
  - Its authors accept no contribution with AI output (`LLM_POLICY.md`). No outside audit found.
  - Programs and patch: `Code/testing/dramatis/machine-joining/`.
- **2026-12-24, the published copy** (`mark-ik/willow_rs`, branch `mark-ik/trim`, `a045a424`): its own 291
  tests pass, and the published vectors pass against that branch with 450 of 450 taken and 1,486 of 1,486
  refused. Its three fuzz targets for the removed store went with the store; the others were not run.
- **2026-12-24, leap seconds.** `willow25` turns a UTC date into its own count 5 seconds low, and turns it
  back correctly. Willow counts atomic time, so our wrapper converts to that first.
- **2026-12-24, a slow clock.** A machine whose clock is behind the root's refuses a brand-new permission as
  `NotBegun` until it catches up. J5 has to start a permission a little in the past, or say so.
- **2026-12-24, J3's ground, read in the code.** At Graphshell `9f8a502b`, Mere `81c4624b6`.
  - *Personal graph:* already takes a listed machine's own key (persona document D73). Nothing to do.
  - *Synced domain edits and private lanes:* each edit carried the main key's proof of the writer
    (`catchment/src/replica.rs`, `DomainHeader.writer`). That proof also tied the edit to the device it
    names. Once a machine signs alone, the receiver has to find that tie in the device list, or one
    listed machine could pass its edit off as another's.
  - *App door:* `door/local_session.rs` proves two keys from the main key for a session whose two ends
    are both inside Djinn. The proof only shows that the session is the one Djinn just admitted, so a
    key Djinn makes at start does it, with no custodian call. What would change: the persona's public
    key goes to the browser extension as `subject`, and to a projection's provider as
    `ViewerContext.subject`; Retinue's station uses it to name a viewer that has no application. Those
    should be told the open persona's key separately. The custodian's `djinn-door` rule, and the door
    keys it keeps past a lock so that a locked vault can still be reached, then have no caller.
    *2026-12-25:* Djinn's side is built this way under D12. Dramatis `0b5e22c` lets the keeper name the
    open persona without a key. The custodian's rule and kept keys stay until the Djinn installed on
    O-PC is one that no longer asks for them, because an older Djinn can't open its door without them.
    *Later that day:* O-PC's Djinn is `42fa51cb`, which doesn't ask, and the rule and kept keys are
    gone (section 7).
  - *A locked vault:* a machine's own key is refused while its vault is locked, by the custodian and by
    the in-process custody alike, so a locked Djinn writes no synced edit. *2026-12-25:* tests lock the
    vault that holds that key for a synced domain and for a private lane, on every platform. Passed on Windows; not yet run on Linux.
  - *Friend permissions:* `friend_reading.rs` signs with the main key's delegation at depth 0, and
    `load` refuses a permission whose issuer isn't the main key.
    *2026-12-25:* this permission lets a friend fetch Gemini pages through one computer
    (`friend-reads`, action `fetch`). It gives no shared data, so a Meadowcap permission, which names
    places in shared data, can't carry it. What a joined machine needs here is to sign the same
    certificate as itself, with the friend's browser checking that machine. Ruled in D19.
    `permits` with one outsider is for sharing data, which nothing does yet.
- **2026-12-25, what still needs the main key on a joined machine.** Read in the code, not run. A joined
  machine starts Djinn, unless it is built with `inference` and a model is configured.
  - *Djinn's inference journal key* (`mere-resident/src/resident.rs:236`): its refusal stops Djinn from
    starting. It opens a file on that machine only, so the machine's own key serves. *Built
    2026-12-25* (section 7).
  - *Kept document versions in Knot and Turnstone* (`knot-versions/src/journal.rs`, `journal/received.rs`):
    a joined machine can't keep one, and drops the other machine's with a log line. D2 covers it: sign with
    the machine's own key and check it against the list.
  - *Co-op and remote search invitations* (`resident_mere_coop_identity.rs`): the guest's file already
    carries the owner's documents, so the guest can check a listed machine there. D2 covers it.
  - *Places in Turnstone*: opening, founding and writing all fail, in Turnstone, Commons, Gemot and
    Stickleback. The founding key and the members-only site id have to be the same on every machine.
  - *Gemini login certificates* (`turnstone/src/gemini_identity.rs:141`): the page fails, and feeds and
    uploads go out with no certificate. The site knows the person by this key.
  - *Not affected:* the carriage lease (`carriage_host_commissioning.rs:28`) carries grants that only the
    main machine gives.
- **2026-12-25, passing a key sealed to another machine.** Read at Dramatis `681a6f0` and Graphshell
  `44f05414`, not run. Ruled in D21 and D22.
  - *`sporran`'s wrap is between two machines.* `wrap_private_epoch_material` and
    `seal_remote_auth_refresh` seal under the wrapping key one pairing made
    (`ConfirmedPairing::wrapping_key`), which the main machine and that one device know. Two joined
    machines share none.
  - *What it carries is shared by all.* The persona's private epoch is a secret every machine paired
    with `private-read` holds, with earlier epochs kept beside it
    (`castellan/src/custody/wallet/epochs.rs`). Custody already makes named keys from it, the same on
    every machine (`EpochKeys`, `djinn-custodian/src/wallet.rs`), and seals bytes under it with a marker
    naming the epoch (`Payload`, `castellan/src/custody/wallet/sealer.rs`). Knot's vault key and Djinn's
    kept documents use these today.
  - *Removal already turns it.* `revoke_remote_auth_device` makes a new epoch and a refresh for each
    machine that stays (`MakeRefresh`, `InstallRefresh`).
  - *Gaps.* Nothing in Djinn carries a refresh from one machine to another, or opens a pairing. A
    pairing hands over the epoch only when its ticket asks for `private-read`, and then the newest one
    only (`djinn-custodian/src/wallet/pairing.rs`, `issue`).
  - *A named key follows the newest epoch.* `EpochKeys` takes no epoch in its request, so a key an app
    takes by name, Knot's vault key among them, changes when a removal turns the epoch.
  - The personal graph's own key group (`mere-resident/src/sync/graph_keys.rs`) also reaches every
    listed machine and turns at removal, but Djinn holds its keys.
- **2026-12-26, what places need on a joined machine (D20).** Read from Turnstone `58b86b71`, Gemot
  `58e5d91`, Eidetic `82378fd` and Dramatis `c0f2ae8`. The place path asks the main key for three kinds of
  thing, and a joined machine is refused all three.
  - *Sealing on this machine alone:* the place's group session and prekey
    (`turnstone/src/place/worker/sealed_group_store.rs`, `derive_secret`) and kept-version state
    (`version_store.rs`). A machine's own secret is there to use: `DeviceKeyProvider::agreement_key`.
  - *Keys every machine must share (D25):* the founding key and the key behind a members-only site id.
    Nothing asks custody to make one, so a joined machine can't found a place or a members-only site.
  - *Signatures other members check:* membership, objects, catalogue, constitution and delegation in Gemot
    (`gemot/src/moot/{group,records,workflow,constitution,delegation}`), the shared graph and chat in
    Commons, `mien` and the relay binding, the group key lane and prekey identity in Stickleback, and
    Turnstone's own delegations and kept-version offers. Each is a key made from the main key with the main
    key's word for it (`DerivedKeyAttestation`), and each reader takes the signer's name from that word
    (`stable_writer_subject`).
  - *What there is to build on:* Stickleback's `Writer::elsewhere`, `listed_writer`, `presents` and listed
    group seats, several to a persona (`writer/listed.rs`, `group_session/listed.rs`). The personal graph is
    their one user: a machine's log opens with its persona's and its own documents, and readers name the
    writer through them (Mere `pandect/src/personal_sync/listed.rs`). No Gemot record names a persona and no
    Gemot crate turns that feature on. A machine can already sign a delegation certificate as itself
    (`mere-resident/src/resident_mere_coop_identity.rs`, `sign`).
  - *The member's name.* A place knows a member by `master_public_key`. With recovery words that is the main
    machine's root key, which a recovery changes and a joined machine never has. So the main machine too
    has to be read through the persona's document, and members hold that document whatever a joined
    machine shows them. It lists each machine's key under a derived tag, without names.
  - Turnstone's `recipient_for_root` gives nothing once a persona has two seats (`rekey_without.rs`,
    `reticulum_graph.rs`). Neither kept-version salt is in Turnstone's declaration; not traced further.
- **2026-12-26, a friend's file from a joined machine (D19).** The file's grant is an insigne certificate
  and `Permission::check` wants the main key as its root and no further passing on
  (`friend-reads/src/lib.rs`). D19 is a chain of two: main key to machine, machine to the friend's browser.
  - The scope names the computer's own endpoint (`friend_reads::scope`), so the main machine has to learn
    each machine's reading endpoint before it signs. A machine's document lists its carrier keys by label.
  - The main key signs a certificate through `sign_delegation`, which the custodian asks about every time.
    D23 has that certificate renewed with the machine's permission, by itself. D32 limits unattended renewal to a previously approved grant.
- **2026-12-26, a login made in another program (D25).** Custody takes in a 32-byte Ed25519 key and Turnstone
  makes its own certificate from it, with a fixed name and dates (`gemini_identity.rs`, `mint_identity`).
  A site that knows a person by the certificate's fingerprint meets a stranger, and a key of another kind,
  RSA being common, can't be taken in. D31 keeps the original pair.
- **2026-12-26, a joined machine and the main one name different main keys.** Custody on a joined machine
  answers `master_public_key` with the persona's own key. On the main machine it is the root key. The two are
  the same until the persona has recovery words, which is the persona T-PC joins (D5), and a recovery
  changes the root again. So this key can't name a person across machines, and comparing it with
  `persona_public_key` doesn't say whether a machine holds the main key.
  - Fixed (section 7): Djinn's journal key, co-op and remote search invitations, and the scope that synced
    edits are sealed under.
  - *Still to go through:* Turnstone uses it in some thirty places, among them approvals of Gemini logins
    (`gemini_identity.rs`), installed denizens and most of `place/worker/`. Each needs the persona's key,
    or the root its newest list names. The two resident cases are addressed above (2026-12-29).
- **2026-12-24, removal needs a restart today.** Djinn presents its device list to other machines only when
  its sync host opens (`personal_sync_host.rs`, `present`). J8 has to present it when the list changes.
- **2026-12-24, Meadowcap** has no revocation, so removal is ours (section 2).
- **2026-12-24, telling programs apart.** `pin()` in `mere-resident/src/applications.rs` returns nothing
  on Unix, and `identify` then admits any caller. Djinn can start an app and hand it a one-time handle
  (`armillary/crates/djinn/src/door/launch.rs`, `djinn --launch`), which the consent dialog never sets up.
  A program that skips the door and asks the custodian gets what Djinn gets (custody D20).
- **2026-12-24, Linux.** The desktop portal takes an app's name from its sandbox; an app outside one can
  claim any name (KDE's portal permissions page). `fprintd` offers no key.
- **2026-12-24, O-PC.** Windows reports passkey interface version 9 and Hello available. The persona
  `9e04ef20` has three small files in custody, all from 2026-12-23.
- References: Meadowcap and Willow'25 (willowprotocol.org); Mozilla's ecosystem platform pages on pairing
  and scoped keys; RFC 9987 section 10; W3C DID Core 5.3; Matrix cross-signing; WebAuthn level 3.

## 5. Decisions

### machine joining D1. Joining lives in Dramatis's pane (2026-12-24)
Not a Djinn window. Mark: "like the producer frame model"; Djinn is "to be a daemon, not … an
application that you open". Pairing messages travel **"Both"** ways: a nearby list, and a ticket by QR or text.

Links: area identity · refines persona document D40 · plans J5 · summary Machines join in Dramatis's embeddable pane, by nearby list or ticket.

### machine joining D2. A machine signs as itself, within limits (2026-12-24)
**"Finish it, with limits (Recommended)"**: every place accepts a listed machine's own key, its permission is
checked as its edits arrive, it may pass on part of what it holds, and T-PC gets everything by default.

Links: area identity · refines persona document D41 · plans J3 · summary Listed machine keys sign everywhere, under a permission that can be narrowed and passed on.

### machine joining D3. Meadowcap, by a trimmed copy of its authors' library (2026-12-24)
Format: "Yeah, I'm down for MeadowCap." Checker: "evaluate their library in more detail before trying to
make our own checker", then, shown section 4, **"Use a trimmed copy"** over using it as published or writing our own.

Links: area identity · amends the certificate format question in `2026-12-04_custody_standards_plan.md` 5.13 · plans J1 · summary Permissions are Meadowcap, checked by our trimmed copy of willow25.

### machine joining D4. Removal by list and by end date; 30 days (2026-12-24)
**"Both, as today (Recommended)"** and **"30 days (Recommended)"**, renewed by itself on meeting O-PC, a
setting. Edits made past the date wait on their machine.

Links: area identity · draws on persona document D50, persona document D67 · refines persona document D74 · plans J8 · summary A dropped machine stops when others hear, or at its 30-day end date.

### machine joining D5. A new persona with recovery words before T-PC joins (2026-12-24)
**"New persona now (Recommended)"**. The words are a fallback: "the 12 words should not be the only way of
signing in". This replaces `9e04ef20` as the persona T-PC joins. Djinn's shared store on O-PC waits for it.

Links: area custody · draws on persona document D110 · plans J2 · summary T-PC joins a new persona made with 12 recovery words.

### machine joining D6. Logging in connects; each app is approved (2026-12-24)
Asked how T-PC unlocks: "the login connecting you to the mesh makes sense. I don't think that everything
should be open just from that, though, right? Maybe an app has to be opened and authorized to send some
data so that not just any program can ask for the key." And: "let's get this application versus logging in
split done"; "Let's have Firefox be our model." Phone scanning: "We got to build that", not now.

Links: area custody · refines custody D20 · draws on persona document D105 · plans J4 · summary Login opens only the connection; an app's data opens when that app is approved.

### machine joining D7. T-PC's software and its former persona (2026-12-24)
The custodian installer and T-PC's update happen here: **"Here, as part of this (Recommended)"**. The former
persona: **"Delete it after joining"**, listed first and asked again.

Links: area custody · refines custody D11 · plans J7, J8 · summary T-PC gets the custodian here; its former persona goes after joining, on a second yes.

### machine joining D8. An approval belongs to the program, by launch first and packaging after (2026-12-24)
Shown that Linux approvals name no program and that skipping Djinn's door reaches the custodian: **"Both,
packaging after (Recommended)"**, over packaging before T-PC joins, or launch by Djinn alone.

Links: area custody · refines custody D20 · plans J4, J9 · summary Djinn recognises an approved app by starting it; packaged identities checked by the custodian follow.

### machine joining D9. An approval lasts until removed (2026-12-24)
**"Until removed, adjustable (Recommended)"**: once per app per machine, with a setting to ask at each login.

Links: area custody · draws on machine joining D6 · plans J4 · summary App approvals are remembered until removed; a setting per app asks at each login.

### machine joining D10. A closed app's data keeps moving, sealed (2026-12-24)
**"Yes, still sealed (Recommended)"**: Djinn passes on encrypted edits it can't read, with encryption on and a
key for each app's data.

Links: area custody · draws on machine joining D6 · plans J4 · summary Djinn syncs closed apps' data without being able to read it.

### machine joining D11. Three limits on permissions (2026-12-25)
Put to Mark as three limits I had chosen, with "I'd keep all three. Are you happy with them?" Mark: **"Sure."**
- A permission passes through at most five holders.
- A friend can't pass a permission on.
- Data is filed by app, then by kind, such as `turnstone/sessions`.

Links: area custody · draws on machine joining D3 · plans J1 · summary Permissions pass through at most five holders, a friend can't pass one on, and data is filed by app then kind.

### machine joining D12. The app door uses Djinn's own key (2026-12-25)
*Read:* an app's session at the door used two keys the main key vouches for, kept and signed with by the
custodian (persona document D107). A joined machine has no main key, so apps there could not connect.
Both ends of that session are inside Djinn, and which app is connecting is checked separately. Mark:
**"Djinn's own key (Recommended)"**.
- Djinn makes a key each time it starts and never keeps it. The custodian no longer signs for the door.
- The persona's key is passed to apps separately, so none of them sees a different persona. That is why
  the vault lock's ruling 46 turned down a door with its own identity.
- The door stays shut until the vault first opens, and stays open through a lock (rulings 40, 63 and 76).
- Not taken: the custodian keeping this machine's key through a lock and signing each session.

Links: area custody · contradicts persona document D107 · refines persona document D95 · draws on machine joining D2 · plans J3 · summary The app door uses a key Djinn makes at start, replacing the two door keys the custodian kept; apps are told the persona separately.

### machine joining D13. Removing a machine ends what it passed on, and a grantee can be kept (2026-12-25)
Mark chose **"Stop it too (Recommended)"**, then: "you should be able to set up an additional connection
that would survive the removal of the grantor to the grantee. So if you want to persist a connection
between you and the grantee instead of between you and the grantor and the grantee, like if you want to
cut out the grantor, then you should be able to do that and maintain the grantee if there is a reason to
do so."
- Every machine of Mark's that a permission passed through must still be on the list.
- A grantee is kept by a new permission from a machine that stays, for the same data, no wider and with its
  own end date. It can be given at any time, before a removal or after.
- Removing a machine lists who would lose access through it and offers to keep each one.
- For that list, each machine records what it passes on, to whom and for what, in the persona's synced
  data, where the other machines can read it. Nothing records this today.
- The permission comes from a machine and not straight from the shared-data key: the first holder has to be
  a listed machine, so a copied data key can't let anyone in.

Links: area custody · refines machine joining D4 · draws on machine joining D2 · plans J3, J8 · summary Removing a machine ends the access it passed on, and any grantee can be kept by a direct permission from a machine that stays.

### machine joining D14. A recovery makes a new shared-data key (2026-12-25)
*Read:* the key is made from the main key, and a recovery with the 12 words makes a new main key, as it
already does for the lease and SSH keys. Mark: **"Make a new one (Recommended)"**.
- A lost or stolen main machine can give out no access after a recovery. Data already synced stays.
- Each other machine needs a new permission from the recovered one before its next edits are taken.
- Not taken: carrying the old key over, which needs a copy kept to recover it from.

Links: area custody · draws on machine joining D3, D5 · plans J2, J3 · summary A recovery with the 12 words replaces the shared-data key, and every machine then needs a new permission.

### machine joining D15. Djinn's own search and timeline follow the approved apps (2026-12-25)
Asked whether Djinn's reading of saved data needs an approval of its own on a joined machine. Mark:
**"Follow the apps"**, over the recommended single question for search and over none at all.
- Search and the timeline cover the apps approved on that machine, and nothing else. They ask nothing.
- An app that isn't approved there never shows in results, and taking its approval back removes it.

Links: area custody · refines machine joining D6 · draws on machine joining D9 · plans J4 · summary On each machine Djinn's search and timeline cover only the apps approved there, with no question of their own.

### machine joining D16. An edit that can't be checked yet is held (2026-12-25)
*Read:* a synced app's edit that arrives before its writer's documents, or while this machine's clock is
behind, is refused and not offered again in that session. Mark: **"Hold and check again (Recommended)"**.
- It is kept aside where no app reads it, and checked again when newer documents arrive or the clock
  catches up. What still can't be checked after 30 days is dropped.
- An edit that is plainly not allowed is refused at once, as now.
- Not taken: refusing it and asking for it again.

Links: area identity · refines machine joining D2 · plans J3, J7 · summary An edit whose writer's documents or start date haven't arrived is held unread and checked again, for up to 30 days.

### machine joining D17. A removed machine's old edits are taken up to its removal (2026-12-25)
*Read:* a machine that joins after another has left refuses the departed machine's edits, because the list
no longer names their writer. Mark: **"Take them up to removal (Recommended)"**.
- The machine that removes another signs a note of the last edit it had from it in each place.
- A machine that joins later takes edits up to that point and refuses anything after it, as the personal
  graph already does at a drop (persona document D74).
- Not taken: handing a new machine the present state signed by a machine that stays, which loses who
  wrote what.

Links: area custody · refines machine joining D4 · draws on persona document D74 · plans J3, J8 · summary Removing a machine signs where its edits stopped in each place, and machines that join later take them up to there.

### machine joining D18. A site sees one login from every machine (2026-12-25)
*Read:* Turnstone makes the certificate a Gemini site knows you by from the main key, which a joined machine
doesn't hold, so those pages fail there. Mark: **"Same login (Recommended)"**.
- The machine that first logs in to a site makes that site's key and passes it, sealed, to each listed
  machine. A machine that joins later is passed the ones there are.
- A removed machine still knows the logins it was passed. Removal lists those sites for changing by hand,
  and passes it no new ones.
- Not taken: a certificate of each machine's own, which a site meets as a stranger.

Links: area custody · refines machine joining D2 · plans J3, J8 · summary Joined machines are passed each site's login key, sealed, and removal lists the sites that key still opens.

### machine joining D19. A friend's file proves which machine of yours made it (2026-12-25)
*Read:* the file that lets a friend read Gemini pages through one computer is signed with the main key, and
the friend's browser never checks whose key it is. Offered each machine signing alone, or the file also
carrying the persona's list, Mark: **"2, but not the whole list, maybe just the authing machine and/or
associating it with your gaz contact?"** Taken as both.
- The machine signs the permission with its own key. The file adds one certificate, in which the main key
  vouches for that machine and for this use. It names no other machine.
- The friend's browser checks main key, then machine, then friend, and keeps the machine under its contact
  for you: `gaz`'s `Contact` anchored on the main key, the machine added with `attest` and that certificate
  as its proof. A file from another of your machines lands under the same contact.
- The main machine's own files stay as they are and old ones stay valid: with no such certificate, the
  signer has to be the main key.
- Not taken: the whole list, which shows a friend every machine; the machine's word alone.

Links: area custody · refines machine joining D2 · plans J3 · summary A friend's reading file carries the main key's word for the one machine that made it, and the friend's browser files that machine under its contact for you.

### machine joining D20. Shared places are part of this (2026-12-25)
*Read:* on a joined machine, opening, founding and writing to a place in Turnstone all fail. The change
reaches Turnstone, Commons, Gemot and Stickleback, and other members need the update too. Mark: **"Part of
this (Recommended)"**.
- A joined machine takes part as the persona and signs with its own key. Members check it against the
  persona's list.
- The two keys that have to match on every machine, the founding key and the one behind the members-only
  site id, are passed sealed, the same way as D18's.
- Not taken: joining without places, and a plan of their own for them.

Links: area custody · refines machine joining D2 · draws on machine joining D18 · plans J3 · summary A joined machine takes part in shared places as the persona, under its own key, checked against the persona's list.

### machine joining D21. Keys pass between machines sealed under custody's epoch (2026-12-25)
*Read:* `sporran`'s wrap works between the main machine and one device, under the key their pairing
made. Custody keeps a persona-wide secret, the epoch, on every machine paired with `private-read`,
makes named keys from it, seals under it and turns it at removal (section 4). Mark: **"Custody's epoch
(Recommended)"**.
- Custody makes and keeps a passed key: a site's login (D18), a place's founding key and the key behind
  its members-only site id (D20). A copy leaves custody only sealed under the epoch, as a record in the
  personal graph, and another machine's custody takes it from there.
- Each app's data key (D10) is a named key from the epoch, which custody already gives app by app.
- Djinn carries custody's refresh to each machine that stays after a removal, and joining asks for
  `private-read`.
- Not taken: sealing to each machine's own key with HPKE, a new dependency and one record per machine
  per key; the personal graph's own key group, whose keys Djinn can read (D10).

Links: area custody · refines machine joining D10, D18, D20 · draws on persona document D50 · plans J3, J4, J5, J8 · summary Passed keys live in custody and travel sealed under the persona's epoch; an app's data key is a named epoch key.

### machine joining D22. A joining machine is given the earlier epochs too (2026-12-25)
*Read:* a pairing hands over the newest epoch only, so what was sealed before the last removal doesn't
open on a machine that joins after it. No ruling covered this. Mark: **"Earlier epochs too
(Recommended)"**.
- The main machine hands a joining machine every epoch it keeps. Passed keys and documents kept before
  it joined open there, and nothing is sealed again.
- A removed machine learns nothing by this: it held those epochs already. What is sealed after its
  removal is under an epoch it never had.
- Not taken: the newest epoch only, with passed keys sealed again at each removal and joining, and
  earlier kept documents closed to the new machine.

Links: area custody · refines machine joining D18 · draws on machine joining D21 · plans J3, J5 · summary A machine that joins gets every epoch the main machine keeps, so earlier sealed keys and documents open there.

### machine joining D23. A machine's certificate for friends' files travels and lasts like a permission (2026-12-25)
*Read:* a friend's permission must carry an end date (`friend-reads`, `Permission::check`), and a
machine's permission lasts `sync.permission_days`, 30 unless set, renewed in the personal graph. Mark:
**"Like permissions (Recommended)"**.
- The main machine puts D19's certificate in the personal graph beside the machine's permission, with
  the same end date, and renews it with the permission.
- A removed machine gets no renewal, so a friend's browser stops taking its new files within that time.
- Not taken: no end date, which a friend's browser could never see withdrawn; asking the main machine
  for each file, which fails while it is off.

Links: area custody · refines machine joining D19 · draws on machine joining D4 · plans J3 · summary The main key's certificate for a machine's friend files rides in the personal graph and is dated and renewed like its permission.

### machine joining D24. Without a Djinn, the friend's extension keeps the contact (2026-12-25)
*Read:* the friend's browser is the Graphshell extension (`turnstone/ports/graphshell/web/friend-reader`),
which keeps no contacts. Djinn does (`personal_facts.rs`). Mark: **"In the extension (Recommended)"**.
- The extension keeps a small list of its own: your main key and each machine it has seen that key
  vouch for. It hands the list to Djinn's contacts when a Djinn is present.
- Not taken: filing under a contact only where there is a Djinn.

Links: area identity · refines machine joining D19 · plans J3 · summary The friend-reader extension keeps your main key and vouched machines itself, and hands them to Djinn's contacts when there is one.

### machine joining D25. Shared keys travel as sealed copies, and can be brought in (2026-12-25)
*Read:* with D22 every machine holds every epoch, so a shared key could be worked out on each machine from
a named epoch, with only the epoch's id recorded. Mark, shown both: "importing identities seems a
necessity, especially given that we want the data to be portable"; a sealed copy with importing "seems like
it's the more secure of the two". Then: **"Sealed copy, with import (Recommended)"**. D21 stands.
- Custody makes a shared key, or takes in one made in another program, and a sealed copy goes to the
  other machines. A key worked out from an epoch can't be one made elsewhere.
- Two machines that make a login for one site while apart end with two keys. Mark is asked which to keep.
- Copies move only over links between listed machines, where each end proves its own key and is checked
  against the persona's list. Mark asked for this: "communicate what needs to be communicated in a
  bilateral fashion between the members of the mesh", as SSH does.
- Not taken: working keys out from a named epoch, for all of them or only for those made here.

Links: area custody · refines machine joining D18, D20, D21 · plans J3 · summary Shared keys travel as sealed copies, a key made in another program can be brought in, and Mark picks when two machines made different logins for one site.

### machine joining D26. A new epoch at a removal, or on request (2026-12-25)
Mark asked "would a new epoch always have to happen every time a member is removed from a group? You know,
that could just be like a triggered thing". Put as at a removal, by hand as well, or on a schedule too:
**"At removal, or on request (Recommended)"**.
- Removing one of the persona's machines makes a new epoch, as now. A button makes one at any other time,
  for when something may have leaked.
- Shared keys made before it keep working until each is changed.
- Removing someone from a shared place changes that place's own group keys and not the persona's epoch.
- In the same round Mark asked whether a joining machine should get only the epochs it was present for,
  and kept D22: **"All of them (Recommended)"**.
- Not taken: a schedule.

Links: area custody · refines machine joining D21 · draws on machine joining D22 · plans J8 · summary A persona's epoch changes when one of its machines is removed, or when Mark asks for it.

### machine joining D27. A new invitation asks, and work under it doesn't (2026-12-26)
*Read:* the main machine's custodian asks every time the main key signs an invitation. A joined machine
signs with its own key, which unlocking through Djinn already allows, so nothing asks there. Mark: **"Ask
each time unless you're operating on the same grant (like if you were invited, joined, and the invite is
still valid, don't need to ask again when you answered for that same session"**.
- A joined machine asks before each new co-op or remote search invitation. That is one question, though the
  machine's key signs twice to make one.
- While an invitation answered for is valid, work under it doesn't ask again.
- What counts as the same grant for the one who invites is D28 to D30.

Links: area custody · refines machine joining D2 · plans J3 · summary A joined machine asks before each new co-op or remote search invitation, and not again for work under one that is still valid.

### machine joining D28. Inviting someone again reuses a valid invitation (2026-12-26)
*Read:* inviting the same person to remote search again made another invitation, good for seven days from
then, and asked, though co-op hands back the one there is. Asked "reuse it without asking?", Mark:
**"Reuse, don't ask"**.
- While an invitation to the same guest and record is valid and the machine that made it is still listed,
  it is handed back. Nothing is signed and nothing asks. Its end date doesn't move.
- After it ends or is withdrawn, a new one asks (D27).

Links: area custody · refines machine joining D27 · plans J3 · summary Inviting someone to remote search again hands back their invitation while it is valid, without asking.

### machine joining D29. Ending co-op access asks on the machine it is ended from (2026-12-26)
*Read:* ending someone's co-op access signs a withdrawal, which asked on the main machine and not on a
joined one. Mark: **"It should ask where you end it, no?"** Taken as: a joined machine asks too.
- A no leaves the guest's access as it was, until the invitation expires.
- Withdrawing a remote search invitation signs nothing and still doesn't ask. The question was about co-op.

Links: area custody · refines machine joining D27 · plans J3 · summary Ending someone's co-op access asks once, on whichever machine it is ended from.

### machine joining D30. A new co-op invitation replaces an expired one, with one question (2026-12-26)
*Read:* co-op refuses a new invitation until the one before it is ended, expired or not, so renewing one
would ask twice (D27, D29), and the first question protects nothing. Asked "Can a new co-op invitation
replace an expired one with just one question?", Mark: **"single question is fine"**.
- Inviting the same person after their invitation has expired asks once and puts the new one in its place.
- One that is still valid is handed back as now, or has to be ended first to change what it allows.
- Put to Mark for the same person. A different guest after an expired invitation wasn't asked about.

Links: area custody · refines machine joining D27, D29 · plans J3 · summary Renewing an expired co-op invitation asks once, and the new one replaces it.

### machine joining D31. Imported Gemini logins retain their certificate (2026-12-28)
*Read:* a 32-byte Ed25519 seed and a freshly minted certificate cannot preserve the certificate
fingerprint the site knows. Mark: **"Keep the original certificate and private key together, sealed by
custody (Recommended)"**.
- Preserve the pair when passing it to the other listed machines. A new certificate from the same key
  is not the same login for this purpose.

Links: area custody · refines machine joining D25 · draws on machine joining D18 · plans J3 · summary Custody seals and passes the original certificate and private key together for imported Gemini logins.

### machine joining D32. Ask for a machine's first friend-reading grant (2026-12-28)
*Read:* the main key asks at each signature. A 30-day permission can be renewed after about 10 days,
when the machine is connected and less than two thirds remain. Mark: **"Ask for the first grant, then
automatically renew only the same listed machine, endpoint and scope (Recommended)"**.
- This concerns the main machine vouching for a machine's friend-reading endpoint, not the individual
  invitations that machine signs. A refusal gives it nothing. A different machine, endpoint or scope
  needs fresh consent; removal bars renewal.

Links: area custody · refines machine joining D23 · draws on machine joining D19 · plans J3 · summary Ask first and renew automatically only for the same listed machine, endpoint and friend-reading scope.

### machine joining D33. One directory of machines per shared place (2026-12-28)
*Read:* Gemot's membership record carries no persona. Stickleback already checks a writer against a
directory of signed documents. Mark: **"One signed directory per place, shared across its records and chat
(Recommended)"**.
- All of a place's lanes use the same newest signed lists. Members can see keys and a machine count,
  not the machines' names. An unknown writer waits under D16; one known to have been removed is refused.

Links: area identity · refines machine joining D20 · draws on machine joining D16 · plans J3 · summary A place shares one signed machine directory across its lanes.

### machine joining D34. Use the latest list known to an invitation's guest (2026-12-28)
*Read:* without newer information, a removed inviter and a guest can keep using a co-op invitation for
up to 24 hours, remote search up to seven days. Mark: **"Check the newest signed list held in contacts and
invitations, with expiry as the fallback (Recommended)"**.
- An older invitation cannot roll back a newer list. The guest need not trust the inviting machine
  to report its own removal.

Links: area custody · refines machine joining D2 · draws on machine joining D4, D28 · plans J3 · summary Guests check contacts and invitations for a newer signed list, falling back to expiry.

### machine joining D35. Keep Knot's existing scope for versions (2026-12-28)
*Read:* changing the sealing scope in Knot's declaration would close versions kept under it.
Mark: **"Keep the current Knot-specific scope (Recommended)"**.
- It stays `knot-editor.retained-content/custody-v1`. This does not grant or renew a live app approval.

Links: area custody · applies machine joining D2 · draws on machine joining D6 · plans J3 · summary Knot retains its existing declared sealing scope for document versions.

### machine joining D36. A friend keeps one contact after recovery (2026-12-28)
*Read:* with recovery words the current signing root can change. Mark: **"Include the persona’s signed
statement naming its current signing key, without the machine list. Keep one contact and accept old
files as before. (Recommended)"**
- Check the signed root before using the stable persona to group files. A bare name is not proof.
  Existing files keep their direct signature check.

Links: area identity · refines machine joining D19 · draws on machine joining D5, D24 · plans J3 · summary A friend's contact follows the signed root across recovery, without a machine list.

### machine joining D37. Show the actual end of a friend’s permission (2026-12-28)
*Read:* a machine can have fewer days left than the requested permission. Mark: **"Issue for the
shorter time and show the actual end date. (Recommended)"**
- The friend's permission must end at or before the machine's certificate. An ended certificate
  authorizes nothing, even if the usual setting would be longer.

Links: area custody · refines machine joining D23 · plans J3 · summary Limit the file to what the machine can give and show its actual end date.

### machine joining D38. A declined friend-reading request stays declined (2026-12-28)
*Read:* permission checks repeat while connected. Asked when to ask again, Mark: **"Only after a new
explicit request from that machine. (Recommended)"**
- Reconnecting, restarting and replaying the same request do not repeat the question.

Links: area custody · refines machine joining D32 · plans J3 · summary A refusal lasts until that machine explicitly asks again.

### machine joining D39. A separate device document for each place (2026-12-28)
*Read:* the ordinary device document also lists other services and place identifiers. Mark: **"Sign
a separate device document containing only this place’s keys. Keep the persona’s signed machine list.
(Recommended)"**
- The device signs just the place's writer and carrier. Presenting it does not publish that place's
  keys in another place or in the ordinary contacts document.

Links: area identity · refines machine joining D33 · plans J3 · summary A place sees just its own device keys and the signed list of machines.

### machine joining D40. A separate, write-only browser approval for friends (2026-12-28)
*Read:* Mere owns contacts. The browser's native connection can keep clips but has no contact
permission. Mark: **"Give the browser a separate, write-only approval for verified friends. Queue
locally until approved. (Recommended)"**
- The extension keeps the verified contact while Djinn is absent or the approval is missing.
  The handoff gives the browser no access to read contacts. Recheck the proofs on receipt.

Links: area identity · refines machine joining D24 · draws on machine joining D6, D9 · plans J3, J4 · summary The browser queues verified friends until approved to write them, independently of Mere.

### machine joining D41. Put the signed removal cutoff in the place too (2026-12-28)
*Read:* other members cannot see a removal note in the personal graph. Mark: **"Also publish a
signed copy in that place, with only that place’s last accepted edit hashes. (Recommended)"**
- Keep the personal graph note. A member joining later can check the removed writer’s history in
  that place without learning about other places.

Links: area custody · refines machine joining D17 · draws on machine joining D33, D39 · plans J3, J8 · summary Each place sees its own signed cutoff for a removed writer.

### machine joining D42. Resolve duplicate members-only listings without losing history (2026-12-29)
*Read:* two machines publishing the same address while apart can create two keys. Each
key names a distinct listing. Choosing a key in custody alone does not withdraw the other
advertisement. Mark: **"Ask which listing to keep, then withdraw the other and retain its
history. (Recommended)"**
- Offer the choice for that place and address. A dismissal keeps both until a decision.
  The withdrawal belongs to the losing listing, not the site or the winning listing.

Links: area identity · refines machine joining D20, D25 · plans J3 · summary Ask which duplicate members-only listing to keep and withdraw the other without erasing its history.

### machine joining D43. Request an earlier app key by generation (2026-12-29)
*Read:* custody keeps earlier private epochs but releases named keys from the newest one
only. Knot requests a single vault key at startup. Mark: **"Ask for an older key by
generation when needed. Mark new data with its generation and keep older keys out of
unused apps. (Recommended)"**
- Seal new data under the current generation. An earlier key request is subject to the
  same app, persona and scope checks. Joining still transfers all kept epochs to custody
  (D22), not to every app.

Links: area custody · refines machine joining D21 · draws on machine joining D6, D22, D26 · plans J4, J8 · summary Mark sealed data with the generation and release an earlier app key on demand only.

### machine joining D44. A live document invitation follows the member (2026-12-29)
*Read:* the place admits a person, but the separate two-signature permission for
opening a live Knot document ends at one computer. Asked if an invited writer can
open the document on their other listed machines, Mark: **"Yes, use the same
permission after each machine proves it belongs to that member. Recheck both sides
against the place directory. (Recommended)"**
- Keep the document, scope and end date of the invitation. Check the machines at
  both ends against this place's current signed directory, including as edits arrive.
  Another member cannot use that proof. A listed machine alone has no invitation.

Links: area identity · refines machine joining D20, D33 · draws on machine joining D2, D13, D39 · plans J3 · summary A live document invitation covers the same member's listed machines, with the place directory checked at both ends.

### machine joining D45. Turnstone supplies the history at removal (2026-12-29)
*Read:* the place worker holds the histories. Custody takes the device ID but has no
record of the last edits that Turnstone accepted. Option 2 required Turnstone open.
Mark: **"2, but probably the places where turnstone holds the history need to be
abstracted into a private index"**.
- Require Turnstone to supply its accepted hashes at removal. Use a private index
  over the histories it holds, rather than another copy maintained by custody.
  D41 still limits the public note to the one place.

Links: area custody · refines machine joining D17, D41 · plans J3, J8 · summary Turnstone must be open to supply the accepted edit hashes for removal from its private history index.

### machine joining D46. Match unmarked Knot data in custody (2026-12-29)
*Read:* older Knot vault records and synced edits have no generation marker. After
rotation the newest key alone cannot open them. Mark: **"Have custody authenticate
the sealed item and release only its matching key to the approved app. (Recommended)"**
- Check the persona, approved app and declared scope before matching. Return nothing
  for an item that does not authenticate. A marked item still asks for its own
  generation under D43, never a search after an authentication failure.

Links: area custody · refines machine joining D43 · draws on machine joining D6, D22 · plans J4, J8 · summary Custody matches unmarked Knot records and edits and releases only the authenticated key.

### machine joining D47. An existing machine welcomes another of the same member (2026-12-29)
*Read:* the permission for a live document follows the member, but the encrypted
group needs a seat on each machine. An ordinary invitation could start a new
term. Mark: **"Let an existing machine of that member welcome its newly listed
machine and pass the original invitation privately. Keep the end date. (Recommended)"**
- Check both machines against this place's directory. Give the joining machine its
  own seat, without copying a private session, adding another person or signing
  another grant. The original issuer, scope, withdrawal and end still govern.

Links: area custody · refines machine joining D44 · draws on machine joining D33, D39 · plans J3 · summary A listed machine can welcome another of the same member without renewing the invitation.

### machine joining D48. Carry a large unmarked item in bounded messages (2026-12-29)
*Read:* the app door allows 256 MiB, the custodian 1 MiB per message. Mark:
**"Send the sealed item in bounded pieces on the existing connection. Keep the
1 MiB message limit and use the app door’s overall limit. (Recommended)"**
- Authenticate the complete item before releasing anything. An unfinished
  transfer has no effect and cannot be continued on a different connection.

Links: area custody · refines machine joining D46 · plans J4, J8 · summary Send unmarked items on the same connection in bounded pieces and authenticate the whole.

### machine joining D49. Keep approvals that already name an executable (2026-12-29)
*Read:* Windows recorded the program path. Linux consent recorded only the app
name. Mark: **"Keep approvals with a recorded executable and the same limits.
Ask again for name-only entries. (Recommended)"**
- Only a Djinn launch can use the approval on either system. Moving decisions
  to Dramatis cannot widen them or bring back a removed approval.

Links: area custody · refines machine joining D8, D9 · plans J4 · summary Keep existing limits for programs with an executable and ask again for name-only entries.

### machine joining D50. Djinn carries a join's messages (2027-01-01)
*Read:* custody makes four messages per join (ticket, answer, reveal, bundle). The joining screen runs
inside an app such as Turnstone. Djinn holds the network endpoint and the nearby search. Mark: **"Djinn
carries (Recommended)"**.
- The screen asks Djinn through the app door. Djinn sends the messages over its own Murm endpoint, and
  afterwards already knows how to reach the new machine. Apps link no networking for this.
- The trait stays in `dramatis-surface`, as D1 has it, and Graphshell's pane gives it an implementation
  that talks to Djinn.
- Not taken: the app showing the screen opening its own endpoint for the length of the join.

Links: area identity · refines machine joining D1 · plans J5 · summary Djinn carries a join's messages over its own endpoint, behind the trait the pane owns.

### machine joining D51. A machine's name is synced privately (2027-01-01)
*Read:* the signed persona document lists machines by key, with no names, and D33 keeps names from a
place's members. Each name is typed by hand into Djinn's settings on every machine. The join answer
already carries a label. Mark: **"Synced privately (Recommended)"**.
- The name a machine is given when it joins travels sealed in the personal graph to the persona's other
  machines and to nobody else. A rename on one shows on all.
- No signed document that a friend or a place's member is shown carries it.
- Not taken: names kept on the main machine alone; local nicknames.

Links: area identity · draws on machine joining D33 · plans J5, J6 · summary A machine's name travels sealed in the personal graph to the persona's own machines and appears in no signed document.

### machine joining D52. The ticket is text now, and a QR code comes with the phone (2027-01-01)
*Read:* D1 ruled a ticket "by QR or text". Nothing of ours can scan a QR code, phone scanning was put off
in D6, and no QR library is in the family. Mark: **"Text now, QR with the phone (Recommended)"**.
- A join goes by the nearby list, or by a ticket pasted as text. The QR half of D1 is owed.

Links: area identity · refines machine joining D1 · draws on machine joining D6 · plans J5 · summary A ticket is pasted as text for now; drawing it as a QR code waits for something that can scan one.

### machine joining D53. A join has no practical end in custody (2027-01-01)
*Read:* custody's ticket demands an end date for the machine's grant, and nothing renews one
(`sporran/src/wallet_grant/pairing.rs`, `djinn-custodian/src/host/pairing.rs`, `pairing_open`). D4 already
ends a machine by the list and by a 30-day permission that renews itself. Mark: **"No practical end
(Recommended)"**.
- The grant is dated to 2100, as custody's tests do. The list and the permission are what end a machine.
- Not taken: 30 days with a renewal built in custody; a setting.

Links: area custody · draws on machine joining D4 · plans J5 · summary A joined machine's custody grant is dated far ahead, and the list and the 30-day permission end it.

### machine joining D54. The ticket is pasted into a text field in the card (2027-01-01)
*Read:* card forms take a pick from a list and nothing typed: every field must carry choices
(`chirograph/src/titulus/forms.rs`, `validate`), and nine crates in four repositories build or draw these
forms. Passphrases and recovery words are typed into Djinn's own prompt. The pane as first built asked the
carrier to collect the ticket, worded as Djinn asking in its own window. Mark: **"Text field in cards"**.
- Card forms gain a free-text field in Graphshell, and the ticket is pasted in the pane itself. Every host
  that draws forms draws the new field.
- The carrier is handed the ticket text; it does not ask for it.
- Not taken: a paste prompt of Djinn's; a button that reads the clipboard.

Links: area identity � refines machine joining D1, D52 � plans J5 � summary A join ticket is pasted into a free-text field that card forms gain, in the pane and not in a prompt of Djinn's.

### Choices of mine
Put to Mark with the design and not objected to ("Hey, I'm down. Go for it.", 2026-12-24): shared data has
its own key; an edit that arrives after the end date waits with its writer; the old persona stays on O-PC,
unused. The `Refused` cases stand as built, with `NotBegun` held and not refused (D16).

## 6. Open

- D44/D47: the two disposable machines used one document permission and separate
  seats. This does not verify the installed apps on O-PC and T-PC.
- D43/D46/D48: a large unmarked edit passed both doors across removal in a
  fixture. Exercise the installed app, older vault records and a manual
  rotation too (J8).
- D8/D9/D40/D49: connect the approval record and launch check to the running
  Djinn. The browser still needs a separate verified, write-only path. The
  extension keeps its queued contacts until the receiver accepts them.
- A custodian built from Dramatis `8266f4a` or later refuses an older Djinn's door requests. The Djinn kept
  as O-PC's way back (`archive/djinn-install-20261224`) stops working once O-PC's custodian is replaced.
- D17/D41/D45: Turnstone supplies the history. The note goes in the personal graph too, beside the permissions, and is written by the removal itself
  (J8). Not built. A machine that heard of the removal late may hold edits past the note; it should leave
  them out of what apps see, as D74 does.
- Reading permissions are given and renewed, and nothing asks for one yet. J4 does, with a key per app.
- D52: drawing the ticket as a QR code is owed, with the phone work.
- J5: a join asks for `identity.act` and `private.read`. `transport.egress` and the SSH scopes are left
  out as outside this plan; the joining machine answers as a hidden client.
- J8: Djinn has to act on a newer list while running, and give its own door that list (section 4,
  2027-01-01).
- D54: the pane still asks the carrier for the ticket (`Ask::ReachByTicket`). Owed: the free-text field
  in Chirograph's forms, each host drawing it, and the pane passing the text to the carrier.
- J5: "Add a machine" shows on a joined machine too, where custody refuses it with a plain sentence. The
  pane's snapshot does not say who holds the main key.
- J5: the ticket is shown as a card value. Whether a host lets it be copied from there is unchecked.

## 7. Progress

- **2026-12-24.** Written, ruled, and cleared to build.
- **2026-12-24, J1.** Built in `identity/crates/notochord/src/permits/`; 12 tests, and it builds for
  `wasm32-unknown-unknown`. Nothing calls it yet: J3 does.
- **2026-12-24, J3, first piece.** Synced domain edits and the two private lanes (document review and
  document history) are signed by the listed machine's own key, with no word from the main key inside.
  The receiver looks the key up in the device list and checks it belongs to the device the edit names
  (Mere `b62f85ed2`, `catchment/src/replica.rs`; Graphshell `74f5ff31`, `sync/personal_seals.rs`,
  `root_of`). Edits already on disk
  still read and keep their hashes. Test: `sync/machine_signing_tests.rs`, where a machine dropped from
  the list has its next edit refused. The space key and permissions are not checked yet.
  - Old edits that carry the main key's word are still taken, which would let a machine that ever held
    one keep writing after removal. The new persona (D5) starts with none, so taking them can stop then.
  - Not run: the two-computer versions of the review, history and domain tests. They need T-PC.
- **2026-12-25, J3, the app door and the space key.** Djinn's door uses its own key (D12; Dramatis
  `0b5e22c`, Graphshell `dd9b944f`). The main machine's custody holds the space key and gives that machine
  its first permission. Nothing asks for one yet, and no edit is checked against one.
  - An app reading a domain while an edit arrives can be told "the domain changed while it was being
    edited" instead of trying again (`mere-resident/src/domain_client/lines.rs`, `steady_lines`). It
    happens with the old signing too, and fails one long test now and then. Not fixed; it matters once
    two machines edit together.
- **2026-12-25, J3, permissions and early edits.** Edits are checked against permissions, and one that
  can't be judged yet is held (D16). Mere `8a56e28bf`, `681a9942e`; Graphshell `831141fc`, `e3880573`.
  Windows: 398 library tests, the long two-device test and 81 integration tests passed. Tests:
  `sync/shared_data_tests.rs` (a joined machine is refused, given a permission, writes, and is renewed),
  `sync/machine_signing_tests.rs` and the paired-domain test (an edit ahead of its writer's documents).
  - The main key's word is no longer taken once the persona lists shared data.
  - The joined machine in these tests refuses the main-key request by a test switch; custody's own refusal
    is tested in Dramatis (`pairing_tests.rs`).
  - Not run: Linux; two computers; a real Djinn with a real custodian.
  - *Next door, not fixed:* `pandect` with every feature on doesn't compile its `p6_interpret_reopen` test
    since `EvalOptions` gained two fields (Mere `6a81e74b0`). With its default features it passes.
- **2026-12-25, an app's reads and saves no longer stop when an edit arrives.** The failure noted above was
  not rare: in a release build it failed every time (found by the session installing Djinn on O-PC). Every
  arriving edit moved the domain's one counter, and an app that met it halfway gave up. Now a version once
  read stays read, and a save belongs to the version it was made from: it is sent again if that version
  still stands, and refused if not. Graphshell `ef4d76cc`, `mere-resident/src/domain_client/`. Release: the
  two-device test failed 3 of 3 before and passed 6 of 6 after. Debug: 399 library, the long test and 81
  integration tests passed. An app gets this when it is rebuilt.
- **2026-12-25, apps' unassociated keys on a joined machine.** Signed clips, shared folders and published
  sites use keys that custody seals with a key from the main key, so a joined machine could make none. It
  now seals them with its own. Dramatis `1a4a7275`; the custodian's 141 tests passed, one with two custodians.
- **2026-12-25, the custodian's door rule is gone.** O-PC's install finished with Djinn `42fa51cb`, which
  makes its own door key. The `djinn-door` rule, the two keys kept through a lock and their exemption
  from the lock are removed (Dramatis `8266f4a`). No key signs through a lock now. The custodian's 141
  tests passed on Windows. O-PC's installed custodian is still `3607afa`.
- **2026-12-25, Djinn's inference journal on a joined machine.** A machine without the main key makes the
  key to its own journal file from its own agreement key, and the journal names the persona, not the
  machine (Graphshell `5f33c9cee`, `mere-resident/src/resident_inference/journal_key.rs`). Test: a
  provider that refuses the main key gets a key of its own, the same each time. Checked with
  `inference-stages` on, which had stopped compiling its tests when `sync.permission_days` was added.
  - Not run: Djinn starting with a model configured, on any machine. The test covers the key alone.
- **2026-12-25, four rulings (D21 to D24):** how keys pass sealed, what a joining machine is given, and
  D19's certificate and contact.
- **2026-12-25, D22 in custody.** A pairing wraps every epoch in the main machine's bridge for the joining
  machine, and the enrolment bundle names the earlier ones so that machine can find them (Dramatis
  `0194d1b`: `djinn-custodian/src/wallet/pairing.rs`, `castellan/src/custody/wallet/enroll.rs`,
  `sporran`'s `EarlierEpoch`). Test: after a removal turns the epoch, a third machine joins, holds both
  epochs and opens a payload sealed before the removal; the removed machine holds only the first.
  Windows: castellan 249, the custodian 142 and `sporran` 79 tests passed.
  - Not run: the new test against the code before the change.
- **2026-12-25, two rulings (D25, D26):** shared keys travel as sealed copies and can be brought in, which
  settles the open point on D21; and a new epoch can also be made on request. D22 was asked again and kept.
- **2026-12-26, shared keys in custody (D21, D25).** Custody keeps the keys a persona's machines share: a
  Gemini site's login, a place's founding key and the key behind its members-only site id
  (`personae::shared_key` lists them; `castellan/src/custody/wallet/shared_keys.rs` keeps them).
  - Each is stored and passed on only as a copy sealed under the epoch. The copy names neither the site nor
    the public key outside the seal.
  - The main machine keeps using the key it always derived, and passes that on. A joined machine uses what
    it is passed, and is refused ("shared-key-missing") until then unless it is asked to make one.
  - A key carries a turn: 0 when made, one more at each import or choice. The higher turn wins on every
    machine. Two different keys at one turn are both kept for Mark to pick from.
  - An app that may take or sign with a key may also have it made, brought in or chosen
    (`CustodyCall::SharedKey`). Djinn lists the copies, takes another machine's, and is told when one may
    have changed (`Keeper::watch_shared_keys`).
  - Tests, two custodians: a joined machine uses the login and the founding key it is passed; logins made
    apart wait for a choice; one brought in reaches both; a removed machine opens none made after it left.
    Windows: 509 tests passed across castellan, the custodian, their contract, the apps' client and the
    resident side.
  - Not run: Linux; two computers; a real Djinn with a real custodian; Graphshell, Mere or Turnstone built
    against this.
  - Not yet: Djinn carrying the copies in the personal graph, the screens that import and choose, and
    Turnstone asking for a key to be made.
- **2026-12-26, D2, kept versions and invitations.** A document version, a release and the saved facets are
  signed with the machine's own `document-versions` key, and its signed device document travels inside the
  signature. An arrival is checked against custody's newest list. What was taken while a machine was listed
  stays; later arrivals from it are refused. Versions kept under the main key still open where that key is
  held, and are signed again with the machine's key when sent on. Co-op and remote search invitations are
  signed by the main key, or by the machine's own key under `<label>-signing`, and checked against the
  owner's documents in the file. A removed machine gets no contact and can't invite, and its open co-op
  closes, once its own custody hears. Knot `3270984`, Turnstone `fba20db9`, Graphshell `ab1e70056`.
  - Knot's declaration now names the scope custody seals under, `knot-editor.retained-content/custody-v1`.
    It named none, so the resident refused every version Knot tried to keep, on any machine.
  - Knot and Turnstone have to be approved again on O-PC. Until then Knot can't seal, and Turnstone signs
    with the main key where there is one.
  - Still on the main key: review proposals (Mere `pandect/src/document/review/signed.rs`), Turnstone's
    standalone co-op window and `mere-cli`'s query invitations. The history lane admits only `turnstone`, so
    Knot's own window can't exchange versions between machines.
- **2026-12-26, four faults found on checking that.** Graphshell `d33f9a8fc`, Dramatis `f76fb89`.
  - Djinn would not have started on a joined machine with a model configured. The journal key (`5f33c9cee`)
    took a machine whose two keys match for the main one, and a joined machine's always do.
  - A person's no to signing an invitation with the main key led to one signed by the machine's own. Custody
    now tells a missing main key apart from every other refusal, and only that one falls back.
  - A joined machine of a persona with recovery words couldn't give an invitation, nor open the synced edits
    another machine sealed. Both used the main key as the person's name. Edits are now sealed under the
    persona's key; for a persona without words the two are one key, so nothing already sealed changes.
  - Windows, with `inference-stages`: Djinn's 413 library tests and 75 in Dramatis passed, and 88 integration
    tests passed with one failing. That one, `inference_automatic`'s
    `ordinary_asks_discover_keyed_stages_and_recover_when_a_worker_leaves`, answers on one machine where it
    should split the model across two workers. It isn't from the journal key: with the CPU at 100%, Graphshell
    `44f054148`, from before `5f33c9cee`, failed it in 4 of 4 runs. With the test's planning limit raised
    from 10 to 60 seconds, that version and `d33f9a8fc` ended alike in each of 3 rounds, one of which passed.
    No run was made on an idle machine, and the cause isn't found. Logs on O-PC:
    `Code/testing/graphshell/inference-automatic-20261226`. With the two root-key
    fixes taken out, the three new tests on a persona with words fail. The test for a person's no covers how
    custody's answer is read; D27's cover a prompt declined. For D2 itself, before these fixes: Knot 44,
    Graphshell's host 119 and Turnstone 1,986 passed.
  - Not run: Linux; two computers; a real Djinn with a real custodian; Djinn starting with a model configured.
- **2026-12-26, D27.** A joined machine asks before each new co-op or remote search invitation. The custodian
  reads what the machine's key is given to sign, and a certificate that lets someone in to Djinn's own data
  (`mere.graphshell`) is asked about each time, in the main machine's words. The machine's word about itself
  and the ending of co-op aren't certificates, so an invitation is one question. Dramatis `45f876e`
  (`djinn-custodian/src/core/device.rs`); Djinn needed no change.
  - Before this it never asked, though Mark was told it asked once per unlock: unlocking through Djinn stands
    as the yes for everything allowed once per unlock (`consent_by_unlock`, `core/actions.rs`).
  - Tests with a custodian that asks and a machine that joined through a real pairing (Graphshell `8bca833e4`,
    `resident_mere/tests/joined_invitations/asked.rs`): a no leaves no invitation; a yes makes one, with one
    question; the guest's visits, the same invitation given again and its ending ask nothing.
  - Windows: the custodian's 151 tests, the resident side's, and Djinn's 415 library and 89 integration
    tests passed. With the change taken out, two of the custodian's three new tests fail.
  - The inference test that failed in the entry above passed in that run, its only one here. Nothing was
    changed for it, so it comes and goes, and the cause still isn't found.
  - The question names no guest, on either machine: "allow djinn to sign … (namespace
    delegation:mere.graphshell)".
  - Switching persona ends what unlocking allowed. Until the next unlock, Djinn asks about each of those
    permissions as it needs them, `device-carrier-key` first.
  - It reaches a machine when its custodian is replaced. Not run: Linux; two computers; Mark answering.
- **2026-12-26, D28 to D30 ruled, not built.** D27's entry above describes what is built until they are.
  - D28: `mere-resident/src/remote_search/mod.rs`, `issue`, signs a new invitation every time.
  - D29: `djinn-custodian/src/core/device.rs` asks about a certificate a machine's key signs and not about a
    withdrawal (`delegation.rs`, `certificate_audience`). Two tests hold today's behaviour and have to change:
    `each_new_invitation_asks_once_and_ending_one_does_not` (`tests/device_invitation_tests.rs`) and the
    co-op test in Graphshell's `resident_mere/tests/joined_invitations/asked.rs`.
  - D30: `graphshell-host/src/coop/mod.rs`, `invite`, refuses while an earlier invitation has no withdrawal,
    expired or not.
- **2026-12-28, J3.** Mere carries sealed shared keys in the personal graph. Dramatis checks and
  transfers imported Gemini logins, requires release authority to open one and asks about co-op
  withdrawals on joined machines. [Local checks and limits](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
  The installed programs are unchanged.
- **2026-12-28, J3, D19, D23, D32, D33, D38, D39.** The personal graph now carries a
  machine's request, the main machine's receipt and a signed grant. Custody checks the listed
  machine, endpoint, service and direct reading permission before granting or renewing. Its
  place-specific document excludes other service labels. Gemot checks membership changes against
  the place directory and holds unknown writers outside the readable log. The other place lanes
  and D17's removal note still need work. [Checks and failures](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
- **2026-12-28, J3, removal and browser contacts.** Once a joined wallet knows it is no
  longer listed, custody refuses to use, list, send or accept shared keys. This does not recall
  a login already seen (D18). The browser's own write-only approval and the place-specific
  removal note are D40 and D41. The live approval and signed cutoff remain outstanding.
  [Custody checks](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
- **2026-12-29, J3, paired residents.** Djinn carries sealed copies and machine grants for
  friends. The service limits a file to the machine's end date, shows the date and checks the
  issuer when serving. The invitation checks cover reuse, withdrawal and renewal for the same
  person after expiry (D28 to D30). The contact writer checks the public proof again and
  remains closed until J4 supplies a separate, approved launch. [Windows checks and limits](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
- **J3, outstanding:** Turnstone logins and shared places, the guest's newest-list checks
  (D34), the remaining uses of the main key as a name,
  inference startup on a joined machine, kept versions and review proposals, keeping a
  grantee (D13), removal notes (D17/D41), epoch refresh with J8 and refusal after removal
  on each path. J5 must request private read (D21).
- **2026-12-29, D42 and D43 ruled.** The two choices above govern Turnstone's listing conflicts
  and older app reads. They are not live acceptance results.
- **2026-12-29, J3, place writers and logins.** Gemot checks records, workflow attribution,
  catalogue signatures and new group seats against the place directory. Its checks include a
  late presentation, forged attribution, a backdated append and replay of a removed machine's
  seat. Accepting earlier history on a new peer still needs D17/D41. Turnstone's login tests
  and synthetic native window passed. That is not yet an imported login used from both machines.
  [Tests and visible checks](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
- **2026-12-29, J3.** The extension passed in Chromium and Firefox through a temporary
  joined host. D40's handoff into contacts still waits for a launch approval. Stickleback
  group keys and Commons graph and chat use a shared check. Turnstone now asks which
  listing stays, defaults to deciding later and signs a withdrawal of the other listing.
  A restart after choosing but before saving the withdrawal can finish the choice. One
  reconnect test still expected ten lanes, before the machine directory was added.
- **2026-12-29, J4 and J8, D43.** The custodian now answers a request for one named
  key at a kept generation. Current releases name their generation too. The check on the
  declared key and the selected persona applies to both. Personae can bind that key
  generation to the sealed record without changing the meaning of the record revision.
  [Browser, place and generation checks](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
- **2026-12-29, J3 and J4.** Gemot now checks the listed signer of a place delegation,
  not just the member named by it. The grant stops being effective if its issuer is
  removed. A new pair of disposable app doors exercises the joined persona without a
  second main key. It passes sealed copies explicitly, not over the live sync link.
  Knot tags new vault records and edits, asks for the tagged key on demand and asks
  for the current generation before writing. Untagged data still needs the key it
  was written under. [Checks](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
- **2026-12-29, J3, Turnstone with two test custodians.** A local Gemini server
  required and saw the original imported certificate on both TLS connections. The
  joined machine founded and reopened a place, wrote a graph node and chat message
  and shared the founding key. After the newer list arrived, it could neither write
  again nor reopen that place. The reconnect test now checks for the directory.
  The full run and the later focused passes are separate
  [results](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
- **2026-12-29, J3, D44 ruled.** The permission for a live document follows the
  member on listed machines, with the place directory checked on both sides.
  This is distinct from the kept-version test. A removed machine could not take
  a new Gemini login in the paired test. Both browsers passed again on the new
  web build. The private restore and live join have not run.
- **2026-12-29, J2.** Mark completed the private throwaway rehearsal on O-PC. The
  second disposable vault restored the same persona under a different signing key.
  [Check and limits](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
  The real persona and the installation are separate, unstarted steps.
- **2026-12-29, D45 and D46 ruled.** Turnstone must be open to provide history at
  removal. Custody matches unmarked Knot data. Both still need implementation.
- **2026-12-29, D44, identity.** The separate place admission path binds a
  two-link invitation to one machine's scoped writer and carrier. Ordinary
  certificates still require the parent subject to sign the next link. Host
  and app integration, including rechecks while serving, remain open.
  [Checks](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
- **2026-12-29, J3.** Turnstone `5f601e84` passed the full peer-enabled library
  suite and the browser and native prompt checks. Gemot `5a0ac79` resolves both
  scoped keys from one current listing. Graphshell `a6c3234a2` rechecks before a
  request reaches the document and before sending a notice. These are fixture
  checks, not a join with T-PC.
  [Results](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
- **2026-12-29, D46 and D27.** Custody checks an unmarked record or edit
  against held epochs, returning one Knot key on a match. A machine signing
  the terminal connection to its own place carrier under an invitation does
  not make a new invitation. The holder still checks the parent permission.
  [Tests and limits](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
- **2026-12-29, J3 and J4.** Knot `76b34d9` asks custody to match old records
  and edits. Armillary `f481f5d` can require the actual launched process and
  signal a lost approval. These checks alone do not put a live approval in
  front of each app. D47 to D49 are ruled.
  [Checks](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
- **2026-12-29, J3 and J4.** Gemot `de5111d` adds a private delivery seat to
  a machine's offer. Custody matches a complete unmarked item across bounded
  frames. Dramatis keeps local approvals per machine and profile, with a
  separate answer for each login when requested. The live Djinn broker still
  needs to use these approvals and the launch check.
  [Checks](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
- **2026-12-29, D44 and D47.** Turnstone `eb0c3379`: a member welcomed
  its second listed machine in a separate place store. It received the
  original document permission and contact privately and visited the
  holder. Removing either endpoint stopped the visit. The full peer-enabled
  library suite passed.
- **2026-12-29, D46 and D48.** Graphshell `3c1ddfb89` with Dramatis
  `840441c`: the owner obtained the key for a large pre-removal edit through
  both local doors. The removed machine could not obtain the new generation.
  [Checks and limits](archive_docs/receipts/2026-12-24_machine_joining_plan_receipts.md).
- **2027-01-01, picked up again; D50 to D53 ruled.** Nothing had landed since 2026-12-29. The code was
  read for J4 to J9 (section 4) and four choices in J5 and J6 went to Mark: who carries a join, where a
  machine's name lives, the QR code, and how long a join lasts in custody. Nothing built in this entry.
  - The route for J5: the join's steps and its cards in `dramatis-surface`, behind a carrier trait; Djinn
    as the carrier, on a door route and a Murm protocol of its own; after the install, the two Djinns
    exchange signed device documents and an address, and the joining one turns sync on.
  - The route for J6: peers follow the directory in the graph's store, a join supplies the first address,
    and the last address is kept as a cache beside the store. The pairing flags and `paired_devices` go.
- **2027-01-01, J5: the join's steps and cards in the pane.** `dramatis-surface` gains `join.rs` (the
  steps on either machine), `carrier.rs` (the `Carrier` and `Pairing` traits) and `join_cards.rs` (a
  Machines card and a Joining card). `DramatisSurface::with_join` turns them on; a host that gives no
  carrier shows neither card. `PairingWorker` runs custody's steps over one kept link to Djinn, and the
  app's declaration now names the seven pairing operations.
  - A carrier is asked to look nearby, offer, reach a nearby machine or reach by a ticket it asks for in
    its own window, pass a message, and close. It carries five parts: the ticket, the persona's display
    name, the answer, the reveal and the bundle. After the install the joining side asks it to finish,
    which is where Djinn does its own part (D50).
  - The joining machine installs under a new profile id, named as the main machine names the persona. It
    answers with the name its host gives (`Terms::machine_name`). With none, custody uses the machine
    identity it already holds and refuses when there is none.
  - Run: 11 tests in `tests/join.rs` with a stand-in for custody and a loopback carrier, both orders of
    confirming, differing codes, a refusal at Djinn's prompt, a link lost before and after the keys
    passed. Clippy on the crate.
  - Not run: real custody behind these steps, a real carrier, two computers. Not built: Djinn's carrier
    and door route, Graphshell's pane giving the surface a carrier, the names record (D51), J6.
  - A bundle custody made after the link closed leaves the other machine listed without its keys. The
    card says to remove it and join again; removal by the pane is J8.
- **2027-01-01, D54 ruled; handed off.** The pane's join is at Dramatis `1270ffc`. Mark chose a text field
  in the card for the pasted ticket, which the pane does not have yet. The session that built this stopped
  at its third compaction; its brief is `machine-joining-brief-4.md` in the shared notes folder.
