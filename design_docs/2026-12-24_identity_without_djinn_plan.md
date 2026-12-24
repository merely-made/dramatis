# An identity for apps when Djinn is not there

**Status:** 2026-12-24: proposed. Nothing is built and no question below is ruled.

Mark asked for this plan on 2026-12-24. Isocosm's table is shared with friends, and
sharing needs an identity. The app had been writing its own key file when Djinn was
not running. Mark: "why are you building an alternate capability? Why are you
duplicating effort?" The key file is gone. Asked where the identity should come from
instead, Mark: "Djinn only now, personae later". Isocosm records this as case 1436.

## 1. What an app has today

- **With Djinn:** `castellan-client`'s `CustodyIdentity` signs, attests and gives device
  keys. Djinn asks its owner once whether the app may use the identity
  (`repos/graphshell/host/ports/mere-resident/src/applications.rs`, `OwnerConsent`).
- **Without Djinn:** nothing that lasts. personae has the working parts, but each
  takes its secret from the caller: `InMemoryProvider::from_seed`,
  `InMemoryDeviceKeys::from_seed` and `SealedRecordStorage::open_with_key`. Keeping that
  secret is left to the app.
- **The rule:** the repository plan's D12: "identity pending, never a fallback key,
  never an unsealed write, already-public state readable". Mark: "One rule: pending
  (Recommended)". Turnstone, Hocket, Woodshed and now Isocosm follow it.
- **The boundary:** castellan is linked only by the custodian and the resident. personae
  "holds no secret custody" (its README).

The cost falls on people who only want one app. To join a friend's table, a person
installs Isocosm and Djinn, makes a vault, unlocks it and answers a consent dialog.

## 2. What would be added

One module in personae behind a feature, holding one identity for one app on one
device. Illustrative:

```rust
pub struct KeptIdentity { /* persona seed, device seed, both zeroized on drop */ }

impl KeptIdentity {
    pub fn open(folder: &Path, app: &AppId, seal: &dyn SealKeeper) -> Result<Self, IdentityError>;
}

impl IdentityProvider for KeptIdentity { /* as InMemoryProvider */ }
impl DeviceKeyProvider for KeptIdentity { /* as InMemoryDeviceKeys */ }

pub trait SealKeeper {
    fn create(&self, id: &str) -> Result<SealKey, IdentityError>;
    fn open(&self, id: &str) -> Result<SealKey, IdentityError>;
    fn discard(&self, id: &str);
}
```

Graphshell's `InvitationParty` is implemented for it next to the one for
`CustodyIdentity`, so an app signs invitations the same way with either.

What must hold:

- The two seeds are sealed with `SealedRecordStorage`. The key that seals them is
  never a file beside them.
- Opening never replaces what it cannot read. A missing key, a damaged record or a
  refused keystore is an error that names the file, and nothing is written.
- Two processes opening for the first time end with one identity.
- A folder copied to another computer does not open there.
- The app learns which kind of identity it has, and can say so on screen.

Edge cases to test: first write cut short; record without key and key without record;
two first opens at once; read-only folder; keystore denied, then allowed; app
reinstalled over an existing folder.

## 3. Questions for Mark

**Q1. Does an app get an identity without Djinn at all?** This amends the repository
plan's D12.
- *Yes, for the apps that ask for it.* D12 stays the rule for every other app. An app
  opts in when sharing is part of its ordinary use, as Isocosm's is. **Recommended.**
- *Yes, for every app.* One rule again, but Hocket and Woodshed would start sealing
  personal records under a second identity.
- *No.* D12 stands. Sharing keeps needing Djinn, and the effort goes into making Djinn
  quicker to install.

**Q2. Where is the sealing key kept?**
- *In the system's own store:* Keychain on macOS, DPAPI on Windows, Secret Service on
  Linux. Without one, identity stays pending. castellan already has this as `OsKekStore`
  (`crates/castellan/src/custody/os_kek.rs`), and apps may not link castellan, so the
  trait and its platform implementations would move down to personae or a small crate
  both use. **Recommended.**
- *A file beside the record.* No new code. It keeps out nobody who can read the folder,
  so the seal would be for show.

**Q3. Is it one identity per app, or one for the person on that device?**
- *Per app.* A stolen or leaked key reaches one app's tables. **Recommended.**
- *Shared by apps on the device.* Friends know one person across apps, but every app
  could read a key that acts for all of them, which is what Djinn exists to prevent.

**Q4. What happens when Djinn arrives later?**
- *Djinn offers to take the identity in,* with its fingerprint unchanged, as D13 has it
  for Hocket. Friends and tables keep working, and the app's copy is removed after Djinn
  reads it back. **Recommended.**
- *Both stay.* The app uses whichever a table was shared with. Nothing to build in
  Djinn, but a person ends with two identities that friends see as two people.

## 4. Phases

Each phase waits on section 3.

### I1. The keeper in personae
- Done when: the invariants and edge cases in section 2 each have a test, and the
  sealing key is held by the store Q2 names on macOS, Windows and Linux.

### I2. Invitations with it
- Done when: a contact and an invitation made with a kept identity are accepted by a
  host using Djinn, and the other way round.

### I3. Isocosm uses it
- Done when: two devices without Djinn share a table and return to it after both
  restart, and the Friends page says which identity is in use.

### I4. Djinn takes it in
- Done when: a table shared before Djinn was installed opens under Djinn with the same
  fingerprint, and the app's copy is gone.

The [vault threat statement](2026-10-08_vault_threat_statement.md) needs a section for
this: a kept identity has no lock, and another process of the same user can ask the
system store for its key.

## 5. Findings

- **2026-12-24.** Isocosm's removed version sealed the record with a 32-byte key in the
  same folder. Only file permissions protected it.
- **2026-12-24.** Djinn asks its owner about an app only once per run and only when it
  holds no grant for it. A later, wider request from the same app is refused without a
  question (`app_broker.rs`, `applications.rs`). Isocosm therefore asks for joining and
  hosting together. Asking again when an app needs more would be a change to Djinn.

## 6. Progress

- **2026-12-24.** Written.
