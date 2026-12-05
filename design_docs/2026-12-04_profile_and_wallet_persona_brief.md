# A vault profile and a wallet persona: what each is, and what they could be to each other

**Status:** judged 2026-12-05: option A (persona document D21), the record made with each
profile (D22); the persona UUID question of section 6 is still open. Nothing is built from this. Asked for by persona document
D20, in Mark's words: **"Stop and reconcile the two first"**. Until it is judged, the persona and
device documents (`2026-12-04_persona_document_plan.md`) wait.

**The question.** Two things in the stack are called a persona, with unrelated keys. Which key
is a persona, what is the other one for, and what binds them?

**Evidence classes.** *Read*: seen by me in source or a document, path given. *Traced*: read by
a read-only search agent on 2026-12-04 and reported with paths; the ones I leaned on hardest I
re-read, and those say *Read*. *Seen*: file names, counts and dates on this laptop (O-PC),
listed without opening a sealed file or printing a key. *Inferred*: a reading, to be judged.

---

## 1. What exists

### 1.1 Four secrets, three of them roots

| Secret | Made | Lives | Signs or derives |
|---|---|---|---|
| Profile master | random, per profile (`castellan/src/custody/roster.rs:149`, `custody/bootstrap.rs:124`) | the vault, `%LOCALAPPDATA%\personae\vault` on Windows | every app key: `Release`, `Derive`, `Sign`, `Attest`, `SignDerived` with `Source::Persona` (`djinn-custodian/src/host.rs:252-289`) |
| Wallet seed | random (`castellan/src/custody/wallet/bootstrap.rs:101`) | `identity/master.seed` under the wallet root | the device-scoped grant; the per-persona key below; and, directly by salt through `Source::Wallet`, Signalman's station keys (`retinue/crates/station-custody/src/authority.rs:132, 190`) |
| Per-persona wallet key ("chain root") | derived: `derive_keypair(BLAKE3("persona" ‖ persona uuid))` over the wallet seed (`personae/src/carry/mod.rs:489-502`) | nowhere; rederived | each persona's device certificates and their revocations (`carry/grant/mod.rs:133-155`, `grant/revoke.rs:48`). Its public half is `PersonaWalletManifest.chain_root` |
| Epoch secret | random per wallet persona (`castellan/src/custody/wallet/epochs.rs:67`), or received wrapped | the wallet root, sealed | `EpochKeys` and `Payload`: Knot's vault and writer keys, Graphshell's retained content |

*Read* for the first three rows; *Traced* for the fourth. A fifth secret, the machine's
`device_seed`, is per machine and makes P2's device keys.

Profiles are independent by design: "per-profile master keys do not derive from each other"
(`personae/src/vault.rs:39-42`, *Traced*). The code holds no derivation from a profile master to
the wallet seed or back (*Traced*: the wallet modules name no `ProfileId` outside comments).

### 1.2 The word names several things

`PersonaId` is one UUID type with three uses (*Traced*): a wallet persona; a credential
catalogue namespace (`castellan/src/items.rs:147`); and a directory namespace for engine
profiles, settings and cookies, where a fixed `default_persona` is used
(`personae/src/lib.rs:108-148`). Its own doc comment reads: "v0 uses `default_persona` for every
session. v1 promotes this into user-managed persona manifests and per-persona vault roots"
(*Read*). Mere's source-homes map counts six unrelated meanings of the word and says: "Only hand
configuration links a `ProfileId` to a `PersonaId`"
(`mere/design_docs/mere_docs/technical_architecture/2026-10-28_source_homes_map.md:347-360`,
*Traced*).

### 1.3 Where the two already meet

Five places, all by hand configuration (*Traced*, the third *Read*):

1. CXF import destinations carry both: `Destination { persona, profile, .. }`
   (`castellan/src/cxf/mod.rs:61-68`).
2. A sealed map from catalogue namespace to profile, `castellan/items/v1/profile-bindings.json`
   (`castellan/src/resident.rs:148-208`). A namespace is never reassigned to another profile.
3. `Operation::Payload { profile, persona, master, .. }`: a wallet persona's epoch seals content
   only while the named profile is open and its master matches
   (`djinn-custodian/src/host.rs:404-416`). The one place the two are checked together.
4. The resident's `PayloadCustody { profile, persona, root }`, set from the owner setting
   `content.retained_persona` (`dramatis-resident/src/keeper.rs:75-87`).
5. Graphshell's reservoir id: `UUIDv5(persona uuid ‖ profile master public key ‖ profile id)`
   (`graphshell/host/ports/mere-resident/src/reservoir_custody.rs:35-41`).

### 1.4 Who uses which

- **Profile keys: every app.** Non-test call sites that derive from a profile, and those that
  attest, sign or release (*Traced*; some inline test modules may be counted): Dramatis 21 and
  28, Graphshell 11 and 18, Gemot 16 and 7, Turnstone 8 and 3, Distillery 5 and 4, Retinue 3 and
  8, Woodshed 2 and 3, Murm 2 and 0, Eidetic 2 and 2, Mere 1 and 2, Knot 1 and 0, Isocosm 1 and
  0. The packaged grants file holds 16 entries (`djinn-grants.json.in`, *Read*). Peers know a
  persona by these keys: contact tokens, signed envelopes and attestations name them.
- **Wallet persona: two apps.** Knot takes epoch keys for a persona it finds as the sole one
  under the shared wallet root, or is given on the command line
  (`knot-editor/.../bin/knot_sync_host/args.rs`, *Read*). Graphshell's reservoir and retained
  content seal under a wallet persona through `Payload`.
- **Wallet seed directly: Signalman**, for station keys, with no persona at all.
- **P2's device keys: no app yet.** They take a wallet persona UUID and refuse `no-persona`
  without its record (`djinn-custodian/src/wallet/device.rs:18-40`, *Read*).

### 1.5 Who makes each

- **A profile: four production paths** (the resident's startup, `djinn-custodian init`, a vault
  command, the SSH agent binary). *Traced.*
- **A wallet: none in today's code.** `ensure_wallet_state` and `bootstrap_wallet_state` are
  called only by receipt hosts, examples, a fixture and tests, across twelve repositories
  (*Traced*; I re-ran the search over nine, *Read*).
- **On this laptop, both exist** (*Seen*): one vault profile; and under `%APPDATA%\mere` a
  wallet with `identity/master.seed` created 2026-07-04, one persona, a roster of one device in
  `Copy` mode, no grants and no local device identity, last written 2026-07-09. *Inferred:* app
  code of that month made it, before the callers were removed. The other fleet machines were not
  looked at.

### 1.6 A second machine, today

No production path makes a second machine the same profile or the same wallet persona
(*Traced*):

- A vault has "no master export or import"
  (`graphshell/design_docs/.../2026-10-28_device_pairing_plan.md:230-233`).
- Wallet pairing (ticket, response, bundle) has no caller outside tests, nothing carries it, and
  its own notes call its code "not a PAKE" with "a known defect"
  (`sporran/src/wallet_grant/pairing.rs:10-21`, *Read*). Copy-mode export and import is open
  item O4 of the repository plan.
- Graphshell's personal sync admits each paired machine's own profile master as a configured
  root: "configured root admission, not proof that every peer is an O-PC delegate".
- Remote approval enrols an approving device against a vault profile and "releases no root
  seed".
- The fleet plan says: "Retain each machine's original persona, profile, wallet and device
  keys."

So each machine is, in keys, its own persona. One persona across devices exists in the
documents and in tests.

## 2. How it came to be two

- **2026-06-25, the wallet plan:** "a persona is just its root-of-trust instance." "Persona keys
  are derived, not stored ... You carry the 32-byte seed and re-derive."
- **2026-07-08, the suite thesis:** "the wallet is a server-less account": "One personae
  identity, a master Ed25519 seed and the faces derived from it, signs into all four apps." Its
  open question 4 was never answered: "where does a user first mint their personae, and how does
  app #2 adopt the identity app #1 made?"
- **2026-07-22, the vault plan:** profiles, "user-chosen strings", each with a master.
- **2026-08-08, family shared identity** (*Read*): "Identity was split across two lanes that had
  grown independently": the personae vault and "the session-runtime wallet". The plan made the
  *profile* the answer to "which persona an application opens on", and Mark ruled switching it
  live. Of Knot it says its persona is "a different namespace from the vault's `ProfileId`", and
  that the wallet lane's remembered choice "grows when something exists to write it".
- **Custody D9, step two:** "both vaults take their key from the same padlock root (a derived
  key each, the way the wallet already derives its persona keys from the seed)". That is about
  sealing keys.
- **Custody D16:** whom peers address is the "Persona", which in that ruling's text is the
  profile's derived key (*Inferred*).

No document says how a profile maps to a wallet persona, or that one replaces the other.

## 3. What a reconciliation has to settle

1. Which key is a persona: the one in D1's `did:key`, the one that signs a persona document.
2. How many wallet personas a profile has, and whether the tie can ever change.
3. What makes the wallet record, since nothing in today's code does.
4. What the wallet seed is for, once it is not a persona's root.
5. How a persona is present on a machine that does not hold its master. A vault profile today is
   a master key and nothing else.
6. What happens to the wallet already on this laptop, and to any on the fleet.

## 4. Options

### A. The profile's master is the persona; the wallet record is how a persona sits on a device

- **Key.** A persona is its profile master. D1's `did:key` is that key. It signs the persona
  document on a machine that holds it.
- **Binding.** One wallet persona per profile, made when the profile is made (and once, for
  existing profiles), recorded sealed beside the existing namespace bindings, never rebound.
  `PersonaWalletManifest.chain_root` becomes the profile master's public key in place of the
  seed-derived one.
- **Signer.** A persona's device certificates and their revocations are signed by the profile
  master, through custody, where `issue_persona_device_grant` and `revoke.rs:48` now derive from
  the wallet seed.
- **A persona without its master.** A delegated machine holds the persona's wallet record (its
  id, its public key, its epochs) and its own device keys, and no profile master. That is the
  shape `RemoteAuth` enrolment already installs. The vault gains nothing; custody learns to
  answer for a persona it holds a record of and no master for, with device keys and signatures
  only. This is what custody D18 and persona document D4 and D17 already describe.
- **The wallet seed.** Stays what Signalman uses it as and what custody D9 calls the padlock
  root: this machine's identity and sealing root. It stops deriving persona keys.
- **What moves.** No app call site: every key apps hold today keeps its value. Three functions
  change signer or input (`derive_persona_chain_root`, `issue_persona_device_grant`, the persona
  revocation). P2's device keys stay as built, since the UUID they take is now bound to a
  profile; production gains the step that makes the wallet record. This laptop's wallet has one
  persona, one profile and no grants, so its `chain_root` is rewritten and nothing signed is
  orphaned.
- **Rulings touched.** The 2026-06-25 "Persona keys are derived, not stored" is contradicted for
  the persona key itself; carrying a seed no longer carries personas. Signalman's per-persona
  station certificates are issued under the old key, wherever any exist (not looked at).

### B. The wallet's per-persona key is the persona; a profile becomes its local name

- **Key.** A persona is the seed-derived key. Apps move from `Source::Persona` to it.
- **What moves.** Every app key changes value unless the profile master is kept as a second
  root: about 73 deriving sites and 75 attest, sign or release sites in twelve repositories, the
  16 packaged grant entries, the SSH agent's slots, and every peer's record of who a persona is.
- **What it gains.** One seed carries every persona to a seed-copy device, as the 2026-06-25 and
  2026-07-08 plans meant.
- **Rulings touched.** Live profile switching (2026-08-08), since the wallet has no switch; the
  same plan's warning against a change of key that "silently makes the user a different person
  to every peer holding their token"; custody D16's "Persona" as the profile's derived key.

### C. Keep both keys and cross-sign them

- **Key.** The profile master stays the persona for apps; the wallet's per-persona key stays the
  root of the device layer; each signs a statement naming the other.
- **What moves.** Nothing existing. A verifier of any device certificate or document must hold
  and check the pair. Two keys per persona, permanently, and a format of ours to bind them.
- **Rulings touched.** None directly. It is the option furthest from "a normal way that makes
  sense": Controlled Identifiers has one controller key.

### D. Derive new profile masters from the wallet seed

- **Key.** As A for existing profiles, whose masters are random and stay. A profile made from
  now on takes its master from the wallet seed by its bound persona id, so a seed copy carries
  it.
- **What moves.** As A, plus profile creation, and two kinds of profile to explain: older ones
  that a seed cannot carry and newer ones that it can.
- **Rulings touched.** "Profiles are independent: per-profile master keys do not derive from
  each other" (`personae/src/vault.rs`); anyone holding the seed holds every newer persona.

### Measured against each other

| | A | B | C | D |
|---|---|---|---|---|
| App keys that change value | 0 | all | 0 | 0 |
| Keys per persona | 1 | 1 (2 if the profile master is kept) | 2 | 1 |
| A seed copy carries personas | no | yes | no | newer ones |
| Delegated devices (D17) | fit | fit | fit, with two keys to check | fit |
| Functions that change signer | 3 | most of custody's `Source::Persona` paths | 0, plus the binding | 3, plus creation |
| Existing rulings contradicted | 1 (06-25, derived persona keys) | 3 | 0 | 2 |

## 5. Recommendation

**A.** The profile master is the key every app, peer and signed record already means by a
persona, and it is the key the 2026-08-08 ruling made the thing an application opens on. The
wallet's contribution was never its key: it is the record of a persona on a device, with or
without the root secret, plus epochs, a roster and certificates. A keeps both for what they are
good at and removes the one duplicate, the seed-derived persona key, which today signs only
certificates that no production path issues.

What A gives up is the 2026-06-25 idea that one 32-byte seed carries a whole identity. D17
already replaced seed copying with a persona-signed list of device keys for every device after
the first; the first device's own backup and restore is open item O4 either way.

D is A with a second kind of profile added, and can be ruled later without undoing A.

## 6. Not decided here, and to be ruled with it

- Whether a wallet persona is made with each profile, or when first needed.
- Whether the bound persona UUID should be computed from the profile (as D11 computes a
  document's id) or minted and recorded, as this laptop's already is.
- The other two uses of `PersonaId` (catalogue namespace, settings directory). They share the
  type and the word and none of the keys. Naming is Mark's.
- Whether Signalman's stations stay under the wallet seed. Under A nothing forces a change.

## 7. Not verified

- The other fleet machines: whether each has a wallet, how many personas, any grants.
- Whether any Signalman station certificate has been issued under a seed-derived persona key.
- How the July wallet on this laptop was made; the dates are the only evidence.
- The platform data directories behind `shared_root`, which rest on the `dirs` crate's
  behaviour and were not run on macOS or Linux.
- Turnstone's declaration was read through its copy in Graphshell's tests.
- The call-site counts were not recounted by me.

## Sources

Code and documents as cited inline, at Dramatis `40f10be` and the family's working trees of
2026-12-04. Mere's archived plans under
`mere/design_docs/archive_docs/2026-10-06_completed_plans/`:
`2026-06-25_persona_wallet_carry_layer_plan.md`, `2026-07-22_identity-vault-ssh-agent_plan.md`,
`2026-08-08_family_shared_identity_plan.md`, `2026-08-10_wallet_carry_foldin_plan.md`.
