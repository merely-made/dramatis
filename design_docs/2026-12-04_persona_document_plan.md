# The persona document and a carrier key per device

**Status:** 2026-12-05: D20's hold is answered. A persona is its profile's master key (D21);
its wallet record is made with each profile (D22) under a UUID computed from that key (D23), in a
wallet beside the vault (D24); an existing persona is carried when unambiguous (D25, D27); the
credential catalog stays in the host's data root (D26). Phase R, which builds these, landed on
`main` at `b44f6cd`. D28 (a carried record remembering its old UUID) was dropped by D29 and never
built. D30 to D32 settle how Graphshell and Knot follow phase R: carriage leases signed by a
derived key the persona document is to list, no app data migrated to the computed UUID, Knot's
persona taken from custody's open profile. D33 has the document list the SSH certificate
authority's key. Decisions D1 to D33 are in section 6; D17 makes the
record two documents. Also on `main`: the proof envelope (P1a), the two document types (P1b), device
keys through custody, its client and the resident (P2). Graphshell (`c4108e27`) and Knot
(`a7c0fef`) follow phase R and build against this `main`; Retinue (one file) does not yet.
2026-12-07: publishing's four forks are ruled (D34 to D37) and the phase Pub (section 5) is built
in Dramatis, with its two operations declared in Armillary (`36cb620`): custody signs the persona
document and this machine's device document at unlock and an app sets its labels' entries. Not
built: a device's key-agreement key, a production path for enrolling a second device
(dramatis_repo D16's flow), any device but this one in a persona document, resolution (P3), the
consumers (P4), the signing rule on the wire (P5). No app publishes yet. The same day the forks
of the first two were ruled (D38 to D41) and written as phases K and E.
2026-12-08: phases K and E are built (D42, D43 ruled on the way). P3's four forks are ruled (D44
to D47) and P3 is written in four parts. Built: P3a, the directory in insigne; P3b, Murm's dial
and admission; P3c, custody taking a newer persona document; P3d, the refresh after a rotation
(D48 to D50). P4's five forks are ruled (D51 to D55) and P4 is written in five parts. Built: P4a, the
documents at the door in Murm; P4b, the signer and the persona lookup in Eidetic's stickleback;
the first three stages of P4c in Distillery: the mesh crate, dialling by carrier key, and a
listed device's keys from custody with the headless host. Eight more forks of P4c are ruled
(D56 to D63), then four of its fourth stage (D64 to D67) and four more on the way to its
fifth (D68 to D71). Built: the fourth stage, the door
and the rule on sync, as a gate in Murm's sync lane and the gated mesh in Distillery; the
fifth, the run journal by device author with the store's watchers and the redial ceiling
(Distillery `f1a610b`), which completes P4c. Two of P4d's forks are ruled (D72, D73), then
three more (D74 to D76). Built: P4d's shared pieces in stickleback (Eidetic `600c58a`) and
Mere's half (`4b1552734`). Graphshell's half assessed and forks ruled (D77 to D83; D83
replaces D77's seat). Built: the listed seat in stickleback (Eidetic `9aa9c7d`), and Mere's
follow-ups for D81 and D82 (`e913b4c3d`). Two more forks ruled (D84, D85).
2026-12-09: built, the personal graph's door for attested devices (Mere `1f690374b`,
`20f43b54e`; Graphshell `15fbfd0f`), with Distillery's fifth stage taken up in Graphshell and a bind
fixed in Distillery (`e6c4e4d`). Then Graphshell's listed half of P4d (`e9e145ea` to
`4ad74de7`, with dramatis-resident's `4b9b907`), after two more forks ruled (D86, D87), which
completes P4d in Graphshell. P4e built in Knot (D88 to D90). P5 assessed and its three forks
ruled (D91 to D93); P5 built (D94 to D107): custody refuses every keypair and releases secret
bytes alone, and each consumer signs in custody, binds a device carrier or reads a secret. Not
built: Gemot's relay pool on device carriers (D108, ruled; built since, see Progress).
2026-12-22: a persona can have a 12-word recovery phrase (D109), written as phase W. Built: W1,
the words and the key they make, and W5, the signed record that names the root. Ruled the same
day: the words make a key above the root (D110). Built in castellan and the custodian, for new
personas only: making (W2), restoring (W3) and refusing a replaced root (W4). The two operations
an app calls (Armillary `7af3193`) and custody's answers to them are built, and a persona document
carries its root record. The identity pane offers both, Djinn's own windows show and ask for the
words, and the readers outside Dramatis follow the persona's name (W6). Not built: giving words to
a persona made without them, replacing a root on a machine that already holds one, and moving what
an old root sealed.

2026-12-24: the app side of phase E (joining, signing on a machine without the root, removal in
apps' data) is designed in the [machine joining plan](2026-12-24_machine_joining_plan.md).

**For:** carrying out custody D17, D18 and D19 (`2026-10-28_custody_plan.md`), in Mark's words:
- D17, asked whether the author key should stop doubling as the carrier address: **"Yes."**
- D18: the split reaches **"Everywhere it doubles"**; the signing rule is ruled, custody signs
  by default and releases only carrier keys and key-agreement secrets.
- D19: a carrier key per device and a persona-signed DID document listing them, SSH certificates
  kept for login: **"Okay, I can accept those 2 recommendations. They seem pretty normal. Pretty
  not hand-rolled."**

**Audit base:** Dramatis `b50650b`; Distillery, Graphshell, Mere, Knot, Murm, Eidetic and Gemot
working trees of 2026-12-04. No build was run for this plan.

**Evidence classes.** *Read*: seen in source, with a path. *Web*: checked on 2026-12-04, sources
at the foot. *Memory*: said from memory, not checked. *Inferred*: my reading, to be judged.

---

## 1. The three keys and the one record

| Key | Signs or does | Scope | Leaves custody |
|---|---|---|---|
| Master | the persona document, delegations, attestations | one per persona | never |
| Author (writer) | log operations | one per device (D4) | never (D18) |
| Carrier | binds a transport, is the peer's address | one per device per persona (D19), made on the device (D3) | yes, to the transport (D18) |
| Key agreement | Noise static, Reticulum, I2P, group sealing | per carrier or per purpose | yes (D18) |

The **persona document** is the one record that relates them. It is a controlled identifier
document (W3C Controlled Identifiers v1.0, the format a DID document uses), signed by the master
with a Data Integrity proof, cryptosuite `eddsa-jcs-2022`. *Web:* both are W3C Recommendations of
15 May 2025; DID v1.1 itself is a Candidate Recommendation of 5 March 2026.

Illustrative, not compile-ready:

```json
{
  "@context": ["https://www.w3.org/ns/cid/v1", "https://w3id.org/security/data-integrity/v2"],
  "id": "urn:uuid:<version 5 of the did:key>",
  "controller": "did:key:z6Mk<master key>",
  "verificationMethod": [
    { "id": "#<device>.author.mesh", "type": "Multikey", "controller": "<id>", "publicKeyMultibase": "z6Mk…" },
    { "id": "#<device>.carrier.mesh", "type": "Multikey", "controller": "<id>", "publicKeyMultibase": "z6Mk…" },
    { "id": "#<device>.agree.mesh", "type": "Multikey", "controller": "<id>", "publicKeyMultibase": "z6LS…" }
  ],
  "assertionMethod": ["#<device>.author.mesh"],
  "authentication": ["#<device>.carrier.mesh"],
  "keyAgreement": ["#<device>.agree.mesh"],
  "service": [
    { "id": "#<device>.iroh.mesh", "type": "<carrier name>", "serviceEndpoint": "<carrier address>" }
  ],
  "proof": { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022",
             "verificationMethod": "did:key:z6Mk<master key>#z6Mk<master key>",
             "proofPurpose": "assertionMethod", "proofValue": "z…" }
}
```

The shape is D10 to D13. Whether a verification method's own `controller` is the document's id or
the `did:key` is checked against Controlled Identifiers §3.3 when the type is built.

**Superseded in part by D17.** The record is two documents. The persona document, signed by the
master, keeps the `id` and `controller` above and lists one key per device as
`<id>#<tag>`. Each device's own document carries the author, carrier, key-agreement and service
entries shown above, names the persona document's id as its `controller`, and is signed by the
device's key under the verification method `<persona document id>#<tag>`. Invariants 1, 5 and 6
below read through that chain: a device's entries count when its document verifies under a key
the newest persona document lists.

**Invariants.**
1. Every key and endpoint a peer acts on appears in a document whose proof verifies under the
   persona's master key.
2. No key is listed under both `assertionMethod` and `authentication`: an author key is never a
   carrier key (D17).
3. A carrier key appears for exactly one device; two devices of one persona never share one (D19).
4. A transport is built only from a carrier key. Murm's sealed `CarrierKeypair`
   (`personae/src/unassociated.rs:124-146`) already expresses this; `builder_from_seed_ref`
   (`murm/crates/transport/src/iroh_transport.rs:107`) takes a bare seed and goes around it.
5. An author is resolved to an address through the document (author key, to the document that
   lists it, to that document's service endpoints), never by treating the author key as an address.
6. A newer document replaces an older one whole; a device leaves by being absent from the next
   one (D1: the newest valid one wins). What "newest" compares is open, below D1.

**Transformations.**
- *Publish:* custody assembles the document from the persona's known devices and keys, the master
  signs it, and it replicates wherever the persona's records already do.
- *Resolve:* `author → document → endpoints`, cached per persona, refreshed when a newer document
  arrives.
- *Admit:* a connecting peer's carrier key must appear under `authentication` in a verified
  document; the persona behind it is the document's `id`.

## 2. What exists

*Read*, 2026-12-04.
- **A device identity in custody.** `castellan::custody::wallet::ensure_local_device_identity`
  mints a per-machine `device_seed`; `djinn-custodian/src/wallet.rs:47-94` derives device-bound
  keys as `blake3::derive_key(context, epoch_secret ‖ device_public_root)`.
- **Knot already has a per-device writer**, and uses it as the node id too:
  `knot-editor/src/startup.rs:43-45,55-56,123-124` ("This device's writer key, and so also its
  transport node id"), bound at `resident/operations.rs:171`.
- **Two other per-device salts.** Gemot `relay.rs:149` `device_salt(pool, device)`; personae
  `station_salt(device, realm)` (`sennet.rs:18`, `tucket.rs:19`). Three mechanisms for one job.
- **The attestation.** `insigne/src/attestation.rs:26-31` `DerivedKeyAttestation { format_version,
  master, derived, signature }`: one derived key per record, the salt supplied by the verifier.
  Two of them show only "same master"; nothing today names an author and its address together.
- **Persona-wide keys used as addresses.** Distillery `MESH_AUTHOR_SALT` (`installed.rs:276`);
  Graphshell personal sync `personal_graph_identity_salt(graph)` (`personal_sync_host.rs:211`).
  Nothing in either addresses two devices of one persona holding the same key.
- **Every `derive_keypair` through custody is a release.** `castellan-client`
  `custody_identity.rs:383` calls `release`; `dramatis-resident` `remote.rs:261` sends
  `Operation::Derive`. Signing has its own path (`Sign`, `SignDerived`, `resident.rs:232,266`).
- **Murm has no carrier salt in production.** `b"murm-carrier"` is in a test
  (`murm/crates/murm/src/lib.rs:297-300`). Custody D17 and D18 cite it as existing practice; that
  was wrong and is corrected there.

## 3. What changes, by repository

**Dramatis**
- `insigne`: the persona document type, its proof check, and the checked form a consumer reads
  (persona, author keys, carrier keys by device, endpoints). `DerivedKeyAttestation` stays for
  existing records until its consumers read the document (fork F2 decides whose types these are).
- `personae` / `castellan`: a device's carrier key (fork F3) returned as a `CarrierKeypair`, and
  nothing else returned as a keypair.
- `custody-wire`, `djinn-custodian`, `castellan-client`: `Operation::Derive` and `release`
  answer only carrier and key-agreement purposes; `CustodyIdentity::derive_keypair`
  (`custody_identity.rs:383`) stops being a release; callers that sign move to `SignDerived`.

**Murm** (`crates/transport`)
- `builder_from_seed_ref` goes, or takes a `CarrierKeypair`. Reticulum's ungated
  `builder(master)` (`reticulum_transport.rs:126`) is gated like iroh's.

**Distillery**
- The transport binds from the device's carrier key; `MESH_AUTHOR_SALT` signs only.
- Author-as-address sites: `mesh_host/courier.rs:382`; `inference_stage/automatic.rs:155, 261,
  297, 327, 393`; `mesh_host/discovery.rs:47`.
- Peer-equals-author checks become "peer's carrier key is listed by the author's persona":
  `inference_stage.rs:309, 466-468`; `automatic.rs:100, 123, 254`; `mesh/src/remote.rs:204-231`.
- `DeviceDirectory` (author to master) becomes the cache of verified documents. The test
  `a_device_answering_as_its_master_is_refused` (`mesh/src/remote.rs:533`) stays and gains its
  twin, a device answering as its author.

**Graphshell and Mere**
- `personal_sync_host.rs:211` binds from the carrier key; `:219` and `:309` stop assuming the
  device string is both writer and transport; `pandect/src/personal_sync.rs:396-413` matches the
  device segment against the carrier key.
- `paired_nodes` (node id to persona root, `mere-resident/src/personal_sync.rs:184`) is the
  document's job.
- `carriage_host.rs:173-175` uses one key for both; it has no production caller.
- Eidetic `stickleback/src/writer.rs:43-63` (`stable_writer_subject`) reads the attestation; it
  reads the document once its consumers do.

**Knot**
- A second device-bound context for the carrier beside `SIGNING_KEY_CONTEXT`
  (`startup.rs:45, 64-69`); the writer seed no longer reaches `open_inner`
  (`resident/operations.rs:163-171`). `knot_sync_host.rs:210` ("what the other devices admit AND
  dial") splits into admit by writer, dial by carrier.

## 4. Edge cases

- **Two devices online.** Each binds its own carrier key; the document lists both. *Not verified:*
  that two iroh endpoints on one key overwrite each other's discovery record; a web search did not
  settle it, two running processes would.
- **A device is lost.** The next document omits it. A peer holding the older document still
  admits it until the newer one arrives; how fast that must be is F1's question.
- **A locked host.** The document is public and readable while locked. The carrier key is a
  release, so a transport still cannot bind until unlock, as today.
- **Epoch rotation.** Keys made from a machine's own `device_seed` (D3) do not move when the
  epoch rotates. Knot's writer still derives from the epoch secret (`wallet.rs:54-70`) and would.
- **One author on two devices.** Ruled out by D4. Distillery's and personal sync's persona-wide
  author keys, which race the log position when two devices append (`mesh/src/sync.rs:122`),
  become per-device keys; their old operations stay readable.
- **Old records.** Operations already signed carry `DerivedKeyAttestation`; they stay readable.

## 5. Phases

Each is a feature target, with the decisions it carries out.

**P1a. The proof envelope** (D5, D9). Done when, in insigne behind `document`: a JSON object is
signed and verified with `eddsa-jcs-2022` under a `did:key` verification method, the signer being
a caller-supplied signing function so custody keeps the master; the spec's B.3 example matches at
five points (both canonical forms, both hashes, the hash data, the signature from the example's
secret key, the `proofValue`); documents signed here verify in `affinidi-data-integrity` and
documents it signs verify here, over generated documents with non-ASCII text and escapes; each
silent failure in the brief's §2 has a refusal test; a JSON number is refused; the "Taming the
many EdDSAs" vectors give the expected results under the verify call used; the default build of
insigne is unchanged and `house convergence` passes.

**P1b. The two document types** (D1, D10 to D18). Done when: a persona document whose id is the
version 5 UUID of the master's `did:key`, with that `did:key` as controller and one key per
device by tag, round-trips; each device's document, with author, carrier and key-agreement
entries and a service, round-trips and verifies through the persona document; a device's
document signed by another device's key, or by a device a newer persona document dropped, is
refused; a proof on the persona document by any key other than the controller's, an id that is
not the expected UUID, a tag or label outside its grammar, and a key under both
`assertionMethod` and `authentication` are refused, each by its own test; insigne's own base58
is gone and every existing `did:key` text is byte-identical under `bs58`. The types take a
device's tag as given text.

**Pub. Publishing** (D13, D17, D18, D30, D33, D34 to D37). Done when, in Dramatis:
- Pub1, insigne. A persona document lists purpose keys by plain name under `assertionMethod`
  beside its devices' keys and round-trips; a purpose name of a tag's form, and a key listed
  twice, are refused; a device document whose proof names a purpose key is refused. Both
  documents are signed with `created` and refused without it or with it in any form but UTC whole
  seconds. Of two verified documents the later `created` wins; equal times with different content
  are refused.
- Pub2, personae. A device's tag is 16 lowercase base32 characters from its own seed and the
  persona, pinned by a fixed vector; two personas on one device and two devices of one persona get
  different tags and different document keys; the document key signs and is never returned.
- Pub3, the custodian at unlock. On a root that holds the profile master, unlock leaves a signed
  persona document that verifies, lists this device's tag and document key and the
  `carriage-lease` and `ssh-ca` keys (each equal to the key custody signs with under that
  purpose), and a signed device document that verifies through it. A second unlock with nothing
  changed writes no byte. A clock behind the stored document's `created` signs nothing and says
  so.
- Pub4, the wire. An app sets the entries of labels its grant names: custody derives each author
  and carrier key, takes the addresses as given, signs and stores. One label outside the grant
  refuses the whole call and changes nothing; labels the call does not name are untouched. Both
  documents are readable while locked. Armillary declares the operation.
- Pub5, the client and the resident. castellan-client and dramatis-resident carry both calls,
  admitted against the app's declared device labels as P2's are.
Not in this phase: a device's key-agreement key (phase K), and any device but this one in the
persona document (phase E).

**R. One persona, one key** (D21 to D25). Done when, in Dramatis:
- R1. A profile's wallet persona id is the version 5 UUID over its master's `did:key`, equal to
  the persona document's id for the same key, pinned by a fixed vector.
- R2. The wallet directory is derived from the vault directory; the custodian and the resident
  agree on it for one vault, and no production path takes one from its caller.
- R3. Each production path that makes a profile leaves a wallet, a roster and a persona record
  whose `chain_root` is the profile master's public key; opening a profile that lacks a record
  makes one; either done twice changes nothing.
- R4. A persona's device certificate and its revocation verify under the profile master's key
  and are refused under the old seed-derived key; neither is issued while the profile is locked.
- R5. A persona record whose id is not the UUID of its `chain_root` is refused on load and at
  enrolment.
- R6. With one profile and one old persona in a named old directory, first unlock copies the
  wallet and the persona under the computed id, epoch keys for a fixed context are byte-identical
  before and after, and the old directory is byte-unchanged; with two of either, nothing is
  written and status gives the counts.
- R7. `Source::Wallet` answers from the wallet seed in the new place; P2's tests pass with the
  computed id.
The consumers that pass a wallet directory or read Mere's shared root (Djinn in Graphshell,
Knot) follow in their own repositories.

**P2. A device's keys from custody** (D3, D4). Done when: two custody roots holding one persona
yield different carrier keys and different author keys; neither root can produce the other's;
the carrier key is returned as a `CarrierKeypair` and the author key is never returned; a locked
custodian refuses both.

**K. A device's key-agreement key** (D39). Done when, in Dramatis:
- K1, the key. personae derives it under `dramatis.device.agree.v1`, pinned by a fixed vector
  checked apart; it differs from the carrier and author keys of the same label; two devices'
  secrets and public halves agree on one shared secret through `x25519-dalek`.
- K2, the listing. An entry that names `agree` puts the public half in the device's document
  under `#<tag>.agree.<label>`; a later call without it removes it; the document verifies.
- K3, the release. Custody returns the secret for a label the app's grant names and refuses
  locked or outside the grant; the released secret's public half equals the listed key. The
  operation is declared in Armillary.
- K4. castellan-client and dramatis-resident carry the call.

**E. Enrolling a second machine** (dramatis_repo D16, D17, D38, D40, D41, D42, D43). Done when, in Dramatis:
- E1, the exchange. A ticket carries the 128-bit secret and the first machine's commitment; the
  second machine answers with its key; the first reveals its own; both compute one code through
  vodozemac. A key that does not match its commitment is refused, and a changed ticket, response
  or key gives a different code (negative controls). `derive_remote_auth_pairing_material` is
  gone. Every step after the ticket's deadline is refused (D42).
- E2, the issue. The grant and the wrapping key are saved only after the first machine's owner
  confirms the code; a pairing refused, abandoned or expired leaves the wallet byte-unchanged.
  `issue_remote_auth_device_grant_from_pairing` and `_from_ticket` are gone and the tests that
  used them run on the new flow.
- E3, the documents. The response carries the second machine's tag and document key; on
  confirmation the master signs a persona document listing it; the bundle carries that document;
  the second machine stores it and signs its own device document, which verifies through it.
- E4, the profile (D41). Installing the bundle leaves a profile whose persona is the enrolled
  one and which holds no master. Unlocked, it is the open persona: `Documents`, device keys and
  `PublishDeviceEntries` answer for it, unlock signs this machine's device document and no
  persona document, and each master operation refuses by name. A profile with a master behaves
  as before.
- E5, the wire (D40). Custody operations make and take each message as opaque bytes and hold
  the state between steps; two custodians on temporary roots complete an enrolment with the
  test passing the bytes; a second pairing begun while one is open is refused. Confirming
  raises the custodian's own prompt on both, naming the code (D43).
- E6. castellan-client and dramatis-resident carry the calls.
Not in this phase: moving the bytes between machines and the screens that show the QR and the
code (the app's, D40); sending a newer persona document to a device after enrolment (P3).

**P3. Resolution** (D1, D17, D36, D44 to D47). Done when: given an author key and a replicated
document, a peer dials the right device; given a newer document without that device, it stops; a
carrier key absent from every verified document is refused at admission. In parts:
- P3a, insigne, the directory (D44, D46). A directory takes a signed persona document and a
  signed device document as text, keeps only what verifies, and of two the later `created`.
  Given an author key it answers the persona, the device's tag, the label, and that label's
  carrier key, agreement key and services; given a carrier key it answers the persona, the tag
  and the label. A newer persona document without a device ends both answers for that device's
  keys. A device document whose persona document is not held is refused. A key two personas list
  answers nobody by key alone and answers under each when the persona is named. Each by its own
  test.
- P3b, Murm, dial and admit (D45). In Murm's transport crate, over a lookup the caller supplies:
  dialing an author connects to the device that lists it, at the address its document gives,
  expecting its carrier key; an accepted session whose carrier key no verified document lists is
  refused. On the memory transport two devices of one persona are each dialed by their own
  author key; after a newer persona document drops one, dialing it stops and its session is
  refused.
- P3c, custody, a newer persona document (D40's pattern). A custody operation takes a persona
  document as text for a persona whose document custody already holds. It is stored only if it
  verifies under that persona's master key and is later than the one held. This machine's device
  document stands under it when still listed, with nothing signed again (it verifies under the
  listed tag and key); a machine it no longer lists is told so and signs none. Armillary
  declares the operation; castellan-client and dramatis-resident carry it. *Corrected
  2026-12-08:* this said the device document "is signed again"; nothing needs signing.
- P3d, custody, after a rotation (D47 to D50). An enrolled machine keeps its pairing's wrapping
  key, sealed under its own device store. A persona's wallet manifest counts its rotations. At
  enrolment the first machine records the second's tag beside its device id; revoking a device
  signs a persona document without it. The first machine's custodian makes a refresh message for
  one device: the newest persona document, the rotation count, and the head epoch wrapped for
  that device, sealed whole under that device's wrapping key. The second's custodian opens it and
  then reads under the new epoch. A message for another device, a changed one, and one whose
  count is not above what is held are each refused with nothing written. Armillary declares the
  two operations; the client and the resident carry them. *Corrected 2026-12-08:* this said the
  message carries the manifest; it carries the count and the head epoch, and the second machine
  moves those two fields of its own manifest.

**P4. The consumers split** (Distillery, Graphshell with Mere, Knot). Done when, in each: no
transport is built from a key that signs operations; the sites in section 3 read the document; two
devices of one persona run at once and exchange operations; each repo's existing remote and sync
tests pass. In five parts (D51 to D55):

- P4a, Murm, documents at the door (D51). Done when, in `transport::directory`: both ends of a
  new session send their signed persona and device documents before admission; the acceptor
  takes them into its directory and admits by the session's carrier key; a session that
  presents none, one whose documents do not verify, and one whose documents do not list its
  carrier key are each refused; on the memory transport a machine the acceptor has never seen
  is admitted on its documents, and a persona the app does not accept is refused with them.
- P4b, Eidetic, the shared pieces (D53, D55). Done when, in stickleback: one signer type builds
  a p2mere header from a signature made elsewhere and carries a refusal out; an operation's
  header names its persona's master key, and one function resolves an operation to its persona
  through a directory, answering that the author is not yet listed apart from that it is
  listed by another; `stable_writer_subject` still reads an attestation, for the operations
  that carry one (D4); Mere's catchment uses the signer in place of its own.
- P4c, Distillery (D52). Done when: the transport binds this machine's carrier key and the mesh
  author is this machine's author key, signing in custody; the headless host reaches the
  installed custodian and no production path reads a master seed file; the board's directory
  is insigne's, fed at the door and from the board; the author-as-address and
  peer-equals-author sites of section 3 route and admit through `transport::directory`; two
  devices of one persona run at once and exchange operations; the twin of
  `a_device_answering_as_its_master_is_refused` passes; the existing remote and sync tests pass;
  the personal mesh is named from the persona's id, so a machine with no master finds it (D56);
  each mesh has its rule of accepted personas, asked at the door and by sync (D57); a host
  whose custodian is locked keeps running and signs nothing (D60), keeps what a run earned
  and authors it at unlock (D61), and one started while custody does not answer waits for it
  (D62). Built in stages: the mesh crate (`3afe2ed`); dialling and admitting at carrier keys
  (`547b76e`); a listed device's keys from custody, with the headless host (`415dbe5`); the door
  and the rule on sync (Murm `6520c4c`, Distillery `d9a1076`); the inference run
  journal, signed by each device's mesh author key and admitted through the board's
  directory, with the store's watchers and the redial ceiling (`f1a610b`).
- P4d, Graphshell with Mere. Done when: personal sync binds this machine's carrier key and
  writes under its author key, per graph; `paired_nodes` and the device segment are answered by
  the directory; two devices of one persona run at once and exchange operations; operations
  that carry an attestation stay readable; the existing sync tests pass; a graph's author and
  carrier key sit under a label made from a hash of its id (D72); each device's log carries its
  documents and Mere's personal sync folds its directory from them (D73); a dropped device's
  operations stay up to the drop (D74); the writer handle and the presenting check are
  stickleback's (D75); a graph's inference journal is signed by the graph's author key (D76);
  a listed device's pre-key is signed by the graph's author key, its seat made as today (D77,
  D83); admitting a persona seats each device it lists (D78); the key group's state is sealed
  under a key made from the agreement secret for the graph's label (D79); two listed devices
  first meet by pairing again (D80); the keyless read of key agreement leaves out what D74
  leaves out (D81); a stored operation that fails its check is left out and named (D82); a
  graph goes listed once custody holds its persona, and stays (D84); an upgrading device's old
  seat is retired once its listed seat holds the key (D85).
  Built in two halves, Mere's first (stickleback in Eidetic `600c58a`, pandect in Mere
  `4b1552734`); Graphshell's half is not built.
- P4e, Knot (D54). Done when: a device's writer is its author key, signing in custody, and its
  carrier is its carrier key; the writer seed is no longer released; `knot_sync_host` admits by
  writer and dials by carrier through the directory; a rotation leaves the writer where it is;
  logs under the old writer keys stay readable; the existing sync tests pass.

**P5. The signing rule on the wire.** Done when: `Derive` and `release` refuse every keypair,
with a test for an author, a carrier and an agreement key (D92), and answer a declared secret
salt with its bytes alone (D93); every carrier and agreement key comes from a device's keys;
no production caller in Dramatis, Graphshell, Distillery, Knot, Turnstone, Murm or Gemot
obtains an author keypair.

**W. The recovery phrase** (D109).
- W1, the words. Done when, in personae behind `recovery-phrase`: 12 English words are made from
  128 bits of OS randomness and turn into one Ed25519 key; the published BIP-39 and SLIP-0010
  vectors hold; typed words are read whatever their case and spacing; a wrong count, an unknown
  word and a failed checksum each refuse, and no error or debug text repeats a word; the default
  build of personae is unchanged.
- W2, making. Done when: making a persona can show its words once, asks for some of them back
  before the persona is made, and stores neither the words nor the key they
  make; making one without words stays possible.
- W3, restoring. Done when: on a machine with an empty vault the words bring the persona back
  under the same `did:key` and the same document id, and wrong words change nothing.
- W4, a stolen device. Done when the words name a new root and, as a test, a persona
  document signed by the replaced key is refused after the replacement, whatever `created` it
  carries.

- W5, the root record, in insigne. Done when: a record signed by the persona's own key names one
  root and round-trips; a persona document under it is signed by that root and keeps the persona's
  id; a replaced root's documents are refused whatever `created` they carry; a root cannot sign its
  successor's record; a device's own document stays good through a replacement; a persona with no
  record is read as before.
- W6, the readers. Done when a persona under a root is read wherever a plain one is, with a test in
  each repository named in the table.

*What the words stand for* was put to Mark with W1 written, since BIP-39 and SLIP-0010 say how
words become a key and nothing about what the key is for. D110 answers it.

*The root record.* Two documents become three. The root record's id is the version 5 UUID of
`<persona id>#root`, its controller the persona's `did:key`, its one key `#root`. The persona
document keeps D11's id, names the root record's id as controller and is signed under
`<root record id>#root`. Device documents do not change. `PersonaDocument::controller` answers the
key the persona is named by, with a root or without; `signing_key` answers the key that signs.
What is found from the persona's name goes on being found from it.

The signed record travels inside the persona document, as the member `rootRecord`. That member's
name is ours and in no standard. A reader checks the record against the persona's `did:key`, then
the document against the root the record names, from the one text; so nothing downstream needs a
place for a separate record. Between two documents of one persona the newer record wins whatever
the documents' own `created`; under one record the newer document wins, as D36 has it.

*What W2 to W4 and W6 change* (read 2026-12-22, from a search of each repository's non-test
source; a call the search missed is possible):

| Where | What takes it for granted that the root is the persona |
|---|---|
| castellan | a profile stores a master seed and nothing beside it (`custody/profile_wire.rs`), so a held profile needs the persona's public key too; `authority/profiles.rs`, `custody/wallet/carry.rs` and `custody/wallet/masters.rs` compute the persona from the master |
| personae | `carry/grant/mod.rs:96` checks a grant's persona against its signer's key |
| djinn-custodian | `wallet/documents.rs` builds, holds and takes persona documents by master; the record needs a file beside them; `wallet/pairing.rs`, `wallet/refresh.rs`, `wallet/publish.rs`, `host/` carry or compute the same |
| custody wire (Armillary's ostiary) | no operation makes a persona with words or restores one |
| Murm | the door presents a persona document and devices (`transport/src/directory/door.rs`), the sync gate takes them (`sync/src/space/gate.rs`) |
| Eidetic | `stickleback/src/writer/listed.rs` folds documents from a log |
| Distillery | `mesh/src/directory.rs`, `mesh/src/gate.rs`, `mesh_custody.rs`, `mesh_host/carrier.rs` |
| Mere | `pandect/src/personal_sync/writers.rs`, `drops.rs` |
| Graphshell | invitations (`invitation/contact.rs`), `mere-resident`'s listed device, door and seals, `remote_search`, carriage commissioning |
| Knot | `listed.rs`, `resident/gated.rs`, `knot_sync_host.rs` |
| Turnstone | `place/lanes/place_identity.rs` |

*Still to be answered in W4.* A peer that has not received the newer record goes on believing the
old root: the record shuts a thief out only where it has arrived. What is derived from the master
(D30's lease key, D33's SSH authority, D93's released secrets) is new after a replacement, so what
was sealed under the old secrets needs carrying, and the thief may already hold them.

*What custody does* (`castellan::custody::phrase`). `ShownPhrase`, in personae, holds new words,
asks for three of them back by place and gives up the phrase only when they match. `seat_new_root` takes a phrase,
makes a random root, signs a root record with the words' key and saves the record (`root.json`,
beside `persona.json`) and the profile. Making, restoring and replacing are this one call: the
record is newer each time. The profile stores the root's seed and the words' public key. The
custodian signs the persona document with that root while the held record names it, and refuses
with `root-replaced` when a newer record names another.

*What custody refuses for such a persona.* A new root on a machine that already holds one for that
persona, since what the old root's secrets sealed would no longer open; that is the carrying named
above, and is not ruled. A new root when the machine's clock is behind the record it holds. After a
restore the device list starts empty, and each device pairs again. A grant names the persona and is
signed by the root, so a paired machine stops trusting a replaced root's grants once it takes the
newer document.

*How an app reaches it.* An app declares `create_persona_with_words` or
`restore_persona_from_words` and sends a profile name and a display name, never words. The resident
opens its own windows: it shows the words and asks three back, or asks for all 12, and passes the
phrase to the custodian, which seats the persona and opens it. The answer is the persona's public
key. Closing a window or three wrong tries make nothing. An empty display name makes the resident
ask for one first, which is what the identity pane sends.

*Djinn's windows* (Graphshell's `mere-resident/src/identity_ui.rs`). Windows uses the windows it
already had for passwords. On Linux (zenity, yad or kdialog) and macOS (osascript) the words go to
the window program on its standard input, since a program's arguments can be read by other
processes on the machine.

*The rule for readers.* `IdentityProvider::persona_public_key` names the persona and
`master_public_key` is the root that acts for it. A reader takes the first to name a persona or to
compare with a listed one, and the second for what a root signs: certificates, delegations,
invitations and attestations. For a persona with no root record the two are one key.

*What stays with the old root after a restore.* Grants, places, moot memberships and co-op
ownership that name the root key, which the restored persona's new root does not match.

*What custody reports.* The status an app reads names the persona by its own key, and carries the
root's key beside it (`root_public_key`) only where the two differ, so an app naming the persona
from the status is right without a change. What a signature or grant is checked against is the
root. An app built before this change does not read the new field, and refuses a release from such
a persona because the releasing key is not the one it expected. A custodian built before it reads
the stored profile as a plain one and names the wrong persona.

*Existing personas.* A persona that exists has a root no words made, so words cannot be given to
it afterwards without changing what it is named by. Existing vaults and wallets are not touched.
How one moves is not ruled.

## 6. Decisions

The four forks, put to Mark as cards on 2026-12-04 after the specs and crate listings were read.

### persona document D1. The identifier is did:key; the device list is a signed document (2026-12-04)

*Web:* `did:key` "does not support updating the DID Document" and expands from one key;
`did:peer` encodes keys and services in the identifier, so a new device is a new identifier;
`did:plc` needs a central directory and secp256k1 or P-256 rotation keys; Pkarr packets, which
`did:dht` rides on, are "less than 1000 bytes" and no `did-dht` crate exists; Controlled
Identifiers v1.0 lets any URL be a document's `id`. `did:webvh`'s spec could not be fetched.
Mark: **"did:key plus signed document (Recommended)"**.
- The persona's identifier is `did:key` of its master key. The device list is a controlled
  identifier document signed by that key and replicated in our logs; the newest valid one wins.
- Format, key encoding and signature are standard; how the document travels is ours. A plain
  `did:key` resolver sees only the master key.
- Open: what "newest" compares (the proof's `created` time, a counter, or the log's own order).

Links: area custody · draws on custody D19 · plans P1, P3 · summary The persona is did:key of its master key; its devices and keys are a controlled identifier document signed by that key, replicated in our logs, newest valid one wins.

### persona document D2. The Affinidi crates build and check the document (2026-12-04)

*Web:* `affinidi-data-integrity` 0.10.0 (Apache-2.0, 2026-12-02) ships `eddsa-jcs-2022` by
default, verifies from a raw public key (`verify_with_public_key`) and signs through a `Signer`
trait; it depends on `ed25519-dalek ^3` and `sha2 ^0.11`, which Dramatis already uses
(`Cargo.toml:80`, `personae/Cargo.toml:27`). No audit; advisory GHSA-vxhf-955f-34c3 (moderate,
2026-11-09). SpruceID `ssi` has `eddsa_rdfc_2022` and no JCS suite. Mark: **"Affinidi crates
(Recommended)"**.
- `affinidi-data-integrity` for the proof, `affinidi-did-common` for the document types.
- Not read: the trees of `affinidi-rdf-encoding`, `affinidi-secrets-resolver` and
  `affinidi-crypto`, pulled by default; whether `affinidi-did-common`'s `Document` derives serde
  and carries verification relationships. P1's done-condition tests both.

Links: area custody · draws on custody D6, custody D19 · plans P1 · summary affinidi-data-integrity makes and checks the eddsa-jcs-2022 proof and affinidi-did-common supplies the document types; no signature code of ours.

### persona document D3. A device's keys are made on the device (2026-12-04)

*Read:* custody's device-bound derivation is `blake3::derive_key(context, epoch_secret ‖
device_public_root)` (`djinn-custodian/src/wallet.rs:66-70, 90`), so any device holding the
persona can compute a sibling's key. Each machine also holds a random `device_seed` that stays on
it (`castellan/src/custody/wallet/devices.rs:118`). Mark: **"Made on the device (Recommended)"**.
- A carrier key comes from that machine's own `device_seed` and is only listed in the document.
- Not taken: the device-bound epoch derivation; a persona salt carrying a device id.
- *Inferred, not ruled:* Knot's writer (`SIGNING_KEY_CONTEXT`, device-bound) and Gemot's
  `device_salt` are the two mechanisms not taken; whether they move is a question for Mark.

Links: area custody · draws on custody D19 · plans P2 · summary A device's carrier key comes from that machine's own device seed and is listed in the persona document; no sibling device or master holder can recompute it.

### persona document D4. Author keys are one per device (2026-12-04)

*Read:* Knot and Gemot sign per device; Distillery and personal sync sign with one key per
persona, and Distillery notes that concurrent appends under one keypair "would race the log
position" (`mesh/src/sync.rs:122`). Mark: **"One per device (Recommended)"**.
- Distillery's `MESH_AUTHOR_SALT` key and personal sync's writer key become per-device keys made
  as D3 rules. The document lists each under `assertionMethod`, so authorship resolves to the
  persona.
- Operations already signed under a persona-wide key stay readable through their attestations.

Links: area custody · draws on custody D17, custody D19 · plans P2, P4 · summary Each device signs its own log with its own author key; the persona document lists them so authorship resolves to the persona.

### persona document D5. The document code is a feature of insigne (2026-12-04)

*Read:* `insigne` depends on blake3, ed25519-dalek and serde only (`crates/insigne/Cargo.toml`),
and Eidetic's stickleback depends on it. *Web:* `affinidi-data-integrity` 0.10.0 has about 15
direct dependencies. Mark: **"A feature of insigne (Recommended)"**.
- A `document` feature, off by default, with the Affinidi crates as optional dependencies.
- Not taken: a new crate; unconditional dependencies in insigne.

Links: area custody · refines persona document D2 · plans P1 · summary The persona document lives in insigne behind a document feature that is off by default, so other consumers keep today's small tree.

### persona document D6. Device keys are granted by label (2026-12-04)

The P2 lane stopped before writing code on who may ask for a device key. *Read:* the custodian
admits epoch-key release under the coarse wallet grant with no per-key check, and `SignDerived`
only under a signing grant whose rules name the salts (`djinn-custodian/src/core/admission/
approval.rs:176-199, 328-337`). Mark: **"Rules per label (Recommended)"**.
- A client's grant names the device-key labels it may use, for the author public key, the author
  signature and the carrier key alike. Not taken: everything under the wallet grant; a new grant
  kind.

Links: area custody · draws on custody D16 · plans P2 · summary A client's grant names the device-key labels it may use; each app signs and binds only as itself.

### persona document D7. Armillary declares the device-key operations (2026-12-04)

*Read:* every custody call an app makes maps to a declared operation in Armillary
(`armillary/crates/ostiary/src/declaration.rs:94`), which has `ReleaseEpochKeys`, `Sign` and
`Attest` and nothing for device keys. Mark: **"Add operations in Armillary (Recommended)"**.
- Three declared operations with label declarations: device carrier key, device author public
  key, device author signature. This clears Armillary for that change and no other.

Links: area custody · plans P2 · summary Armillary gains three declared device-key operations so an app's declaration says truthfully what it asks custody for.

### persona document D8. A Device key tier (2026-12-04)

*Read:* `KeyTier` is `Associated` ("Derived from a root as a disposable persona") or
`Unassociated` ("Born outside any root's derivation tree") (`personae/src/unassociated.rs:
105-112`); Turnstone matches on it at 6 sites in 2 files. Mark: **"A new Device tier
(Recommended)"**.
- A `DeviceKeypair` type reporting `KeyTier::Device`. Turnstone's matches gain an arm when it
  next takes Dramatis.

Links: area custody · plans P2 · summary A device-made carrier key is its own DeviceKeypair type and reports KeyTier::Device.

### persona document D9. The proof code is ours, held to five measures (2026-12-04)

The P1 lane stopped before writing code: `affinidi-data-integrity` 0.10.0 always pulls tokio
through `affinidi-secrets-resolver` 0.7.0, its signing call is async, and the `document` feature
would take insigne from 8 crates to about 122. Thin code of ours was put; Mark: "This is a big
deal, no? You need to make a doc and research thoroughly the spec and the gap in the ecosystem
for 1 to get approval." The document is `2026-12-04_document_proof_brief.md`. On it, Mark:
**"Ours, on five measures (Recommended)"**.
- About 100 lines of envelope in insigne over `serde_json_canonicalizer`, `ed25519-dalek`
  `verify_strict`, `sha2` and base58. No primitive and no canonicalization is ours.
- The five measures, each a test: the spec's B.3 example at five points; cross-verification both
  ways against `affinidi-data-integrity` as a test-only dependency; one refusal test per silent
  failure in the brief's §2; any JSON number refused; the "Taming the many EdDSAs" vectors
  against the verify call used.
- If the example, the cross-check or the vectors cannot pass, this is withdrawn and D2 stands.
- Not taken: Affinidi as shipped; `vta-signing`.

Links: area custody · contradicts persona document D2 · draws on custody D6 · plans P1 · summary The eddsa-jcs-2022 envelope is about 100 lines of ours over maintained primitives, judged by the spec's example, a two-way cross-check against Affinidi's crate, refusal tests and the EdDSA edge vectors; withdrawn if those cannot pass.

### persona document D10. The document has its own id; the did:key is its controller (2026-12-04)

*Spec:* Controlled Identifiers §3.3 finds a key by dereferencing the `id`, which for a `did:key`
yields the one-key document generated from the key, and §2.1.1 makes any other document carrying
that `id` not authoritative. D1's shape would be ignored by a verifier that follows the standard.
Mark: **"Own id, did:key as controller (Recommended)"**.
- The document carries an identifier of its own and names the master's `did:key` as its
  `controller`; the proof's verification method is the `did:key`. The persona is still the
  `did:key` (D1's first half stands).
- Not taken: a Verifiable Credential; D1's shape as ruled.
- The open shape questions were answered the same day: the identifier's form (D11), grouping by
  device (D12), how a device is named (D13).
- *Spec, my reading:* the document carries two `@context` values, `https://www.w3.org/ns/cid/v1`
  and `https://w3id.org/security/data-integrity/v2`, because the first is `@protected` and does
  not define the proof's terms.
- Still open: the service `type` strings, which each carrier adapter supplies; insigne hardcodes
  none.
- *Spec, noted:* `did:key` has no rotation, so a compromised master is permanent.

Links: area custody · contradicts persona document D1 (the document's id) · plans P1 · summary The persona document has its own identifier and names the master's did:key as controller and proof signer, so standard key retrieval works; the persona remains the did:key.

### persona document D11. The document's id is a UUID computed from the did:key (2026-12-04)

*Spec:* Controlled Identifiers requires only that `id` be a URL, and its Example 4 has an `id`
that differs from its `controller`. DID Core leaves the meaning of a path after a DID to each
method and `did:key` defines none. RFC 9562 defines the name-based UUID (version 5) and warns its
SHA-1 "may be deemed unsafe"; the id protects nothing here, the controller's signature does.
Mark: **"A UUID computed from the did:key (Recommended)"**.
- `urn:uuid:` version 5 over the persona's `did:key` text. Anyone who knows the persona computes
  which document to ask for, and a persona has exactly one.
- Not taken: a path under the `did:key`; a random UUID minted once.
- The namespace is ruled in D14.

Links: area custody · refines persona document D10 · plans P1 · summary The persona document's id is urn:uuid version 5 over the persona's did:key, so the document is found from the persona alone.

### persona document D12. A device's entries are grouped by name (2026-12-04)

*Spec:* Controlled Identifiers has no grouping property, and its context
(`https://www.w3.org/ns/cid/v1`) is `@protected`, so a property of ours would need a context of
ours, published and hosted. Mark: **"By name (Recommended)"**.
- Every entry's fragment begins with the device's tag and names its role and label:
  `#<device>.author.<label>`, `#<device>.carrier.<label>`. Standard tools see ordinary valid
  entries; our code groups by the prefix. A device leaves as a unit by its prefix.
- Not taken: a `device` property under a context of ours; flat lists.
- *Mine, to be judged:* the separator is `.`; the role words are `author`, `carrier` and `agree`;
  a service entry is `#<device>.<carrier name>.<label>`; a tag is letters and digits. How a
  label is written is ruled in D15.

Links: area custody · refines persona document D10 · plans P1, P3 · summary Each key and endpoint's fragment starts with its device's tag, then its role and label; no property or context of ours.

### persona document D13. A device is named by a tag derived per persona (2026-12-04)

*Read:* custody's device id is one per machine and shared by every persona on it
(`LocalDeviceIdentity.device_id`, `personae/src/carry/mod.rs:415-424`); the owner's label is
human text. Mark: **"A tag derived per persona (Recommended)"**.
- A short value made from the machine's own seed and the persona: stable for that persona, and
  it tells nobody that two personas share a machine. Custody answers it as it answers a public
  key.
- Not taken: custody's device id; the owner's label.
- Open: the derivation and length of the tag, and which custody operation answers it. The
  document type takes the tag as given text, so P1b does not wait on these.

Links: area custody · draws on persona document D3 · plans P1, P2 · summary Each device appears in the persona document under a tag derived from its own seed and the persona, so two personas on one machine cannot be linked by it.

### persona document D14. The UUID's namespace is the RFC's URL namespace (2026-12-04)

*Spec:* RFC 9562 predefines four namespaces (DNS, URL, OID, X.500); a DID is a URI by its own
syntax. Mark: **"The RFC's URL namespace (Recommended)"**.
- The id is version 5 under `6ba7b811-9dad-11d1-80b4-00c04fd430c8` over the `did:key` text. A
  stock UUID library computes it with no constant of ours.
- Not taken: a namespace UUID of our own.

Links: area custody · refines persona document D11 · plans P1 · summary The persona document's UUID is computed under RFC 9562's predefined URL namespace.

### persona document D15. A label in the document is a plain name (2026-12-04)

*Read:* custody takes a label as bytes; no device-key label is in use outside tests (`mesh`);
the 17 older salt names across six repos are ASCII, 11 hold `/`, 6 hold `.`, 2 end in a NUL
byte. Mark: **"Plain names only (Recommended)"**.
- A label that appears in a document is lowercase letters, digits and `-`. The document type
  refuses any other, so the three parts of a fragment split on `.` without ambiguity.
- Not taken: slashes and dots as in the older salts; base58 of any bytes.

Links: area custody · refines persona document D12 · plans P1 · summary A device-key label listed in a persona document is lowercase letters, digits and hyphens; anything else is refused.

### persona document D16. insigne keeps one base58 codec, the bs58 crate (2026-12-04)

*Read:* insigne's own encoder and decoder (`crates/insigne/src/encoding.rs`, about 60 lines)
write every `did:key` today; the `document` code uses `bs58`, which adds no further dependency.
A test shows the two agree on four keys. Mark: **"bs58 everywhere (Recommended)"**.
- insigne's own base58 is removed and `key.rs` calls `bs58`. insigne's default tree grows by
  one entry. Corrected the same day: it went from 8 to 9, where the card said 10 to 11; my count
  had included repeated entries.
- Not taken: both codecs; ours under the proof check.

Links: area custody · draws on custody D13 · plans P1 · summary insigne's hand-written base58 is replaced by the bs58 crate for did:key text and proofs alike.

### persona document D17. Two documents: the persona lists devices, each device lists its keys (2026-12-04)

*Read:* a wallet's first device is a seed copy and holds the master
(`castellan/src/custody/wallet/bootstrap.rs:128`); every device enrolled after it is delegated by
default and holds only its own key and an expiring certificate from the persona
(`personae/src/carry/grant/mod.rs:12-17`, `carry/mod.rs:143-150`). A delegated device can make
its keys (P2) and cannot have the master sign them where it sits. Mark: **"Two documents
(Recommended)"**.
- The master signs a persona document listing each device's own key, at enrolment, when the two
  machines already talk. Each device signs its own document listing its carrier, author and
  key-agreement keys and its addresses, naming the persona document as its controller. This is
  the controller chain Controlled Identifiers describes.
- A device adds a label or changes address alone. The master is needed to add or drop a device.
- Not taken: one document re-signed by a master holder for every change; seed-copy devices only.
- D12's fragment form is kept inside a device's document; the tag prefix now repeats what the
  document already says, and stays until ruled otherwise.

Links: area custody · refines persona document D10, persona document D12 · draws on custody D19 · plans P1, P2 · summary The master signs a persona document that lists each device's key; each device signs its own document of carrier, author and agreement keys and addresses under the persona document as controller.

### persona document D18. A device's tag is 16 lowercase characters (2026-12-04)

A persona holds a handful of devices; 40 bits would not collide in practice. Mark: **"16
characters, lowercase (Recommended)"**.
- 80 bits in lowercase base32 (RFC 4648's alphabet, no padding).
- Not taken: 8 characters; base58 like the keys.

Links: area custody · refines persona document D13 · plans P1 · summary A device's tag is 80 bits written as 16 lowercase base32 characters.

### persona document D19. A device's key sits under assertionMethod (2026-12-04)

The P1b lane stopped on this. *Spec:* Controlled Identifiers §3.3 step 11 refuses a key not
listed under the relationship the verifier asks for, and neither it nor Data Integrity says
which relationship covers signing a document one controls. §2.3.4 offers one example under
`capabilityInvocation`, "such as the authorization to update the controlled identifier
document"; Data Integrity §2.2 says that purpose "can only be used for invoking capabilities".
*Web:* `did:webvh` v1.0 requires `proofPurpose` `assertionMethod`, with `eddsa-jcs-2022`, on
every update entry. Mark: **"assertionMethod (Recommended)"**.
- The persona document lists each device's key under `assertionMethod`; a device's document is
  signed with that purpose.
- Known cost: a standard verifier would accept any other claim a device key signs in the
  persona document's name. Nothing in the stack accepts such claims today.
- Not taken: `capabilityInvocation`; both.
- *Spec, settled by the text:* each verification method's `controller` is its own document's
  `id` (§3.3 step 10) and method ids are absolute (step 9). A `urn:uuid` id has no dereferencing
  rule of its own, so retrieval always goes through our resolver.

Links: area custody · refines persona document D17 · plans P1 · summary A device's key is listed under assertionMethod in the persona document and signs the device's document with that purpose, as did:webvh does for updates.

### persona document D20. The documents wait until profile and wallet persona are reconciled (2026-12-04)

Put with the finding that a vault profile and a wallet persona are separate, with unrelated
keys, and that the wallet's device layer is created only by fixtures. Asked which key D1's
"master key" is, Mark: **"Stop and reconcile the two first"**.
- Nothing further is built on the documents (publishing, P3, P4) until what a profile and a
  wallet persona are to each other is ruled. The reconciliation comes to Mark as its own brief.
- What has landed stays: the envelope, the two document types, and P2's device keys, whose
  inputs may change with the ruling.
- Not taken: the profile's master as the persona now; the wallet's per-persona key now.

Links: area custody · refines persona document D1, persona document D17 · plans P1, P2, P3, P4 · summary No more is built on the persona and device documents until the relation between a vault profile and a wallet persona is ruled from its own brief.

### persona document D21. A persona is its profile's master key (2026-12-05)

From the brief `2026-12-04_profile_and_wallet_persona_brief.md`, option A of four. Asked which
key is a persona, Mark: **"Profile master (Recommended)"**.
- D1's master key is the vault profile's master. It signs the persona document and a persona's
  device certificates and their revocations, on a machine that holds it.
- The wallet's persona record becomes how a persona sits on a device, with or without the
  master. `PersonaWalletManifest.chain_root` holds the profile master's public key.
- The wallet seed stops deriving persona keys. It stays this machine's root for `Source::Wallet`
  and sealing.
- Contradicts the 2026-06-25 wallet plan's "Persona keys are derived, not stored": carrying a
  wallet seed no longer carries personas.
- Not taken: the wallet's derived key; both keys cross-signed; new profile masters derived from
  the wallet seed.
- One wallet persona per profile, fixed: D23 makes the id a function of the key.

Links: area custody · refines persona document D1, persona document D20 · contradicts Mere wallet carry plan 2026-06-25 (persona keys derived from the wallet seed) · plans P1, P2 · summary A persona is its vault profile's master key, which signs the persona document and device certificates; the wallet record is how a persona sits on a device.

### persona document D22. A wallet persona record is made with each profile (2026-12-05)

Four production paths make a profile and none makes a wallet; P2's device-key operations refuse
`no-persona` without the record. Asked when the record is made, Mark: **"With each profile
(Recommended)"**.
- Making a profile also makes the wallet, if absent, and the profile's bound persona record.
- A profile that exists already gets its record once. *Mine:* at its next unlock.
- Not taken: when first needed.
- Where the bound persona UUID comes from: D23.

Links: area custody · refines persona document D21 · plans P2 · summary Creating a vault profile also creates its wallet persona record, and existing profiles get one once.

### persona document D23. The wallet persona UUID is computed from the key (2026-12-05)

Mark asked of computing it: **"Is 2 insecure? What's the standard path? 1 or 2?"** Answered: not
insecure while a verifier checks the key and never the UUID alone, as D10 and D11 already
require (matching another's UUID costs about 2^122 under v5's truncated SHA-1; colliding two
keys of one's own, about 2^61, gains nothing); and computing the id from the key is what
identity systems without a server do (did:key, did:webvh's SCID, libp2p peer ids), where minted
ids with a binding record belong to systems whose server owns the binding. *Seen, this laptop:*
the existing minted UUID has an empty reservoir and one settings file; epoch keys do not take
the UUID as an input (`djinn-custodian/src/wallet.rs:66-72`). Put again, Mark: **"Computed from
the key (Recommended)"**.
- A profile's wallet persona UUID is D11's value: UUID v5 over the profile master's `did:key`.
  One id per persona on every machine, and no binding record.
- A persona that exists under a minted UUID moves to the computed one: its directory, its epoch
  file, and Graphshell's reservoir id for it.
- Not taken: minted and recorded; computed for new personas with existing ones kept.
- Not verified: data Knot or Graphshell keep elsewhere under the old UUID; the fleet's wallets.

Links: area custody · refines persona document D11, persona document D21, persona document D22 · plans P2 · summary A profile's wallet persona UUID is the v5 UUID over its master's did:key, the same value as the persona document's id, and existing minted UUIDs move to it.

### persona document D24. The wallet is kept beside the vault (2026-12-05)

*Read:* no code names one wallet directory. The custodian takes an optional `data_root`
(`djinn-custodian/src/host.rs:92`), the resident an optional `wallet_root`
(`dramatis-resident/src/keeper.rs:142`), and Knot reads Mere's shared root. *Seen, this laptop:*
Djinn's directory `%LOCALAPPDATA%\Graphshell\data` holds no wallet; the July wallet is in
`%APPDATA%\mere`; the vault is `%LOCALAPPDATA%\personaeault`. P2's device keys come from the
wallet directory, so two directories on one machine are two devices. Mark: **"Beside the vault
(Recommended)"**.
- One place, owned here: `wallet` beside `vault` under the `personae` directory
  (`personae::vault::default_vault_dir`). Every host uses it and passes nothing.
- One machine is one device. The hosts' wallet-directory parameters go; Knot and Djinn stop
  choosing their own.
- Not taken: Mere's shared root; a directory per host.

Links: area custody · refines persona document D22 · plans P2 · summary A machine's wallet lives in one Dramatis-owned directory beside the vault, used by every host without configuration.

### persona document D25. An existing wallet persona is carried when unambiguous (2026-12-05)

*Seen, this laptop:* 1 profile, 1 wallet persona under a minted UUID, no grants, empty
reservoir. *Read:* Knot's vault and writer keys derive from the persona's epoch secret
(`djinn-custodian/src/wallet.rs:56-72`), so a fresh record would change them. Mark: **"Carry it
when unambiguous (Recommended)"**.
- At first unlock, when exactly one profile has no record and exactly one old persona exists,
  custody copies the old wallet and that persona's epoch file and settings under the computed
  UUID (D23) and writes the new manifest. The old directory is left as it was.
- Any other count: nothing is touched and status reports it for the owner.
- Not taken: a consent prompt each time; starting fresh.
- *Read, R lane:* sealed wallet records are bound to their file path
  (`personae/src/sealed_record_storage.rs`), so the carry opens each record in the old directory
  and seals it again under its new path. The keys inside are the same; the file bytes are not.
- *Read, R lane:* `adopt --data-from` removes its source (`djinn-custodian/src/wallet/adopt.rs`),
  so it cannot be the carry.
- *Mine, to be judged:* the old directory is named to custody by the host or the custodian's
  configuration, since nothing here can compute Mere's shared root. The carry is looked for
  before a fresh record is made. An old directory with any other count leaves the profile
  without a record until the owner decides; with no old directory named, D22 makes a fresh one.
- *Seen, this laptop:* one wallet outside test leftovers, in `%APPDATA%\mere`; 134 fixture
  wallets left in the temp directory by old test runs.
- Not verified: the fleet's wallets.

Links: area custody · refines persona document D23, custody D10 · plans P2 · summary With one profile and one old wallet persona, custody copies the old wallet under the computed id at first unlock and leaves the original; otherwise it reports and touches nothing.

### persona document D26. The credential catalog stays where the host keeps it (2026-12-05)

The R lane found the custodian's `data_root` holds the wallet and also the credential catalog,
filed per profile (`djinn-custodian/src/host.rs`, `credential_profile_root`). D24 named only the
wallet. *Seen, this laptop:* the catalog is under `%LOCALAPPDATA%\Graphshell\data\castellan`.
Mark: **"Leave the catalog where it is (Recommended)"**.
- `data_root` stays, for the catalog only. No credential data moves.
- `adopt --data-from` puts a wallet beside the vault and a catalog in the data root.
- Not taken: the catalog beside the vault too.

Links: area custody · refines persona document D24, custody D10 · plans P2 · summary The custodian's data root keeps the credential catalog only; the wallet is beside the vault, and adopt places each kind accordingly.

### persona document D27. What the carry leaves alone (2026-12-05)

The R lane stopped the carry on three cases, each read by me on its branch. Three questions,
three answers.
- **Old grants.** A delegated-device grant is signed by the old seed-derived persona key and
  keyed by the old UUID (`personae/src/carry/grant/mod.rs`, `DeviceGrantSet.personas`), and the
  epochs wrapped for that device are bound to the old UUID in the encryption
  (`sporran/src/wallet_grant/types.rs`). No production code issues one; this laptop has none.
  Mark: **"Leave it and report (Recommended)"**. A wallet holding any persona grant is not
  unambiguous: nothing is touched, the profile gets no record, status says why. Not taken:
  re-issuing under the profile master; dropping the grants.
- **A fresh wallet made first.** D22 makes a wallet at creation or first open; made before the
  old directory is named, it occupies the place, and `adopt` refuses "already holds a wallet".
  Mark: **"The fresh wallet stands (Recommended)"**. Nothing replaces a wallet automatically;
  status reports the old one as not brought. Not taken: an unused fresh wallet giving way.
- **An old wallet that does not open.** Only one sealed under the OS store opens at unlock; one
  under its own passphrase is not asked for it, and raw files are refused
  (`castellan/src/custody/wallet/at_rest.rs`, `refuse_raw`). *Seen, this laptop:* the seed file
  is 565 bytes beside an auto slot, so it looks OS-sealed; judged from size, not opened. Mark:
  **"Leave it and report (Recommended)"**. Not taken: a passphrase prompt in the carry.

Links: area custody · refines persona document D25 · plans P2 · summary The carry leaves and reports an old wallet that holds persona grants or does not open at unlock, and never replaces a wallet already in place.

### persona document D28. A carried record remembers its old UUID, for reading (2026-12-05; dropped by D29)

*Read, R lane branch:* every payload sealed through custody carries the persona UUID in its
authenticated data (`sporran/src/codicil_seal.rs`, `aad`), so content sealed under a minted UUID
does not open under the computed one, though the epoch key is the same. *Seen, this laptop:* the
reservoir is empty; 8 files from July under `%APPDATA%\mere\content` and 5 under Graphshell's
content directory, not opened, so whether any is sealed this way is not known. Mark: **"Carried
record remembers its old UUID (Recommended)"**.
- A carried persona's manifest keeps its former UUID. Opening a payload tries the computed id,
  then the former one. New payloads seal under the computed id.
- Nothing is rewritten. A fresh record has no former id.
- Not taken: apps re-sealing at the carry; old payloads no longer opening.

- **Not built; put back to Mark (2026-12-05).** Two findings after the ruling. *Seen, this
  laptop:* the sealed-payload format marker (`xchacha20poly1305-v1`) occurs 0 times in Mere's
  old content store (journal and three segments, where "http" occurs on 275 and 183 lines), in
  Graphshell's three blobs and in personal-sync; `blobs.db` was in use and not read. *Read, R
  lane:* a persona's manifest goes whole to a delegated device at enrolment
  (`sporran/src/wallet_grant/enroll.rs`, `castellan/src/custody/wallet/enroll.rs`), so a former
  UUID kept there would travel unless stripped or held in a separate local record.

Links: area custody · refines persona document D23, persona document D25 · plans P2 · summary A carried persona keeps its former UUID for opening payloads sealed under it, and seals new ones under the computed id.

### persona document D29. D28 is dropped (2026-12-05)

Put back with D28's two later findings (no payload sealed under the old UUID found on this
laptop; a former UUID in the manifest would travel to delegated devices), Mark: **"Drop D28"**.
- A carried record keeps no former UUID. The carry stands as landed in phase R.
- A payload sealed under an old minted UUID, if one exists anywhere, does not open through the
  carried record. The old wallet directory is left untouched by the carry and still opens it.
- Not verified: the fleet's stores; Graphshell's `blobs.db` on this laptop, in use when searched.

Links: area custody · contradicts persona document D28 (a carried record remembering its old UUID) · refines persona document D25 · plans P2 · summary No former UUID is kept; payloads sealed under an old minted UUID are reachable only through the untouched old wallet.

### persona document D30. Carriage leases are signed by a derived key, named in the persona document (2026-12-05)

Graphshell's carriage passes (publish and retract a device's wrapped-epoch slot) signed each
lease with the seed-derived persona key that phase R removed; verifiers check a lease against a
key they hold for the persona. Asked who signs now, Mark: **"I would think signing with a master
and a key derived from a master should both be possible, but which is desirable, standards and
security wise?"** Answered (*Memory*, not checked on the web): the root certifies and a key it
vouches for signs (X.509 CA keys, OpenPGP primary and subkeys, NIST SP 800-57's one key for one
purpose, Controlled Identifiers' keys listed per purpose); leases are refreshed often, the master
cannot be replaced without becoming another persona (D1), and a lease key can. Put again, Mark:
**"A derived key, named in the persona document (Recommended)"**.
- A persona's lease key derives from its profile master under a salt of its own. Custody signs
  with it and does not release it. What the master signs stays as D21 lists it.
- The persona document lists the lease key, so the persona's other devices learn it. Not built;
  it belongs with publishing.
- Mine: the salt is `mere.graphshell/carriage-lease-key/v1` (Graphshell
  `sync::carriage::LEASE_KEY_SALT`). The pass takes any signer and the verifier any list of
  trusted keys, so which key signs is the caller's. Which verification relationship lists the key
  is not chosen.
- Read: an installed custodian signs with a derived key only under a policy grant naming the
  salt (`djinn-custodian/src/policy.rs`, deny by default); no grant names this salt. Neither pass
  has a caller outside tests.
- Consent for that grant (2026-12-05): asked whether lease signing is approved once per unlock,
  as the domain-writer signing grant is, or on every use, Mark: **"Once per unlock is fine"**.
  Not taken: approval per use, which would prompt on each lease renewal. The grant row landed on
  `main` in `8deae00`, in the template's current-profile derived signing row
  (`crates/djinn-custodian/packaging/djinn-grants.json.in`).

Links: area custody · refines persona document D21 (what the master signs) · plans P4 · summary Leases are signed in custody by a key derived from the profile master; the persona document is to list it.

### persona document D31. App data under an old persona UUID is left where it is (2026-12-05)

Graphshell and Knot keep per-persona app data under the shared root in a folder named by the
persona UUID: settings, the reservoir, Knot's sync settings. D23 changes that UUID for an existing
persona. Read on this laptop: the old persona is the fixed default
`00000000-0000-0000-0000-000000000001`, holding one settings file of 650 bytes and an empty
reservoir. Mark: **"Leave it, start fresh (Recommended)"**.
- Graphshell and Knot carry nothing across. The new persona's folder starts empty and the old
  one is untouched.
- Consequence: the carry's copy of `personas/<old>/settings/` into the wallet directory (a lane
  choice under D25) is read by nothing, since Graphshell reads settings under the shared root.
  Not removed.
- Not verified: the other fleet machines.

Links: area custody · refines persona document D25, D29 · plans P4 · summary No app data is migrated to the computed UUID; settings start from defaults once.

### persona document D32. Knot's sync host takes its persona from custody's open profile (2026-12-05)

Knot's sync host, run with no persona named, listed persona folders in the wallet under the
shared root and took the only one. D24 moved the wallet, and an app cannot read an installed
custodian's wallet. Mark: **"From custody's open profile (Recommended)"**.
- Knot asks custody for its status and computes the UUID from the reported master public key
  (D23). It reads no wallet file. With several profiles it follows the one custody has open. A
  persona named explicitly still overrides.
- Consequence: Graphshell's resident still takes the sole persona in custody's wallet index
  (`dramatis-resident`, `resolve_persona`) and refuses several. The two differ on a machine with
  more than one profile. Not changed.

Links: area custody · draws on persona document D21, D23, D24 · plans P4 · summary Knot computes its persona from custody's status and opens no wallet.

### persona document D33. The persona document lists the SSH certificate authority's key (2026-12-05)

Reviewing the draft of custody D20, the certificate authority's key came up beside D30's lease
key: both are derived from the profile master for one purpose. The authority's key is derived
under `personae/ssh-certificate-authority/v1` and carries a master-signed attestation
(`personae/src/ssh_ca.rs`); sshd reads key files and never the document. Asked whether the
persona document lists it, Mark: **"List it (Recommended)"**.
- The document names the authority's key with the persona's other purpose keys, so one signed
  record answers whether a key is this persona's.
- *Mine:* the attestation the authority carries can retire once publishing exists; until then
  it stays the proof. Which relationship the key is listed under is not ruled; it is decided
  with the lease key's.
- Ruled with it, recorded in custody D20: the custodian mints the certificate itself (**"Custodian
  mints it (Recommended)"**), so the authority's key is never released.
- Nothing is built by this ruling. It waits on publishing, as D30's listing does.

Links: area custody · refines persona document D30, custody D19 · plans P4 · summary The persona document lists the SSH certificate authority's key beside the lease key; nothing is built until publishing.

### persona document D34. Custody assembles a device's document from labels the app names (2026-12-07)

*Read:* custody makes a device key on demand from a label and keeps no list of labels in use
(`djinn-custodian/src/wallet/device.rs`, 75 lines, no store). An app handed custody's signature
over a document it wrote could list a key of its own as the device's (Findings, 2026-12-04).
Asked who assembles a device's document, Mark: **"Custody derives, app names (Recommended)"**.
- An app names its labels and its addresses. Custody derives every author and carrier key
  itself, checks each label against the app's granted device labels (D6), merges the entries into
  the stored document, signs it with the device's document key and stores it.
- Armillary declares the operation, as D7 did for the device keys. This clears Armillary for
  that change and no other.
- Not taken: custody listing a label the first time its key is asked for; the app submitting a
  whole document for custody to check.
- *Mine, to be judged:* one call sets the entries of the labels it names (roles and services)
  and leaves every other label alone; a label named with no role and no service is removed.

Links: area custody · refines persona document D6, persona document D17 · draws on persona document D7 · plans Pub · summary An app names labels and addresses; custody derives the keys, checks the labels against the app's grant, signs and stores the device's document.

### persona document D35. Purpose keys sit under assertionMethod, by name (2026-12-07)

D30 and D33 put the carriage lease key and the SSH certificate authority's key in the persona
document and left the relationship open. *Read:* the document type had 5 members and listed only
device keys, under `assertionMethod`, by 16-character tag (`insigne/src/document/persona.rs`).
Mark: **"assertionMethod, by name (Recommended)"**.
- Both keys are listed under `assertionMethod`, as `#carriage-lease` and `#ssh-ca`. Each signs
  statements others check, the reading D19 took for a device's key.
- A purpose name is a plain name (D15) that does not have a tag's form. A device's document is
  accepted only under a tag, so a purpose key cannot sign one.
- Not taken: the authority's key under `capabilityInvocation`.
- *Mine, to be judged:* the two names; the type takes any plain name, and custody's table of
  purposes (name and derivation) is in the custodian's binary beside Djinn's grants.

Links: area custody · refines persona document D30, persona document D33 · draws on persona document D15, persona document D19 · plans Pub · summary The lease key and the SSH authority's key are listed in the persona document under assertionMethod as #carriage-lease and #ssh-ca; a name never has a tag's form.

### persona document D36. Newest is the proof's created time (2026-12-07)

D1 left open what "newest" compares. *Read:* the proof carries an optional `created`, validated
as an XML Schema `dateTimeStamp` (`insigne/src/document/datetime.rs`); a counter member would
need a context of ours, which D12 declined. Mark: **"The proof's created time (Recommended)"**.
- `created` is required on both documents. The later time wins; an equal time with different
  content is refused. Custody does not sign a time earlier than its last document's.
- Known cost: a device with a wrong clock can win or lose wrongly.
- Not taken: a version counter; the log's own order.
- *Mine, to be judged:* both documents carry `created` in one form, UTC to the whole second with
  `Z`, and a reader refuses any other, so two times compare as text and no date arithmetic is
  ours.

Links: area custody · refines persona document D1 · draws on persona document D12 · plans Pub, P3 · summary Both documents must carry the proof's created time; the later one wins and equal times with different content are refused.

### persona document D37. Custody signs the persona document at unlock, when it changed (2026-12-07)

*Read:* the persona document's content is custody's own (this device, enrolled devices, the
lease and authority keys); app-requested master signatures take consent per operation
(`Purpose::Delegation`). Asked when custody signs it, Mark: **"At unlock, when it changed
(Recommended)"**.
- After unlock custody rebuilds the document and, if it differs from the stored one, signs it
  with the profile master and no prompt. The passphrase is the owner's presence. Adding a device
  stays a consented enrolment step.
- Not taken: signing only on the owner's command; a consent prompt each time it changes.
- *Mine, to be judged:* the device's own document is made the same way at unlock, empty until
  an app names entries, so the tag and the document key are public from the first unlock.

Links: area custody · refines persona document D21 · plans Pub · summary Custody rebuilds the persona document at unlock and signs it with the master, unprompted, only when its content changed.

### persona document D38. Pairing's commitment is ours; vodozemac does the exchange and the code (2026-12-07)

dramatis_repo D16 has the compared code "done with a commitment through vodozemac's audited SAS
module". *Web, docs.rs for 0.12.0:* the `sas` module offers `Sas::new`, `public_key`,
`diffie_hellman`, and on the result `bytes` (7 emoji or three numbers), `bytes_raw`,
`calculate_mac` and `verify_mac`; it has no commitment function, and its module text describes
the commitment as part of ZRTP's handshake. The same crate has an `hpke` module (added 0.11.0,
2026-09-11; its check code corrected in 0.11.1) giving an encrypted channel and a two-digit
check code, the shape of Matrix MSC4388 (merged as a proposal 2026-11-18, its spec change in
review). The README's audit line (Least Authority, "no significant findings") states no version
and no scope. Mark: **"SAS, our commitment (Recommended)"**.
- vodozemac's `Sas` makes each side's ephemeral key, the shared secret and the compared code.
- Ours: the hash commitment and its check, the order of messages, and the wrap of epoch keys
  under a key from the same exchange. The grant is issued only after the code is confirmed
  (D16, unchanged).
- Not taken: vodozemac's `hpke` channel with its two-digit check code.
- *Mine, to be judged (as built in `sporran::wallet_grant::pairing`, E1 and E2):*
  - The commitment is SHA-256 over the first machine's exchange key as unpadded base64, then the
    canonical CBOR of every ticket field but the commitment. Matrix hashes the key's base64, then
    the canonical JSON of its start message. The commitment rides in the ticket, so the ticket is
    schema version 2 and a version 1 ticket is refused.
  - Four messages: ticket, response, reveal, bundle. Matrix's accept is the ticket here, and its
    two MAC messages are the bundle's one.
  - The code is Matrix's `decimal` form from vodozemac: three numbers of 1000 to 9191, shown
    `1234-5678-9012`. The emoji form is not taken.
  - The code and the wrapping key are vodozemac's HKDF output under info that begins
    `DRAMATIS_PAIRING_SAS` or `DRAMATIS_PAIRING_WRAP` and continues with both exchange keys,
    SHA-256 of the ticket's terms, SHA-256 of the response and the ticket id. So what the second
    machine says of itself (device id, grant key, label, exposure, tags and document keys) is
    inside the compared code. Matrix puts the two identities in the info and MACs the keys
    after the compare.
  - The bundle carries vodozemac's `calculate_mac` over SHA-256 of its body, info beginning
    `DRAMATIS_PAIRING_MAC`, and is refused if it names a persona the ticket did not.
  - A pairing can be issued for or installed only as a `ConfirmedPairing`, which only
    `Paired::confirm` makes.
  - Unchanged from before: the ticket's expiry is also the grant's.
- The typed 32-hex code is gone: a ticket now carries its commitment, and D16 has the secret in
  the QR. Graphshell's device pairing plan (2026-10-28, line 143) still names a typed code and is
  that repository's to update, as D16 says.

Links: area custody · refines dramatis_repo D16 · plans E · summary Pairing uses vodozemac's SAS for the exchange and the compared code; the hash commitment, message order and epoch-key wrap are ours.

### persona document D39. A device's key-agreement key is its own derived key (2026-12-07)

*Read:* a device's document takes an X25519 key under `agree`
(`insigne/src/document/device.rs:105`, multicodec `0xec01`); nothing in `crates/` makes one.
D34 has custody derive the author and carrier keys. `x25519-dalek` 3.0.0 is in the lock on the
family's `curve25519-dalek` 5.1 line. Mark: **"Its own derived key (Recommended)"**.
- Custody derives a third key per label from the device seed under its own context, lists its
  public half under `agree`, and releases the secret to the transport as it does the carrier
  key (D18).
- Not taken: the carrier key converted to X25519; a public key the app supplies.
- Armillary declares the release. Asked whether this and enrolment's operations may be
  declared there, Mark: **"Yes, declare each (Recommended)"**.
- *Mine, to be judged:* the context is `dramatis.device.agree.v1` over the same framed input
  as the other two; the 32 derived bytes are the X25519 secret as `x25519-dalek` takes it.

Links: area custody · refines persona document D34 · draws on custody D18 · plans K · summary Custody derives a device's X25519 key-agreement key per label under its own context, lists the public half and releases the secret to the transport.

### persona document D40. Custody makes and reads enrolment messages; an app carries them (2026-12-07)

*Read:* nothing in the family carries a ticket, response or bundle between machines (Findings,
2026-12-04); the custodian has no network listener and answers local callers; the custody plan
lists pairing's QR chrome as "Not here". Mark: **"Custody makes, app carries (Recommended)"**.
- Custody gains operations that produce and consume each enrolment message as opaque bytes and
  holds the state between steps. Dramatis proves the flow with two custodians on temporary
  roots.
- Moving the bytes between machines is the app's (Djinn, in Graphshell), over whatever carrier
  it has.
- Not taken: a LAN listener in dramatis-resident; every message carried by hand.
- Armillary declares each enrolment operation when its wire is built (ruled with D39's).

- *Mine, to be judged (as built, E6):*
  - At the door a pairing is seven operations, one per step (`pairing_open`, `_answer`,
    `_accept`, `_reveal`, `_confirm`, `_install`, `_cancel`), since ostiary's rule is one
    operation per call. An application that declares only the second machine's steps cannot
    open a pairing. The custodian's wire keeps the one `Pairing` operation.
  - The client's call and answer print the step's name and never a message: a ticket holds
    the pairing's secret and a bundle the grant.
  - The resident gives every step the prompted deadline (150 seconds), since the wallet
    grant's own consent can ask as well as the confirmation.
  - The resident's in-process test host holds no pairing and refuses the call; only a
    custodian enrols.

Links: area custody · draws on dramatis_repo D16 · plans E · summary Custody produces and consumes each enrolment message as opaque bytes and keeps the state; an app moves them between machines.

### persona document D41. On a second machine the enrolled persona is a profile without a master (2026-12-07)

*Read:* the master never leaves custody (section 1), so a second machine is delegated (D17).
Every custodian profile has its own master and is its own persona (phase R); apps get custody's
open profile (D32); publishing refuses any other persona (`persona-not-open`,
`djinn-custodian/src/wallet/publish.rs:159`). Enrolled as things stood, a second machine would
have its own persona open and hold the first by grant. Mark: **"A profile without a master
(Recommended)"**.
- Enrolment makes a profile on the second machine that stands for the enrolled persona. Opening
  it makes that persona the open one: apps get it by default, and its device keys and device
  document work there.
- What needs the master refuses there: signing the persona document, the lease and SSH
  authority keys, root signing, derivation and release from the master.
- Not taken: the persona held by grant and named by each app; the master copied to the second
  machine.

- *Mine, to be judged (as built, E4):*
  - A profile's master is `ProfileMaster::Held` (the keypair) or `Elsewhere` (the persona
    master's public key). Stored, a profile carries `master_seed` or `persona_master`; a profile
    that holds its master is written byte for byte as before, and a vault written before reads
    unchanged.
  - Whatever needs the master refuses as `no-master` (`IdentityError::NoMaster`).
  - Enrolment makes the profile and does not switch to it, as creating a profile does not; the
    owner opens it with the ordinary profile switch. The installing call names its id and
    display name.
  - Made again for the same persona under the same id it is left as it is. An id another
    persona has, a persona already enrolled under another id and a persona whose master this
    vault holds are refused.
  - Its wallet persona record is the one the bundle installed; opening it never makes a fresh
    one.

Links: area custody · refines persona document D17, persona document D32 · draws on persona document D21 · plans E · summary Enrolment gives the second machine a profile that stands for the enrolled persona and holds no master; master operations refuse there.

### persona document D42. A pairing ticket carries its own deadline (2026-12-08)

*Read:* the ticket's `expires_at_ms` did two jobs. The first machine refused to issue after it
(`castellan/src/custody/wallet/issue.rs`), and it became the grant's expiry. Dramatis fixtures
set it to 2100-01-01 and Graphshell's commissioning test to seven days, so a ticket shown on a
screen stayed answerable for as long as its grant would last. Mark: **"Ticket carries its own
deadline (Recommended)"**.
- The ticket and its request carry `pair_by_ms`, set by whoever opens the pairing. Custody has
  no default length.
- Both machines refuse every step after it: answering the ticket, taking the response, taking
  the reveal, issuing, installing the bundle. `expires_at_ms` is the grant's expiry alone.
- The deadline is among the ticket's terms, so the commitment and the compared code cover it.
- Not taken: a window kept only by the first machine's custodian; one time for both.

Links: area custody · refines persona document D38 · plans E · summary A pairing ticket carries pair_by_ms; both machines refuse every step after it, and expires_at_ms is only the grant's expiry.

### persona document D43. Confirming a pairing always raises custody's own prompt, with the code (2026-12-08)

*Read:* Djinn's built-in `wallet` grant asks once per unlock
(`djinn-custodian/src/policy/djinn.rs:84`), and station grants and device revocation ride it.
If confirming a pairing rode it too, an app holding that grant could open, accept and confirm a
pairing after an unlock with no owner present, and the compared code would appear only on the
app's own screen (D40). The custodian's own prompt prints the operation, the profile and one
more line (`core/consent.rs:28`). Mark: **"Always, with the code (Recommended)"**.
- On both machines, confirming raises the custodian's own prompt for every pairing, whatever
  the grant says, and the prompt shows the code.
- The other steps (open, answer, accept, reveal, install, cancel) follow the wallet grant.
- Not taken: the first machine alone asking every time; confirming admitted like a station
  grant, once per unlock.

- *Mine, to be judged (as built, E5):*
  - One custody operation, `Pairing`, carries a step (open, answer, accept, reveal, confirm,
    install, cancel) and answers a message to carry, a code to compare, either or neither. A
    custodian holds one pairing at a time, in memory.
  - A pairing is for one persona, the open one, whose master must be on the first machine
    (`no-master` otherwise). A ticket that names none or several is not answered, nor one for a
    persona whose master the answering vault holds (`pairing-own-persona`).
  - Opening refuses what issuing would refuse, before a code exists: a grant with no expiry or
    one not after the deadline, scopes that name no action a persona grants, `private.read`
    with no current epoch. Scopes and attenuations run to 16 of 64 bytes each.
  - The prompt's third line is `code 1234-5678-9012`. A code the custodian does not hold is
    refused before the owner is asked, and the pairing stays; cancelling asks nobody.
  - Lock, a profile switch, the deadline, and a response or reveal the exchange refuses each
    drop the pairing. A step out of turn leaves it, and so does a refused bundle or a refused
    profile id, so the right one can still come before the deadline.
  - Confirmed, the first machine lists the second in the persona document, then issues, then
    makes the bundle. A machine listed and issued nothing resolves to nothing, and pairing it
    again lists it the same.
  - Installing checks the whole bundle and tries the profile id before anything is written:
    the pairing's MAC, one persona document that verifies, is the ticket's persona's and lists
    this machine under its own key. The profile's display name runs to 128 bytes.
  - The second machine says `exposed` or not in its answer; nothing on the first machine
    reviews that beyond the code.
  - Why an issue, an install or a profile was refused goes to the custodian's stderr; the
    caller gets the name (`pairing-issue`, `pairing-install`, `profile-refused`).

Links: area custody · refines persona document D40 · draws on custody D20 · plans E · summary Confirming a pairing raises the custodian's own prompt on both machines every time, showing the code; the other pairing steps follow the wallet grant.

### persona document D44. Each app keeps other personas' documents, in one insigne type (2026-12-08)

*Read:* insigne has the two document types and newest-wins (`Dated::replaces`) and nothing that
indexes them. Distillery keeps an author-to-master map (`mesh/src/directory.rs:48`) and Mere
`paired_nodes` (`mere-resident/src/personal_sync.rs:184`); the custodian stores only its own
personas' documents. Mark: **"Each app, one insigne type (Recommended)"**.
- insigne gains one directory type: take a document, keep the newest that verifies, resolve an
  author, admit a carrier.
- Each app holds one in its own process and feeds it from its own replication.
- Custody keeps only its own personas' documents.
- Not taken: the custodian holding every persona's documents and answering lookups over its
  pipe; both at once.

- *Mine, to be judged (as built, P3a):*
  - A persona is named by its document's id, the version 5 UUID; an answer carries the master
    key, the device's tag, the label, and that label's other keys and services.
  - A key answers only where exactly one place lists it. Two devices of one persona listing one
    key, or one device listing it under two labels, answer nobody even when the persona is named.
  - Author and carrier lookups are apart: a key one persona lists as an author and another as a
    carrier answers each.
  - A newer persona document that lists a device under another key drops that device's document.
  - A device document whose persona document is not held is refused, not parked; the app sends
    it again after the persona document.
  - The directory keeps each document's signed text, to pass on. It is in memory alone, with no
    bound and no storage; both are the app's. `forget` drops a persona.

Links: area custody · refines persona document D1, persona document D17 · plans P3, P4 · summary insigne holds one directory type for verified persona and device documents; each app keeps its own in process and custody keeps only its own personas' documents.

### persona document D45. Murm dials and admits from the directory, once (2026-12-08)

*Read:* Dramatis has no transport and no Murm dependency. Murm's transport crate depends on
insigne (`murm/crates/transport/Cargo.toml:128`), has iroh, Reticulum, I2P and memory transports,
and admits nobody by a lookup. Mark: **"Murm, once (Recommended)"**.
- Murm's transport crate gains dialing by author and admission by carrier key over a directory
  lookup, proven on its memory transport with two devices of one persona.
- Distillery, Mere and Knot call it in P4; none writes its own.
- Not taken: each consumer writing its own dial and admission.

- *Corrected 2026-12-08:* the card said Murm's transport crate depends on insigne. That was a
  dev-dependency; the `murm` crate has an optional one. P3b makes insigne (`document`) an
  optional dependency of the transport crate, behind its `directory` feature.
- *Mine, to be judged (as built, P3b):*
  - The code is `transport::directory`, behind the feature `directory`. `route` and `route_of`
    answer owned facts (persona, master, tag, label, author key, carrier key, addresses), so no
    lock on the caller's directory is held across a dial.
  - `Transport` gains `learn_address(peer, carrier, endpoint)`, defaulted to taking none. `dial`
    hands the transport every address the device published, then connects to the carrier key.
    Carriers answer to the names `iroh` (an endpoint ticket), `i2p` (its ticket) and `memory`.
    An address that names another peer stops the dial. Reticulum takes none.
  - An author whose label lists no carrier key is not routed. An accepted session the transport
    authenticated no peer for is refused. Closing a refused session is the caller's.
  - `admit` answers by carrier key alone and `admit_of` within a named persona (D46).

- *Mine, to be judged (as built, P4c's second stage, Distillery `547b76e`):*
  - One helper, `mesh_host::carrier` (`carrier_of`, `author_at`, `is_carrier`), is where every
    dial and admission site asks. An attested author's carrier is its own key (D58); a listed
    author's comes from `transport::directory::route_of` within the persona its operations
    name.
  - The mesh crate has no transport, so its remote admission reads the carrier from insigne's
    directory itself (`DeviceDirectory::carrier_of`). A test holds the two lookups to one
    answer.
  - Dials connect by key alone. Murm's `dial` would first hand the transport a device's
    published addresses; no Distillery device publishes any.
  - A stage service or planner whose board does not yet give its own author this transport's
    key as carrier admits, offers and plans nothing, and says why. Before, a transport key
    other than the author key was refused when the service was built.
  - Stage resources, leases and offers stay keyed by author; only the dial and the claim's
    server peer are the carrier.
  - The local delivery record names the carrier that served a blob, not its author.
  - A reservation whose peer stops resolving before it is released lapses at its deadline.

Links: area custody · draws on persona document D44 · plans P3, P4 · summary Murm's transport crate turns a directory answer into a dial and an admission, once, for every consumer.

### persona document D46. A key two personas list answers nobody by key alone (2026-12-08)

*Read:* a document lists public keys with no proof that its signer holds them (above, "not
refused: an author key reused on two devices"), so one persona can list another's author or
carrier key in its own device document. Mark: **"Neither, by key alone (Recommended)"**.
- Looked up by key alone, a key two personas list resolves to nobody and admits nobody.
- A lookup that names the persona still answers.
- Not taken: the first document to arrive keeping the key; no lookup by key alone at all.

Links: area custody · refines persona document D44 · plans P3 · summary A key listed by two personas resolves and admits nobody by key alone; a lookup naming the persona still answers.

### persona document D47. An enrolled machine keeps its wrapping key; an app carries the refresh (2026-12-08)

*Read:* on a revocation the first machine rotates the epoch and rewraps it for each remaining
device under that device's wrapping key (`castellan/src/custody/wallet/refresh.rs:50`);
`RevokeDevice` is on the wire. The wrapping keys are sealed under the wallet seed's store
(`custody/wallet/devices.rs:90`), which an enrolled machine lacks, so it keeps none, and nothing
sends the rewrapped record. A remaining second machine loses private reads after any revocation.
Mark: **"Keep the key, app carries (Recommended)"**.
- The second machine seals the wrapping key under its own device store, the one its epoch
  records already fall back to (`custody/wallet/secrets.rs:97`).
- The first machine's custodian makes a refresh message: the newest persona document and the
  rewrapped epochs. An app carries it; the second's custodian opens it.
- No code is compared again.
- Not taken: enrolling again after each rotation.

Links: area custody · refines persona document D40 · draws on persona document D38 · plans P3 · summary An enrolled machine keeps its pairing wrapping key under its device store; after a rotation the first machine's custodian makes a refresh message an app carries.

### persona document D48. A refresh is ordered by a count of rotations (2026-12-08)

*Read:* an epoch id is a random UUID with no order (`KeyEpochId::new`), and a refresh says which
epoch is the head only in the manifest's `private_epoch_head`, which nothing authenticates
outside a pairing. A replayed old refresh would move an enrolled machine's head back to an epoch
the revoked device holds, and what that machine sealed next the revoked device could read. Only
a revocation rotates (`castellan/src/custody/wallet/revoke.rs:149`). Mark: **"A rotation count
(Recommended)"**.
- A persona's wallet manifest gains a count, one more at each rotation, read as 0 when absent.
- A refresh carries it; the second machine refuses a count not above its own.
- Not taken: the refresh's own `created` time (D36's rule, resting on the first machine's
  clock); ordering by the persona document the refresh carries.

Links: area custody · refines persona document D47 · plans P3 · summary A persona's wallet manifest counts its rotations and an enrolled machine takes a refresh only when its count is above the one it holds.

### persona document D49. The kept wrapping key vouches for a refresh (2026-12-08)

*Read:* the pairing's MAC is vodozemac's and ends with the pairing; the 32-byte wrapping key is
what is kept (D47). Each rewrapped epoch is sealed with XChaCha20-Poly1305 under that key
(`sporran/src/wallet_grant/epochs.rs:100`); the manifest and the rest of a refresh are not.
Mark: **"The kept wrapping key (Recommended)"**.
- The whole refresh body is sealed with the same XChaCha20-Poly1305 under the wrapping key, with
  its own label.
- Only the first machine and that one device hold the key, so the seal also says which device
  the message is for, and the app that carries it reads nothing inside.
- Not taken: a statement signed by the master; both.

Links: area custody · refines persona document D47 · draws on persona document D38 · plans P3 · summary A refresh message is sealed whole with XChaCha20-Poly1305 under the device's kept wrapping key; no signature and no new primitive.

### persona document D50. Revoking a device drops it from the persona document (2026-12-08)

*Read:* `RevokeDevice` rotates the epoch and rewraps it for the rest
(`castellan/src/custody/wallet/revoke.rs:85`); the persona document goes on listing the revoked
device's tag, so peers go on dialing and admitting it, and nothing built produces the newer
document P3a and P3b stop on. The first machine keeps no link from a device id to its tag: the
tag arrives in the pairing response (`sporran/src/wallet_grant/types.rs:138`) and the roster
record has no field for it (`personae/src/carry/mod.rs:398`). Mark: **"Revoke drops it
(Recommended)"**.
- At enrolment the first machine records the second's tag for the persona beside its device id.
- `RevokeDevice` signs a persona document without that tag in the same act; each remaining
  device's refresh carries it.
- Not taken: a separate operation that unlists by tag; both.

Links: area custody · refines persona document D37, persona document D47 · plans P3 · summary The first machine records an enrolled device's tag, and revoking that device signs a persona document without it in the same act.

### persona document D51. A session presents its documents at the door, in Murm (2026-12-08)

*Read:* a newly enrolled machine's carrier key is listed only in its own device document, made
on that machine (D34); the pairing response carries its tag and document key and nothing else
(`sporran/src/wallet_grant/types.rs:138`). Murm's `admit` refuses a carrier key the acceptor's
directory does not list (`murm/crates/transport/src/directory.rs:127`), and nothing built
carries a device's documents to a peer. Mark: **"At the door, in Murm (Recommended)"**.
- Both ends of a new session send their signed persona and device documents before admission.
  The acceptor takes them into its directory, then admits by carrier key.
- Built once, in Murm's directory module. Each app still decides which personas it accepts.
- Not taken: documents travelling only in each app's own log; a pairing step returning the
  second machine's device document to the first.

- *Mine, to be judged (as built, P4a):*
  - The frame is a version byte, then the two texts, each behind a four-byte length. It has no
    CBOR envelope: the texts are the signed things, and the frame is read before anything is
    trusted.
  - The dialler sends first. The acceptor answers with its own only once it has admitted, so a
    refused dialler hears a closed stream and nothing else.
  - `DoorLimits` bounds an end not yet admitted: 64 KiB a document and 10 seconds a send or a
    read by default, both the caller's to set.
  - The caller is asked whether it accepts a persona, by id and master key, before anything is
    kept; a refused persona leaves the directory as it was. Documents that verify for an
    accepted persona stay held even when they do not list the session's carrier.
  - The carrier is looked up within the presented persona, so a key another persona also lists
    (D46) does not shut the door.
  - An end presents one device document, its own. An earlier persona document than the one
    held is left out, and the device document must stand under the one held.
  - The directory is held inside the caller's closure and never across a read or a send.
    Closing a refused session is the caller's, as in P3b.

Links: area custody · refines persona document D44, persona document D45 · plans P4 · summary Both ends of a new session present their signed persona and device documents before admission, in Murm's directory module, once for every consumer.

### persona document D52. A headless host reaches the custodian (2026-12-08)

*Read:* Distillery's headless host reads a 64-hex master seed from a file into an in-memory
provider (`distillery/src/mesh_host/app.rs:80-99`) and never reaches a custodian, so it has no
device seed (D3) and nothing that signs a device document. `DeviceKeyProvider` has one
implementation, over custody (`castellan-client/src/custody_identity/device.rs:32`). Mark:
**"Through the custodian (Recommended)"**.
- The headless host calls the installed custodian like every other app.
- The seed-file path leaves production and stays for tests and fixtures.
- Not taken: a device-key provider in process over a device seed file; leaving the seed-file
  host out of P4.
- *Mine, to be judged (as built, P4c's third stage, Distillery `415dbe5`):*
  - The seam is a trait in Distillery, `MeshCustody`: the master public key, this device's
    carrier keypair, its author public key, a signature by it, and the two signed documents.
    `CustodianMesh` answers it over castellan-client behind a `custodian` feature; tests
    answer it in process. `InstalledAuthority::open_custody` takes it; `open`, over a master,
    stays for tests, fixtures and devices admitted by attestation (D58).
  - The host's device label is `mesh`. Its entry lists an author key and a carrier key, no
    agreement key and no services.
  - The host connects as app `distillery` and declares the custody route with `Status`,
    `WatchLock`, `DeviceCarrierKey`, `DeviceAuthorKey`, `DeviceAuthorSign`, `Documents` and
    `PublishDeviceEntries`, for the label `mesh` alone. The custodian must speak as the
    profile the settings name; another profile is refused.
  - It publishes its entry until one publish succeeds in a process, then only reads the
    documents, and picks its own device document as the one that lists its author key.
  - It presents at bind, and again on the maintenance cadence when custody's texts differ
    from the ones it last presented. A host with no maintenance cadence presents at bind
    alone. A presentation refused at bind closes the host again.
  - Settings, all under `[identity]`: `source = "custodian"`, `endpoint`, `device_name`,
    `timeout_secs` (30), `wait_for_custody` (true), `retry_secs` (5). `source = "seed-file"`
    is accepted only in builds with the `seed-identity` feature.
  - `mesh_id` is optional in the headless host's settings: absent, the host joins its
    persona's personal mesh (D56). Its `listening` line prints the carrier key, the author
    key and the mesh id.

Links: area custody · draws on persona document D3, custody D11 · plans P4 · summary Distillery's headless host takes its keys from the installed custodian; reading a master seed file is for tests and fixtures alone.

### persona document D53. An operation names its persona's key (2026-12-08)

*Read:* a Mere personal-sync operation carries a master-signed attestation of its writer in
its header (`pandect/src/personal_sync.rs:655-668`) and Distillery publishes one on its board
(`mesh/src/directory.rs:78`). A device author key (D4) has none; the persona's documents list
it. A key two personas list resolves to nobody by key alone (D46). Mark: **"The persona's key
(Recommended)"**.
- The header names the persona's master key, 32 bytes. A reader resolves the author within that
  persona through the directory.
- An operation whose author is not yet listed waits for the documents.
- Not taken: nothing in the header; a new per-device attestation signed by the master.

- *Mine, to be judged (as built, P4c's mesh stage, Distillery `3afe2ed`):*
  - The 32 bytes sit in `MeshExt.persona`, left out of the header's bytes when absent. A test
    holds one operation that names no persona to the bytes it had at `c7a794e`.
  - A device presents its documents as a board event, `DevicePresented`, beside
    `DeviceAttested`. The store refuses one unless both documents verify, the header names
    that persona and the device document lists the operation's own author, each with a code
    (`device-documents-unnamed`, `invalid-device-documents`, `device-documents-other-persona`,
    `device-documents-unlisted-author`).
  - "Waits" is the fold's: an operation by an author no document lists yet is stored, and its
    author resolves to nobody until the documents are on the board. Nothing is held back.
  - The fold takes every presented persona document, then every device document, each in text
    order, so the directory does not depend on the order operations arrived in.
  - A key both attested and listed answers by its attestation first.
  - A machine's old attested author and its new listed author are two devices of one persona;
    nothing links them but the master key both resolve to.
  - An author whose headers name more than one persona resolves to nobody, as a key two
    personas list does (D46).
  - A checkpoint snapshot carries no directory, attested or listed, as before.
  - The inference run journal (`inference/durable.rs`) still signs with a keypair; it is a
    separate log and moves with the rest of P4c.

Links: area custody · draws on persona document D4, persona document D46 · plans P4 · summary An operation's header names its persona's master key and a reader resolves the author within that persona through the directory.

### persona document D54. Knot's writer is the device author key (2026-12-08)

*Read:* Knot's writer key is an epoch key bound to the device, released to Knot as a seed
(`knot-editor/src/startup.rs:45, 67`). It changes at every rotation, and since P3d a
revocation moves every remaining machine to a new epoch; any machine holding the epoch can
compute a sibling's (D3's reading). D3 left whether it moves to Mark. Mark: **"The device
author key (Recommended)"**.
- Knot's writer becomes the author key made on the device (D3, D4), signing in custody. Its
  carrier is the device carrier key.
- It stays put at a rotation. Logs under the old writer keys stay readable.
- Not taken: keeping the epoch-bound writer and adding only a carrier key.
- This refines section 3's Knot entry, which kept `SIGNING_KEY_CONTEXT` as the writer.

Links: area custody · refines persona document D3, persona document D4 · plans P4 · summary Knot's writer is the author key made on the device, signing in custody, and its carrier is the device carrier key; the epoch-bound writer seed is no longer released.

### persona document D55. The custody signer and the persona lookup live in stickleback (2026-12-08)

*Read:* each consumer signs p2mere operations with a seed in process. The seam for signing in
custody exists once, `DomainSigner` and `SigningRequest` in Mere's catchment
(`catchment/src/replica_signer.rs`, 77 lines), over p2mere-core's public `Signer` trait
(`identity.rs:410`, taken by `Builder::build`); Graphshell and Knot take catchment and
Distillery does not. All three take Eidetic's stickleback, which depends on p2mere-core, insigne
and personae and holds `stable_writer_subject` (`writer.rs`, 96 lines, 7 call sites in Mere and
Graphshell). Mark: **"Eidetic's stickleback (Recommended)"**.
- The signer seam moves to stickleback beside `stable_writer_subject`, with the lookup of an
  operation's persona through a directory (D53). Catchment and the three consumers use it.
- This clears Eidetic for that change and no other.
- Not taken: the seam staying in catchment with Distillery taking Mere; a copy in each consumer.

- *Mine, to be judged (as built, P4b):*
  - `sign_elsewhere(builder, extensions, writer, sign)` takes a plain function from the bytes
    to a signature or a reason. It is synchronous, as p2mere's `Signer` is; a caller on an
    async runtime decides how its call to custody blocks.
  - The signature is checked inside the signer, over the bytes the builder hands it, and a
    wrong one leaves no header.
  - `NamesPersona` is a trait each app's header extension implements. stickleback defines no
    field; where the 32 bytes sit in a header is each app's.
  - The lookup is behind stickleback's `directory` feature, off by default, as D5 kept
    insigne's document tree out of the default build.
  - A writer is `NotYet` listed when no held document lists it, whether or not the named
    persona is held, and `ByAnother` when only another persona lists it; `Contested` when the
    named persona lists it twice; `Unnamed` when the header names nobody. Each has a refusal
    code. The stable subject is the persona's master key, as for an attested writer.
  - Catchment keeps its `DomainSigner` trait, whose salt and attestation are its own; only the
    signing of the header moved.

Links: area custody · draws on persona document D53 · plans P4 · summary Eidetic's stickleback holds the one signer that takes a signature made in custody and the one lookup of an operation's persona through a directory.

### persona document D56. Distillery's personal mesh is named from the persona's id (2026-12-08)

*Read:* the personal mesh id is the public key of a keypair derived from the master under
`DISTILLERY_MESH_SALT` (`distillery/src/installed.rs:291`). An enrolled second machine holds
no master and refuses that derivation (D41), so it cannot compute the id. Knot names its space
from the persona's UUID (`knot-editor/src/startup.rs:188`). Mark: **"From the persona's id
(Recommended)"**.
- The id is a hash of a fixed context and the persona's UUID: the same on every device and
  across rotations.
- Anyone who knows the persona can compute it, so who gets in rests on the documents (D57).
- An existing personal mesh gets a new id; data under the old id stays where it is (as D31).
- Not taken: a shared epoch key, which would move every device to a new mesh at each rotation;
  the id carried by hand in a second machine's settings.

Links: area custody · draws on persona document D41, persona document D31 · plans P4 · summary Distillery's personal mesh id is computed from the persona's UUID, so every device of the persona finds it and no master is needed.

### persona document D57. Each mesh has a rule of accepted personas, sync included (2026-12-08)

*Read:* mesh sync admits any peer that knows the mesh id: `SyncedMesh::join` passes no
admission hooks (`mesh/src/sync.rs:90`), though murm-sync has them (`join_with_hooks`,
`sync/src/joined_space.rs:109`), and the store keeps operations from any author. Inference
stages already filter by persona with a readers rule (`inference_stage/automatic.rs:121`);
blob routing goes to every attested device (`mesh_host/runs.rs:124`). D51 left which personas
an app accepts to the app. Mark: **"A rule per mesh, sync included (Recommended)"**.
- Whoever opens a mesh says which personas it accepts: the personal mesh its own persona, a
  graph's compute space the graph's readers, the headless host a list in its settings.
- Documents are presented at the door before sync, and sync admits only carriers that an
  accepted persona lists.
- Not taken: the rule at the door for Distillery's own sessions with sync left open; any
  persona whose documents verify.

Links: area custody · refines persona document D51 · draws on persona document D56 · plans P4 · summary Each Distillery mesh is opened with a rule of accepted personas, asked at the door and by sync, so the mesh id is no longer the only gate.

### persona document D58. An attested device is admitted until P5 (2026-12-08)

*Read:* D4 keeps operations under the persona-wide key readable through their attestations.
As built in P4c's mesh stage, a device known only by its attestation is also still routed to
and admitted at its author key (`DeviceDirectory::carrier_of`), which the 8 existing remote
tests and Distillery's attestation publishers rely on. After P5 no production build can sign
as one. Mark: **"Admitted until P5 (Recommended)"**.
- Old builds keep working beside new ones through P4.
- At P5 the attested path is cut down to reading and the tests move to listed devices.
- Not taken: readable only from this stage on.

Links: area custody · refines persona document D4 · plans P4, P5 · summary A device known only by its old attestation is still dialled and admitted until P5, where the attested path becomes read-only.

### persona document D59. A dropped device's leases are left to lapse (2026-12-08)

*Read:* as built, a device that a newer persona document drops stops resolving at once, so it
is no longer routed to or admitted for remote sessions
(`a_device_a_later_persona_document_drops_stops_resolving`). Its claims and live leases stay
on the board until they lapse: when heartbeats stop, and at most 24 hours after the grant
(`mesh/src/lease.rs:37`), as for a device that goes silent. Mark: **"Left to lapse
(Recommended)"**.
- No new rule in the fold; a job it claimed is reclaimed as it would be from a silent device.
- Not taken: every live lease of a dropped device reclaimed at the drop, with a new reclaim
  reason.

Links: area custody · draws on persona document D50 · plans P4 · summary A device dropped by a newer persona document stops resolving at once and its leases lapse as a silent device's do.

### persona document D60. A host whose custodian is locked keeps running and signs nothing (2026-12-08)

*Read:* with the mesh author key signing in custody (D4, D52), a locked custodian refuses
every signature, so the host can author no claim, heartbeat or result. Today the resident's
mesh lane holds the keypair and signs through a lock; only inference stages pause
(`graphshell/host/ports/mere-resident/src/resident_distillery.rs:86-110`). The custodian has
no idle lock: it locks on the owner's call or when it exits. Knot's sync host stops when
custody locks (`knot_sync_host.rs:229`). Mark: **"Keeps running, signs nothing
(Recommended)"**.
- Transport and sync stay up and the host keeps reading the board. Each attempt to author is
  refused and reported. Its heartbeats stop, so its leases lapse and its jobs are reclaimed.
- It authors again at unlock with no restart.
- Not taken: the host shutting down with the lock, as Knot's does.

Links: area custody · draws on persona document D4, persona document D52, persona document D59 · plans P4 · summary A Distillery host keeps its transport and sync through a custody lock, signs nothing while locked and authors again at unlock.

### persona document D61. What a run earned while custody is locked is kept and authored at unlock (2026-12-08)

*Read:* as the third stage was first built, a run that finished while the custodian was locked
had its completion refused and thrown away; the job waited for the lease to go silent
(heartbeat interval times misses allowed: 3 by default, heartbeat at least 1 s,
`mesh/src/lease.rs:39-64`) and another device ran it again. Mark: **"Held, authored at unlock
(Recommended)"**.
- The host keeps the finished outcome and authors it when custody signs again, stamped at
  that time. The board decides whether the lease still stands.
- Not taken: dropping the completion on any lock.
- *Mine, to be judged (as built, Distillery `415dbe5`):* every outcome a stopped run is owed is
  kept the same way (a completion, an inline result, a release, an owner's revoke), oldest
  first; a refusal is reported as `AuthoringRefused` and the rest of the tick goes on; an
  outcome kept over a refusal whose lease this device no longer holds on its own board is
  dropped and reported as `LeaseLost`, since every peer would drop it; the queue is in memory
  and does not survive the process.

Links: area custody · draws on persona document D60 · plans P4 · summary A Distillery host keeps what a run earned while custody was locked and authors it at unlock, if its lease still stands.

### persona document D62. A host started while custody does not answer waits for it (2026-12-08)

*Read:* a headless host cannot bind without its carrier key, which custody releases only when
unlocked. As first built, `distillery-host` started while the custodian was locked, or not
running, exited with "custody is locked or unreachable". Mark: **"A setting, waits by default
(Recommended)"**.
- `identity.wait_for_custody`, true by default: the host stays up off the network, says it is
  waiting, asks again until custody answers, then binds. False: it exits instead.
- Not taken: the same setting false by default; no setting.
- *Mine, to be judged (as built, Distillery `415dbe5`):* it asks again every
  `identity.retry_secs` (5); what counts as waiting is what castellan-client calls pending,
  a custodian that is locked or absent, at the connection or when the carrier key is asked
  for; any other refusal ends the start; both keys are asked for before anything binds, so a
  waiting host holds no port and no store; the waiting line is printed once per distinct
  refusal.

Links: area custody · draws on persona document D52, persona document D60 · plans P4 · summary A headless Distillery host started while the custodian is locked or not running waits and binds when it answers, unless its settings say to exit.

### persona document D63. The headless host's binary requires the custodian feature (2026-12-08)

*Read:* custody support in Distillery sits behind a `custodian` cargo feature, off by default,
so a plain build of `distillery-host` produced a host that refused both identity sources at
run time. Mark: **"Binary requires the feature (Recommended)"**.
- `required-features = ["custodian"]` on the binary: building it without the feature fails at
  build time and names the feature. Users of the distillery library are unchanged.
- Not taken: the feature on by default; leaving the refusal to run time.

Links: area custody · draws on persona document D52 · plans P4 · summary distillery-host builds only with the custodian feature; the distillery library's default dependencies are unchanged.

### persona document D64. The door runs in Murm's sync lane (2026-12-08)

*Read:* murm-sync's admission hook is given the peer's key and the topic and never the stream
(`sync/src/space/lane.rs:345`), so it cannot run D51's door. The door's functions
(`transport/src/directory/door.rs`, 227 lines) have no production caller. The stream is in
hand at both points where the hook runs: after a dial (`lane.rs:390`) and before an inbound
session is claimed (`sync/src/space/host.rs:254`). Mark: **"In Murm's sync lane
(Recommended)"**.
- A space is joined with a gate: this end's documents, its directory and its rule. The lane
  runs the door on the sync session's own stream, after the transport proves the peer and
  before the session is claimed.
- A gated end and an ungated end use different lane keys, so they never meet mid-protocol.
- Built once in Murm. Distillery's mesh uses it in P4c, its run journal with the journal's
  stage, Graphshell and Knot in P4d and P4e. This clears Murm's `crates/sync` and the door for
  this change.
- Not taken: a door service beside sync in Murm, with the hook waiting on it; the same in
  Distillery with no Murm change.
- *Mine, to be judged (as built, Murm `6520c4c`):*
  - The gate is a trait, `SpaceGate` (`offer`, `judge`, `stands`, `limits`), with one
    implementation over insigne's directory, `DocumentGate`, which takes the app's rule and
    its offer as closures. `JoinedSpace::join_gated` takes it; `join` is unchanged.
  - The gated lane's key on the wire is BLAKE3 of `murm/sync/gated-lane/v1` and the hash of
    the lane's own key.
  - murm-sync now always builds the transport's `directory` feature, and so insigne.
  - The door's frame is version 2 with a kind byte: 1 for the two documents, 2 for one opaque
    proof (D66). Each part is checked against the size limit before it is allocated.
  - The accepting end admits the stream before the door runs, since the stream's setup
    framing has budgets too small for documents. The session is claimed only after the door.
  - A host holds at most 16 inbound sessions at its doors at once, across all its gated lanes
    (`MAX_AT_DOOR`); one over is refused before its stream is admitted. A constant, not a
    setting.
  - `refused_at_door` counts a refusal by this end's judge, a timeout, a malformed frame and
    an oversize part. A stream the other end closed is not counted. `closed_by_rejudge`
    counts sessions closed on judging again. Both are new public fields of `SyncStatus`.
  - Sessions are judged again after every door, refusals included, since a refused peer's
    documents can still be news. An app that learns a newer document another way calls
    `JoinedSpace::rejudge`.
  - The rule and the proof judge are called with the gate's lock held and must not call back
    into the gate.
  - A dialler its own gate refuses stops dialling that peer. One the other end cut, or lost,
    dials again every 5 seconds without end, and is counted each time it is refused.
  - A peer's admission record is kept after its session ends cleanly.

Links: area custody · refines persona document D51, persona document D57 · draws on persona document D45 · plans P4 · summary Murm's sync lane runs the door on the session's own stream before the session is claimed, for any space joined with a gate.

### persona document D65. The headless host names the personas it accepts by did:key (2026-12-08)

*Read:* D57 gives the headless host a list in its settings. A persona's identifier in its
documents is its did:key (D1), which insigne prints and parses (`document/did_key.rs:33`,
`:75`). The custodian prints the master key as 64 hex (`djinn-custodian.rs:272`) and the
settings file takes peer keys as 64 hex. Mark: **"did:key (Recommended)"**.
- `accept_personas = ["did:key:z6Mk..."]`. Hex is refused with a message naming the form.
- The host prints its own persona's did:key on its listening line, and the custodian's
  "created profile" line gains it beside the hex. The host's own persona is always accepted.
- Not taken: the master key in hex; either spelling.
- *Mine, to be judged (as built, Dramatis `b0b2fce`, Distillery `d9a1076`):*
  - The custodian's "adopted profile" line gains the did:key too.
  - The opener's rule is a type in the mesh crate, `Accepted`: a set of master keys that
    clones share and that may be replaced while the mesh is joined. The bind functions take
    it as a new argument and add this device's own persona as a *kept* key, which a later
    replacement never drops. Whoever replaces the set calls `SyncedMesh::rejudge` after; the
    setter does not.
  - The rule accepts a persona only when its id is the one made from its master key and the
    master is in the set.
  - `--check` lists the personas the host accepts, its own first. It connects to custody once
    for both the carrier key and the persona; with custody locked it says "this host's own"
    without a did:key.
  - A new resident receipt, `DoorActivity`, reports what the door refused and closed since
    the last maintenance pass. A host with `maintenance_secs = 0` gets none.

Links: area custody · refines persona document D57 · draws on persona document D1 · plans P4 · summary distillery-host's settings list accepted personas as did:key identifiers, and the host and the custodian print a persona that way.

### persona document D66. An attested device presents its attestation at a gated door (2026-12-08)

*Read:* an attested device has no documents to present (D58 keeps it until P5). Its
attestation is signed by the master and names its own author key, which is also its transport
key (`mesh/src/directory.rs:9-31`), so a door can check what the board checks; a copied
attestation gains nothing, since the transport proves the key. Graphshell's resident is on the
master path until P4d, so a second install is an attested device new to the mesh. Mark:
**"Presents its attestation (Recommended)"**.
- The door takes a second kind of frame carrying a proof in place of documents, and the app's
  rule judges it: admitted when the master is accepted, the signature verifies and the
  attested key is the session's peer. Murm learns nothing about attestations.
- Removed with the attested path in P5.
- Not taken: admitted only when this end's board already holds the attestation; refused at a
  gated door.
- *Mine, to be judged (as built, Distillery `d9a1076`):*
  - The proof is the attestation in the CBOR the board carries it in, strictly decoded and
    refused over 4096 bytes.
  - A host in custody offers the last documents custody gave it, from a cell its presence
    refreshes, so the door never waits on custody. It reads them once before anything binds;
    a refusal there fails the bind. The cell takes custody's newer texts even when authoring
    them then fails.
  - An attested session is judged again like any other: when the opener's set stops
    accepting its master, it is closed.

Links: area custody · refines persona document D58 · draws on persona document D64 · plans P4, P5 · summary Until P5 an attested device enters a gated mesh by presenting its master-signed attestation, judged by the app's rule.

### persona document D67. A dropped device's live session is closed when the document arrives (2026-12-08)

*Read:* the gate judges a peer at session start, and lane sessions are long-lived. A newer
persona document already removes a dropped device from the directory
(`insigne/src/document/directory.rs:94`), so the board stops taking its operations at the next
fold; it would go on reading until its session ended. The lane holds each session's close
handle. Mark: **"Closed when the document arrives (Recommended)"**.
- A space judges its live sessions again when its directory takes a newer document. A carrier
  no longer listed is closed, and refused when it dials again.
- Not taken: judged at session start only.
- *Mine, to be judged (as built, Distillery `d9a1076`):*
  - The mesh's gate keeps its own directory, apart from the board's. It takes every document
    the store's board holds before the mesh joins, then the documents of each presenting
    operation the mesh takes: one received by sync, as the store accepts it, and one this
    device authors, before it is published. A newer one judges the sessions again inside
    that call.
  - *Not covered:* a presenting operation that arrives by record ingress or a drop import
    reaches the gate only at the next restart. Ruled in D70 and built (`f1a610b`).
  - A host that never saw the newer persona document admits a dropped device on its old
    documents. Nothing at the door can know otherwise.

Links: area custody · refines persona document D57 · draws on persona document D50, persona document D59, persona document D64 · plans P4 · summary When a newer persona document drops a device, a gated space closes that device's live sync session and refuses its next one.

### persona document D68. The mesh's board says who may write a run journal (2026-12-08)

*Read:* every device of a persona signs the inference run journal with one persona-wide key,
and a journal outside a graph's key group admits that key alone
(`distillery/src/inference/durable.rs:130-136`). With one author key per device (D4) a journal
must tell that another writer is its persona's. The mesh board's directory already resolves
both a listed author and an attested one (`mesh/src/directory.rs`); a directory fed at the
journal's own door would know only devices that had stood there, and an attested device's
operations only from that device. A board fold costs about 64 ms in a debug build. Mark:
**"The mesh's board answers (Recommended)"**.
- The journal asks a lookup its host supplies, answered from the mesh board's directory:
  listed devices, and attested ones until P5 (D58).
- An operation whose author resolves to nobody is refused and fetched again later.
- The mesh crate keeps a current directory in hand for the lookup.
- Not taken: the journal's gate keeping its own directory, fed at its door.

- *Mine, to be judged (as built, Distillery `f1a610b`):*
  - The directory in hand is `mesh::Writers`, owned by `SyncedMesh` for both kinds of join.
    It is folded again, inside the store's accept, when an accepted operation can change
    it: an attestation, a presentation, an author naming a persona it had not named, a
    retention checkpoint or a prune.
  - An author nobody resolves is refused as `writer-unlisted`; the journal reopens its sync
    when the directory changes, so the operation is offered again. An author another
    persona lists, or a header naming another persona, is `wrong-persona` and is not
    retried.
  - The journal inside a graph's key group takes no directory; its group admits as before.

Links: area custody · draws on persona document D4, persona document D53, persona document D58 · plans P4 · summary A run journal admits a writer the mesh board's directory resolves to its persona, listed or attested.

### persona document D69. The run journal is signed by the mesh author key (2026-12-08)

*Read:* Graphshell gives the journal the mesh author key today
(`mere-resident/src/resident_distillery.rs:745`), and custody's grant for Distillery names one
device label, `mesh` (`distillery/src/mesh_custody/custodian.rs:41`). Mark: **"The mesh author
key (Recommended)"**.
- One author key per device signs the mesh and its journal. No second label, grant or
  document entry.
- Not taken: the journal's own key under a label `inference`.

- *Mine, to be judged (as built, Distillery `f1a610b`):*
  - The journal takes the `MeshAuthor` itself and its header names the author's persona
    when it has one (`RunExt.persona`, omitted when absent; a header naming none keeps its
    bytes, pinned by hash).
  - Evidence blobs are saved before signing, so a refused signature leaves those
    content-addressed blobs and no log operation.
  - The journal's lane joins behind the mesh's own gate, always, and judges its sessions
    when the mesh does (`SyncedMesh::follow`). A newer document arriving at the journal's
    door does not judge the mesh's lane.

Links: area custody · applies persona document D4 · draws on persona document D6, persona document D52 · plans P4 · summary A device signs its run journal with the same author key it signs the mesh with.

### persona document D70. The store tells the gate of every presenting operation (2026-12-08)

*Read:* as the fourth stage was built, a device's documents reach the mesh's gate from sync
and from this device's own authoring. One that arrives by record ingress or a drop import
reaches it only when the host restarts, so D67's closing lags on those paths. Mark: **"The
store tells the gate (Recommended)"**.
- The mesh store reports every presenting operation it accepts, whatever path brought it; the
  gated mesh feeds its gate and judges its sessions again at once.
- Not taken: feeding the gate from the board on each maintenance pass; leaving it to the
  restart.

- *Mine, to be judged (as built, Distillery `f1a610b`):*
  - The store keeps watchers by mesh id (`mesh::watch`), shared by its clones, told after
    each insert and outside the store's locks; what a watcher hands back is awaited before
    the accept returns. `join_gated` registers one and `leave` drops it.
  - The drain and `author_event` no longer feed the gate themselves.

Links: area custody · refines persona document D67 · plans P4 · summary Every presenting operation a mesh store accepts reaches the mesh's gate at once, by any path.

### persona document D71. A dialler cut at the door backs off (2026-12-08)

*Read:* as built in Murm `6520c4c`, a dialler the other end cuts at the door dials again
every 5 seconds without end (`sync/src/space/lane.rs`, `RETRY`), and the refusing host counts
each one, so its door receipt repeats on every maintenance pass. Mark: **"The dialler backs
off (Recommended)"**.
- After the other end cuts it at the door, a dialler waits twice as long each time up to a
  ceiling, a setting whose default is 10 minutes, and returns to 5 seconds once admitted.
- The refusing host still counts and reports each attempt it sees.
- This clears Murm's `crates/sync` for this change.
- Not taken: the host's receipt naming a refused peer once; no change.
- *Mine, to be judged (as built, Murm `44d6a5c`):*
  - The ceiling is the gate's: `SpaceGate::redial_ceiling`, default `REDIAL_CEILING` (ten
    minutes), set on a `DocumentGate` with `with_redial_ceiling`.
  - The wait doubles after any door that did not admit, short of this end's own gate
    refusing (which stops the dialler as before): the other end closing the stream, a
    timeout, a frame this end will not take. So the first dial after a refusal comes 10
    seconds on, not 5.
  - A dial that fails before the door keeps whatever wait the dialler had. An ungated lane
    is unchanged. A ceiling under 5 seconds holds the wait at 5.
  - In Distillery (`f1a610b`) the ceiling is `ResidentSettings.redial_ceiling`, and the
    headless host's `[discovery] redial_ceiling_secs`. It governs this host's own wait
    after another host's door refuses it. Zero is taken as given.

Links: area custody · refines persona document D64 · plans P4 · summary A dialler refused at a gated door doubles its wait up to a settable ceiling and resets once admitted.

### persona document D72. A personal graph's keys sit under a label made from its id, hidden (2026-12-08)

*Read:* each personal graph has its own key today, derived from the master under the graph's
salt, that is both its writer and its transport address
(`mere-resident/src/sync/personal_sync_host.rs:210-219`), and each graph's host binds its own
endpoint (`:287`). Custody's device keys are per label (D6), and a device document lists each
label's keys in clear. Armillary grants labels by exact name or by prefix
(`ostiary/src/declaration.rs`, `NamePattern`). Mark: **"Per graph, id hidden (Recommended)"**.
- One label per graph, made from a hash of the graph id under its own context. A peer syncing
  the graph knows the id and finds the entry; anyone else shown the device document can count
  this device's graphs and cannot name them.
- Two entries per graph in the device document, an author key and a carrier key. The grant
  names the label prefix.
- Not taken: the graph id in clear in the label; one label for all graphs, with the graphs'
  hosts sharing one endpoint.

- *Mine, to be judged (as built, Mere `4b1552734`):* the label is `graph-` and the lowercase
  hex of `blake3::derive_key("mere.personal-graph.device-label.v1", graph)`, 70 characters;
  the grant's prefix is `graph-`. Admission requires the author to be listed under this
  graph's label and no other.

Links: area custody · applies persona document D6 · draws on persona document D4 · plans P4 · summary A personal graph's author and carrier key sit under a device label made from a hash of the graph id.

### persona document D73. A personal graph carries its writers' documents in its own log (2026-12-08)

*Read:* a listed writer's operation names its persona (D53) and is checked against that
persona's documents. Mere's personal sync admits a writer before it can decrypt
(`pandect/src/personal_sync.rs:549-645`) and notes that LogSync does not offer an operation
twice, so a refusal loses it. Distillery's board carries a device's documents as a presenting
operation. Mark: **"In the graph's own log (Recommended)"**.
- Each device's log opens with a record carrying its two signed documents in clear, written
  again when they change. Pandect folds its directory from the log.
- History relayed by a third device, and a device never met, both verify.
- A format addition to Mere's personal graph.
- Not taken: a lookup the host answers from documents presented at the sync door and from
  custody, with an unmet device's operations stored unattributed.

- *Mine, to be judged (as built, Mere `4b1552734`):*
  - The record is the event `PresentDevice`, alone in its operation, never sealed, each
    text at most 256 KiB. A log whose operations name a persona must open with one, and
    admission of every later operation reads that opening, one read. The opening is
    judged alone, so no directory need exist first.
  - A listed writer's stable subject is its persona's master key, so it asserts under the
    same name as an attested device of that persona.
  - `GraphWriters` is the folded directory; it follows the documents as they now stand,
    so a dropped author answers nothing there.
  - *Not covered:* a later presentation that a writer sealed is admitted by a device with
    no key and fails the projection once the key arrives, as a sealed key-agreement
    operation does today.

Links: area custody · applies persona document D53 · draws on persona document D66 · plans P4 · summary A personal graph's log carries each writer's signed documents, and Mere's personal sync folds its directory from them.

### persona document D74. A dropped device's operations stay in a personal graph up to the drop (2026-12-08)

*Read:* with documents in the graph's log (D73), a newer persona document can drop a device.
insigne's directory then stops listing its author key (`insigne/src/document/directory.rs:78-105`),
and Mere's projection fails whole when a stored operation's writer does not resolve
(`pandect/src/personal_sync.rs:1376`). No device-level drop exists there today: the roster
holds persona roots. Mark: **"Kept up to the drop (Recommended)"**.
- Operations the dropping document's presenting operation had already seen, its causal
  ancestors, stay in the graph.
- Anything the dropped device wrote that the drop had not seen is stored and left out.
- Every device folds the same answer from the same log.
- Not taken: everything a once-listed device wrote is kept; its history leaves the graph.

- *Mine, to be judged (as built, Mere `4b1552734`):*
  - An author stands under the persona document of its newest own presentation at or
    before an operation. A presentation by anyone drops it when its persona document is
    the same persona's, newer, and no longer lists the device with the same document key.
    The first drops are those with no other drop among their causal ancestors.
  - Listed again: the author's own presentation of a still newer document that lists it
    starts it anew; what it wrote between the drop and that presentation stays out.
  - A left-out operation folds nothing, key agreement included, and is named in
    `SyncProjection.left_out`. Only presentations whose causal history is complete count.
  - *Not covered:* the keyless `key_agreement` pass does not apply this; a dropped
    device's later pre-key is still returned there.

Links: area custody · refines persona document D73 · draws on persona document D50, persona document D67 · plans P4 · summary A personal graph keeps a dropped device's operations that the dropping presentation had seen and leaves the rest out.

### persona document D75. The writer handle and the presenting check live in stickleback (2026-12-08)

*Read:* Mere's personal sync needs two things Distillery's mesh crate has: a writer handle
(public key, persona, a signing function that may reach custody; `mesh/src/author.rs`, 132
lines) and the check that an operation's presented documents verify and list its author
(`mesh/src/directory.rs:303-324`). Knot needs both in P4e. Stickleback holds the signer and
the lookup already (D55). Mark: **"In stickleback, once (Recommended)"**.
- One writer handle and one presenting check in Eidetic's stickleback. Pandect uses them now,
  Knot in P4e, and Distillery's mesh switches to them after P4c's fifth stage lands.
- This clears Eidetic for this change.
- Not taken: each consumer keeping its own.

- *Mine, to be judged (as built, Eidetic `600c58a`):* the handle is `stickleback::Writer`
  (`in_process`, `elsewhere`, `header`), and the check is `stickleback::presents` with
  `PresentationFault`, behind the `directory` feature, both moved from Distillery's mesh
  with their refusal codes. Distillery's mesh still holds its own copies.

Links: area custody · refines persona document D55 · plans P4 · summary The writer handle and the check of presented documents are stickleback's, shared by Distillery, Mere and Knot.

### persona document D76. A graph's inference journal is signed by the graph's author key (2026-12-08)

*Read:* a graph's inference journal is signed today by a per-graph key derived from the master
under its own salt, with a 129-byte attestation in each header
(`mere-resident/src/resident_inference/personal.rs:182`), and the graph's key group admits it.
D69 gave the journal outside a graph the mesh author key. Mark: **"The graph's author key
(Recommended)"**.
- The key under the graph's label (D72) signs the graph's journal as well as its log. The
  graph's log carries the documents that list it (D73).
- Not taken: the mesh author key for every journal; a label of the journal's own per graph.

Links: area custody · applies persona document D72 · draws on persona document D69, persona document D73 · plans P4 · summary A device signs a graph's inference journal with the same author key it signs the graph's log with.

### persona document D77. A listed device's seat in a graph's key group is its agreement key (2026-12-08)

*Read:* an encrypted graph's key group authenticates each device's pre-key through the master:
a key derived from it and an attestation (`stickleback/src/group_session.rs:283-300`). A listed
device with no master can make neither. The group's identity key is X25519 and random per
device (`group_session/operations.rs:17`); a device document lists an X25519 agreement key per
label and custody releases its secret (D39), and p2panda-encryption takes those 32 bytes as
`x25519-dalek` does (`crypto/x25519.rs:34-48`). Mark: **"The label's agreement key
(Recommended)"**.
- The seat is the device's agreement key under the graph's label (D72), which its device
  document lists. The pre-key carries no attestation; the graph's directory answers its
  persona. *Replaced by D83:* the premise that the engine takes those bytes was wrong.
- Stickleback gains this second pre-key form. This clears Eidetic for that change and no
  other.
- Not taken: a random seat whose pre-key the graph's author key signs in custody; encrypted
  graphs left on the master path, refusing a listed device.

Links: area custody · applies persona document D39 · draws on persona document D72, persona document D73 · plans P4 · summary A listed device sits in a graph's key group as its agreement key under the graph's label, resolved to its persona by the graph's directory.

### persona document D78. Admitting a persona as a reader seats each device it lists (2026-12-08)

*Read:* readers of an encrypted graph are admitted by persona root, and the host finds one seat
per root, the newest pre-key that root published (`mere-resident/src/sync/graph_keys.rs:323`).
Two listed devices of one persona have one root and two seats, so the second shadows the
first. Mark: **"Every listed device (Recommended)"**.
- Admitting a persona seats each device its documents list under the graph's label, as each
  pre-key arrives.
- A device a newer persona document drops loses its seat and the key turns (D50, D74).
- The owner admits personas, never devices.
- Not taken: each device admitted by name, the admit record naming a device beside the root.

Links: area custody · refines persona document D77 · draws on persona document D50, persona document D74 · plans P4 · summary A reader persona's every listed device under the graph's label is seated, and a dropped device loses its seat with a turn of the key.

### persona document D79. A listed device seals its key-group state under its agreement secret (2026-12-08)

*Read:* the key group's state on disk, long-term private keys and ratchet state, is sealed
under a key made from a master-derived keypair (`mere-resident/src/sync/graph_keys.rs:406-417`):
the same on every device of the persona, and not to be had without a master. Graphshell seals
retained page text through custody's payload operation (`retained_custody.rs`). Mark: **"From
the agreement secret (Recommended)"**.
- The key is blake3 `derive_key` over the released agreement secret for the graph's label,
  under the storage context in use today. Bound to this device and this graph; no new custody
  operation.
- The key is in the process, as the state it protects is while running.
- Not taken: each save and load through the custodian, which would stop the group saving a
  step while the vault is locked.

Links: area custody · applies persona document D39 · draws on persona document D77 · plans P4 · summary The key group's state on disk is sealed under a key derived from the device's agreement secret for the graph's label.

### persona document D80. Two listed devices first meet by pairing again (2026-12-08)

*Read:* a paired device is recorded by node id, the per-graph key derived from its master
(`mere-resident/src/settings.rs:714-722`). A listed device binds its carrier key, another node
id. Attested peers stay admitted and dialled until P5 (D58), but two upgraded devices each hold
only the other's old id, and a build from before Mere `4b1552734` cannot decode a presentation,
so it refuses a listed writer's log. Mark: **"Pair again (Recommended)"**.
- First contact between two listed devices is a new pairing or a ticket, which hands over the
  carrier key and both documents. After that the directory answers: documents in the log, at
  the door, and those custody holds.
- Old node ids are still dialled for attested peers until P5.
- Not taken: the old key bound beside the carrier key while a machine still has a master, with
  the documents presented in the old log too.

Links: area custody · refines persona document D58 · draws on persona document D73 · plans P4 · summary Listed devices do not carry old pairings across; a new pairing or ticket hands over the carrier key and documents, and the directory answers from then on.

### persona document D81. The keyless read of key agreement leaves out what D74 leaves out (2026-12-08)

*Read:* Mere's pass that reads a graph's key agreement before a device holds any key
(`pandect/src/personal_sync.rs:1358`) does not apply D74, so a pre-key a dropped device
published after its drop is still returned. Under D78 a dropped device loses its seat. Mark:
**"Yes, the same rule (Recommended)"**.
- The pass leaves out the operations D74 leaves out, so a dropped device's later pre-keys and
  dispatches never reach the key group. One rule, in Mere, for every app.
- Not taken: every step returned, each host checking seats against the directory.

Links: area custody · applies persona document D74 · draws on persona document D78 · plans P4 · summary Mere's keyless key-agreement read leaves out a dropped device's later operations, as the projection does.

### persona document D82. A stored operation that fails its check is left out and named (2026-12-08)

*Read:* a device with no key stores a sealed operation unchecked, since refusing it would lose
it for good. Once the key arrives the projection checks every stored operation and fails whole
on the first refusal (`pandect/src/personal_sync.rs:1468`), so one roster writer that seals a
presentation or a key-agreement step stops every keyed device projecting that graph. Mark:
**"Leave it out and name it (Recommended)"**.
- The operation folds nothing and is listed in `left_out` with its refusal code, as a dropped
  writer's operations are (D74). The projection goes on.
- Applies to sealed presentations and sealed key agreement alike.
- Not taken: the projection fails, as it does today for sealed key agreement.

Links: area custody · refines persona document D74 · plans P4 · summary A stored operation the projection's check refuses folds nothing and is named in left_out; the projection goes on.

### persona document D83. A listed device's group pre-key is signed by its writer (2026-12-08)

*Read:* building D77, the group engine's constructor for a 32-byte X25519 secret turned out to
be private (`p2mere-encryption` 0.13.0, `crypto/x25519.rs:28-36`, public only under its test
feature). Keeping the agreement key as the seat would need either a format workaround, which the
security rule bars (a first build did it through the engine's decoding of a secret), or a change
to our crypto fork beyond version ports. Asked which is more understandable,
standards-compliant and less effort, and whether either clashes with the stack, Mark: **"Random
seat, writer signs (Recommended)"**.
- The engine makes the seat as it does today. The pre-key names the persona and the writer
  key, and the graph's author key (D76) signs it through stickleback's `Writer` (D75), so in
  custody. The graph's directory says whether the persona lists that author under the graph's
  label.
- Public APIs only, and the attested pre-key's shape: a key the persona stands behind signs the
  seat.
- D79 stands: custody releases the agreement secret for the graph's label without listing it,
  so a graph keeps D72's two entries, and the secret only seals the group's state.
- Not taken: a public constructor in p2mere, released as 0.13.1; keeping the workaround.
- *Mine, to be judged (as built, Eidetic `9aa9c7d`):* pre-key version 2 with `persona` and
  `author`, both omitted from version 1, whose bytes are pinned; the writer signs a domain
  string, the version, group, seat, persona, author and the engine's pre-key;
  `register_listed_prekey` takes the persona the caller's directory gave; `recipients_for_root`
  answers every seat of a persona.

Links: area custody · replaces persona document D77 (the seat) · draws on persona document D75, persona document D76, persona document D79 · plans P4 · summary A listed device's group seat is made as before and its pre-key is signed by the graph's author key, in custody, resolved through the graph's directory.

### persona document D84. A device's personal graphs go listed when custody holds its persona, and stay listed (2026-12-08)

*Read:* Djinn opens personal sync through its custody host, in process or the custodian
(`mere-resident/src/embedded_reservoir/domain_transport.rs:54`), which releases device keys and
documents for a persona its wallet holds (`dramatis-resident/src/custody_host.rs:174`).
Switching a graph to listed keys changes the device's node id and writer, so its peers pair
again (D80). Mark: **"When custody holds it, then stays (Recommended)"**.
- A graph opens listed whenever custody's wallet holds this persona's documents; otherwise
  attested, as today, and the resident's status says which.
- Once a graph has opened listed on a device it never opens attested there again; a later
  custody refusal stops that graph's sync with the reason.
- Not taken: an owner setting per profile, attested by default; listed only, with sync refused
  until custody holds the persona.

Links: area custody · refines persona document D58, persona document D80 · draws on persona document D72 · plans P4 · summary A device's personal graph opens with listed keys once custody holds its persona's documents, and never falls back to attested keys on that device after.

### persona document D85. An upgrading device's old seat is retired once its listed seat holds the key (2026-12-08)

*Read:* a device's seat in a graph's key group and its sealed state are made from
master-derived keys today (`mere-resident/src/sync/graph_keys.rs:96, 406-417`), and that state
holds every epoch key the device has, which is how it reads sealed history. A listed seat is a
new member (D83) and receives keys only from when it is added. Mark: **"Retire once replaced
(Recommended)"**.
- The device opens its old state as before, publishes its listed seat, and its own old seat
  seats it, its persona being admitted (D78).
- Once the listed seat holds the key, the old seat is removed and the key turns. The old state
  stays, read-only, for history; a sole device keeps its sealed history.
- Not taken: both seats kept live until P5; a fresh state only, with sealed history readable only
  on devices that still hold those epochs.

Links: area custody · refines persona document D78 · draws on persona document D50, persona document D83, persona document D84 · plans P4, P5 · summary An upgrading device seats its listed key from its own old seat, then removes the old seat with a key turn and keeps the old state read-only for history.

### persona document D86. A listed writer's journal operations carry one version byte (2026-12-09)

*Read:* each operation of a graph's inference journal carries a 129-byte authority, version 1:
master, derived key and signature (`mere-resident/src/resident_inference/personal.rs:61-85`),
from which the journal's protection finds the writer's root. A listed writer signs with the
graph's author key (D76) and has no attestation; the graph's log carries the documents that list
that key (D73), and the host reads them for seats (D78). Mark: **"One version byte
(Recommended)"**.
- A listed writer's authority is the single byte 2. The journal's protection takes its root to
  be the persona the graph's presented documents list its key under; a persona the header names
  must be that one.
- Not taken: version 2 naming the persona and the author key, 65 bytes that could disagree with
  the documents; the documents presented again in the journal's own log, with no authority.

Links: area custody · applies persona document D76 · draws on persona document D73, persona document D78 · plans P4 · summary A listed writer's journal operations carry one version byte, and peers find its persona in the graph's presented documents.

### persona document D87. A custody refusal stops only that graph's sync, and the status says why (2026-12-09)

*Read:* any failure starting personal sync makes Djinn exit
(`mere-resident/src/bin/djinn.rs`, the `device_sync::start` call) and the embedded reservoir fail
to attach (`mere-resident/src/embedded_reservoir/domain_transport.rs:54`). D84 has a listed
graph's custody refusal stop that graph's sync with the reason, and the status say attested or
listed. Mark: **"Run on, sync off, say why (Recommended)"**.
- Djinn and the embedded reservoir run on without that graph's sync. Djinn's status gains
  `sync_stopped` with the reason, and `sync.keys` says `attested` or `listed`, read as attested
  when absent, from a resident built before it said.
- Any other start failure stops the resident as before.
- Not taken: exit with the reason, as any start failure does.

Links: area custody · refines persona document D84 · plans P4 · summary A listed graph's custody refusal leaves the resident running without that sync, with the reason and the graph's keys in its status.

### persona document D88. Knot's keys sit under `knot`, and its devices meet at a gated door (2026-12-09)

*Read:* Knot keeps one space per persona, named from its UUID
(`knot-editor/src/startup.rs:188`). Its lane is joined ungated, and the store admits the writers
its settings list (`resident/operations.rs:163-228`, `knot-sync/src/generic/policy.rs:45`).
Distillery's personal mesh, also one per persona, lists its keys under the fixed label `mesh`
and presents documents at a gated door (D57, D64). Graphshell lists a label per graph (D72) and
presents documents in each graph's log (D73). Mark, for P4e: **"I'll accept the recommendations
in this phase"**.
- Knot's author and carrier keys sit under the label `knot`.
- Documents are offered at murm's gated door, which admits carriers Knot's own persona lists;
  the store admits authors that persona lists under `knot`.
- A gated lane and an ungated one never meet, so an upgraded device syncs only with upgraded
  ones.
- Not taken: a label made from the space id, as D72, which hides nothing a persona's one space
  does not already show; documents in Knot's log, as D73, a new event in a log whose bodies are
  sealed.

Links: area custody · applies persona document D54 · draws on persona document D57, persona document D64, persona document D72, persona document D73 · plans P4 · summary Knot lists its keys under the label knot and its devices meet at murm's gated door, admitted by Knot's own persona's documents.

### persona document D89. Knot's earlier writers stay admitted, and pairing carries them (2026-12-09)

*Read:* Knot's earlier writer keys come from the epoch, so any device holding the epoch can
compute them (D54), and that device holds the vault key too. Stored operations are read
without an admission check (`knot-sync/src/knot/checkpoint_repair.rs:36-160`); a writer is
checked as its operations arrive (`policy.rs:45`). A device listed after the upgrade has no
earlier writer in its settings, so it would never take the earlier logs. Mark: **"I'll accept
the recommendations in this phase"**.
- At its first listed open, a device adds every author with a log in its store, other than its
  own listed author, to its paired writers: its earlier writers. They stay admitted, with no
  bound, and are no longer dialled.
- Pairing facts name this device's carrier key and its earlier writers. Pairing a device takes
  both, so it admits the earlier logs as they arrive.
- Not taken: a record in each device's log bounding each earlier writer to its log head, as D74
  bounds a dropped device: a change to Knot's log, against keys whose holders hold the vault key
  already.

Links: area custody · applies persona document D54 · draws on persona document D74, persona document D80 · plans P4 · summary Knot's earlier writers stay admitted without a bound, and pairing a device carries them with its carrier key.

### persona document D90. Knot never falls back to its epoch writer (2026-12-09)

*Read:* custody signs both documents at unlock where it holds the master (D37) and takes a
carried persona document on an enrolled machine (P3c). Graphshell keeps a graph attested until
custody holds its persona (D84), but Knot's only other writer is the epoch seed D54 stops
releasing. Mark: **"I'll accept the recommendations in this phase"**.
- Knot asks custody for its author key, carrier key and documents under `knot`. A refusal
  leaves the persona pending with the reason, as a locked custody does (D12), and opens
  nothing.
- Knot's declaration no longer asks for the writer seed.
- Not taken: the epoch writer until custody holds the persona, as D84.

Links: area custody · applies persona document D54 · draws on persona document D37, persona document D84 · plans P4, P5 · summary Knot opens only with custody's device keys and documents, and a refusal leaves it pending with the reason.

### persona document D91. Turnstone is cleared for P5 (2026-12-09)

*Read:* about a dozen of the sites P5 reaches are Turnstone's (the finding "What P5 reaches"),
and Turnstone was not cleared for this work. Mark: **"Clear it for P5 (Recommended)"**.
- Turnstone's sites move with the rest under the same rulings, and P5's done-condition names
  Turnstone as written.
- Not taken: custody refusing while Turnstone's custody-backed sites fail; Turnstone waiting
  while custody keeps answering its salts.

Links: area custody · plans P5 · summary Turnstone's release sites move in P5 with every other repository's.

### persona document D92. Every carrier is a device's carrier key (2026-12-09)

*Read:* about 16 sites release a persona-wide key as a transport identity. Custody is handed a
bare salt and cannot tell a carrier from an author, and a derived-key attestation names no
purpose (`insigne/src/attestation.rs:26-31`). A persona-wide carrier also puts one address on
every device of the persona, the clash custody D19 settled for device keys. Mark: **"Device
keys only (Recommended)"**.
- Every carrier and agreement key comes from a device's keys under a label (P2's
  `DeviceCarrierKey` and `DeviceAgreementKey`), listed by role in the persona's documents, as
  Knot, Distillery and Graphshell's personal graph already do. A verifier checks the role.
- `Release` and `Derive` refuse every keypair, author, carrier and agreement alike, with a test
  for each.
- A consumer finds a persona's carriers through its documents. Persona-wide addresses peers
  hold (attested pairing, relay pool records, Reticulum destinations) are replaced, not kept.
- Not taken: Release and Derive naming carrier or agreement, derived under a label of that
  purpose; a purpose declared per salt, with values unchanged.

Links: area custody · refines custody D18 · applies custody D19 · plans P5 · summary Carrier and agreement keys come only from a device's keys, listed by role in the persona's documents; Release and Derive refuse every keypair.

### persona document D93. A data key is a released secret, never a keypair (2026-12-09)

*Read:* six sites turn a released seed into a data key (a graph's at-rest storage key, the
inference journal key, the Gemini client key, a place's sealed store, Knot's share reader key).
These are neither of the kinds custody D18 lets custody release, and any new source leaves
existing stores unreadable unless they are re-keyed. Mark: **"A secret release
(Recommended)"**.
- Custody releases 32 secret bytes for a salt the application declares as a secret, never a
  keypair. It never attests or signs with a secret salt, and a salt is never both a secret and a
  signing salt.
- The bytes equal the seed today's release gives for that salt, so existing stores still open.
- This adds a third kind custody releases, beside carrier keys and key-agreement secrets.
- Not taken: Djinn's epoch secrets, which change the values and rotate with the epoch; sealing
  inside custody through the payload operation.

Links: area custody · contradicts custody D18 · plans P5 · summary A data key is released as 32 secret bytes for a salt declared as a secret, never as a keypair, and keeps today's value.

### persona document D94. An invitation's contact is a device's documents (2026-12-09)

*Read:* Graphshell's invitation `Contact` binds a persona-wide carrier by a derived-key
attestation under the terms' salt (`graphshell-host/src/invitation.rs:150-178`); co-op, remote
search and the CLI's projection carriers all ride it, and a guest's hello is signed by its
carrier key (`:388-405`). Mark: **"Contact v2, v1 refused (Recommended)"**.
- A version 2 contact carries the persona's and the device's signed documents, and its peer is
  the device's carrier key under the invitation's label, checked by role.
- A saved version 1 contact, invitation or card is refused, with a message to invite again.
- Not taken: version 1 read until its invitations expire; the attested carrier kept as a named
  exception to D92.

Links: area custody · applies persona document D92 · plans P5 · summary An invitation's contact carries the device's documents and names its carrier key; a version 1 contact is refused.

### persona document D95. The door's kept keys stay inside custody (2026-12-09)

*Read:* the local door keeps two author keys, its grant's delegation signer and its session
signer, as keypairs through a lock (`mere-resident/src/door/local_session.rs:53-79`,
`castellan/src/authority/lifecycle.rs:106-127`), as the vault lock's rulings 40 and 46 have it.
P5 hands out no author keypair. Mark: **"Retained inside custody (Recommended)"**.
- The retained set answers signatures for its salts and never hands out a keypair. The lock
  still leaves them signing, so rulings 40 and 46 stand.
- Not taken: no retention, the door admitting nothing new while locked; the door keeping its
  keypairs as an exception to P5.

Links: area custody · applies persona document D92 · plans P5 · summary The door's retained keys sign inside custody through a lock and are never handed out.

### persona document D96. A carrier bound by a certificate or ticket is not listed (2026-12-09)

*Read:* some carriers are bound by something other than an attestation: Turnstone's place
transport by a delegation leaf the persona issues (`place/lanes/holder_dial.rs:25-48`,
`join_live.rs:28-30`), its Reticulum destinations per container, and Graphshell's resident
projection, dialled by peer id alone (`mere-resident/src/resident_projection.rs:119-140`).
Mark: **"Bound as today, unlisted (Recommended)"**.
- Each becomes a device carrier key under a per-place or per-service label, bound by the same
  certificate or ticket as today. The persona's documents do not list it; the certificate is
  what a verifier checks.
- Not taken: listing each in the documents as well, with Turnstone and the resident publishing
  entries per place.

Links: area custody · refines persona document D92 · plans P5 · summary A carrier bound by a certificate or ticket is a device carrier key under its own label and is not listed in the documents.

### persona document D97. Each app names its machine in a setting, as Knot does (2026-12-09)

*Read:* on a persona's first machine nothing makes a device identity: custody mints one only for
a call that names a device label (`djinn-custodian/src/wallet.rs:97-107`), and only pairing's
answer, on the second machine, and Knot's sync setting (`knot-editor/src/settings.rs:68`) name
one. Graphshell, Turnstone and the resident pass none, so their device keys answer
`no-device-identity` there. Mark: **"Each app's setting, as Knot"**.
- Graphshell and Turnstone each gain a device-label setting, as Knot has, passed with every
  device-key and document call.
- Until it is set, what needs a device key stays off and says why.
- The first name custody receives is the machine's; a later one changes nothing.
- Not taken: custody's own setting defaulting to the host name (recommended); a fixed neutral
  name.

Links: area custody · refines persona document D3 · plans P5 · summary Graphshell and Turnstone name this machine in a setting, as Knot does; device keys wait for it.

### persona document D98. A discovery packet's author is found among listed devices (2026-12-09)

*Read:* compute discovery packets carry the mesh author's attestation and a signature by the
released mesh-author keypair (`mere-resident/src/resident_inference/mesh_discovery.rs:31-92`),
the last author keypair the resident and Distillery obtain. Mark: **"Resolve from listed
devices (Recommended)"**.
- The packet carries no attestation. The receiver finds the dialling carrier's device among
  the personal graph's listed devices and checks the signature under that device's `mesh`
  author key (D69), signed in custody.
- Packet version 2; a version 1 packet is refused.
- Not taken: the documents in each packet; attested discovery kept.

Links: area custody · refines persona document D58, D69 · plans P5 · summary A compute discovery packet is signed by the device's mesh author in custody and checked against the listed devices.

### persona document D99. A Reticulum contact carries its documents (2026-12-09)

*Read:* a place graph's Reticulum contact is a carrier and an attested Noise key
(Turnstone `place/worker/reticulum_graph.rs:113-131`); admission reads the root that attested
the Noise key. Only tests make a contact. Mark: **"Contact carries documents (Recommended)"**.
- The contact carries the persona's and the device's documents; the device lists its
  key-agreement key under `reticulum`, which is the Noise static key.
- The carrier stays a per-place device carrier, unlisted (D96).
- Version 2; version 1 is refused, as D94.
- Not taken: the agreement key named in a delegation leaf; the attested contact kept.

Links: area custody · refines persona document D94, D96 · plans P5 · summary A Reticulum contact carries documents listing the device's agreement key, as an invitation's contact does.

### persona document D100. Knot's share reader key is a device carrier (2026-12-09)

*Read:* D93 listed Knot's share reader key as a data key, but it is the reader's transport
identity: the iroh peer, the Noise static key and a private ticket's recipient (Turnstone
`share_reader_service.rs:150-170`, Knot `publish_client.rs:102-150`). Mark: **"Device
carrier, reissue (Recommended)"**.
- The reader key is a device carrier under `knot-reader`, unlisted (D96).
- It changes once; tickets issued before stop opening and are issued again.
- Each device shows its own reader key.
- Not taken: a released secret keeping today's key; the reader listed in the documents.

Links: area custody · refines persona document D93, D96 · plans P5 · summary Knot's share reader key is a device carrier; earlier tickets are issued again.

### persona document D101. A Reticulum contact's Noise key is a listed carrier (2026-12-09)

*Read:* D99 had the device list its X25519 agreement key under `reticulum` as the Noise static
key. Murm's Noise proves an Ed25519 key by signing each session's handshake hash and derives its
X25519 static from that key (`murm/crates/transport/src/noise/keys.rs`), so the Noise identity is
a signing key. Mark: **"Listed carrier, reticulum (Recommended)"**.
- The device lists a carrier under `reticulum` in its document; that key signs the Noise
  handshake. The contact carries the persona's and the device's documents, as D99 ruled.
- One key per device across its places, so two contacts from one device can be linked.
- Not taken: the per-place carrier with a persona-signed binding; Noise on the agreement key.

Links: area custody · contradicts persona document D99 · refines persona document D94 · plans P5 · summary A Reticulum contact's Noise key is the device's carrier listed under reticulum.

### persona document D102. A mesh keeps its retired checkpoint authorities for past checkpoints (2026-12-09)

*Read:* moving the resident's Distillery lane to custody (D98) changes the mesh's checkpoint
authority from the key derived under `mesh-author` to the device's `mesh` author. A store replays
each stored checkpoint against its policy's one authority at open
(`distillery/crates/mesh/src/store.rs:490`), so one holding a checkpoint by the old key would not
open. Mark: **"Old authority for past ones (Recommended)"**.
- The retention policy names retired authorities with their revisions; they validate
  checkpoints already stored and never a new one.
- Not taken: a fresh store under the new key; checkpoints by the persona.

Links: area custody · refines persona document D98 · plans P5 · summary A mesh's retired checkpoint authorities validate its stored checkpoints and no new ones.

### persona document D103. A retention checkpoint keeps the mesh's device directory (2026-12-09)

*Read:* a checkpoint's snapshot holds jobs alone (`distillery/crates/mesh/src/retention.rs:67`)
and the board rebuilds its device directory from an empty one (`board.rs:194`), so a device
presented only before a checkpoint stops resolving; the door's feed and the run journal's
admission read that directory. Mark: **"Snapshot keeps the directory (Recommended)"**.
- The snapshot carries each author's device entry and documents.
- Checkpoint version 2; a version 1 checkpoint is still read.
- Not taken: devices presenting again after a checkpoint; leaving the gap.

Links: area custody · plans P5 · summary A retention checkpoint carries the device directory, version 2.

### persona document D104. Hocket, Woodshed, Isocosm and the station keys are cleared for P5 (2026-12-09)

*Read:* djinn's built-in policy releases to Hocket (`hocket/handoff/v2/`), Woodshed (the
practice-session seal) and Isocosm (`isocosm/table/v1`, its records), and releases wallet keys
named `reticulum`, `tucket-station` and `sennet-station`
(`djinn-custodian/src/policy/djinn.rs:24-60`). None of those repositories was cleared. Mark:
**"Clear them for P5 (Recommended)"**.
- Each moves to device keys or released secret bytes, as D92 and D93 say; then custody refuses
  every keypair.
- Not taken: refusing for the cleared apps only; holding the refusal.

Links: area custody · refines persona document D91, D92 · plans P5 · summary P5 reaches Hocket, Woodshed, Isocosm and the station keys' repositories.

### persona document D105. A declaration names its secrets under `secrets` (2026-12-09)

*Read:* D93 has an application declare a salt as a secret. A declaration's `salts` listed the
keys djinn releases, and a released salt could also be signed or attested with
(`ostiary/src/declaration.rs:323-330`); 9 of Turnstone's 13 entries were signing salts. Djinn
keeps each application's grant on disk. Mark: **"`secrets` field, `salts` read as it
(Recommended)"**.
- A declaration lists its secret salts under `secrets`; djinn releases their bytes alone and
  never signs or attests with them. A signing salt is listed under `acts` only.
- A stored grant's `salts` is read as `secrets`, so no stored grant is refused; an application
  whose signing salts move to `acts` is asked about again.
- Not taken: `salts` kept with its meaning narrowed; a secret flag on each salt.

Links: area custody · applies persona document D93 · plans P5 · summary A declaration lists its secret salts under `secrets`, an old `salts` reading as it; a signing salt is an `acts` entry only.

### persona document D106. A station's keys are released secrets, their values kept (2026-12-09)

*Read:* Signalman's station keys come from the wallet, one set per station: a Reticulum identity
(two keys), a control key, a readings key and a storage key; claiming a station releases a
controller's identity (two keys) (`station-custody/src/authority.rs:125-214`). Device keys are
per persona, so none fits a wallet's station, and a station is bound by the wallet's RemoteAuth
grant. Mark: **"Secrets, values kept (Recommended)"**.
- A station's and a controller's Reticulum identity and a station's storage key are released as
  secret bytes, the values today's release gives, so commissioned stations and claimed
  controllers keep their addresses.
- The control and readings keys sign in djinn under the wallet and are never released.
- A carrier made from secret bytes is an exception to D92 for a wallet's stations; the wallet's
  grant is what a verifier checks, as D96's certificates are.
- Not taken: device keys under a persona's `station-<id>` label, every station commissioned
  again and belonging to a persona; wallet device keys from a new derivation.

Links: area custody · refines persona document D92, D104 · applies persona document D93, D96 · plans P5 · summary A station's and a controller's Reticulum identity and a station's storage key are released secrets with today's values; its control and readings keys sign in djinn.

### persona document D107. The custodian keeps the door's keys through its lock (2026-12-09)

*Read:* djinn's door keeps two author keys through a lock (D95; the vault lock's rulings 40 and
46), taken by asking the custodian to release `djinn-door`
(`castellan/src/authority/lifecycle.rs:122-135`, `custody_host/remote.rs:370`). The custodian
kept nothing through its own lock. Mark: **"Custodian keeps and signs (Recommended)"**.
- The custodian keeps the open persona's two door keys through its lock and signs with them for
  djinn; no keypair leaves it.
- Djinn's retained set signs through the custodian, so D95's rule, signatures and never a
  keypair, holds at the custodian too.
- Not taken: one named exception to the refusal, released to djinn as today; the door keys
  released as secret bytes.

Links: area custody · refines persona document D95 · plans P5 · summary The custodian keeps the open persona's two door keys through its lock and signs with them for djinn.

### persona document D108. The relay pool's keys are device carriers, bound by a signature in custody (2026-12-09)

*Read:* Gemot's relay worker hands its service key and outbound key to murm-relay's Noise
handshake (`gemot/src/moot/relay/host/worker.rs:151-161`, Murm `relay/src/i2p.rs:201-238`), and
its control key is the Iroh control endpoint's (`gemot/examples/relay-pool/run.rs`). All three
are derived from the master and bound by its attestation: a pool contribution's
`device_attestation` (`gemot/src/moot/relay.rs:153-184`) and a control peer's `attestation`
(`gemot/src/moot/relay/control.rs:16-24`). Custody refuses all three, so the relay-pool example
cannot start. Mark: **"Device carriers, signed binding (Recommended)"**.
- The service, control and outbound keys are device carriers under labels naming the pool, one
  set per pool, not listed in the documents (D96).
- A pool contribution and a control peer carry a signature by a persona key that signs in
  custody, over the pool, the device and the carrier key; both go to version 2, and a version 1
  record is refused.
- A relay target admits the outbound leg with notochord's `BoundChannelApplicationProof` in
  place of `MatchCarrierWhenPresent`.
- The group sealing key is a released secret (D93).
- Not taken: the relay salts released as secrets with today's values and still attested, an
  exception to D105's split; leaving the relay pool unported.

Links: area custody · refines persona document D92, D96 · applies persona document D93 · plans P5 · summary Gemot's relay pool binds device carriers under per-pool labels with a signature made in custody; contributions and control peers go to version 2.

### persona document D109. The recovery phrase is BIP-39's 12 words, made into a key by SLIP-0010 (2026-12-22)

Asked whether a persona may outlive its root, Mark: **"the key should only be able to be replaced
by the key that auth'd it to connect it to your identity graph"**; of a stolen root, **"or just a
classic 12 phrase recovery pass is fine to reclaim the root."** Asked whether to write the phrase
into this plan and start building, **"sure, if it's standard"**.
- *Web, 2026-12-22:* BIP-39 (status Deployed) fixes the word list, the checksum and the seed;
  SLIP-0010 (status Final) fixes how that seed becomes an Ed25519 key and names BIP-39 as the
  seed's source. Both publish vectors.
- *Mine, to be judged:*
  - The words come from the `bip39` crate (rust-bitcoin, 3.0.0 of 2026-09-17). The one SLIP-0010
    step used, an HMAC-SHA512, is written over the `hmac` and `sha2` crates: the SLIP-0010 crates
    are from 2021 or bring an older `sha2`.
  - The key is the phrase's master node, `m`, with no path: one phrase, one persona.
  - English words. BIP-39's optional extra passphrase is left empty.
  - `bip39`, `bitcoin_hashes` and `hex-conservative` are CC0-1.0, which `identity/deny.toml` admits
    for those three crates alone.
- What the words stand for is D110.

Links: area custody · draws on persona document D1, persona document D10 · plans W · summary A persona's recovery phrase is 12 BIP-39 English words made into an Ed25519 key by SLIP-0010's master step.

### persona document D110. The words make a key above the root (2026-12-22)

*Read:* a persona is named by its master (D21, D23), the newest persona document is the one with
the latest `created` (D36), and `did:key` has no replacement (D10), so whoever takes the master
keeps the persona. Three ways were put: a key above the root; the words as the root itself, as
wallets do, which brings back a lost device's persona and cannot shut out a thief; a published
method with replacement built in (`did:webvh`, found at a web domain, or KERI), either of which
replaces D1's `did:key`. Put as "A key above the root (recommended): follows your rule. You can cut
off a stolen device and keep the persona. It's more work, since custody, Murm and every app that
treats the root as the persona would change.", Mark: **"Hey, sure, sounds fine."**
- The words make the key the persona is named by. It is on no device. It signs one record naming
  the root that acts for the persona; replacing a root is a newer record.
- The pattern is ordinary (an offline certificate authority, an OpenPGP primary key kept offline).
  That a verifier reads this record before a persona document is our rule, as D17's step from
  persona document to device document is; a `did:key` resolver knows nothing of it.
- Not taken: the words as the root itself; `did:webvh`; KERI.
- *Mine, to be judged:* the record's shape and the third document (phase W, "The root record"); a
  persona whose record is held refuses a persona document signed by its own key, so the words' key
  never signs one; a record that names the persona's own key as root is refused; three words are
  asked back; the record inside the persona document under `rootRecord`; custody's behaviour in
  phase W, from "What custody does" to "What custody reports".

Links: area custody · refines persona document D21, persona document D109 · draws on persona document D10, persona document D17 · plans W · summary The 12 words make an offline key above the root: the persona is named by it, and it signs a record naming the current root, so a stolen root can be replaced.

### Choices of mine, to be judged

Not rulings. Each is what the P2 lane was briefed to build.
- A device key is `blake3::derive_key(context, device_seed ‖ persona id ‖ label length ‖ label)`,
  contexts `dramatis.device.carrier.v1` and `dramatis.device.author.v1`.
- A carrier key takes a label too, so two processes on one machine never bind one key; a single
  endpoint per device is then one fixed label.
- A machine with no device identity is treated as epoch-key release treats it today; an author
  signature is size-capped and consented as `SignDerived` is.
- The author public key needs no consent, as today's public-key operation needs none (the lane's
  choice).
- A remote resident rebuilds a carrier key through a provided trait method inside personae, the
  way `IdentityProvider::derived_keypair` wraps a derived one (`personae/src/provider.rs:73`);
  no public constructor from a seed.
- In the envelope: `bs58` with the `z` header written by hand, in place of the `multibase` crate,
  and a small lexical validator for `created`.
- In the envelope as built (the lane's stricter readings, where the spec leaves room): a wrong
  `type` or a wrong `cryptosuite` each refuses; `created` must carry a timezone; a `domain` or
  `challenge` the caller did not expect is refused; `@context` values appended after signing are
  dropped from the verified document; `sign` refuses a verification method that is not a
  `did:key` and checks the returned signature under that key; `expires` and unknown proof fields
  are signed but not checked.
- For D17: the key a device signs its document with is a third device-made key, per persona
  (context `dramatis.device.document.v1`), since the roster's device key is one per machine and
  would link two personas on it; a device document's id is the version 5 UUID of its
  verification method URL in the persona document (`<persona document id>#<tag>`); the persona
  document lists a device's key under `assertionMethod`, pending the spec check the lane was
  given; the envelope gains a check that takes the caller's resolver from a verification method
  URL to a key, beside the `did:key` path.
- For D18: the tag is the first 10 bytes of `blake3::derive_key("dramatis.device.tag.v1",
  device_seed ‖ persona id)`.
- In the document types as built: `uuid` enters insigne with its `v5` feature alone; one error
  enum serves both documents; an empty list is left out when writing and read as empty; every
  key entry must be named exactly once by its role's relationship; unknown members are refused.
- In the document types, not refused: one carrier key under two labels of one device; an
  author key reused on two devices (no single document shows it); a device key equal to the
  master; key bytes that are not a curve point; a carrier name that is a role word, unless its
  fragment collides.
- In the client and resident as built: `CustodyAnswer::DeviceCarrierKey` and `DeviceAuthorKey`;
  `ReleasedDeviceKey` zeroizes its seed and redacts its Debug; the in-process host has no size
  cap or consent on an author signature, where the custodian has both.
- For D34, in publishing as built: one call sets the entries of the labels it names and leaves
  every other label alone; a label named with nothing is removed; a label named twice, or no
  label at all, refuses. A call names at most 64 labels, a label 16 addresses, an address's type
  or endpoint 512 bytes. The custodian admits a publish by its device grant when that grant names
  every label, and takes that grant's consent. Only the open persona's documents are published
  (`persona-not-open` otherwise).
- For D35: the two purpose keys and their salts are one table in the custodian
  (`carriage-lease`, `ssh-ca`). A purpose name is any plain name not of a tag's form.
- For D36: `created` is one form only, UTC to the whole second with `Z`, so two times compare as
  text. The time is the system clock's through `humantime`, a new dependency used for formatting
  alone. A document made within the second of the one it replaces waits that second out, at most
  one second on the custodian's thread; a clock behind refuses and says so.
- For D37: this machine's device document is made at unlock too, empty until an app names its
  entries. A machine with no device identity is listed nowhere; once a device call mints one,
  the next unlock or the first publish lists it, so a publish can have the master sign
  mid-session, unprompted, when the only change is this machine's own tag and key. A device the
  stored persona document lists stays listed across rebuilds; nothing built here drops one. A
  change of profile publishes nothing until the next unlock or publish.
- Storage: the wallet keeps each document as the text that was signed
  (`personas/<id>/documents/persona.json`, `device-<tag>.json`). A stored document that does not
  verify is replaced, never built upon. Reading answers the stored text unchecked; the reader
  checks the proof. Reading takes the snapshot grant and answers while locked; with no persona
  named it is the open one, or the wallet's only one before the first unlock.
- Armillary declares two operations, `documents` and `publish_device_entries`, since ostiary's
  rule is one operation per call; D34 named the one.
- The custodian's wire version stays 2, as it did for the device-key operations.
- The resident's in-process test host publishes on a publish call and not at unlock.
- For P3c, taking a newer persona document: the operation is `TakePersonaDocument`, answered
  with whether the document replaced the one held and whether the one now held lists this
  machine. It is admitted by the snapshot grant, the one that reads the documents, with that
  grant's consent, and answers while locked; locked, whether this machine is listed is not
  answered. It is taken only for a persona whose document custody already holds
  (`persona-not-held` otherwise), so nothing is learned about a stranger through it. An earlier
  or equal one is left out and is not an error. A machine the new document drops keeps its files
  and its profile; its next publish refuses `device-not-listed`. A machine that holds the master
  takes one as any other does; by the code, not by a test, it lists itself again at its next
  unlock (D37). Taking raises no prompt of its own. The in-process host takes one too.
- For P3d, the refresh after a rotation:
  - The operations are `MakeRefresh`, naming a device id, for the open persona, and
    `InstallRefresh`, taking the bytes. Both are admitted by the wallet grant with its consent
    and both need custody unlocked. The first machine makes one on demand, for one device;
    nothing sends it, and the first keeps no record of who took one.
  - D49's seal uses a key derived from the wrapping key with BLAKE3 under its own context, as
    the blinding key is, so a refresh and a wrapped epoch are never sealed under one key. The
    associated data names the schema version, the persona and the device. The nonce is 24
    random bytes. The body is CBOR, as the other enrolment messages are.
  - The second machine keeps the wrapping key per persona in
    `identity/kept-wrapping-keys.json`, sealed by the wallet's local secret store, written when
    the pairing bundle is installed. A machine enrolled before this kept none and answers
    `refresh-not-enrolled`; it enrols again.
  - D48's count is the manifest's `rotation`, raised where the revocation rotates. A count
    equal to the one held is refused whole (`refresh-not-newer`), even when the document inside
    is later; that document can still be taken alone (P3c).
  - Installing moves the head and the count of the second machine's manifest and nothing else
    in it. The epoch it read under before stays staged.
  - The persona document inside is weighed as P3c weighs one, before anything is written: one
    that does not verify, or verifies under another master, refuses the whole refresh
    (`document-invalid`). An earlier or equal one is left out and the epoch still moves; the
    answer says which (`stored`), and whether the document now held lists this machine.
  - For D50: the tags sit on the roster's device record (`document_tags`, by persona), written
    when the grant is issued for the pairing. Whenever a persona document is rebuilt, a revoked
    device's tag is left out. `RevokeDevice` rebuilds the open persona's at once and its answer
    gains `persona_document` (`signed`, `unchanged`, `clock-behind` or a refusal's name); the
    revocation never fails on it. A device enrolled for more than one persona leaves the others'
    documents at their next unlock. A device enrolled before this has no tag recorded and stays
    listed.
  - Making a refresh for a revoked device answers `device-revoked`.
  - The resident's `Revoked` answer does not pass `persona_document` on. Its in-process host
    makes and takes no refresh.
- For P4d, the personal graph's door as built:
  - The proof check sits in pandect (`personal_sync/door.rs`), beside the writer-attestation
    check it reuses, so Graphshell and Knot judge by one rule. The proof is the attestation of
    the device's transport key under the graph's writer salt, CBOR, at most 4096 bytes.
  - The gate is composed in Graphshell (`sync/personal_door.rs`). Its rule is the graph's live
    roster, handed over under the replica's lock; a change judges again the graph's lane and
    each sibling lane that follows it (the run journal does).
  - A peer's carrier key is matched under any label of an admitted persona (Murm's
    `carrier_of`), not the graph's label alone.
  - The graph's gate takes Murm's default redial ceiling; there is no setting for it.
  - A graph's compute-space mesh admits the graph's roster, as it changes, and the personas
    named in the Distillery lane's `accept_personas`.
  - The Distillery lane's settings gain `accept_personas` (`did:key` strings, none by default)
    and `redial_ceiling_secs` (Murm's ceiling, 600, by default).
- For P4d's listed half in Graphshell, as built:
  - The device keys come through dramatis-resident's `ResidentDeviceKeys`, the
    `DeviceKeyProvider` over a custody host, asked with no device name: custody uses the
    device identity it holds.
  - The persona is the profile master's (`PersonaId::for_master`). A wallet that holds another
    persona and not that one leaves the graph attested.
  - D84's mark is a file beside the graph's store (`<store>.listed`, the master's hex). Before a
    graph has ever opened listed, custody holding the persona's document but refusing this
    graph's entries opens it attested, with a warning.
  - The agreement key is not listed in the device document; D79 needs only its secret. The
    listed seat's state sits beside the store as `<store>.listed-keys`, apart from the attested
    `<store>.keys`.
  - The documents go into the graph's store before its lane is joined, so sync carries them
    before anything the writer authors; presenting again adds nothing while they are the same.
  - A root holds one attested seat, its latest pre-key's, and one per listed writer. A listed
    pre-key stands for its persona only while the graph's documents list its writer under it;
    until then it counts as ineligible and is read again on the next pass.
  - D85's retirement is read from the lane, with no event of its own: an attested seat stops
    standing once a listed seat of its root is a member, and reconciliation on any keyed
    device removes it with a key turn. The old seat seats only its own device's listed seat.
    The old state is opened only until the listed seat holds the key and never again, since
    the welcome already carried every epoch it held.
  - Pairing facts for a listed graph make the listed seat beside the store if it is new, as
    the start would.
  - A change in the graph's documents turns the seals' revision, as a change in roots does.

- For P4e in Knot, as built:
  - Knot asks custody for its device keys through `CustodyIdentity` under its own declaration,
    which now names the device-key, documents and publishing operations and the device label
    `knot`. Djinn's epoch release asks for the vault key alone.
  - A device whose held documents do not yet list its Knot keys publishes its entry (author and
    carrier, no agreement key, no services) when it opens. If custody's answer still does not
    list both keys, the persona stays pending with that reason.
  - A host binds a seed, ungated as before (Commons and fixtures), or a listed device: its
    carrier, at a gated door. The door accepts only the device's own persona, offers its own
    documents, and holds them from the start.
  - The store admits an author by name (its own and the earlier writers) or when the door's
    directory lists it under `knot` for the persona. The listing is read at admission, so a
    rotated author's later operations are refused.
  - Settings gain `paired_carriers`, which a listed host dials, and `listed`, D89's mark. Dial
    hints are kept for carriers and writers alike.
  - Pairing takes any number of `--pair-carrier`, `--unpair-carrier`, `--pair-writer` and
    `--unpair-writer` in one call. `--pairing-facts` prints the carrier, the author and one
    command that pairs the carrier and every earlier writer, and says so when the device has
    not yet opened listed.
  - Evidence readers and sources are the settings' writers and carriers and every carrier the
    persona lists. The host refreshes them each reconcile pass when the directory has changed.
  - Knot's publishing host is reached at the carrier key.
  - A seed (Commons, fixtures) still signs with p2panda's key and is held cleared, as before;
    only a custody writer goes through stickleback's `Writer`.
  - Tests use a fixture device made from one seed: an in-process writer, a derived carrier and
    no documents.
- In P5's custody as built (D92, D93, D107):
  - A release answers `secrets`, each salt with its 32 bytes and the root's public key, which
    are the bytes today's seed has, so a store sealed before keeps opening. Custody's wire is
    version 3.
  - A salt a grant releases is refused for signing and attesting, and a grant to sign implies
    one to attest. The unassociated key's release is gone: nothing called it.
  - The door's signing grant is per-generation, like the rest of djinn's. The unlock that kept
    the door keys consents for them until the next unlock, through any lock between, as djinn's
    own retained keys signed without asking. A grant of `none` for a same-user principal is
    refused outside development mode, so it could not stand.
  - Djinn's door holds the attestations alone and signs through the custodian; a door key is
    refused to any release, whatever a grant names (`door-key-never-released`).
- In P5's consumers (D92, D93, D104 to D106):
  - Graphshell's identity from custody attests each session salt and signs through the custody
    identity, so its session keys stay in custody.
  - Isocosm's table binds the device carrier under the label `isocosm-table`. A replica's
    family card goes to version 2 and names the record key by the owner's attestation, the
    key signing in custody; a version 1 card is refused with the invite-again answer, as a
    version 1 contact is (D94).
  - Hocket's grant names `hocket/handoff/v3/` under `acts`: the handoff has used v3 since its
    format moved, and the grant still said v2.
  - Personae's Reticulum, Tucket and Sennet material is read through `derive_secret`, the same
    bytes, so it works over any provider that releases secrets. Sennet's node number is the
    released seed's public half, computed where the seed arrives. Tucket and Sennet seeds are
    released as D106's other station secrets are.
  - Retinue's releases return a `StationKeys` provider: the secrets one release returned, and
    djinn asked to attest and sign for the control and readings keys. A station route's
    `ReadingSigner::sign` can now refuse (`SealError::Refused`), and each reading signed is a
    custody call of its own, on a thread with a fresh connection, as every other station call
    is. The readings key is attested when the route mounts, so an ungranted key refuses there.

- For D108, in Gemot's relay pool:
  - The carriers' labels are `gemot-relay-<pool hex>-service`, `-control` and `-outbound`,
    the pool ID whole in lowercase hex, so a grant can name one pool by the prefix
    `gemot-relay-<pool hex>-`. Precedents: `isocosm-table`, `knot-reader`.
  - The bindings sign under new salts, `gemot/relay/contribution-binding/v2/` and
    `gemot/relay/control-binding/v2/`, each followed by the pool and the enrollment, both
    `acts`; the version 1 salts, whose keys were once released, are not reused. The signed
    message is `gemot/relay/carrier-binding/v2/<role>/` followed by the pool, the enrollment
    and the carrier key.
  - A version 2 contribution or control peer carries `version: 2`, the carrier key and a
    `CarrierBinding`: the signing key's attestation and its 64-byte signature; unknown fields
    are refused. A contribution's binding must name its record's author. A version 1 record
    does not decode, so a pool store already holding one does not project its view and the
    pool is provisioned again, as every carrier key changes anyway.
  - The worker takes its two carriers as `WorkerCarriers`. Its outgoing hello still signs in
    custody under Notochord's session signer, an `acts` salt; `outbound_key_salt` is gone
    from the worker's admission and from the example's configuration, which goes to version 2.
  - The example's configuration gains an optional `device_label`, D97's machine name. Its
    group salt may not begin `gemot/relay/` or equal the session signer. A sample declaration
    ships as `examples/relay-pool/declaration.json`, checked by ostiary's `validate`.

### Found on the way

- *Reported by both lanes, not reproduced:* a fresh dependency resolve of Dramatis fails,
  because the `ssh-agent-lib` fork does not build against `ssh-encoding 0.4.0-rc.2`. The lanes
  build from the primary checkout's existing lockfile. This bears on custody D15.
- The envelope is larger than D9 said. D9's "about 100 lines" was my estimate; `suite.rs` and
  `verify.rs` are 293 lines without comments, and 648 with strict JSON reading, `did:key`, the
  date validator and the errors. The five measures pass at that size.
- insigne now holds two base58 and `did:key` codecs: its own in `key.rs` and `bs58` in
  `document/did_key.rs`. A test shows they agree. Ruled in D16: `bs58` stays.
- No reader outside insigne has read a persona or device document. The cross-check against
  Affinidi's crate covers the proof, not either document's shape.
- The packaged `djinn-grants.json.in` names no device labels, so an installed custodian refuses
  every device key until its owner's grants name some. *No longer so (2026-12-07):* the file is
  gone and the built-in grants in `policy/djinn.rs` name the device purpose under any label.
- No test runs from the client through a door to the custodian; Dramatis has no door server. The
  path is tested in two halves (client to a test host; resident to a served custodian).
- p2mere-core 0.13.0's `Header::verify` answers true outside its own test builds
  (`operation/header.rs:185-194`: "Header was always created by us and has a valid
  signature"). Mere's catchment relied on it to catch a custody signature that was not the
  attested writer's, so that check never refused anything in a shipped build. P4b's signer
  checks the signature itself and catchment now uses it (`3e58165c4`). p2mere is unchanged.
- In Mere, `cargo update -p stickleback` moved insigne and personae to the new Dramatis
  revision and left sporran's lock entry at the old one with its old dependency list, while
  the new source was compiled: `sha2`, `vodozemac` and `zeroize` came up unresolved.
  `cargo update -p sporran` moved the rest.
- In Distillery the same trap has a second place: the nested `crates/athanor` workspace keeps
  its own untracked lock, which on this laptop still held Dramatis `dbdb581f`, Graphshell
  `48eaca16` and an older Genet. The commit hook's `house convergence --manifest
  crates/athanor/Cargo.toml` failed on it (insigne had no `document` feature there), and no
  targeted update could move it past the locked Genet. A fresh resolve of that lock passed.
  The root lock needed `murm-sync` and `gemot` moved too before `c7a794e` itself would build.
- A board fold costs about 64 ms in a debug build once one device has presented documents
  (20 folds in 1.29 s, measured on this laptop; a release build was not measured). The fold
  checks each presented pair twice, once in `directory::presents` and once as the directory
  takes them (`mesh/src/board.rs:395-416`), `MeshStore::board` folds every operation again on
  every call, and a resident asks for the board at least twice a tick. The cost grows with
  the devices on a mesh. Not changed.
- `CustodianMesh` has no test of its own: castellan-client has no scripted custody host a
  dependent crate can stand up. What runs against it is a custodian endpoint nothing listens
  on, which covers the connection and the waiting refusal alone.
- The third stage's lane left 20 string literals in two files with their `\n` escapes turned
  into raw line breaks. They compiled and passed; found by reading the diff and restored.
  The fourth stage's lane found three more in `tests/host_blob_delivery_large.rs` and
  restored them.
- Murm's untracked lock on this laptop held Retinue at a revision without `has_path`, so
  `--features reticulum` did not compile until `cargo update -p retinue`.
- Another session committed twice in Murm's main checkout while the gate was being built
  there, and stashed and restored the lane's edits on the way. The tree was compared with the
  lane's saved patch before the commit, and only the gate's files were staged.
- Moving Murm in Distillery's lock moved Dramatis's and Eidetic's crates with it.
- mere-transport's `bind_stack` test failed twice for the Murm lane while the machine was
  busy ("workers recorded at start", 2 against 4) and not in a quiet run. Not changed.
- A device its persona dropped dials again every 5 seconds and is refused and counted each
  time, so a host's `DoorActivity` receipt repeats on every maintenance pass for as long as
  that device keeps trying. Ruled in D71 and built (Murm `44d6a5c`).

- A retention checkpoint forgets the mesh's devices: the snapshot carries jobs alone
  (`mesh/src/retention.rs:67`) and the board's directory starts empty after one
  (`mesh/src/board.rs:194`), so a device attested or presented only before a checkpoint
  stops resolving. Older than this plan; the door's feed from the board and the run
  journal's admission now lean on that directory. Not changed; a fork for Mark.
- Another session's rename commit in Distillery (`b28429a`) ran `git add -A` and swept in
  the fifth stage's first three parts, then took them out again (`9baf1a5`) while this
  session's commit hook was running. The hook had set the unstaged edits aside and, when
  that commit was stopped, did not put them back; they were restored from the hook's patch
  and compared, byte for byte, with what `b28429a` held. The same session's rename commit
  in Dramatis (`06cfb98`) carried this plan's D71 note.
- `custody_host`'s `a_host_custody_does_not_answer_binds_nothing_and_binds_cleanly_later`
  failed three times in full runs on a busy machine and passed every time alone. It takes
  a free port, lets it go, and binds it three times beside four sibling tests that bind
  ports of their own. Not changed.
- `resident_lifecycle_ticks_maintains_persists_and_closes` failed once for the lane under
  load, at its 3-second window, and passed 10 of 10 alone. The new fold on a retention
  checkpoint is in its path. Not measured further.
- `pandect/src/personal_sync.rs` carries a refusal string with a run of spaces in its
  middle, left by an earlier flattened line continuation. Not changed.
- Until the compute-space mesh took the graph's roster, its door admitted the device's own
  persona and the named ones alone, so three devices of three personas never reconciled
  (Graphshell `inference_automatic`, "attested mesh endpoints did not reconcile"). Found by
  the integration harness once Distillery's fifth stage was taken up.
- Gating the personal graph's lane changes its lane key, so Turnstone's ungated
  `h7_sync_peer` no longer meets Graphshell's host. Turnstone is not cleared for this work and
  was not touched.
- D85's *Read* says a listed seat receives keys only from when it is added. A welcome
  carries every epoch the adder still retains (stickleback `group_session/tests.rs:263`,
  `installed_epochs` equal to the adder's `epoch_count`), so the old seat seating the listed
  seat hands it the device's sealed history too, short of epochs already forgotten. D85
  stands as ruled; the old state kept read-only is a second copy of that history.
- `inference_automatic`'s departure run failed once at its resume assertion
  (`inference_automatic.rs:577`) while four other tests ran beside it, and passed alone: the
  worker is stopped on a token count the run can pass before the stop lands.
- `C:\t\build` holds one full build per workspace path, so every worktree compiles its
  tree again. It reached 674 GB and left 35 GB free on 2026-12-08; 188 GB of builds idle
  a day or more were cleared.
- Knot's seed path first went through stickleback's `Writer::in_process`, a personae
  keypair. Knot's residue test then found the seed in freed blocks: the authoring task's
  frame, and a 616-byte block in the source runs, which sign nothing. A writer made and used
  alone, in a task or a thread, left nothing; HEAD's p2panda key passed. The seed
  path signs with p2panda's key again and holds a cleared seed. The likeliest route is a
  seed copy in dead stack, from the keypair built by value, carried to the heap by a later
  move. Not traced further.
- "This device's documents" are now picked three times: Distillery's
  `this_device_document`, Graphshell's `ListedDevice::documents` and Knot's `listed.rs`.
- Graphshell's `mere-resident` test `declared_applications.rs` stands in for Knot with
  the writer context and says Knot's tests hold the real declaration against it. Knot no
  longer asks for that context. Not changed.
- Knot's `relation_intake` fails three tests on Windows at P4e and at its parent alike: they
  read the Mere store's files while the session holds them locked (OS error 33). Not changed.
- `knot-desktop` did not build after Graphshell `b3fa4ef8` added `source` and `physics` to
  `MereViewModel`; it now sets neither (none, paused), as it behaved before.

## 7. Not verified

- Whether the fleet's machines hold one master or one each. Personal sync's roster holds "paired
  device roots" beside the local master (`mere-resident/src/personal_sync.rs:180-185`), which
  reads as a root per device there.
- The key-agreement inventory is a grep count: Murm 3, Dramatis about 4, Graphshell 3, Turnstone
  1, Knot 1.
- Isocosm, Hocket and Retinue call sites.
- `derive_keypair` call lines (Dramatis 53, Gemot 38, Distillery 33, Graphshell 27, Turnstone 17,
  Murm 16) include inline test modules; which provider backs each was not checked.

## Findings

- 2026-12-22. `CredentialLineage::device_loss_note` (`personae/src/vault.rs`) says "A recovery
  phrase unlocks the vault". Under D109 it does not: it makes a key. The padlock profile's
  reserved `recov` slot is what would unlock a vault. `RecoveryPolicy` in `personae/src/carry`
  names a seed phrase and is only stored and shown; nothing acts on it. Both are for W2. The note's
  text was corrected the same day; `RecoveryPolicy` is as it was.
- 2026-12-09. An attested device's root and its persona are one key, the profile master, so
  an upgrading device's listed seat and its old attested seat stand for the same root. That
  is what lets D85's retirement be read from the lane: once a root's listed seat is a member,
  its attested seat stands for nothing.
- 2026-12-09. The embedded reservoir resolves its persona from the wallet's index
  (`mere-resident/src/embedded_reservoir.rs:214`), which may name a persona other than the
  profile master's. A listed graph takes the master's; where the wallet holds only another,
  the graph stays attested.
- 2026-12-04. Section 2, from a read-only trace of the seven repositories, spot-checked at
  `knot-editor/src/startup.rs:40-129`, `djinn-custodian/src/wallet.rs:44-94`,
  `distillery/crates/mesh/src/remote.rs:196-235` and `mere-resident/src/personal_sync.rs:180-247`.
- 2026-12-04. The plan has no phase that makes a persona document. P2 gives a device its keys
  and P3 reads a replicated document. Between them, something must gather this device's entries
  for the labels in use, merge them with the last verified document, have the master sign, and
  answer the device's tag (D13). An app cannot be handed the master's signature over a document
  it wrote, or it could list a key of its own as the persona's. What custody builds itself, what
  an app may supply, and whether Armillary declares it are forks for Mark.
- 2026-12-04. Most devices do not hold the master: only a wallet's first device is a seed copy;
  the rest are delegated. Section 1's "custody assembles the document ... the master signs it"
  held only for seed copies. Ruled as D17. *Read:* a delegated device does hold a persona wallet
  record, which `device_carrier_key` requires: the enrolment bundle carries `persona_wallets`
  (`sporran/src/wallet_grant/types.rs:119-135`) and installing it saves them
  (`castellan/src/custody/wallet/enroll.rs:106`). *Not run:* P2's tests used two roots that both
  held the persona, none a delegated one. The same bundle is where a persona document could
  reach a new device.
- 2026-12-04. P2 made carrier and author keys. A device's document also lists key-agreement
  keys, and nothing yet makes one on the device. No X25519 code exists in `crates/`; the one
  key-agreement secret custody releases is Reticulum's exchange half, an Ed25519 seed derived
  under a salt (`personae/src/reticulum.rs:171-204`).
- 2026-12-04. **Two things are called a persona, and nothing ties their keys together.**
  - A *vault profile*: a free-text id (`castellan/src/authority/profiles.rs:71-83`) with its own
    master key in the vault. Every app derives, signs and attests from it: `Release`, `Derive`,
    `Sign`, `PublicKey { source: Persona }` (`djinn-custodian/src/host.rs:252-289`). `Sign` with
    `Purpose::Root` is this key and takes consent each time; no production code sends it.
  - A *wallet persona*: a UUID under a wallet whose identity seed (`identity/master.seed`)
    derives a key per persona (`personae/src/carry/mod.rs:489-502`). Epochs, the device roster,
    device grants, pairing, and P2's device keys hang off it
    (`djinn-custodian/src/wallet/device.rs:18-40` refuses `no-persona` without its record).
  - By search across Dramatis, Graphshell, Mere, Knot, Distillery, Turnstone, Gemot, Murm and
    Eidetic: wallet state is created only by fixtures, examples and receipt hosts
    (`ensure_wallet_state`, `bootstrap_wallet_state`); the pairing ticket, response and bundle
    have no caller outside tests, and nothing carries them between machines; refresh sends
    nothing; a station grant is the one production use of the wallet seed
    (`djinn-custodian/src/wallet.rs:114-129`). *Not checked:* what exists on installed machines.
  - What this unsettles: D1's "master key" names neither; D17's "at enrolment, when the two
    machines already talk" describes an exchange that runs only in tests; P2's device keys need
    a wallet record production does not make. Pairing's own notes call its six-digit code "a
    known defect" that "cannot authenticate the exchange" (`sporran/src/wallet_grant/pairing.rs:
    10-21`).
- 2026-12-04. Storage and wire, for whatever builds the documents: public per-persona records
  live under `personas/<id>/` and `identity/` in the wallet root, written through
  `sporran/src/wallet_store/`; `PersonaWalletManifest.public_roots` has no production writer;
  no replication code for public records exists in this repository. A new custody operation
  touches the wire contract, the custodian's admission, core, host and policy, the client's
  call and `admitted_by`, the resident's dispatch, and a `CustodyOperation` in Armillary.
- 2026-12-04. The existing device grant names the machine's one device key as its subject for
  every persona on that machine (`issue_device_grant_set` passes one `holder` and one `DeviceId`
  to each persona's certificate, `personae/src/carry/grant/mod.rs:133-155, 194-216`), so two
  personas' grants seen together link them. D13 and D17
  avoid this in the documents; the grants are unchanged.

- 2026-12-09. **What P5 reaches.** By a search of production code (tests, examples and
  fixtures left out) in Graphshell, Distillery, Turnstone, Murm, Gemot, Mere and Eidetic, a
  sample checked by hand in Graphshell, Murm and Gemot: every key these derive goes through
  `IdentityProvider`, and
  `CustodyIdentity::derive_keypair` answers with a release (`custody_identity.rs:385`), as does
  the resident's `RetainedKeys::capture`. Sites generic over the provider release from custody
  only when their caller hands them custody; Turnstone hands its custody identity to Gemot,
  Mere and Eidetic. Nothing outside Dramatis sends `Operation::Derive` or `CustodyCall::Release`
  itself. About 45 sites, by what the key does:
  - *Signs (an author):* about 25. Gemot 8 (`mere.commons.writer.v1/`,
    `mere.commons.chat.writer.v1/`, `mere.gemot.membership.v1/`, `mere.gemot.objects.v1/`,
    `mere.gemot.standing.writer.v1/`,
    `gemot/catalogue-advertisement/v1/`, the relay's `record_salt`, a pool's device
    attestation); Graphshell 6 (the invitation hello, the WebRTC door's invites and challenges,
    personal inference's writer, `mesh-author` twice); Turnstone 5 (a place's founding key three
    times, its delegation key, the projection endpoint); Murm 2 (a conversation's and a cabal's
    key, with the shared secret as salt); Eidetic 2 (`stickleback/group-key-writer/v1/`, the
    group pre-key identity); Mere 1 (pandect's personal graph writer); Distillery 1
    (`mesh-author` on its derived path).
  - *Carries (a transport identity):* about 16. Graphshell 8 (coop, `mere-cli` twice, remote
    search, the resident projection, the personal graph's attested pairing and host, carriage);
    Turnstone 4 (a place's transport twice, Reticulum destinations, the share reader's endpoint);
    Gemot 2 (a relay device's service key, the outbound key); Distillery 1 (`mesh-author`, the
    same key as its author).
  - *Becomes a data key:* 6. Graphshell 3 (a graph's at-rest storage key, the inference
    journal key twice); Turnstone 3 (the Gemini client certificate's key, a place's sealed
    store, Knot's share reader key). One more, Turnstone's protected catalogue id, uses only the
    public half.
  - *Agrees a key:* Turnstone's Noise static key (`turnstone.commons.noise.v1/`).
  - What this unsettles: D18's rule names two releasable kinds, and the data keys are neither.
    A derived-key attestation names no purpose (`insigne/src/attestation.rs:26-31`), so a
    verifier cannot tell a released carrier from an author; only a device document binds a role.
    The persona-wide carriers put one address on every device of a persona, as D19 found, and
    peers keep some of them (attested pairing, relay pool records, Reticulum destinations).
    Turnstone holds about a dozen of the sites and is not cleared.
  - Turnstone's declaration does not name four salts its code derives under
    (`turnstone/projection-endpoint/`, `turnstone.commons.reticulum.v1/`,
    `turnstone.commons.noise.v1/`, `mere.gemot.standing.writer.v1/`). Not changed.

## Progress

- 2026-12-29: Reading P-384, applying Mere standards-scale D5. Done when insigne
  round-trips a W3C compressed P-384 public key as did:key and as binary tag 5,
  rejects malformed encodings and preserves tags 1 to 4. Mere validates the point
  and verifies the proof. The keys we issue and the signing path stay as they are.

- 2026-12-04. Plan written from custody D17 to D19.
- 2026-12-04. The four forks ruled as persona document D1 to D4.
- 2026-12-04. Both lanes stopped at forks before writing code. D5 to D8 ruled; the proof brief
  written and judged (D9, D10); P1 split into the envelope and the document type.
- 2026-12-04. P2, custodian side, landed: Armillary `f0e22a8` (three declared device-key
  operations and `device_labels`) and Dramatis `6a3559e` (`DeviceKeypair`, `KeyTier::Device`,
  `DeviceAuthor`, three wire operations, admission by label). Tests rerun in both checkouts
  before merging. Not yet built: castellan-client's calls and the resident layer.
- 2026-12-04. The document's shape ruled as D11 to D13, then D14 to D16 (namespace, label form,
  one base58 codec).
- 2026-12-04. Delegated devices found unable to sign; ruled as two documents (D17) and the tag's
  form (D18). The P1b lane, already running, was redirected to build both types.
- 2026-12-04. D16 landed (`26dc885`, merged as `d054715`): insigne writes every `did:key` with
  `bs58`; twelve texts written by the old encoder are pinned and byte-identical. Rerun before
  merging: insigne 15 by default, and with `document` 18, 3, 25, 9, 2 and 7. The lane then
  stopped on the relationship a device's key is listed under; ruled as D19 and the lane resumed.
- 2026-12-04. P1b landed (`3c05fb2`, `e04d0ec`, merged as `2a6255a`): `PersonaDocument` and
  `DeviceDocument` in `insigne::document`, and a second path through the envelope
  (`SignedDocument::check_with`, `sign_with_key`) for a verification method that is not a
  `did:key`. Rerun before merging and again on `main`: persona 11, device 15, resolver 5, and
  the envelope's own 25, 9, 3 and 2 untouched. A device's document signed by another device's
  key is refused (`BadSignature`); a device a newer persona document drops is refused
  (`UnlistedSigner`). The id is checked against a value computed with Python's `uuid`, the
  instrument against RFC 9562 A.4. insigne's tree: 9 by default, 34 with `document`.
- 2026-12-04. P1a landed (`f9149d6`, merged as `d85b18b`): `insigne::document` behind the
  `document` feature. The five measures, rerun in the lane's checkout before merging: the B.3
  example at nine stages (9 tests); the two-way cross-check against `affinidi-data-integrity`
  over 14 documents (3 tests); 25 refusal tests, numbers among them; the twelve "Taming the many
  EdDSAs" vectors, where `verify_strict` accepts vector 3 alone and plain `verify` reproduces the
  README's Dalek row (2 tests). insigne's default tree is unchanged at 10 entries; with
  `document` it holds no Affinidi crate and no tokio, which are test-only.
- 2026-12-04. P2 landed in full (`12367d3`, merged as `24b2f0e`): castellan-client's three calls
  (async and blocking), `DeviceKeyProvider` in personae with `CustodyIdentity::device_keys`, and
  three `ResidentCustody` methods, each admitted against the app's declared device labels. Rerun
  before merging: personae 106, castellan-client 26, resident 21 and `device_keys` 4.
- 2026-12-05. The profile and wallet persona brief written and judged (D21 to D23); D24 to D28
  ruled as the R lane met them. Phase R landed on `main` at `b44f6cd` from lane branch `one-key`
  (`f35755d`): the shared id function, the wallet beside the vault, a record with each profile,
  device certificates signed by the profile master, the id-matches-key refusal, the adopt split
  and the carry. `cargo test --workspace` on the lane tip, rerun by me: 1017 passed, 0 failed,
  3 ignored; the merged tree compiles. Not run: a real OS key store across directories, the
  Unix process tests. Other repositories that call what R removed or changed: Graphshell 17
  files, Knot 2, Retinue 1.
- 2026-12-05. Graphshell and Knot follow phase R, under D30 to D32.
  Graphshell `c4108e27` (29 files, all in `host/ports/mere-resident`): carriage leases are signed
  inside custody by the key derived under `mere.graphshell/carriage-lease-key/v1` (D30), the
  wallet directory comes from the custody host, and fixtures compute their persona from a master.
  `cargo check --workspace --all-targets` clean. `cargo test -p mere-resident`: lib 350 passed and
  2 failed, `tests/all` 69 passed and 7 ignored, `custody_payload` 1, `embedded_reservoir_two_process`
  3, `resident_status` 7. The 2 failures and `tests/personal_facts` are Mere's graph engine
  refusing "an assertion with no asserter"; no run without this change was made to compare.
  Knot `a7c0fef` (6 files): `knot_sync_host` with no persona named takes the one custody has open
  (D32); its argument tests 5 passed, `supervised_evidence` 3 passed with a real child process.
  Not run: the Unix-only suites in both (edited by reading), a real carry on any machine, any
  machine but this laptop. Not built: a custodian policy grant naming the lease salt, without
  which an installed custodian refuses to sign leases, and the lease key's entry in the persona
  document, which waits on publishing. Retinue still does not build.
- 2026-12-07. Publishing's four forks put as cards and ruled (D34 to D37); the phase Pub written
  with done-conditions. *Read for it:* pairing has no caller outside its own crates and tests,
  and its replacement is already ruled (dramatis_repo D16, a QR plus a compared code through
  vodozemac's SAS); no X25519 crate is in the workspace.
- 2026-12-07. Pub built on this laptop, Windows alone. Armillary `36cb620` declares `documents`
  and `publish_device_entries` (ostiary's declaration tests 13 passed). In Dramatis: insigne
  with `document`, 108 passed across nine suites (Pub1); personae's device tests 6 passed, the
  tag pinned to a vector checked apart with Python's `blake3` (Pub2); the custodian's library
  109 passed, five of them new (Pub3, Pub4: unlock signs both documents and a second unlock
  writes no byte; a clock behind signs nothing; entries set, kept, removed and refused whole;
  both documents read while locked); castellan-client with `client` 27 passed and the
  resident's `device_keys` 7 passed against a served custodian, three of them new (Pub5).
  *Not run or not built:* any Linux or Mac machine; an installed custodian; the client's two
  typed calls through a door (their wire shape and admission are tested, and the resident's
  half is); the resident's in-process host's two methods, which compile and have no test; a
  profile switch followed by a read; a second device in a persona document. Djinn's built-in
  grants (`policy/djinn.rs`) name the device purpose under any label and the snapshot, so they
  admit both calls. `x25519-dalek` 3.0.0 is in the lock only through
  Affinidi's test-only crates; `vodozemac` 0.12.0 (2026-12-02) asks for `curve25519-dalek`
  5.1, `x25519-dalek` 3.0 and `ed25519-dalek` 3.0, the family's lines, read from crates.io.
- 2026-12-07. The forks of the key-agreement key and enrolment put as cards and ruled (D38 to
  D41); phases K and E written. *Web, for D38:* docs.rs for vodozemac 0.12.0, its README and
  changelog, and the proposals' pages for MSC4108 (open) and MSC4388 (merged 2026-11-18).
- 2026-12-07. K built on this laptop, Windows alone. Armillary `0e59bfb` declares
  `device_agreement_key`. personae's `DeviceAgreement` is pinned to a vector computed apart in
  Python (`blake3`, then `cryptography`'s X25519) and to RFC 7748 section 6.1's key pair; two
  devices' keys agree on one secret and a third's does not (K1, personae's device tests 8
  passed). `DeviceEntry` carries `agree`; the listed key is the public half of the secret
  custody releases, a label outside the grant and a locked custodian refuse, and two roots
  holding one persona make different keys (K2, K3: the custodian's library 112 passed, three
  of them new). castellan-client with `client` 27 passed and the resident's `device_keys` with
  `in-process-custody` 7 passed against a served custodian, both now asking for the agreement
  key in every refusal case (K4). *Not run:* any Linux or Mac machine; an installed custodian;
  a transport using the key.
- 2026-12-07. E1 and E2 built on this laptop, Windows alone. `sporran::wallet_grant::pairing`
  is the exchange (`PairingOffer`, `PairingAnswer`, `Paired`, `ConfirmedPairing`) over
  vodozemac 0.12.0's `Sas`; `derive_remote_auth_pairing_material`, the typed code and
  `PairedRemoteAuthGrantSpec` are gone. Its nine tests: one code and one wrapping key on both
  sides; a revealed key that is not the committed one and a ticket changed on the way both fail
  the commitment; a changed response and a machine in the middle give different codes; expiry,
  another ticket's messages and schema version 1 refuse; the MAC passes only its own bytes
  between its own two machines; the commitment recomputed apart (sporran's library 76 passed).
  castellan issues with `issue_remote_auth_device_grant_for_pairing` and installs with
  `install_remote_auth_pairing_bundle`, each taking only a `ConfirmedPairing`; `_from_pairing`
  and `_from_ticket` are gone and their tests run on the new flow. An abandoned, refused or
  expired pairing and a revoked device leave the first machine's wallet byte for byte, a
  changed, foreign or over-wide bundle leaves the second machine's, each with a control that
  does write (castellan with `wallet,test-support`: library 204 passed, `wallet_authority` 6).
  *Found:* a second machine with no wallet seed cannot seal a kept wrapping key, so it keeps
  none and a grant re-sent after a rotation cannot be opened there yet (P3's). Graphshell's
  `host/ports/mere-resident/tests/all/carriage_commissioning.rs` calls the removed
  `issue_remote_auth_device_grant_from_pairing` in two tests and will not compile against
  this commit. *Not run:* any Linux or Mac machine; E3 to E6.
- 2026-12-08. Two forks put as cards and ruled: the pairing deadline (D42), and Graphshell's
  two commissioning tests, which Mark cleared me to move in that one file ("I move the two
  tests (Recommended)").
- 2026-12-08. D42, E3's documents and E4's profile built on this laptop, Windows alone.
  *D42:* `pair_by_ms` on the ticket, among its terms; a response, a reveal, an issue and an
  install after it are each refused, with a control (sporran's pairing tests 9 passed,
  castellan's library 208).
  *E3:* `publish::enrol` lists a second machine's tag and key in the persona document and
  refuses a tag that is this machine's or is listed under another key; `adopt_persona` stores
  a carried persona document only if it verifies, is the ticket's persona's and lists this
  machine under its own key, keeps a newer stored one (D36), and signs this machine's device
  document under whichever stands. Three tests on bare roots, each refusal leaving no file
  (the custodian's document tests 9 passed). `enrol` and `install` themselves, which read the
  device identity and borrow the master, wait for E5's two custodians.
  *E4:* castellan's `ProfileMaster`, the stored form, `roster::enroll_profile` and the
  authority's `enroll_profile` and `holds_master` (four new tests: both kinds round trip in
  all three storages, a held master's stored bytes are unchanged, an open profile without a
  master names its persona and refuses to derive or attest, each shadowing enrolment is
  refused). The custodian's publishing takes a `Signer` that is the master or its public key
  alone. *Not run:* a custodian opened on a profile without a master; that is E5's test.
  *Found:* `system_clock` slept out the second on one clock and read another, so the second
  had sometimes not turned and the next document was refused as not newer (one failure in
  six runs of the resident's `device_keys`). It now looks again until the second turns.
  Gates: the custodian's library 115 passed, castellan with `wallet,test-support` 208, 3 and
  6, the resident with `in-process-custody` 17, 1 and 7, castellan-client with `client` 27.
  *Not run:* any Linux or Mac machine; E5, E6.
- 2026-12-08. One fork put as a card and ruled: who asks the owner to confirm a pairing (D43).
  Graphshell's follow-on to E1 and E2 (its two commissioning tests, and two readers of a
  profile's master that E4 changed, cleared as "Fix both lines (Recommended)") is written and
  not landed: `host/` does not resolve on this laptop while another session's staged manifests
  ask `genet-presenter` for a feature its pushed main lacks. The patch is kept at
  `Code\testing\graphshell\2026-12-08_pairing_tests.patch`.
- 2026-12-08. E5 built on this laptop, Windows alone. custody-wire carries
  `Operation::Pairing { step }` and `Answer::Pairing { message, code }`; sporran's four
  pairing messages become canonical CBOR bytes (`PairingMessage`); castellan gains
  `enrollable` beside `enroll_profile`; the custodian holds the pairing (`host/pairing.rs`),
  with its wallet acts (`wallet/pairing.rs`) and its admission (`core/pairing.rs`).
  Three tests, each on two custodians with temporary roots and a prompting consent mode
  (`tests/pairing_tests.rs`):
  - An enrolment end to end, the test carrying the bytes. Both custodians raise a petition at
    confirm and it names the code; a second pairing while one is open is refused; a changed
    bundle and a taken profile id are each refused with no file changed (control: the install
    that follows changes files). The second machine then holds the first's persona document,
    which lists both; its device document verifies through it; the first's roster lists it;
    its epoch key equals the first's. Switched to, the enrolled profile is the open persona:
    a master derivation and a pairing `open` refuse `no-master`, a carrier key answers,
    published entries are signed under the unchanged persona document, and a relock leaves
    that document as it came. This is the custodian proof E3 and E4 waited for.
  - Refusals: no wallet grant, locked, scopes no persona grants, a deadline already past,
    every later step with no pairing, a ticket for a persona whose master is here, a response
    to another ticket and a reveal that is not the committed key (each spends the pairing: the
    true message is then out of turn), a lock, and a deadline that passes while held.
  - A code the custodian does not hold is refused with no petition; a denied petition leaves
    the pairing open; cancelled, both wallets are byte-unchanged; a profile switch drops it.
  Gates: the custodian's library 118 passed, custody-wire 13, sporran 76, castellan with
  `wallet,test-support` 208, 3 and 6; the workspace, castellan-client with `client` and the
  resident with `in-process-custody` compile.
  *Seen in a run, not asserted:* a first machine with no device identity of its own enrols a
  second and its persona document lists the second alone.
  *Not run:* any Linux or Mac machine; a real consent prompt (polkit, Windows Hello, the Mac
  dialog) showing the code, since the tests decide the petition through the test mechanism;
  E6.
- 2026-12-08. E6 built on this laptop, Windows alone. Armillary's ostiary declares the seven
  pairing operations (`5e87269`, 39 tests). castellan-client carries `CustodyCall::Pairing`
  and `CustodyAnswer::Pairing` with `pairing` on both clients (two tests: each step is its
  own operation, round trips and prints no message; a step is admitted only when declared
  and granted). The resident answers it through its custody host; the remote host sends the
  custodian's `Pairing` operation. One test, `tests/pairing.rs`: two residents, each to its
  own served custodian over its pipe, carry an enrolment between them. A step the
  application did not declare is refused before custody; a wrong code comes back as the
  custodian's `pairing-code` with nobody asked; each custodian's mechanism is then asked
  once and what it shows names `pairing-confirm` and the code; the second machine ends with
  the persona's document listing it, its own device document under that, and the enrolled
  profile beside its own. Gates: castellan-client with `client` 29 passed, the resident with
  `in-process-custody` 17, 1, 7, 4, 1, 1 and 1, the workspace compiles. Phase E is built.
  *Not run:* any Linux or Mac machine; a real consent prompt; Djinn's screens for the QR and
  the code and the carrying of the bytes, which are Graphshell's (D40).
- 2026-12-08. Graphshell's follow-on to E1, E2 and E4 landed on its `main` as `c75060fd`, in
  one commit with Mere's asserter change, made by the session on the M4. *Checked here:* the
  diff of its three files has the patch id of the kept patch (`b14628a7`). Its lock takes
  Dramatis `d0191f4`, before E5; Graphshell against E5 and E6 is not compiled.
- 2026-12-08. P3 assessed and its four forks ruled as cards (D44 to D47); P3 written in four
  parts. A newer persona document reaching an enrolled machine follows D40's pattern (custody
  reads, an app carries) and is mine to be judged, in P3c.
- 2026-12-08. P3a built on this laptop, Windows alone: `insigne::document::directory`
  (`Directory`, `Taken`, `Unlisted`, `Listed`), `PersonaError::PersonaNotHeld`. Six tests
  (`tests/document_directory.rs`): an author resolves to its device, label, carrier key,
  agreement key and service, and a carrier is admitted; a newer persona document without a
  device ends its answers, with an earlier one and a same-second one as controls; a device
  listed under another key leaves; a device document needs its persona document, a forged one
  lists nothing, and the later one stands; a key two personas list answers nobody by key alone
  and each when named, with the answer before the claim as control; a key two devices of one
  persona list answers nobody. Gates: insigne with `document`, all targets, 25, 3, 17, 6, 15,
  25, 5, 9, 2 and 7 passed. *Not run:* any Linux or Mac machine; any consumer.
- 2026-12-08. P3b built in Murm (`11f673f`), on this laptop, Windows alone:
  `transport::directory` (`route`, `route_of`, `dial`, `admit`, `admit_of`, `ListedDevice`,
  `Refused`), `Transport::learn_address` on the trait and in the iroh, I2P and memory
  transports, `MemoryTransport::mesh`. Seven tests: two devices of one persona are each dialed
  by their own author key and each admits the dialler; a newer persona document without one
  ends its dial and refuses its session, the other as control; an unlisted carrier and an
  unauthenticated session are refused; a key two personas list is dialed and admitted only by
  name; an address naming another peer stops the dial; an author with no carrier key is not
  routed; a loopback iroh endpoint is dialed at the ticket its document published. Gates: the
  transport crate with `directory` 75 (1 ignored), 1 and 2; mere-comms 28, murm 71, murm-holder
  8, murm-resolve 7, murm-sync 40, 1, 10 and 7, murm's `session_lane` 9; Murm's hooks. insigne
  re-exports `Uuid` for it (`d398c7d`). *Not run:* any Linux or Mac machine; I2P's
  `learn_address` (no SAM session in tests); any consumer.
- 2026-12-08. P3c built on this laptop, Windows alone. Wire: `Operation::TakePersonaDocument`,
  `Answer::DocumentTaken`. Custodian: `wallet::documents::take_persona` and
  `lists_this_machine`, `HostCustody::take_persona_document`. Armillary declares
  `take_persona_document` (`e9dd86a`). Client: `CustodyCall::TakePersonaDocument`,
  `CustodyAnswer::DocumentTaken`, `take_persona_document` on both clients. Resident: the host
  trait's `take_persona_document`, in the remote and in-process hosts. Tests: in the custodian
  (`take_document_tests.rs`), an enrolled second machine refuses a changed document and one for
  a persona it holds no document for, with no file changed; leaves an earlier one out; stores a
  later one listing a third device, with its own device document still verifying under it;
  stores a later one without itself, is told so, and then refuses to publish
  (`device-not-listed`); takes one while locked; the first machine takes the same one; and an
  application without the snapshot grant is refused as reading is. In the client, the call
  round trips and names its operation. In the resident (`tests/device_keys.rs`), through a
  served custodian: undeclared is refused before custody; an earlier one is kept; a changed one
  comes back `document-invalid`; a later one stands and reads back; a locked custodian answers
  `persona-not-held`, not locked. Gates: custody-wire 13, the custodian 120, castellan-client
  with `client` 30, the resident with `in-process-custody` 17, 1, 9, 4, 1, 1 and 1, castellan
  with `wallet,test-support` 208, 3 and 6. *Not run:* any Linux or Mac machine; a grant whose
  consent prompts; any app carrying a document between machines.
- 2026-12-08. P3d assessed; its three forks ruled as cards (D48 to D50).
- 2026-12-08. P4 assessed against Distillery `c7a794e`, Graphshell `e6b59400`, Mere
  `a1f9ea883`, Knot `c6e0aca`, Eidetic `e88e616` and Murm; its five forks ruled as cards (D51
  to D55) and P4 written in five parts.
- 2026-12-08. P4c, first stage, built in Distillery (`3afe2ed`, merged as `0a367ce`), by one
  lane in the main checkout and checked there before the commit, on this laptop, Windows
  alone. The mesh crate: `MeshAuthor` (`author.rs`) on every authoring path in `wire.rs`,
  `sync.rs` and `remote.rs`, over `stickleback::sign_elsewhere`; `MeshExt.persona`;
  `MeshEvent::DevicePresented`, checked by the store and folded by the board;
  `DeviceDirectory` answering for attested and listed devices (`master_of`, `carrier_of`,
  `author_of_carrier`); remote admission by carrier key. The distillery crate: call sites
  alone. Tests: a legacy operation keeps its bytes; a refusal or a wrong signature signs
  nothing; two devices of one persona author at once and a second store resolves both;
  presented documents are refused with each of the four codes; a listed device answering as
  its author is refused as client and as server, beside the unchanged master test; the
  directory survives serde and the fold does not depend on arrival order; a device a later
  persona document drops stops resolving. Gates: mesh 134 and 3, with `admitted-ingress` 135
  and 3; distillery lib 34 and its integration tests; with `remote,inference-stages` 86, 1
  and 5. *Not built in it:* the transport still binds the author key, the headless host
  still reads a seed, nothing presents documents in production, and
  `probe/remote-fixture` was edited and not built. The same day the next stage's four forks
  were ruled as cards (D56 to D59). T-PC's Dramatis checkout was brought current (235
  commits; its two dirty files were already upstream in `05183e8`).
- 2026-12-09. Graphshell's listed half of P4d built (`e9e145ea`, `b6210f6a`, `42dcd046`,
  `8e238b98`, `3300a717`, `4ad74de7`), over dramatis-resident's `ResidentDeviceKeys`
  (Dramatis `4b9b907`), on this laptop, Windows alone. *Pieces:* `sync/listed_device.rs`,
  this device as a graph's listed writer and D84's mark; `sync/graph_seats.rs`, which root a
  seat stands for (D78, D83, D85); `GraphKeyGroup::open_listed` (D79) and `open_existing`;
  `PersonalSyncHost::open_listed` and `open_listed_with_blob_custody`, binding the carrier
  key, writing as the listed writer, presenting the documents (D73) and offering them at the
  door; the old seat seating the listed one and retiring (D85); `ListedCustody` through
  `personal_sync::start`, Djinn and the embedded reservoir (D84, D87); pairing facts by
  carrier key and listed pre-key (D80); the journal signed by the graph's author key with a
  one-byte authority (D76, D86). The two forks were put as cards and ruled (D86, D87). Tests:
  a graph opens attested until custody holds its persona, then listed and marked, and a
  locked custody refuses it rather than falling back; each graph has its own label and keys;
  an attested owner seats a listed device off the lane alone; an attested owner and a listed
  sibling get past each other's door, admit each other's nodes, key the sibling and read
  each other's sealed nodes; a sole device upgraded keeps reading what it sealed attested,
  with its old seat removed and its old state kept; listed pairing facts name the carrier
  key and the listed seat; a listed journal writer stands for the persona its documents
  name. Gates: mere-resident with all features, lib `sync::` and `resident_inference::` 98,
  `pairing::` 8, `test resident_status` 7, `test all inference_automatic` 1; default and all
  features check with tests and bins. *Not run:* a real custodian; Linux or Mac; wasm;
  Turnstone; two real machines.
- 2026-12-09. P4d, the personal graph's door for attested devices, built in Mere
  (`1f690374b`, `20f43b54e`) and Graphshell (`15fbfd0f`), with a fix in Distillery
  (`e6c4e4d`), on this laptop, Windows alone. *Mere:* `personal_graph_proof` and
  `personal_graph_proof_admits` (pandect `personal_sync/door.rs`); `SyncRoster::subjects`.
  *Graphshell:* `sync/personal_door.rs`; the graph's lane joins gated and the run journal
  joins behind the same gate; `set_roster` hands the door the roster under the replica's lock
  and judges the graph's lane and each following lane again; a graph's compute-space mesh
  takes the graph's roster at its door, as it changes, beside the lane's new
  `accept_personas`; `redial_ceiling_secs`; Distillery's fifth stage taken up
  (`bind_resident`'s accepted personas, `PersonaRunJournal::new`'s mesh author, persona and
  writers, `RunExt.persona`). The shared test fixtures' trainer half moved to its own file,
  unchanged, to stay under the line ceiling. Rebased onto another session's `3c6289b2` and
  `532dfb65`, which had taken up Distillery `d9a1076`'s door with an empty accepted set.
  *Distillery:* an attested resident's bind no longer goes through the blocking helper,
  which tokio refuses inside a `LocalSet`, where Graphshell's resident tests bind. Tests: a
  rostered device's attestation admits its key, and another persona, peer, graph, bytes
  that are not one and an oversize proof are refused; a persona the roster does not admit is
  refused at the door and nothing it wrote arrives, then gets in once admitted while the
  host runs; a following lane is told once and the same roster tells nobody; an attested
  resident binds inside a `LocalSet`, failing with the old call. Gates: mere-resident with
  all features, lib 375 and the integration harness 77 (14 ignored), after the rebase;
  distillery lib and `transport_residue`. *Not run:* a real custodian; Linux or Mac; wasm;
  Turnstone.
- 2026-12-08. D81 and D82 built in Mere (`e913b4c3d`), on this laptop, Windows alone.
  `personal_sync/drops.rs`: `keyless`, the key-agreement read a device runs before it holds
  a key, leaves out what the projection leaves out a dropped writer, judging over every
  stored operation's header links; `refused`, an operation the projection's check refuses
  is left out and named under the refusal's code, and the projection goes on. Tests: a
  dropped device's pre-key from after its drop is not read and one from before is; a sealed
  presentation stored without a key is left out under `sealed-presentation` once the key
  arrives, and the operation after it folds. Gates: pandect with `personal-sync` lib 140
  and its integration tests, and with default features, 288 in all, none failed. The same
  day two forks were put as cards and ruled: when a graph goes listed (D84) and an
  upgrading device's old seat (D85).
- 2026-12-08. D77's first build replaced (D83) and the listed seat built in stickleback
  (Eidetic `9aa9c7d`), on this laptop, Windows alone. D81, D82 and D83 ruled as cards; asked
  whether coming forks were weighty or clear, Mark chose that cards go on wire formats,
  security and what a user sees, and near-clear forks are built and recorded as mine to be
  judged. Tests: an attested pre-key keeps its bytes; a listed pre-key names its writer and
  persona and survives a restart; a writer that cannot sign, or signs wrongly, or names no
  persona makes no seat; changing the persona, group, author, signature or seat is refused;
  the two forms do not mix; a listed pre-key registers only under the persona given; two
  listed devices of one persona and an attested device create, update and read one group.
  Gates: stickleback lib 116, with `directory` 119. One run of `object_stream`'s
  `one_deadline_covers_progressive_reads_eof_and_write_shutdown` failed at its timing assertion
  and passed twice alone.
- 2026-12-08. P4d, Graphshell's half, assessed against Graphshell `709adf50`, Distillery
  `f1a610b`, Mere `4b1552734`, Eidetic `600c58a`. Four forks put as cards and ruled (D77 to
  D80). *Read:* personal sync takes everything from one `IdentityProvider`: the transport
  key and the writer (`personal_sync_host.rs:211, 224`), the key group's pre-key and its
  storage key (`graph_keys.rs:96, 115`), the reader root (`:381`), the pairing offer
  (`pairing.rs:159-187`) and the graph's journal (`resident_inference/personal.rs:170-175`).
  The resident's Distillery mesh author is master-derived keys released by the custodian
  (`resident.rs:63-87`). *Run:* the host lock moved to the new heads and
  `cargo check -p mere-resident --all-targets` stops at two errors in the library,
  `resident_distillery.rs:585` (the bind's new argument) and `:1100` (`redial_ceiling`);
  what lies behind them is not yet seen. Turnstone constructs `PersonalGraphEvent` in two
  files and was not compiled.
- 2026-12-08. P4d, Mere's half, built in Eidetic (`600c58a`) and Mere (`4b1552734`), on this
  laptop, Windows alone. D72 to D76 ruled as cards first. *Eidetic:* `stickleback::Writer`
  and `stickleback::presents`, moved from Distillery's mesh. Gates: stickleback 109 and,
  with `directory`, its 8 writer tests. *Mere:* by one lane in the main checkout, read
  there before its commit. `personal_sync/listed.rs`, `writers.rs`, `drops.rs`,
  `authoring.rs`; `PersonalGraphExt.persona`, `PresentDevice`,
  `personal_graph_device_label`, `GraphWriters` and `graph_writers`, `left_out`,
  `for_writer` and `present`, several local device names. Tests: attested and legacy
  headers keep their hashes; two listed devices of one persona fold one graph; an
  attested and a listed device assert as one persona; each refusal by its code (a log
  that opens without a presentation, another graph's label, the `mesh` label, a persona
  outside the roster, another author's device document, a sealed presentation, a persona
  beside an attestation); a sealed operation by a listed writer waits for the key; a
  dropped device's operations stay up to the drop and a replica fed in another order
  folds the same graph and the same `left_out`; a device listed again is kept from its
  own presentation; the directory answers without a key; a refused signature writes
  nothing; presenting is idempotent until a text changes. Gates: pandect with
  `personal-sync` lib 138 and its integration tests, and with default features 122, 284
  in all, none failed. *Not run:* the wasm check (stickleback does not build for wasm32
  and pandect compiles personal sync off it); a real custodian; any Linux or Mac machine.
  *Now broken until Graphshell's half:* any exhaustive match or struct literal over the
  new variants and fields in Graphshell and Turnstone.
- 2026-12-08. P4c, fifth stage, built in Distillery (`f1a610b`), by one lane in the main
  checkout, read there before its commit, on this laptop, Windows alone. D68 to D71
  ruled as cards first; D71's dialler landed in Murm (`44d6a5c`). `mesh/src/watch.rs`,
  `writers.rs`, `sync/follow.rs`; `inference/durable/admission.rs`, `signing.rs`,
  `lane.rs`; the journal's constructor takes the mesh author, the persona and the
  writers, and its `join` takes the gate; `ResidentSettings.redial_ceiling`. Tests: a
  presentation the store takes directly closes a dropped session; the handle equals the
  board's directory and a dropped device stops answering; a header naming no persona
  keeps its bytes; a refused signature writes nothing; two devices of one persona read
  each other's runs; an attested and a listed writer read each other; a writer of
  another persona gets no session and is refused; an unlisted writer is refused, then
  admitted once its documents arrive, with no restart; a dropped device loses its journal
  session with its mesh session; the redial ceiling reaches the gate, default and set.
  Gates: mesh with `admitted-ingress` 144 and 3; distillery with default features, 324
  with the mesh's; with `remote,inference-stages` 21 binaries, 151, none failed. *Not
  run:* a real custodian; any Linux or Mac machine; `probe/remote-fixture`. *Still broken
  until P4d's Graphshell half:* Graphshell's resident, now also on the journal's
  constructor, its `join` and `ResidentSettings`' new field.
- 2026-12-08. P4c, fourth stage, built in Murm (`6520c4c`) and Distillery (`d9a1076`), by
  one lane in each main checkout, each read, corrected and extended there before its commit,
  on this laptop, Windows alone. D64 to D67 ruled as cards first; the custodian's two lines
  gained the did:key (Dramatis `b0b2fce`). *Murm:* `sync/src/space/gate.rs` (`SpaceGate`,
  `DocumentGate`); `JoinedSpace::join_gated` and `rejudge`; the door on a bare stream with a
  second kind of frame for a proof (`transport/src/directory/door.rs`); the accepting end's
  door in `host.rs` under a cap of 16, the dialling end's in `lane.rs`; two counts on
  `SyncStatus`. Tests: two gated ends of one persona converge both ways, in memory and over
  loopback iroh; a persona the rule does not accept gets no session; a gated end and an
  ungated end never meet; documents that do not list the proved key are refused; a proof is
  admitted only when the judge accepts it for the proved key; a device dropped by a
  document the app learns, or by one that arrives at the door, is closed and refused; an end
  that offers nothing is cut at the wait; a session over the cap at a host's doors is turned
  away in under half the wait, and with the cap lifted that test fails. *Distillery:*
  `mesh/src/gate.rs` (`Accepted`, `mesh_gate`, the attestation as a proof, the board feeding
  the gate); `SyncedMesh::join_gated`; the bind functions take the opener's rule and always
  join gated; `installed/door.rs`, the offer cell in `presence.rs`; `accept_personas`, the
  listening line and `--check`; the `DoorActivity` receipt. Tests: the five custody-host
  tests on the gated mesh; a host of another persona gets nothing either way, the refusal
  is counted and reported, and with each rule changed to accept the other both jobs cross;
  an attested and a listed host of one persona converge; an attested host under another
  master is refused; a dropped device's session closes as its persona's newer document is
  presented, nothing more reaches it, its next door is refused, and after the host restarts
  on the same store it is refused at the door again; a gate fed the board alone refuses a
  device the board knows is dropped and admits it from the board before the drop; a
  did:key is taken and hex refused by name. Gates, Murm: murm-sync with `reticulum,i2p` lib
  40 and its suites (space gate 10, stream sync 10, sync lane 8, space converge 5, live sync
  3, space join 3); mere-transport with `directory` 80; the workspace check. Gates,
  Distillery: mesh with `admitted-ingress` 141 and 3; distillery lib 43 and its integration
  tests, default (gated mesh 4, custody host 5) and with `custodian,seed-identity` (gated
  mesh 5, large delivery 2); with `remote,inference-stages` 98; the all-features check;
  clippy. *Not run:* a real custodian at any point; any Linux or Mac machine; the door over
  Reticulum or I2P (memory and loopback iroh alone); `probe/remote-fixture`. *Still broken
  until P4d:* Graphshell's resident, now also on the bind functions' new argument and on
  any exhaustive match over `ResidentReceipt`.
- 2026-12-08. P4c, third stage, built in Distillery (`415dbe5`), by one lane in the main
  checkout, then read, corrected and extended there before the commit, on this laptop,
  Windows alone. `mesh_custody.rs` with `mesh_custody/custodian.rs`; `InstalledAuthority`
  opens over a master or over custody; `persona_mesh_id` in the mesh crate; `presence.rs`;
  the headless host's two identity sources in `mesh_host/app/`; `mesh_host/earned.rs` (D61);
  `start_when_custody_answers` (D62). D61 to D63 ruled as cards on the way. Tests, over an
  in-process custody with a lock a test turns: two listed devices of one persona, neither
  holding the master, name one mesh, bind their carrier keys and exchange operations and a
  blob; a locked custody refuses each signature, the host goes on, and it authors and
  presents again at unlock; a locked custody binds nothing, a refused presentation closes
  the host, and the same root and port bind afterwards; a run that finishes while locked is
  refused twice, kept, and committed at unlock; the same with the clock moved ten heartbeats
  on is dropped as a lost lease; a custodian endpoint nothing listens on is a waiting
  refusal, the host is still asking after two refusals, and exits at once with
  `wait_for_custody = false`. Gates: mesh with `admitted-ingress` 136 and 3; distillery lib 42
  and its integration tests, default and with `custodian,seed-identity` (custody host 5,
  absent custodian 1); with `remote,inference-stages` 97, 1 and 5; the all-features check;
  clippy; building the host without `custodian` is refused by name. *Not run:* a real custodian at any point (the
  declaration's grant, the publish of the `mesh` entry, a signature through
  `sign_elsewhere`, `--check`, the wait through a lock rather than an absence); any Linux or
  Mac machine. *Still broken until P4d:* Graphshell's resident, as after the second stage.
- 2026-12-08. P4c, second stage, built in Distillery (`547b76e`), by one lane in the main
  checkout and checked there before the commit, on this laptop, Windows alone.
  `mesh_host/carrier.rs`; blob sources are every known device at its carrier key; the stage
  service, its discovery and the automatic planner resolve the author behind a connected
  carrier and wait for the board to list their own; `MeshHost::new` and `StagePlanner::new`
  take a `MeshAuthor`; mesh gains a `fixtures` feature for the tests. Tests, with listed
  devices whose author and carrier keys differ: the helper agrees with the mesh crate's
  lookup and gives an unlisted author no carrier; a blob is fetched from a listed poster at
  its carrier over iroh (the lane saw it fail when sources were pointed at author keys); a
  listed client's claim is admitted on its carrier and refused on its author; a service whose
  transport is not its author's carrier admits nothing; a planner dials a listed peer only
  once its own author is listed. Gates: mesh with `admitted-ingress` 135 and 3; distillery lib
  36 and its integration tests; with `remote,inference-stages` 91, 1 and 5; the all-features
  check. Castellan-client gained `documents` and `publish_device_entries` on the custody
  identity (Dramatis `90a630b`, 32 tests) for the next stage. D60 ruled as a card. *Left
  broken until P4d:* Graphshell's resident builds `StagePlanner` and `MeshHost` with the
  old signatures and will not compile against this Distillery once its lock moves.
- 2026-12-08. P4b built in Eidetic (`4d255cc`, merged as `2ec8bf4`) and Mere (`3e58165c4`),
  on this laptop, Windows alone. stickleback: `sign_elsewhere` and `SigningRefusal`
  (`signer.rs`); `NamesPersona`; behind the new `directory` feature, `listed_writer`,
  `operation_writer`, `ListedWriter`, `WriterUnlisted` (`writer/listed.rs`). Tests: a
  signature made elsewhere gives the header the key itself would, byte for byte, asked once;
  a refusal, another key's signature and a writer that is no key each give no header; a
  writer binds to the persona its operation names, on the right device and label, waits
  while unlisted, binds to nobody unnamed, is `ByAnother` under another persona's name
  whether or not that persona is held, and still answers by name when a second persona lists
  its key; a writer one persona lists twice is contested. Catchment's replica signing uses
  `sign_elsewhere`. Gates: stickleback 106 and 5, with `directory` 108 and 5; Eidetic's
  workspace checks; catchment with `replication` 21, 5 and 6; both repos' hooks. *Not run:*
  any Linux or Mac machine; a signature from a real custodian; any consumer of the lookup.
- 2026-12-08. P4a built in Murm (`edbe9ce`), on this laptop, Windows alone:
  `transport::directory::door` (`Presented`, `DoorLimits`, `DoorError`, `send_presented`,
  `read_presented`, `take_presented`, `accept_at_door`, `dial_at_door`). Four tests on the
  memory transport: a machine the acceptor never saw is admitted on its documents, with the
  empty directory refusing it first as control, and each end then routes the other's author;
  a persona not accepted is refused with nothing kept and the dialler hears a closed stream;
  another carrier presenting the same documents, a changed persona or device document, a
  device document under a persona not presented, a device the held later document dropped
  and an unauthenticated session are each refused, with the right carrier admitted as
  control; a silent, closed, oversized, other-version or non-UTF-8 end stays outside. Gates:
  the transport crate's library with `directory` 79 (1 ignored); Murm's hooks. *Not run:* any
  Linux or Mac machine; the door over iroh, I2P or Reticulum; any consumer.
- 2026-12-08. P3d built on this laptop, Windows alone. personae: `rotation` on the persona's
  wallet manifest, `document_tags` on a roster device record. sporran:
  `wallet_grant::refresh` (`RemoteAuthRefresh`, its sealed body, seal, open, encode, decode).
  castellan: the second machine keeps its wrapping key at pairing install
  (`keep_wrapping_key`); the first records the tag when it issues the pairing's grant and
  counts a rotation when it revokes; `make_remote_auth_refresh`,
  `check_remote_auth_refresh`, `install_remote_auth_refresh`; `revoked_document_tags`. Wire:
  `Operation::MakeRefresh`, `InstallRefresh`, `Answer::Refresh`, `Refreshed`. Custodian:
  `wallet::refresh`, `HostCustody::make_refresh` and `install_refresh`; a rebuilt persona
  document leaves out revoked tags; `revoke_device` republishes. Armillary declares
  `make_refresh` and `install_refresh` (`add5759`). Client: `CustodyCall::MakeRefresh` and
  `InstallRefresh`, `CustodyAnswer::Refresh` and `Refreshed`, `make_refresh` and
  `install_refresh` on both clients. Resident: the host trait's two, in the remote host.
  Tests: in sporran, a refresh opens for its device and survives its carried bytes; another
  device, key, persona or byte does not open; a wrapped epoch does not open as a refresh. In
  castellan, a refresh with no rotation behind it is refused; a revocation counts and names
  the tag; a revoked device gets none; another device's and a changed one are refused; its own
  is checked with no write, installed, and the earlier epoch stays staged; it is refused when
  taken again and after a later rotation; a machine that kept no key takes none. In the
  custodian (`refresh_tests.rs`), three machines: revoking the third answers
  `persona_document: signed` and the first's document drops its tag; the second still reads
  under the old epoch key, refuses an early, a foreign, a changed and a cut refresh with no
  file changed, takes its own and reads under the new key with the first's document; a replay
  is `refresh-not-newer`; locked, neither end answers; the first's next unlock does not list
  the third again. In the client, the calls round trip and name their operations. In the
  resident (`tests/pairing.rs`), three residents each to a served custodian: an undeclared
  call is refused before custody; the revocation unlists the third; a refresh for it is
  `device-revoked`; the third cannot open the second's; the second installs it (count 1,
  stored, listed) and holds the first's document; a replay is `refresh-not-newer`. Gates:
  personae 92 and 1, sporran 79, custody-wire 13, the custodian 121 and 1, castellan with
  `wallet,test-support` 210, 3 and 6, castellan-client with `client` 31, the resident with
  `in-process-custody` 17, 1, 9, 4, 1, 2 and 1. *Found:* the custodian test's changed-refresh
  case first flipped a raw byte of the encoded message and failed on its second run, since byte
  fields encode as CBOR arrays and a flipped byte can break the encoding before the seal is
  tried; it now flips a sealed byte. *Not run:* any Linux or Mac machine; a real consent
  prompt; any app carrying a refresh between machines; a device enrolled for two personas; a
  machine enrolled before this change.
- 2026-12-09. P4e built in Knot (`8801e8d`), on this laptop, Windows alone. knot-sync:
  authoring takes a seed, signed with p2panda's key as before, or a stickleback `Writer`
  (`AsSigner`); the store admits listed authors beside named writers (`admit_listed`,
  `admits`), lists the authors it holds logs for (`authors`), and joins gated (`join_gated`).
  knot-editor: `listed.rs`
  (`KnotDevice`, from custody under `knot`, publishing its entry when unlisted);
  `PersonalVaultKeys` holds the vault key and the device; the declaration; the endpoint,
  capture and composition retention carry a writer; the sync host binds the carrier, joins at
  the gated door, adopts earlier writers once, and pairs carriers. Tests: two listed devices of
  one persona, each naming only its own author and an earlier writer, sync at the gated door;
  the other device's author is admitted by the documents and never named, and the earlier
  writer's log is read. A rotated author is refused and its successor admitted. Settings adopt
  earlier writers once. The supervised child takes its keys from custody under `knot` and
  serves evidence at its carrier. In the custodian, revoking a third machine rotates the
  epoch and leaves both remaining machines' `knot` author keys as they were. Gates:
  knot-editor lib 129; listed tests 2; knot-sync, knot-desktop (466) and every Knot
  integration test but `relation_intake`, whose three storage-reading tests fail at the parent
  commit too; `knot_residue` clean; djinn-custodian `refresh_tests` 1; the Knot workspace
  checked whole and each crate alone. *Not run:* a real djinn; a device upgraded with real
  earlier logs; any second machine; Linux or Mac.
- 2026-12-09. P5 assessed against Dramatis `32daf38`, Graphshell, Distillery, Turnstone,
  Murm, Gemot, Mere and Eidetic as of that day (the finding "What P5 reaches"); its three forks
  ruled as cards (D91 to D93).
- 2026-12-09. P5 built in part, on this laptop, Windows alone; D94 to D96 ruled as cards.
  Signing where the key is kept: Dramatis `d85aad6` (sign and give secrets without a
  keypair), `c9efecc` (notochord's hello), `759c50b` (kept keys sign and are never handed
  out, D95), `b0fcf2e` (a release prints its salts, never its keys); Eidetic `19740b3`
  (stickleback's `DerivedKey`) and `543b7f5` (an edition log signed elsewhere, byte-identical
  to one signed in process); Gemot `f6e7ed5`; Murm `4c18232`; Mere `5c04c1d81` (pandect's
  personal graph writer). Graphshell: `8b5a60d8` (personal sync opens listed only; data keys
  are released secrets), `845fa3d3` (D95), `add3a6eb` (contact v2 on device carriers, version
  1 refused, D94), `58e4cff6` (carriage binds a per-graph device carrier, D96), `2525779a`
  (mere-cli's WebRTC door signs through the shared identity). Turnstone: `edb3cd59` (a place's
  founding and delegation keys sign through the provider; its sealed store opens with a
  released secret; co-op on the device carrier) and `f952d85e` (the place transport and a
  place graph's Reticulum destination are device carriers per place; clip editions sign in
  custody; the endpoint's subject is a public key; the declaration's clip and endpoint salts
  are `acts`). Gates: Turnstone's lib tests 1738 passed with `peers`, and 1736 passed and 5
  failed with `place-reticulum` too: two catalogue lane tests that pass alone, and two
  Reticulum worker tests that time out with either carrier and had not compiled under that
  feature before; stickleback's edition tests 9 passed; mere-cli's tests passed.
  *Not built:* custody refusing every keypair and the secret declaration (D92, D93). They
  wait on: the mesh author (`mere-resident/src/resident.rs:282`,
  `resident_distillery.rs:498`, Distillery's `installed.rs:338-371`), whose discovery packet
  proves its author by attestation (`resident_inference/mesh_discovery.rs:31-92`); the
  Reticulum contact's Noise key, still attested (`place/worker/reticulum_graph.rs:113-131`);
  and Knot's share reader key (`share_reader_service.rs:150-170`), which D93 lists as a data
  key but which is the reader's transport identity and a ticket's recipient. `HeldRelease`,
  `from_released` and `CustodyIdentity`'s held keypairs stay until those go. *Found:* on a
  persona's first machine no production call mints a device identity (custody mints one
  only for a call that names a device label, `djinn-custodian/src/wallet.rs:97-107`; only
  pairing's answer and Knot's sync setting name one), so co-op invitations, carriage and a
  place's transport answer `no-device-identity` there. *Not run:* any Linux or Mac machine; an
  installed custodian; a real djinn.

- 2026-12-09, later. P5 built further, on this laptop, Windows alone; D97 to D104 ruled as
  cards. A machine's name: Dramatis `5220818`, `3bbd02c`, `6ab3d02` (a custody client and
  both resident hosts carry the app's device label; a missing device identity is answered
  "set the app's device label"), Mere `651a51314` (pandect's application setting), Graphshell
  `378ee517` and Turnstone `6bf35b42` (each app's setting names it, D97). Knot's share reader
  key is the device carrier under `knot-reader`: Knot `d0e6069`, Turnstone `26e2fe0f` (D100).
  Mesh retention: Distillery `c0e86c8` (retired checkpoint authorities validate stored
  checkpoints only; a checkpoint keeps the device directory as version 2, D102, D103) and
  `3a287a7` (custody calls block on a thread of their own inside a runtime). The resident's
  Distillery lane on the device's `mesh` keys in custody, with compute discovery version 2:
  Graphshell `bb26ec4b`, and Dramatis `e19d447` (djinn may attest `mesh-author`, to name a
  store's retired authority once) (D98, D102). A Reticulum contact carries the persona's and
  the device's documents; its Noise key is the carrier listed under `reticulum`: Graphshell
  `23cc50f8`, Turnstone `0730a2b2` (D99, D101); Graphshell `8e7640e9` and Turnstone's fixtures take D103's snapshot. Gates: mere-mesh 146 and every
  Distillery test with all features; mere-resident's lib (372) and integration tests,
  graphshell-host (187) and mere-cli; the three-device automatic inference test on custody
  keys with `inference-stages`; djinn-custodian's lib (121); Turnstone's lib with `peers` (1739) and its Reticulum worker tests with `place-reticulum`. *Found:* Knot
  names a first machine `knot` (`knot_endpoint.rs:544`) and its receipt `dr-c-receipt`
  (`startup.rs:580`), so whichever runs first names it; Turnstone's
  `place_workers_catch_up_offline_graph_edits_over_reticulum_without_iroh` times out after
  its siblings and passes alone, at the parent commit too. A `place-reticulum-graph.json`
  written before D101 is refused and its contacts are exchanged again. *Not built:* step 7,
  custody refusing every keypair (D92, D93), with the moves in Hocket, Woodshed, Isocosm and
  the station keys' repos (D104). *Not run:* any Linux or Mac machine; an installed
  custodian; a real djinn; a mesh store holding a checkpoint from an older build.

- 2026-12-09, night. P5's step 7 built, on this laptop, Windows alone; D105 to D107 ruled as
  cards. Custody: Dramatis `45c1047` (a release answers secret bytes alone with the root's
  public key, wire version 3; release and signing exclusive per salt; the custodian keeps the
  door keys and signs for djinn, D107; djinn's dead grants pruned), `cc18493` (`secrets` read
  where `salts` was, D105), `8194106` (station material from `derive_secret`, D106), Armillary
  `0590614d` (D105). Consumers: Graphshell `141ceff3`, Turnstone `4c26b75f` (its declaration
  gains sign, which its custody signatures already needed), Isocosm `69abdc2c`, Woodshed
  `ea17f9b5` (Woodshed's seal key a secret, Hocket's handoff signed in custody), Retinue
  `89ebbc03527` (D106). Gates: the Dramatis workspace and dramatis-resident with every feature;
  ostiary; graphshell-door, mere-resident's lib and integration tests and mere-cli; Turnstone's
  identity tests (76); Isocosm's workspace, isocosm-genet's 67 among them; woodshed-core,
  woodshed-genet, hocket-project and hocket-genet (97); station-custody, station-route and
  signalman-desktop but one test, below. *Found:* Isocosm did not build against Graphshell since
  D94 (`InvitationTerms.salt` was gone). Retinue's station-custody test wallet still issued
  grants from a seed, behind Dramatis `d7843b3`; it now issues through providers. A fresh
  resolve put murm at two revisions in Isocosm and eidetic at two in Woodshed and Signalman;
  each was brought to one. Signalman's
  `keyboard_reaches_and_activates_all_six_sections_without_losing_devices` fails before and
  after: Retinue `0b4f8173adb` put the Mere button ahead of Appearance in the title bar and the
  test still expects Appearance first. *Question:* Gemot's relay pool (an example binary)
  captures its control carrier, worker service key and outbound key as keypairs from custody and
  derives its group sealing key as one, all of which custody now refuses; moving them to device
  carriers changes the pool's control-peer and contribution bindings, a wire format.
  Distillery's attested way, the mesh author keypair in process, is reached only by the receipt
  host, tests and the `seed-identity` feature, off by default, as D52 left it; djinn takes the
  custody way, so it is not a question. Mien's `persona_keypair` and Commons' seed writers
  remain public with no production caller. *Not run:* any Linux or Mac machine (Graphshell's
  unix-only `custodian_client` tests aside, below); an installed custodian; a real djinn; a
  commissioned station. *Looked back, 2026-12-10:* on T-PC (Fedora) Graphshell's unix-only
  `custodian_client` tests compile at `141ceff3`, and all 9 fail at setup:
  `tests/custodian_fixture/mod.rs:88` still grants `credentials`, which Dramatis `d881518`
  refuses by name, so they have not run since 2026-12-06.
  *Rechecked 2026-12-12:* on T-PC all ten Graphshell `custodian_client`
  tests passed after removing the obsolete fixture grant, declaring and
  granting the delegation operation and separating signing from release.
  The undeclared and overlapping requests were refused. A Djinn process
  against a synthetic custodian also followed lock and unlock and opened
  no local vault. The first run had an overlong socket name; the next
  passed its assertions but dropped the run without finishing it. After
  adding the final check, the process test and the run both passed.
  Fresh owner startup without a sealed wallet store is a separate case:
  see [custody H0a](2026-10-28_custody_plan.md#h0a-one-padlock-for-the-wallet-and-vaults-migration-for-review-2026-12-13).

- 2026-12-10. D108 built in Gemot, on this laptop, Windows alone: Gemot `15346ee`. The relay
  worker's service, control and outbound keys are device carriers under per-pool labels; a
  contribution and a control peer go to version 2, each binding its carrier by the owner's
  signature made in custody, and a version 1 record is refused; relay targets admit the
  outgoing leg with `BoundChannelApplicationProof`; the group sealing key is a released
  secret. The relay-pool example takes no keypair from custody. Gates: gemot's lib (134, 3
  live I2P tests ignored) and integration tests with `relay-pool-i2p`, four new binding tests
  among them; the relay-pool example's tests (7) and its build with `relay-pool-runner`;
  `house convergence`; clippy and the line ceiling at the commit. *Found:* Gemot's lock held
  castellan-client at `c9efecc1` with an ostiary from before D105, caught by the sample
  declaration's test; a fresh resolve brought dramatis and eidetic each to one revision. No
  Gemot code authors a contribution outside tests, and only the contributing device's custody
  makes its service carrier, so whatever provisions a contribution needs that key from the
  device; before, any holder of the persona could derive it. One set of carriers per pool
  means an enrollment withdrawn and enrolled again from one machine keeps its keys. Of the
  `derive_keypair` calls the production survey listed, none is production: constitution and
  delegation `sync` are `#[cfg(test)] mod sync`, `lane_coexistence` is `#[cfg(test)]`, and
  records' and Mien's `sync.rs` carry `#![cfg(test)]`; every other library call sits in a test
  module, and the `moot-peer` and `author-offline-publication` examples run on seeded
  in-memory providers. Nothing was ported. *Not run:* the live I2P tests; an installed
  custodian or a real djinn granting the sample declaration; any Linux or Mac machine.

- 2026-12-22. W1 built in personae (`recovery_phrase`, behind the `recovery-phrase` feature) and W5
  in insigne (`document::root`, with `Directory::take_root`), on this laptop. Nothing calls either
  yet: custody makes no persona with words, and no vault or wallet is touched.
- 2026-12-22. W2 and W3 built in castellan, and W4's refusals in the custodian, on this laptop, in
  tests on temporary vaults and wallets only: words make a persona; the same words on an empty
  vault bring back its `did:key` and document id under a new root; a peer holding the newer record
  refuses the old root's document, and the old machine stops publishing. *Not run:* an installed
  custodian; any Linux or Mac machine.
- 2026-12-22. The persona document carries its root record, and making and restoring are reachable
  through custody: two operations in Armillary (`7af3193`), one in the custodian, and the
  resident's window calls, whose only implementation is the tests'. A persona made from words pairs
  a second machine, and that machine drops the old root once it takes the document made under a
  restored one. On temporary vaults and wallets only. *Not run:* an installed custodian; an
  existing app against the new status; any Linux or Mac machine.
- 2026-12-23. The 12 words are usable from the identity pane, and W6's readers are changed: the pane's
  two buttons (`ad0e4f4`), Djinn's windows and Graphshell's readers (`8bb0529e`), Distillery
  (`a9661a7`), Knot (`c939c87`) and Turnstone (`77681348`). Murm (`04d1795`), Eidetic (`2ee7795`)
  and Mere (`bea6f7b`) needed a test each and no change. In Knot and Turnstone only code that asks
  a live custodian changed, so neither has a test for a persona under a root, which W6 asks for.
  Link unlocking in Djinn, and key cards and link reading in Turnstone, landed while this was in
  hand and named the persona by its root; they were changed with the rest. An installed Djinn from
  before this change cannot read the pane's new declaration. *Not run:* an installed custodian; the
  windows themselves, on any system; any Linux or Mac machine.

## Sources

- https://www.w3.org/TR/cid-1.0/
- https://www.w3.org/TR/vc-di-eddsa/
- https://www.w3.org/TR/vc-data-integrity/
- https://identity.foundation/didwebvh/v1.0/ (fetched for D19; D1 wrote before it could be)
- https://www.rfc-editor.org/rfc/rfc9562
- https://www.w3.org/standards/history/did-1.1/
- https://docs.rs/ssi/latest/ssi/
- https://github.com/spruceid/ssi
- https://github.com/affinidi/affinidi-tdk-rs
- https://crates.io/crates/affinidi-data-integrity
- https://crates.io/crates/affinidi-did-common
- https://w3c-ccg.github.io/did-key-spec/
- https://identity.foundation/peer-did-method-spec/
- https://web.plc.directory/spec/v0.1/did-plc
- https://github.com/pubky/pkarr
- https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki (2026-12-22)
- https://github.com/satoshilabs/slips/blob/master/slip-0010.md (2026-12-22)
- https://github.com/trezor/python-mnemonic/blob/master/vectors.json (2026-12-22)
- https://identity.foundation/didwebvh/v1.0/ and https://trustoverip.github.io/kswg-keri-specification
  (2026-12-22, from search results; the specifications were not read)
