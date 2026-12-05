# The persona document and a carrier key per device

**Status:** 2026-12-04: plan. Nothing is built. The four forks are ruled (section 6, persona
document D1 to D4); what is still open is listed under them.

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
  "id": "did:key:z6Mk<master key>",
  "verificationMethod": [
    { "id": "#author-mesh", "type": "Multikey", "controller": "<id>", "publicKeyMultibase": "z6Mk…" },
    { "id": "#carrier-<device>", "type": "Multikey", "controller": "<id>", "publicKeyMultibase": "z6Mk…" },
    { "id": "#agree-<device>", "type": "Multikey", "controller": "<id>", "publicKeyMultibase": "z6LS…" }
  ],
  "assertionMethod": ["#author-mesh"],
  "authentication": ["#carrier-<device>"],
  "keyAgreement": ["#agree-<device>"],
  "service": [
    { "id": "#iroh-<device>", "type": "<carrier name>", "serviceEndpoint": "<carrier address>" }
  ],
  "proof": { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022",
             "verificationMethod": "<master key>", "proofPurpose": "assertionMethod", "proofValue": "z…" }
}
```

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

**P1. The persona document** (D1, D2). Done when: a document under a `did:key` id with author,
carrier and key-agreement entries for two devices round-trips through the Affinidi types; its
`eddsa-jcs-2022` proof is made through the library's `Signer` with the master held by custody,
and verifies from the raw master key with no resolver; the W3C `eddsa-jcs-2022` test vectors
pass; a document with a bad proof, a key under both `assertionMethod` and `authentication`, or one
carrier key on two devices is refused, each by its own test; the build resolves and
`house convergence` passes with the Affinidi crates in the tree.

**P2. A device's keys from custody** (D3, D4). Done when: two custody roots holding one persona
yield different carrier keys and different author keys; neither root can produce the other's;
the carrier key is returned as a `CarrierKeypair` and the author key is never returned; a locked
custodian refuses both.

**P3. Resolution.** Done when: given an author key and a replicated document, a peer dials the
right device; given a newer document without that device, it stops; a carrier key absent from
every verified document is refused at admission.

**P4. The consumers split** (Distillery, Graphshell with Mere, Knot). Done when, in each: no
transport is built from a key that signs operations; the sites in section 3 read the document; two
devices of one persona run at once and exchange operations; each repo's existing remote and sync
tests pass.

**P5. The signing rule on the wire.** Done when: `Derive` and `release` refuse every purpose
other than carrier and key agreement, with a test per refused purpose; no production caller in
Dramatis, Graphshell, Distillery, Knot, Turnstone, Murm or Gemot obtains an author keypair.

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

### Under review: the proof code (D2)

The P1 lane stopped before writing code: `affinidi-data-integrity` 0.10.0 always pulls tokio
through `affinidi-secrets-resolver` 0.7.0, its signing call is async, and the `document` feature
would take insigne from 8 crates to 124. *Measured:* SpruceID `ssi` 0.16 with Ed25519-only
features resolves to 334 crates including tokio, hyper, reqwest and rustls, and its source has no
`eddsa-jcs-2022`. Thin code of ours against the Recommendation was put as the recommendation.
Mark: "This is a big deal, no? You need to make a doc and research thoroughly the spec and the
gap in the ecosystem for 1 to get approval." D2 stands and P1 waits until that document is
judged.

### Choices of mine, to be judged

Not rulings. Each is what the P2 lane was briefed to build.
- A device key is `blake3::derive_key(context, device_seed ‖ persona id ‖ label length ‖ label)`,
  contexts `dramatis.device.carrier.v1` and `dramatis.device.author.v1`.
- A carrier key takes a label too, so two processes on one machine never bind one key; a single
  endpoint per device is then one fixed label.
- A machine with no device identity is treated as epoch-key release treats it today; an author
  signature is size-capped and consented as `SignDerived` is.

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

- 2026-12-04. Section 2, from a read-only trace of the seven repositories, spot-checked at
  `knot-editor/src/startup.rs:40-129`, `djinn-custodian/src/wallet.rs:44-94`,
  `distillery/crates/mesh/src/remote.rs:196-235` and `mere-resident/src/personal_sync.rs:180-247`.

## Progress

- 2026-12-04. Plan written from custody D17 to D19.
- 2026-12-04. The four forks ruled as persona document D1 to D4.

## Sources

- https://www.w3.org/TR/cid-1.0/
- https://www.w3.org/TR/vc-di-eddsa/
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
