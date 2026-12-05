# The persona document and a carrier key per device

**Status:** 2026-12-04: plan. Nothing is built. Four forks are open (section 6); no phase starts
before the forks it names are ruled.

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
| Author (writer) | log operations | per fork F4 | never (D18) |
| Carrier | binds a transport, is the peer's address | one per device per persona (D19) | yes, to the transport (D18) |
| Key agreement | Noise static, Reticulum, I2P, group sealing | per carrier or per purpose | yes (D18) |

The **persona document** is the one record that relates them. It is a controlled identifier
document (W3C Controlled Identifiers v1.0, the format a DID document uses), signed by the master
with a Data Integrity proof, cryptosuite `eddsa-jcs-2022`. *Web:* both are W3C Recommendations of
15 May 2025; DID v1.1 itself is a Candidate Recommendation of 5 March 2026.

Illustrative, not compile-ready:

```json
{
  "id": "<persona identifier, fork F1>",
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
   one. How "newer" is decided belongs to fork F1.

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
- **Epoch rotation.** Device-bound keys derive from the epoch secret (`wallet.rs:54-70`), so a
  rotation changes them and the document must be reissued in the same step.
- **One author on two devices.** Distillery's and personal sync's author keys are persona-wide;
  two devices appending under one author race the log position (`mesh/src/sync.rs:122`). D19 rules
  carrier keys only; author keys are fork F4.
- **Old records.** Operations already signed carry `DerivedKeyAttestation`; they stay readable.

## 5. Phases

Each is a feature target; a phase names the forks it waits on.

**P1. The persona document** (F1, F2). Done when: a document with author, carrier and
key-agreement entries for two devices round-trips; the published `eddsa-jcs-2022` test vectors
pass; a document with a bad proof, a key under both `assertionMethod` and `authentication`, or one
carrier key on two devices is refused, each by its own test.

**P2. A device's carrier key from custody** (F3). Done when: two custody roots holding one persona
yield different carrier keys and the same author key or keys (per F4); the returned type is a
`CarrierKeypair`; a locked custodian refuses it.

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

## 6. Forks for Mark

- **F1. How the document is found and updated** (the DID method). *Memory:* `did:key` fixes its
  document to one key and cannot list devices; `did:peer` variant 4 carries the document in the
  identifier, so adding a device changes the identifier; `did:web` and its kin need a web host.
  A document replicated in our own log under the master's key is a standard format with a lookup
  of ours. Needs the specs read before it is put.
- **F2. Whose types and proof code.** *Web:* SpruceID `ssi` 0.16.0 (2026-04-16, Apache-2.0, one
  Trail of Bits review in 2022) exports a DID `Document`; whether it implements `eddsa-jcs-2022`
  and `Multikey` offline was not confirmed. Affinidi's `affinidi-tdk-rs` (Apache-2.0) lists a
  data-integrity crate with both EdDSA suites. The third option is serde types of ours against
  the Recommendation, with JCS and Ed25519 from maintained crates and the published vectors as the
  measure. Needs the crates' source and dependency trees read before it is put.
- **F3. Where a device's carrier key comes from.** Custody's device-bound epoch derivation, which
  Knot uses; a personae salt carrying a device id, as Gemot and the station salts do; or a key
  made on the device and only listed. Three mechanisms exist today for one job.
- **F4. Whether author keys are per device.** Knot and Gemot: per device. Distillery and personal
  sync: one per persona.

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

## Sources

- https://www.w3.org/TR/cid-1.0/
- https://www.w3.org/TR/vc-di-eddsa/
- https://www.w3.org/standards/history/did-1.1/
- https://docs.rs/ssi/latest/ssi/
- https://github.com/spruceid/ssi
- https://github.com/affinidi/affinidi-tdk-rs
