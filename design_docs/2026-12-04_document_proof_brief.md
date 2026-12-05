# The persona document's proof: the spec, the Rust ecosystem, and code of our own

**Status:** 2026-12-04: judged the same day. Mark took option C, "Ours, on five measures", and
"Own id, did:key as controller" for section 6 (persona document D9 and D10). Nothing is built. Asked for when thin code of our
own was put as the recommendation for the persona document's proof: "This is a big deal, no? You
need to make a doc and research thoroughly the spec and the gap in the ecosystem for 1 to get
approval." Until it is judged, persona document D2 (the Affinidi crates) stands and phase P1 of
`2026-12-04_persona_document_plan.md` waits.

**The question.** The persona document is signed with the W3C Data Integrity cryptosuite
`eddsa-jcs-2022`. Whose code makes and checks that proof: Affinidi's library, a newer small
crate, or about a hundred lines of ours over maintained primitives?

**Evidence classes.** *Spec*: read in the published text on 2026-12-04, section given. *Read*:
seen in crate source in the local cargo registry. *Measured*: counted here with `cargo tree`.
*Web*: crates.io, GitHub or docs.rs on 2026-12-04. *Inferred*: a reading, to be judged. Sources
at the foot.

---

## 1. What the spec requires

The suite is defined in "Data Integrity EdDSA Cryptosuites v1.0" §3.3 (W3C Recommendation, 15 May
2025), on top of "Verifiable Credential Data Integrity 1.0" and RFC 8785 (JCS). Seven
algorithms, 35 steps. *Spec.*

**Signing (Create Proof, 8 steps).** Copy the proof options; copy the document's `@context` into
them if it has one; canonicalize the options with JCS; canonicalize the document with JCS;
SHA-256 each; concatenate **options hash first, then document hash** (64 bytes); sign those bytes
with pure Ed25519; write the 64-byte signature as base58-btc multibase (`z…`) into `proofValue`.

**Verifying (Verify Proof, 9 steps).** Remove `proof` from the document; take the proof without
`proofValue` as the options; decode `proofValue`; if the options carry `@context`, the
document's `@context` must begin with the same values in the same order, else fail; recompute
the 64 bytes exactly as above; verify the signature under the key the proof names.

**Checks the suite itself makes.** `type` must be `DataIntegrityProof` and `cryptosuite`
`eddsa-jcs-2022`; `created`, if present, must be a valid XML Schema datetime; the public key is a
Multikey, base58-btc of the two bytes `0xed01` followed by 32 key bytes, and "any other encoding
MUST NOT be allowed".

**Checks the verifier owes outside the suite** (Data Integrity §4.4, Controlled Identifiers
§3.3). `type`, `verificationMethod` and `proofPurpose` must be present; the proof purpose must be
the one expected; `domain` and `challenge` must match if expected; the key must be fetched by
the "Retrieve Verification Method" algorithm, which checks that the method's `id` and
`controller` match and that the key is listed under the relationship the purpose names. A proof
array or `previousProof` brings the proof-set rules.

**JCS (RFC 8785).** Property names sorted by UTF-16 code units, recursively; no whitespace;
strings escaped one fixed way; numbers serialized as ECMAScript does; duplicate property names
forbidden; lone surrogates, NaN and Infinity are errors; output UTF-8.

**Ed25519.** The suite says "a significant number of libraries do not achieve these security
levels, due to missing input validity checks", and recommends testing the library against the
"Taming the many EdDSAs" vectors (§4.1, non-normative). RFC 8032 requires rejecting a signature
whose scalar is out of range; without it signatures are malleable (§8.4).

**The one worked example** (appendix B.3) gives the key pair, the unsigned document, both
canonical forms, both hashes, the concatenated hash data, the signature in hex and the
`proofValue`. Ed25519 is deterministic, so a correct signer reproduces the signature byte for
byte. It exercises no number, no non-ASCII text, no escape, no `domain`, `challenge`, `expires`
or proof array.

## 2. What can go wrong

*Inferred*, from the texts' own warnings.

**Loud: the worked example or another implementation catches it.** Hash order swapped;
`proofValue` left in the options or `@context` left out; wrong Multikey prefix or alphabet; the
wrong Ed25519 variant; canonical-form errors on ASCII fields.

**Silent: a wrong implementation still round-trips with itself, or accepts what it should
refuse.**

| Failure | Who carries it under a library | Under code of ours |
|---|---|---|
| JCS numbers, non-ASCII ordering, escapes, surrogates | the JCS crate | the same JCS crate |
| Duplicate JSON keys accepted | the JCS crate (errors since 0.4) and our parser | the same |
| `@context` prefix check skipped | library | ours |
| `type` / `cryptosuite` check wrong | library | ours |
| `created` not validated | library | ours |
| Multikey prefix or 34-byte length unchecked | library | ours |
| Non-strict Ed25519 verify (malleable or small-order) | library's choice of call | our choice of call |
| base58 leading zeros | library | the base58 crate |
| Key not bound to the signer (id, controller, relationship) | **ours**: the library verifies from a raw key | ours |
| Proof purpose, domain, challenge, expiry | **ours** to ask for | ours |
| Proof arrays, `previousProof` | library | ours, by refusing them |

Six rows move from a library to us; the two that matter most for a forged document are ours
under every option.

## 3. The Rust ecosystem

| Implementation | State | Sign / verify | Tree | Notes |
|---|---|---|---|---|
| `affinidi-data-integrity` 0.10.0 | 2026-12-02, 191k downloads, Apache-2.0, Affinidi | async sign; **sync** verify from raw key bytes | 122 crates, tokio always | calls `verify_strict`; no audit; one advisory, fixed |
| `ssi` 0.16 (SpruceID) | 2026-04-16, Apache-2.0, audited 2022 | async both | 214 (data-integrity alone) to 452 | **no `eddsa-jcs-2022`**; non-strict Ed25519 verify |
| `vta-signing` 0.1.2 (OpenVTC) | created 2026-11-23, 6k downloads, Apache-2.0 | sync, "no async code, no I/O" | 69 crates, no tokio | two weeks old; strict verify unconfirmed |
| `didwebvh-rs` 0.8.6 (DIF) | 2026-12-04, 199k downloads | wraps Affinidi | 164, tokio | no signature code of its own |
| `trust-tasks-proof` 0.45.1 | 129k downloads | wraps Affinidi | with tokio | |
| long tail (about ten crates) | single maintainers, under 6k downloads each | varies | | not assessed |

*Web, Read, Measured.*

**Affinidi in depth.** *Read.*
- The JCS sign-and-verify path is roughly 550 lines, of which the envelope is about 100
  (`hashing_jcs` is 7 lines; `verify_proof_internal` 99, shared with the RDF suite).
- It needs `affinidi-secrets-resolver` for two types in its public API and for signing; the
  verify path does no I/O and needs no runtime. The dependency is not optional and the resolver
  uses `tokio::time::timeout`, so tokio cannot be compiled out. No open issue or pull request
  asks for that.
- 31 releases in six months, four of them breaking minors; 0.9.0 and 0.10.0 are "coordinated
  breaking releases" where "a crate that mixes two generations does not compile".
- Advisory GHSA-vxhf-955f-34c3 (moderate): the multi-proof threshold counted one signer twice.
  Fixed in 0.8.1 within the day the fix was opened. It does not touch single-proof verify.

**Outside Rust.** Digital Bazaar's JavaScript suite is 103 lines in its main file; ACA-Py's
Python one is 205. *Web.* That is the independent size of the envelope.

**The W3C test suite.** It runs only against HTTP services that issue and verify Verifiable
Credentials. For `eddsa-jcs-2022` it has 12 assertions, all of which check that fields exist and
decode; none checks a signature and none sends a verifier a tampered input (the verifier tests
were moved to `tests/deprecated/` in 2024). Of five listed implementations three issue
correctly, and one of those three is refused by the other two's verifiers. No Rust
implementation is listed. *Spec.* Passing it would show little.

## 4. The gap

Rust has one maintained `eddsa-jcs-2022` implementation with real users, Affinidi's, and every
other serious crate wraps it. Its verify path is already what we need (synchronous, raw key,
strict), but it cannot be taken without tokio and about 115 more crates, in every crate of ours
that checks a document, and its API has broken four times in six months. The one runtime-free
alternative is two weeks old. No implementation has an audit, and W3C's own suite does not test
the property that matters.

## 5. The options, and what each commits to

**A. Affinidi as shipped** (D2 as ruled).
- No envelope code of ours. Six silent rows of §2 are theirs.
- 122 crates and tokio wherever a document is signed or checked, Eidetic's stickleback included.
  *Not verified:* whether that tree builds for the wasm targets the stack ships.
- Tracking a 0.x API that breaks about every six weeks.
- Signing is async, so custody's signer runs it on a runtime (custody already has tokio).

**B. `vta-signing`.**
- Synchronous and small, and by a contributor to Affinidi's crate.
- Two weeks old, 6k downloads, strictness unconfirmed, no track record. Taking it is trusting
  one person's hundred lines over ours, with less ability to test their intent.

**C. Code of ours over maintained primitives.**
- About 100 lines of envelope in `insigne`, synchronous: `serde_json_canonicalizer` (the JCS
  crate Affinidi, `didwebvh-rs` and `vta-signing` all use; it runs the RFC 8785 test data),
  `ed25519-dalek` 3 `verify_strict`, `sha2`, `multibase` or `bs58`. No cryptographic primitive
  and no canonicalization is ours.
- Six silent rows of §2 become ours to get right and to keep right as errata land.
- No outside review, which is also true of A and B.

**The measures C would be judged by**, each a test in the repository:
1. The B.3 example at five points: both canonical forms, both hashes, the hash data, the
   signature bytes from the example's secret key, and the `proofValue`.
2. Cross-verification both ways against `affinidi-data-integrity` as a test-only dependency:
   documents we sign verify there, documents it signs verify here, over generated documents that
   include non-ASCII text and escapes. Nothing of Affinidi's ships.
3. One refusal test per silent row: a changed document; a changed proof option; a `@context`
   that does not begin with the proof's; duplicate keys; a wrong Multikey prefix and a wrong
   length; a signature with an out-of-range scalar; a small-order key; a `proofValue` in another
   base; a wrong `type` or `cryptosuite`; an invalid `created`; a proof array.
4. Any JSON number in a persona document is refused, so JCS's number rules are never reached.
5. The "Taming the many EdDSAs" vectors against the verify call we use.

If any of 1, 2 or 5 cannot be made to pass, C is withdrawn and A stands.

## 6. A second finding: the document's shape (persona document D1)

D1 ruled that the persona's identifier is `did:key` of its master key and that our signed
document carries that same `id`. *Spec:* Controlled Identifiers §3.3 finds a key by dereferencing
the `id`; for a `did:key` that yields the one-key document generated from the key, never ours.
§2.1.1: "Dereferencing the canonical URL MUST return the current authoritative controlled
identifier document." *Inferred:* a verifier that follows the standard would ignore our device
list, so D1's shape is our own format wearing a standard one's name. Options:
- **Its own `id`, the `did:key` as controller.** The document gets an identifier of its own;
  `controller` is the master's `did:key`; the proof names `did:key…#…` as its verification
  method, which standard retrieval resolves with no lookup. The persona is still the `did:key`.
- **A Verifiable Credential.** The master's `did:key` is the issuer and the device list is the
  credential's subject, the exact shape of the spec's worked example and of W3C's test suite.
  More tools read it; the VC data model comes with it.
- **As ruled**, knowing it is not what the standard describes.

Two more facts from the same texts. *Spec.*
- `did:key` has no rotation: on compromise "the attacker gains permanent control over that
  identity", and long-lived use is recommended only with "high confidence in hardware isolation".
- Controlled Identifiers §4.2.1 has an application inject a context into a document that has
  none, which would change the signed bytes. The document should always carry its `@context`.

## 7. Not verified

- `vta-signing`'s verify call and key type.
- Whether the Affinidi tree builds for wasm targets.
- The date the Affinidi advisory was reported, so its time to fix.
- The languages of the W3C-listed implementations; `identity_iota`, `credibil`, `didkit`,
  `atrium` and `pkarr` were not checked for a suite of their own.
- In the specs: Data Integrity §5.1 to 5.5 and appendix A; Controlled Identifiers §2.3 and 5.4
  to 5.7; the "Taming the many EdDSAs" paper and its vectors; RFC 7493.
- Step numbers were rebuilt from item order after the pages were stripped to text.

## Sources

- https://www.w3.org/TR/vc-di-eddsa/
- https://www.w3.org/TR/vc-data-integrity/
- https://www.w3.org/TR/cid-1.0/
- https://www.rfc-editor.org/rfc/rfc8785
- https://www.rfc-editor.org/rfc/rfc8032
- https://w3c-ccg.github.io/did-key-spec/
- https://github.com/w3c/vc-di-eddsa-test-suite
- https://w3c.github.io/vc-di-eddsa-test-suite/
- https://crates.io/crates/affinidi-data-integrity
- https://github.com/affinidi/affinidi-tdk-rs
- https://crates.io/crates/vta-signing
- https://crates.io/crates/didwebvh-rs
- https://crates.io/crates/ssi
- https://crates.io/crates/serde_json_canonicalizer
- https://github.com/digitalbazaar/eddsa-jcs-2022-cryptosuite
