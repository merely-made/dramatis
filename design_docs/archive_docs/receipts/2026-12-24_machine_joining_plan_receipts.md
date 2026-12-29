# Machine joining: receipts

Checks for the [machine joining plan](../../2026-12-24_machine_joining_plan.md).

## 2026-12-28, J3, Windows

- O-PC, `Code/repos` main. Reconciled 3 Mere, 8 Graphshell and 19 Turnstone paths from the
  handoff. Since the handoff bases, 2, 35 and 13 upstream commits respectively, none touching
  those paths. Bases after fast-forward: Mere `9f85453f8`, Graphshell `359da0cd7`, Turnstone
  `16b386b6`. Dramatis base `17add36`. Ordinary checkout targets, two build jobs per Cargo run.
- Mere: `cargo test -j 2 -p pandect --lib personal_sync` selected zero tests. Adding
  `--features personal-sync` ran 44, all passed, including bounds, a sealed copy and removal.
  Pushed `973806f65` after hooks.
- Dramatis: `cargo test -j 2 -p djinn-custodian -p castellan -p castellan-client -p custody-wire -p dramatis-resident --features dramatis-resident/in-process-custody --lib -- --test-threads=2`:
  151, 252, 33, 15 and 18 passed respectively. `cargo test -j 2 -p dramatis-resident --features in-process-custody --test shared_keys`:
  3 passed. Disposable fixtures, including two paired custodians and a separate client through the
  custodian pipe. Not a live site, installation, recovery rehearsal or enrollment.
- T-PC read-only SSH preflight: Linux, 72 GiB free on the home filesystem, with active Djinn
  and custodian processes. No builds there. O-PC was local; its SSH host key matched the local
  public key but self-login was refused. Neither host's trust settings were changed.

## 2026-12-28, J3, directory and reading grants on O-PC

- Mere `57c597951`: the personal-sync filter above now passes 45, including encrypted requests
  and receipts attributed to their operation writer. The unrelated settings-store change stays local.
- Gemot `9c69def`, from `47bfc69`: `cargo test -j 2 -p gemot --lib`, 121 passed. Includes
  delayed membership, a removed machine, and refusal of an overbroad place document.
- Dramatis, on `d286acc`: the five library suites above now pass 153, 252, 33, 15 and 18,
  plus all three shared-key integration tests. The new renewal test checks signed list, direct
  permit, scope, end date, signer and endpoint. The place test checks the ordinary document
  before and after publication. These are local checks of the custody rules.
- Graphshell, on `359da0cd7`: 417 library tests passed, six ignored and two failed before
  the second opening of a disposable wallet stopped replacing its test key store. Both shared-key
  tests then passed, as did the five friend-reads tests. The resident integration run with
  `inference-stages` passed 85, ignored four and filtered five native confirmation tests.
  The automatic two-worker test failed at `inference_automatic.rs:571` with "stage plan
  unavailable; local layer streaming". These checks predate the resident grant path.

## 2026-12-28, J3, shared-key removal on O-PC

On Dramatis \`b9ec846\` with the listing guard, \`cargo test -j 2 -p djinn-custodian -p dramatis-resident --features dramatis-resident/in-process-custody --lib -- --test-threads=2\` passed 154 and 18.
The three \`shared_keys\` integration tests above passed again. The new check refuses a missing
list and a signed list omitting this machine. This is a local custody result. Peer delivery of
a removal, old copies outside custody and actual site access are separate checks.
