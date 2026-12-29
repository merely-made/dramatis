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

## 2026-12-29, J3, O-PC paired resident and invitations

- Mere `b25063beb`, after the disjoint JSON-LD update `f7c2f40b4`: `cargo test -j 2 -p mere-facts --lib`
  passed 27, including replay of one contact and refusal of a different persona's scope.
  Dramatis listing guard `c000844`. The installed custodian and Djinn were not replaced.
- Graphshell `dadab36c5`, after the disjoint loader changes in `ebaa4eeb0`. At `host/`, the new
  loader needed the Errand family (`ca624d17`) in the ordinary local lock. Dramatis and Mere
  resolved to the two commits above. First commit attempt stopped in the all-target hook:
  `incipit` view test needed `FOLD_BEFORE_STAND_INS`, not exported at Scenograph `e6515d19`.
  Refreshed that family to `019a5cef` (Seiche `210e4874`). Without the view feature the fold
  filter selected zero tests; with it the named test passed. No test or dependency declaration
  was changed to get around the failure.
- On Windows, two build jobs, `--test-threads=2` on the resident and host:
  `cargo test -p friend-reads --lib` passed 6; `cargo test -p mere-resident --features inference-stages --lib`
  passed 422, ignored 6. The same with `--test all -- --test-threads=2 --skip native_confirmation_windows`
  passed 86, ignored 4 and filtered 5. This includes the previous inference failure. The native
  confirmation prompts belong to Mark. `cargo test -p graphshell-host --features native,coop,mere-host,webrtc-session --lib`
  passed 209. These counts are per run; the earlier targeted checks overlap.
- D18/D25/D31: two disposable wallets, competing keys, a choice sent to both and a certificate
  plus private key sealed together. After the signed list arrived the removed wallet refused
  to open, create, list and take keys. Not a login on a live site. D19/D23/D32/D37/D38: paired
  temporary custodians over pipes, scripted owner refusal, explicit request, grant capped to
  eight days, automatic renewal, removal and refusal. D28 to D30: valid reuse, refused and
  accepted withdrawal, and expired replacement for the same guest. D40: proof and approval
  checks, not a live approved launch. Turnstone's `extension/smoke-device-read.mjs` passed with
  a simulated native connection; not a wasm qualification.
- `cargo build -p mere-panel`, synthetic status through stdin to that process alone.
  Local capture `Code/testing/dramatis/machine-joining/friend-read-issued.png` shows the actual
  date format at the default panel size. This checks presentation, not a running Djinn.
- T-PC, read-only BatchMode SSH, 01:59: Linux x86_64, 431 GiB available on /home. A Cargo
  job, rustc, Djinn and custodians were present. O-PC had 474 GiB available. Strict SSH to
  O-PC from itself still refused the account after host checking. All work ran directly
  on that Windows computer. Neither enrollment nor removal was attempted on real identities.

## 2026-12-29, J3, O-PC place writers and login UI

- Turnstone `cargo test --lib gemini_`: 11 passed. The native-window case was then run
  explicitly with an empty profile, isolated pipes and offline mode. Its two app-only images
  are in `Code/testing/dramatis/machine-joining/gemini-window-1/`. The second line of the
  choice prompt clipped before the Escape hint. It was shortened for a repeat. The PEM
  check used a generated pair; nobody opened a personal certificate or key.
- Early native builds found incompatible Inker and Pelt resolutions, then a guest check
  depending on the optional authoring module. Refreshed the related families together
  and shared the card reader. The first wasm build also found a split reader dependency.
  These were ordinary lock updates, not changes to the toolchain or manifest pins.
- Gemot `cargo test -p gemot --lib --tests`: 124 library, one storage and 13 workflow
  tests passed. The seat test binds one person's two recipients and refuses replay under
  a newer list. The directory tests also reject a changed author, a modified advertisement
  sequence and a backdated append. They don't establish the later joiner's historical cutoff.
  Gemot `04a32fe` passed hooks and reached main.
- Graphshell `cargo test -p mere-resident --features inference-stages --lib
  a_decline_sticks_then_one_explicit_request_renews_without_asking`: one passed using
  paired disposable custodians. This was not a launch approval or a browser read.
- The three Turnstone web modules built for wasm32-unknown-unknown in release after
  aligning the family sources. With those bindings, `qualify-friend-read.mjs` passed
  all 12 checks in each of Chromium and Firefox (headed). See `friend-chromium-1` and
  `friend-firefox-1` in the same local directory. The temporary joined host, request
  and permission files, page and withdrawal were fixtures. D40 is not a passed gate.
- Eidetic `16b3041`: 135 Stickleback tests. Gemot `4df9884`: 69 Commons, 124 Gemot,
  one storage and 13 workflow tests passed. The new tests keep unknown writers aside,
  recheck after receiving documents and refuse further writes under the removed key.
- Turnstone `ts-peers-2.log`: 90 place tests passed, one failed (the reconnect assertion
  expected ten lanes, observed eleven including the directory), one physical run ignored.
  `ts-site-2.log`: seven tests passed, including dismissal, a changed set of keys, retry
  after an interrupted choice, a signed withdrawal and retained history. In
  `gemini-window-2` the Escape hint fits and the listing review starts on deciding later.
- Dramatis `dr-personae-1.log`: 97 Personae tests passed, including a relabelled
  generation rejected even with the right key. `dr-releases-1.log`: 33 client, 15 wire,
  154 custodian and 18 resident tests passed. A late machine opened the earlier
  generation by ID after removal and custody refused an unknown ID. This did not test a
  manual rotation or a live app approval.
