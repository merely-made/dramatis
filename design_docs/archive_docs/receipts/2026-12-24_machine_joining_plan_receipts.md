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

## 2026-12-29, J3 and J4, O-PC place delegation and Knot

- Gemot `423af06`, `gm-grant-2.log`: 69 Commons, 125 Gemot, one storage and 13
  workflow tests passed. They include rechecking a grant against the latest machine
  list. This does not establish a removal cutoff for a machine that joins later.
- Graphshell `1d85c70e0`, `gr-pair-1.log`: the pair refused without a fixture
  consent mechanism. With an owner confined to the two test services, `gr-pair-2.log`
  passed: the joined service cannot sign as the main key, both app doors report the
  same persona and the removal list reaches the joined service. Both grants were
  installed for this fixture, not obtained by launching an approved program.
- Knot `79982b8`, `knot-lib-2.log`, with peers: 131 library tests passed, one ignored, and
  resident ownership and shared history each passed. Vault tests changed generations
  during a session, requested only the earlier generation needed by a late reader
  and checked authentication. The tests supplied the key releases, not a real app
  approval or a rotation on either installed machine.
- Turnstone `ts-full-1.log`, peer tests enabled: 2,207 passed, four failed, 34
  ignored. Place restart, kept-version exchange and both shared-session processes
  passed. Both catalogue runs timed out on request 3. The paused Map changed
  positions slightly on fold and Settings rendered 39 rows against an expected 38.
  Both latter failures also occurred with the earlier default-feature executable
  (`ts-baseline-gemini.log`). That is not a clean upstream baseline.
- Turnstone with Graphshell `1d85c70e0`, `ts-paired-2.log`: both paired tests
  passed. The Gemini server required the original client certificate and returned a
  page read by each fetcher. Place writers differed, the member and founding key
  matched, and the joined writer lost graph, chat and reopen access on receiving
  the removal. The test delivered sealed records and the signed list explicitly.
  After waiting for each resync reply before polling again, `ts-catalogue-3.log`
  passed all 12 serial checks, including both live catalogue cases. These were
  local test services, not the installed computers.
- `ts-paired-3.log`, native with peers and the published Knot revision: 14 passed,
  one native window run separately. The test made a second login after removal;
  even explicit delivery of the sealed copies failed to give it to the removed
  machine. The original login still needs changing at the site under D18.
- `ts-wasm-3.log`: all three release modules built for wasm32-unknown-unknown.
  Bindings were generated for the web, physics worker and friend reader; the
  reader was optimized before preparing the two extensions. `device-smoke-2.log`
  passed. Chromium and Firefox each passed 12 headed checks on test profiles
  (`friend-chromium-2/receipt.json`, `friend-firefox-2/receipt.json`), including
  reading a page and refusing the withdrawn permission. These did not test
  approving the browser to write contacts to Djinn (D40).
- `ts-full-2.log`: the same native test executable as `ts-paired-3.log`, run
  without filters using two test threads. 2,211 passed, two failed, 34 ignored.
  All 92 enabled place tests passed including both live catalogue cases. The
  separate physical LAN version test was ignored. Both disposable shared-session
  tests passed. The paused Map and Settings assertions above still failed.

## 2026-12-29, O-PC private restore rehearsal and Turnstone follow-up

- With Mark present and authorizing only the throwaway rehearsal, the Graphshell
  `1d85c70e0` test binary from `gr-pair-2.log` listed the exact ignored test
  `identity_ui::private_restore::owner_restores_a_disposable_persona_in_a_second_vault`.
  Its separate one-test process returned 0. Only exit status was observed, with
  fresh unused pipe names, logging off, output discarded and private windows
  excluded from capture. This checks a stable persona and a different signing
  root on restore. Neither the installed services nor the old persona changed.
- Read-only strict SSH to T-PC: Linux x86_64, 397 GiB free on /home,
  one Djinn and two custodian processes. No enrollment.
- Turnstone `ts-fix-1.log`: 10 focused tests passed on the inherited tree with
  the two test corrections. The provider includes the adaptive Map detail toggle.
  Explicit expansion makes room under Scenograph shared view D8/D9; paused physics
  does not pin cards. Exact coordinates are checked across fold and history
  operations, with a separate overlap and pinned-card check on expansion.
- `ts-wasm-4.log`: all three release modules rebuilt or verified current, bindings
  generated and friend reader optimized. `device-smoke-3.log` passed. Both headed
  test profiles passed all 12 checks (`friend-chromium-3`, `friend-firefox-3`).
  The one native-window test passed offline with synthetic pipes and data
  (`ts-native-window-3.log`, three app-only images in `gemini-window-3`). D40
  still needs a separately approved browser launch.
- `dr-link-1.log`: 202 Insigne and Notochord library and integration tests with
  all features passed on Windows. A signed member chain failed ordinary admission
  and passed the place path. It was refused with a different member, carrier,
  network, parent, scope, depth, expiry or revocation.
- dr-link-2.log: the same 202 passed again with the place-only document restriction
  and an additional tampered-signature refusal. No live place was opened.

## 2026-12-29, O-PC Turnstone and live document admission

- Turnstone `5f601e84`, 98 paths: the 96 inherited paths still matched the transfer
  hashes. The other two were tests. The paused Map keeps its positions exactly
  across fold, undo and redo. Explicit expansion makes room around pins; undo
  and redo preserve that layout. Settings checks the adaptive Map detail row,
  its toggle and Apply. `ts-full-3.log`: 2,214 passed, zero failed, 34 ignored
  in the full peer-enabled library executable, serially. See the window checks
  above. The two earlier failures are retained in `ts-full-2.log`.
- Gemot `5a0ac79` with Dramatis `aefff3c`: 208 Gemot and Commons tests passed
  (`gm-link-1.log`). The current directory drops the removed carrier even on a
  clone holding a cached snapshot. A late presentation cannot restore it.
- Graphshell `a6c3234a2`: 211 host tests passed with native, co-op, Mere and
  WebRTC (`gr-link-1.log`). A withdrawal during the read stopped dispatch,
  and an expired session received no pending notice. All three commits passed
  normal hooks and were verified on upstream main.
- `dr-unmarked-record-1.log`: all 125 Personae tests passed. The unmarked
  record path rejected another key, another path, another revision and changed
  ciphertext. The marked record used its generation. `dr-unmarked-1.log`:
  247 library tests passed including the disposable late joiner opening an
  edit sealed before removal. `dr-leaf-1.log`: four device invitation tests
  passed, including the distinction between connecting one's own carrier and
  giving another machine access.
- `dr-unmarked-2.log`: 250 library tests passed with all features (34 client,
  15 wire, 157 custodian, 25 Dramatis, 19 resident). A different app with an
  otherwise matching declaration and an ungranted request were refused. A
  reply for another item, a request echo and an ordinary current-key reply
  were refused. This tests the library paths, not an installed app or large
  transfers across the 1 MiB custodian frame.

### 2026-12-29. Opening earlier records and identifying the launched process

O-PC, local logs under `testing/dramatis/machine-joining`:

- Knot `76b34d9`, `kt-unmarked-1.log`: 132 library tests passed, one ignored;
  resident ownership and shared history passed. The matching fixture covers
  unmarked vault records and both payload kinds without rewriting the bytes.
- Armillary `f481f5d`, `ar-launch-2.log`: 31 Djinn and 55 Ostiary tests passed
  on Windows, including a real pipe and the same executable outside the launch.
  The portable door checked for Wasm (`ar-launch-wasm-1.log`). The Linux check
  passed. The first cross-link could not follow the Ubuntu loader symlink.
  `ar-launch-link-2.log` used its real path in a local linker script.
  `ar-launch-ubuntu-1.log`: 40 Djinn tests passed under Ubuntu on O-PC,
  including a child process and a second socket with a copied handle. This is
  not T-PC or the installed broker.

### 2026-12-29. A private delivery, a bounded item and local approvals

- Gemot `de5111d`, `gm-private-3.log`: 209 tests passed across Gemot and
  Commons. A second listed machine of a member received a private message.
  A wrong seat, removal and modified bytes all failed. This is separate
  from adding a seat to the whole place.
- O-PC `dr-items-1.log`: both new transfer tests found a tag the writer
  emitted and the reader did not accept. Explicit tags are now required.
  `dr-items-2.log`: 235 passed (34 client, 17 wire, 157 custodian,
  23 resident, 4 shared-key tests). A sealed edit over 2 MiB passed through
  the resident and a disposable custodian on the same connection as a bad
  binding and a later ordinary request. Missing, interleaved, reordered or
  corrupt pieces never produced an operation. The app door itself was not
  part of that test.
- The approval tests kept exact executable grants and refusals, skipped
  name-only grants and prevented reimport after removal. Changes during
  a prompt, new logins and a different machine or profile did not inherit
  the old answer. This is the local record, not the installed service.

### 2026-12-29. A visit from another machine and an old edit across both doors

O-PC, disposable fixtures only. Logs under `testing/dramatis/machine-joining`.

- Turnstone `eb0c3379` used Gemot `de5111d`, Graphshell `a6c3234a2` and
  Dramatis `f119102`. In `ts-link-2.log` a cached read did not contact the
  removed holder, and the signing-refusal fixture targeted the previous
  signing key. `ts-link-3.log` passed after requiring a fresh snapshot,
  checking revocation and exercising refusal by the scoped writer.
- `ts-link-4.log` incorrectly expected a key change at addition. Stickleback
  adds the recipient to the current group key and rotates on removal.
  `ts-link-5.log` passed all three checks. The direct recipient matched the
  new offer. It and the control differed from the first welcome, while
  the group key, membership heads, original permission bytes and end date
  stayed the same. An altered end failed. A visit used the delivered
  contact from the second store. A removed writer's save left the file
  unchanged; the other direction lost access to cached editable text.
- The full peer-enabled library binary ran serially in two disjoint sets
  to leave room for the nested guest builds. `ts-link-full-5.log`:
  2,213 passed, 32 ignored. `ts-link-shared-5.log`: the seven excluded
  shared-session tests, five passed and two ignored. In total 2,218
  passed, 34 ignored, zero failed.
- Graphshell `3c1ddfb89` with Dramatis `840441c` and Armillary `e8cd13a`,
  `gr-items-1.log`: two paired app tests passed. A joined machine sealed
  an edit over 2 MiB, then left the list. The owner requested its key on
  the app connection through the resident and an actual fixture custodian.
  A wrong binding failed. The right binding returned only the matching
  earlier generation. The removed machine could not obtain the new one.
  This did not use either installed service or exercise a manual rotation.
