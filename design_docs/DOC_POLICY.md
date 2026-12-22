# Documentation Policy

> **Canonical core v2 (2026-10-22; v1 2026-08-24).** Everything from "## Core
> principles" down to the end of §11 is the shared core, copied verbatim into
> every repository
> under `Code` that keeps a `design_docs/`. It is not owned by any one repo:
> change it in all of them or not at all, so that `diff` between any two copies
> shows only local addenda. Repo-specific rules belong under
> **Local addendum** at the foot of this file, never inside the core.

## Core principles

### 1. Control doc growth

Add to an existing doc unless the material is substantial (>500 words), covers
a distinct topic, and is unrelated to any current document. Keep the total doc
count low. Do not create a file for a one-time analysis.

### 2. Eliminate redundancy

Audit before commits and after substantial changes. Newer documents are
generally more authoritative. If two docs disagree, reconcile them — do not let
drift accumulate. Material shared across several repos lives once, in a named
home, and is cited by path from the others; never copied.

### 3. No legacy friction

When a path changes, optimize for clean fit with the new path. Do not preserve
obsolete parallel systems or migration shims unless they are needed for real
user data. Tests track current semantics only.

### 4. Location and archival

- **Active docs** live directly in `design_docs/`. Flat is fine, and is the
  right default. When one domain accumulates enough material to justify it,
  promote that domain to an area root, `design_docs/<area>_docs/`.
- **Area roots**, once a repo has them, take a consistent set of category
  subdirectories. Use only the ones a given area needs:

  | Category | Holds |
  |---|---|
  | `research/` | briefs, surveys, reports, critiques, design probes |
  | `technical_architecture/` | component definitions, boundaries, interfaces, decisions |
  | `implementation_strategy/` | dated plans, development approaches, roadmaps |
  | `design/` | UI/UX, interaction design, accessibility |
  | `testing/` | test plans, harness docs, manual checklists |

- **Docs live with the repo that owns the subject, at that repo's doc root.**
  Do not scatter `design_docs/` into member crates of a workspace: a doc in a
  member crate is invisible to the canonical index, which is a violation of §6
  rather than a matter of taste.
- **Archive**: `design_docs/archive_docs/<YYYY-MM-DD>/` for retired plans and
  superseded notes. Check for an existing checkpoint folder before creating a
  new one. Move rather than delete; delete only with rationale and
  confirmation.

### 5. Cross-referencing

- Within a repo: relative links.
- Across repos: cite by path (`isocosm/design_docs/...`), since relative links
  do not cross repository boundaries reliably and rot silently when the
  neighbour moves or is archived.
- Crates: link to crates.io when referring to a public API
  (`https://crates.io/crates/<name>`).
- When a doc moves, repair the links that pointed at it in the same session.

### 6. DOC_README authority

`design_docs/DOC_README.md` is the sole canonical index. It must contain:

- AI-assistant working principles for this project
- An index of all active docs with one-line descriptions
- Pointers to `DOC_POLICY.md` and `PROJECT_DESCRIPTION.md`

Any doc added, moved, or removed requires a `DOC_README.md` update in the same
session. If any other index disagrees with `DOC_README.md`, `DOC_README.md`
wins.

### 7. PROJECT_DESCRIPTION.md ownership

`design_docs/PROJECT_DESCRIPTION.md` — inside the doc root, not at the
repository root — is reserved for the maintainer. Do not edit it without
explicit instruction. Treat it as authoritative and surface contradictions for
discussion rather than resolving them silently.

The root `README.md` is derived from `PROJECT_DESCRIPTION.md` and the current
authoritative docs. Speculative features without plans appear only in
`PROJECT_DESCRIPTION.md`.

### 8. Plan documents

Work that changes code — not doc-only work — gets a dated plan named
`<YYYY-MM-DD>_<keyword>_plan.md`, in `design_docs/` or, where the repo has area
roots, in `<area>_docs/implementation_strategy/`. Each plan carries:

- A dated **Status** line, kept current: plan, in progress, landed, superseded
  by X.
- **Phases** organised by feature target and validation criteria, each with
  **done-conditions**. Never calendar labels — no "Day 1", no "Week 2" — and
  never time estimates.
- A **Findings** section for facts verified during the work, dated, with code
  references.
- A **Progress** log, dated, appended as phases land: a line per landing,
  naming what landed.

A plan holds no receipts. Receipts are not live, so they are archived from
the start: each plan keeps one receipt file,
`archive_docs/receipts/<plan file stem>_receipts.md`, appended under dated
headings, and no folder of outputs, logs or captures beside it. Receipts
are run evidence: hashes, seeds, timings, counts, commands run, run
narratives. Evidence that matters is also a test in the repository or a line
in Findings. Thresholds in done-conditions stay in the plan. When a plan
grows its history past its open work, cut a new plan from its open, deferred
and follow-on items and archive the old one whole (as on 2026-10-28).

Code samples in a plan state whether they are illustrative or compile-ready.

Update the plan every two prompts on the project, or every two completed tasks.
Re-read it before resuming work rather than working from memory of it. On
completion, extract any deferred or still-open points into a new or existing
plan *before* moving it to `archive_docs/<date>/`.

### 9. Implementation feedback loop

Every implementation pass is also a design probe. After each pass, disseminate
structural learnings to the relevant plans and docs in the same session.
Surface architectural problems explicitly in the plan even when the fix is
deferred.

### 10. Workflow rule for AI assistants

Read `DOC_README.md` first, then this policy, before starting work. Any durable
working principle learned during a session is promoted into `DOC_README.md`'s
working-principles section in that same session.

### 11. Decisions and doctrine

Answers to design questions are *cases*, kept in the words given: a
repository's case record, where it keeps one, and each plan's Decisions
section. What is read during work is the *doctrine*, `doctrine.md` in
`design_docs/`: short statements by area, each citing what it rests on. An
answer to an operational question (merge, push, which run to accept) is
not a case; it lives in the commit message. A repository with no doctrine
yet keeps rules 1 to 4 until its first statement is written.

1. **Keys are mechanical.** A case in the record takes the next number in
   answer order; a plan's decision takes `<plan keyword> D<n>` in answer
   order, the keyword from the plan's file name; a statement keeps
   `<area slug>.<n>` within its area. A key in another repository is
   prefixed with its name, `mere:stack.1`. A plan decision that code or
   another plan comes to rely on is promoted to a case number; its entry
   keeps its key and gains `promoted`.
2. **Every answer has an outcome.** A question names the statement it
   bears on. The answer is recorded as *applies* (filed under the
   statement, unchanged), *refines* (the statement rewritten),
   *contradicts* (back as a question before anything is written) or *new*
   (a statement added). Only *new* grows the doctrine.
3. **Links are typed and written once.** Each case, plan decision and
   statement carries one fields line, `Links: area … · draws on … ·
   amends … · replaces … · contradicts … · plans … · governs … · stack ·
   summary …`, `summary` last. Reverse links, mentions and code citations
   are generated, never written.
4. **Generated files are never edited or hand-merged.** The decisions
   tool writes `decisions.toml` in `design_docs/` and, beside a case
   record, `case_register.md`; the pre-commit hook runs it and `lookup`
   answers from it. Its journal and derived citations are a local cache.
   A `decisions_config.toml` beside the manifest names the case record, if
   any.
5. **Doctrine is consolidated, not accumulated.** `doctrine_budget.toml`
   in `design_docs/` caps each area's statements and every statement's
   body lines; `check` reports an overrun and never refuses, and the next
   round touching the area opens with its consolidation. A statement whose
   governed code is gone or whose standing has faded enters that round
   too, to be kept, merged or retired.
6. **One note per statement.** A statement carries one italic note after
   its fields line: its latest outcome, in the words given. Earlier notes
   leave; git keeps them. What is built, owed or unverified is said
   before the fields line.

## Local addendum — Dramatis

Founded 2026-10-09 with the repository, when the identity tier left mere
(dramatis repo plan, DR-D; ruling D19: each document follows its subject).

### Layout

Flat, per core §4's default: active documents sit directly in
`design_docs/`, and retired plans under `archive_docs/`, in the dated
folders they had in mere. There are no area roots: the documents that came
from mere's `dramatis_docs/` area root dropped their category directories
on the way. Core §8's receipt files sit in `archive_docs/receipts/`; the run
evidence they point to lives outside the repository, in `Code/testing/dramatis/`.

### What lives where

- **Here:** documents whose subject is personae, insigne, gaz, chatelaine,
  notochord, the dramatis facade, or the portable tier as a whole (its
  architecture, the vault threat statement, the repository plan). The current
  Castellan, Sporran and Gazette ownership rulings are dramatis_repo D11-D13.
- **Here since D14:** the custodian and its contract, their native receiving
  harness, the custody plan and Castellan custodian integration document.
- **In Mere:** resident client composition and persona-picker integration. Archived
  Castellan and Gazette plans retain their historical homes; moving the code
  under D11-D13 did not rewrite those archives.

Cite mere by path, `repos/mere/design_docs/...`, never by a relative link
(core §5). On 2026-10-09 the moved documents' links into mere were rewritten
that way, and links between moved documents stayed relative. Code-font paths
in active documents were repointed too: a moved crate's path is local
(`identity/crates/personae/...`), anything else of mere's is `repos/mere/...`.
Archived documents had their links repaired and their code paths left as
written.

### Decisions and doctrine

Core §11 applies forward from 2026-11-01. Rulings made before then keep
their numbers (the repository plan's D1 to D39 and the numbered rulings in
the other plans, which stay cited by those numbers); decisions from
2026-11-01 use `<plan keyword> D<n>` keys (Mark, 2026-11-01: "Grandfather,
§11 forward"). There is no case record or doctrine here yet.

### Audit records

`support/doc-audit/d2/` is this repository's judgment ledger. It was founded
with `batch_01_inherited_from_mere.md`, which holds each moved document's
latest record from mere's ledger, copied verbatim; paths inside those records
are mere-relative evidence. A later batch here supersedes an inherited
record for its document. The vault threat statement arrived without a
record, because mere's ledger had none.

Mere's audit scripts (`repos/mere/scripts/mere_doc_audit.py` and
`repos/mere/scripts/mere_doc_judgment_audit.py`) were not copied. Founding
this repository's own audit commands is open work.

### PROJECT_DESCRIPTION.md

There is none yet, so core §7's derivation rule is inert here. Founding one
is the maintainer's.

