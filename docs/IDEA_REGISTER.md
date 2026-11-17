# Independent ideation register

Session: 2026-11-12. Focal question: what function can a small program perform that no generally available tool performs today, that a developer would miss once they had it, and that a stock Python interpreter can prove in under ten seconds?

Method: independent generation first, then an evidence check, then a second generation round. Claims are labelled. Scores are decision aids, not proof. Weights were fixed before scoring: novelty 0.30, felt pain 0.25, demo speed 0.20, buildability here 0.15, breadth 0.10. Scale 1-5.

## Round 1, independent generation

| ID | One sentence | Origin | Main assumption | Disconfirming observation |
|---|---|---|---|---|
| I01 | Record a program's side effects into a commit-able manifest and gate CI on new ones | AI-assisted | Recording is not already solved | A tool already observes the same events with redaction and CI exit codes |
| I02 | Turn any failing command into a self-contained replayable bug capsule | literature-inspired | Developers will share capsules | `reprozip`, `rr`, and CI artifacts already cover this |
| I03 | Find swallowed errors across a codebase and score observability debt | AI-assisted | Static analysis catches the real cases | Linters already cover most rules; the rest need runtime data |
| I04 | Generate a least-privilege config from one observed run | literature-inspired | Observed behavior is a safe allow-list | `confine`, `sysfilter`, and IAM Access Analyzer already do this |
| I05 | Attribute each runtime side effect to the installed distribution and call site that caused it | AI-assisted | Frame inspection plus package metadata is reliable enough | A maintained tool already documents this exact provenance graph |
| I06 | Execute README examples and report which documented behaviors are false | AI-assisted | Docs contain runnable examples | `pytest-codeblocks` and `shelldoc` already do this |
| I07 | A nutrition label for any program's data and network behavior | literature-inspired | A standard label would be adopted | App firewalls and privacy labels already occupy the space |

## Evidence check

Two independent research agents ran bounded primary-source searches. I01 was disproved as a novelty claim (`import-effects`, `fastaudit`). I02, I03, I04, I06, and I07 lost to named prior art. I05 survived only as a narrow compositional claim, with documented failure modes. Search boundaries and source lists are in `docs/research/`.

## Round 2, reopened generation after evidence

| ID | One sentence | Stage | Note |
|---|---|---|---|
| I08 | I05 plus an explicit coverage model that fails closed instead of claiming a sandbox | post-check | Addresses the threat model's strongest finding |
| I09 | I05 plus an evaluation corpus with labelled ground truth for frozen, zipped, vendored, and namespace packages | post-check | Turns the novelty claim into something measurable |
| I10 | I05 plus a CI gate on coverage regression, not only on capability changes | post-check | Makes "unchanged manifest" insufficient for a pass |

## Scores (raw, with disagreement)

| ID | Novelty | Pain | Demo | Build | Breadth | Weighted | Dissent |
|---|---:|---:|---:|---:|---:|---:|---|
| I01 | 1 | 4 | 5 | 5 | 4 | 3.10 | Killed by prior art; score kept for traceability |
| I02 | 2 | 3 | 3 | 2 | 3 | 2.55 | Could be revived with a deterministic replay engine |
| I03 | 2 | 4 | 4 | 4 | 4 | 3.20 | Strong product, weakly novel |
| I04 | 2 | 4 | 3 | 2 | 3 | 2.85 | Needs kernel support to be honest |
| I05 | 4 | 5 | 5 | 5 | 4 | 4.60 | One reviewer: "components are all old, this is engineering novelty at best" |
| I08 | 4 | 5 | 5 | 5 | 4 | 4.60 | Adopted as part of I05 |
| I09 | 4 | 4 | 3 | 4 | 3 | 3.80 | Adopted as acceptance tests |
| I10 | 3 | 5 | 4 | 5 | 4 | 4.05 | Adopted as part of I05 |

## Decision

Build I05 with I08, I09, and I10 folded in. The dissent is preserved: this is compositional engineering novelty, not a new primitive. A primary source documenting the same provenance graph collapses the claim. The manager accepted that risk rather than overstate it.

Revisit trigger: a maintained tool appears that documents `capability -> distribution@version -> file:line:function` with redaction and a CI gate on stock CPython.
