# Implementation plan

Gates are sequential. A gate opens only when its verification command passes and the review agents report no critical finding. The manager rejects low-quality work and sends it back.

| Gate | Work | Verification | Owner |
|---|---|---|---|
| G0 | Install skill repos, run prior-art and threat-model research | Reports exist with primary sources | Research agents |
| G1 | Written design, grilling log, glossary, context, ADRs | Design matches research findings | Manager |
| G2 | Workflow, agent charters, curated repo skills | `scripts/review_round.py --list` | Workflow agent |
| G3 | Core: events, redaction, provenance, bootstrap, runner | Integration demo attributes to `telemetry-sdk==1.4.2` | Core agent |
| G4 | Manifest, diff, policy, render, CLI | `unittest discover` green | Product agent |
| G5 | 8+ review rounds with real findings and fixes | `REVIEW_LOG.md` has >= 8 rounds, each with a fix | All agents, manager signs |
| G6 | Architecture deepening with behavior preservation | Golden manifests byte-identical, test count unchanged | Architecture agent |
| G7 | Packaging, CI, docs, demo, final verification | Fresh full run, exit 0 | Release agent |

## Phase detail

**G0.** Seven skill repos vendored from GitHub tarballs. Two research agents plus one re-task after the first concept failed. The re-task was mandatory: the first report was good work that produced a bad concept.

**G1.** Spec follows the brainstorming skill's written-design shape: intent, goals, non-goals, anti-goals, constraints, approaches, builder's calls. The user opted out of the question gate by asking for autonomous execution, so the gate is recorded as waived rather than silently skipped.

**G2.** Ten specialist agents with charters and acceptance criteria. The workflow is design, build, verify, review rounds, architecture pass, release. Each agent has a deterministic checker in `scripts/agents.py`.

**G3.** Launcher installs the hook before user code. Hook writes raw scalar events only; no filesystem or metadata work inside the callback. Parent does normalization, provenance, and redaction. This split is the main safety decision.

**G4.** Manifest versioned and checksummed with an end marker. Diff separates capability changes from coverage and runtime changes. Policy fails closed.

**G5.** Each round targets one class of defect. A round without a finding is recorded as such; a round with a finding must show the fix and a re-run. Agents that produce shallow findings are re-run with a sharper prompt.

**G6.** Deletion test on suspected shallow modules. Deepen only where deleting a module would concentrate complexity. No behavior change. Golden manifests captured before, compared after.

**G7.** Fresh verification. No success claim without command output.

## What 105k stars would require (unverified prediction)

A ten-second demo, a name for a felt pain nobody had named, a one-command install, an offline example, a README that does not read like a press release, a real reason to share it, and timing. The code can satisfy the first four. The last two are outside this repo. This plan does not claim the outcome.
