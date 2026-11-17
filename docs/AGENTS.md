# Agent charters

Every agent has one job, one acceptance criterion, and one way to fail. The manager signs off; an agent never signs off on its own work.

## A01 Correctness agent
**Owns:** `glassbox/events.py`, `glassbox/manifest.py` behavior at the public seam.
**Must prove:** each supported audit event maps to exactly one capability kind; unknown events are counted and dropped; sequence numbers are monotonic.
**Reject if:** a test asserts an implementation detail, a capability string is built differently in two places, or an event silently disappears without a counter.

## A02 Security agent
**Owns:** `glassbox/bootstrap.py`, `glassbox/runner.py`.
**Must prove:** the hook performs no filesystem call, no import, and no metadata lookup; re-entrancy is guarded; the event fd is opened before hook registration; interpreter flags that break the launcher are rejected.
**Reject if:** `open`, `import`, `importlib`, `realpath`, or `json` module import appears inside the callback path.

## A03 Redaction agent
**Owns:** `glassbox/redact.py` and every exported field.
**Must prove:** no env value, file content, URL, header, request body, or full argv reaches a manifest; non-loopback hosts are hashed by default; output files are 0600 in a 0700 directory.
**Reject if:** a raw event argument is exported unprocessed.

## A04 Coverage agent
**Owns:** coverage state and end markers.
**Must prove:** hook probe fired; `boot_complete` and `shutdown_complete` present; degrading events set coverage incomplete; `check` refuses incomplete coverage.
**Reject if:** absence of events is treated as proof of absence of capability.

## A05 Policy agent
**Owns:** `glassbox/policy.py`.
**Must prove:** `check` exits 1 for missing manifest, checksum mismatch, missing end marker, truncated run, schema drift, runtime drift, coverage regression, and unapproved capability.
**Reject if:** any path returns 0 on an invalid artifact.

## A06 Diff agent
**Owns:** `glassbox/diff.py`.
**Must prove:** reordering and count-only changes do not produce false additions; a changed host, changed target, changed attribution, or changed coverage is reported.
**Reject if:** diff collapses two distinct hosts into one entry.

## A07 Packaging agent
**Owns:** `pyproject.toml`, CI matrix, entry point.
**Must prove:** stdlib-only imports, Python 3.10 compatible syntax, module and console-script invocation both work.
**Reject if:** a third-party import appears in `glassbox/`.

## A08 Performance agent
**Owns:** hook hot path and event budget.
**Must prove:** bounded stack depth, capped event count, capped string length, no `inspect.stack()`, no per-event distribution scan.
**Reject if:** the hook grows with the number of installed distributions.

## A09 Docs agent
**Owns:** README, SECURITY, NOVELTY, CONTEXT, GLOSSARY.
**Must prove:** no sandbox claim, no absolute novelty claim, no guaranteed star count, commands in docs actually run, stop-slop quick checks pass.
**Reject if:** a documented command fails or a claim outruns the code.

## A10 Architecture agent
**Owns:** module depth, seams, dependency direction.
**Must prove:** the deletion test was applied, the chosen deepening is recorded, golden manifests are byte-identical before and after, and test count is unchanged.
**Reject if:** a refactor changes one observable string, exit code, or manifest byte.

## Manager escalation

An agent that reports "looks good" without a command output goes back. An agent that reports a finding without a fix and a regression test goes back. Two consecutive shallow reports from the same agent trigger a sharper re-task, as happened to the research agent between G0 and G1.
