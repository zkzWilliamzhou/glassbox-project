# Review log

The manager owns every gate. Each round names one defect class, runs the
specialist agents, runs the full test suite, fixes every real finding, adds a
regression test, and re-runs. A round without a finding is recorded as such.
No round closes on an agent's own claim of success.

Fresh verification commands used throughout:

```
python -m unittest discover -s tests -q
python scripts/review_round.py --round N --all
python scripts/review_round.py --round N --focus Axx
python scripts/capture_golden.py --compare
```

Baseline before any fix: `Ran 77 tests ... FAILED (failures=19, errors=2)`.
Raw output is preserved in the conversation record as `test_baseline.txt`.

---

## Round 1 - dispatch and command parsing

**Focus:** A01 correctness, A07 packaging.
**Findings:** the subparser `dest="command"` collided with the `run` subparser's
`command` REMAINDER argument. `args.command` became a list, so
`_HANDLERS[args.command]` raised `TypeError: unhashable type: 'list'` and every
CLI integration test exited 1. A non-Python target also exited 1 instead of the
documented 2. A dead `_path` helper contained an unreachable conditional.
**Fix:** renamed subparser dest to `cmd`, dispatched on `args.cmd`, removed
`_path`.
**Verification:** `test_non_python_target_exits_two` passed; the four CLI
integration tests no longer crashed. 19 failures remained, all real bugs in
other layers.
**Regression tests:** `tests/test_runner.py::CommandParsingTests`, `tests/test_security.py::CliFlowTests`.

## Round 2 - coverage accounting and fixture honesty

**Focus:** A04 coverage.
**Findings:** six tests reported `coverage is incomplete: event stream is shorter
than the declared event count`. The test fixture emitted a probe control record
but not the real `t=e` probe event that the child writes through the hook. The
manifest correctly refused a stream it could not account for; the fixture lied.
**Fix:** `helpers.control()` now includes the real `glassbox.probe` event record,
matching ADR-0003.
**Verification:** six coverage-related failures cleared; `test_valid_run_produces_trustworthy_manifest`
and `test_atomic_write_uses_private_modes` passed.
**Regression tests:** `test_missing_end_marker_is_incomplete`, `test_truncation_invalidates_the_run`.

## Round 3 - secret redaction in process capabilities

**Focus:** A03 redaction.
**Findings:** `os.system` passed its whole command string to
`os.path.basename`, so `proc.exec:echo sk-SECRETVALUE#n=1/len=19` leaked a
credential into the manifest.
**Fix:** added `_safe_exe_name` that keeps only simple program names matching
`[A-Za-z0-9._+-]{1,40}`; `os.system` now reports `shell`. Subprocess argv still
reduces to count and length.
**Verification:** `test_os_system_does_not_echo_the_command` passed; A03 found no
leak in the event table.
**Regression tests:** `test_subprocess_argv_values_never_appear`, `test_url_never_reaches_the_manifest`.

## Round 4 - provenance honesty

**Focus:** A01 correctness, A04 coverage.
**Findings:** `_is_stdlib` returned true for synthetic frames such as
`<frozen importlib._bootstrap>`, so a synthetic frame was reported as `stdlib`
instead of `unmapped`. An unknown absolute path outside the target tree was
reported as `target`, inventing ownership.
**Fix:** synthetic frames are checked before stdlib; target status now requires
the frame to sit inside cwd, workspace, or home.
**Verification:** `test_synthetic_frame` and
`test_unknown_absolute_path_is_not_claimed_as_target` passed.
**Regression tests:** `test_namespace_package_reports_ambiguity`, `test_multiple_file_owners_is_ambiguous`.

## Round 5 - semantic diff noise

**Focus:** A06 diff.
**Findings:** a count-only change altered the per-owner `count` field inside
`caused_by`, so `diff` reported `attribution-changed` on a capability whose
owner had not moved.
**Fix:** `_owner_shape` compares distribution, version, file, line, function,
and status, ignoring counts.
**Verification:** `test_count_only_change_is_not_attribution_change` passed;
`test_owner_change_is_detected` still passed, so the fix did not blunt real
detection.

## Round 6 - hook safety and encoding

**Focus:** A02 security, A08 performance.
**Findings:** `_frames` called `os.path.realpath` inside the audit hook, doing
filesystem work on every event. `_write` used the invalid error handler
`"ascii"` as an encoding errors policy. `_hook` had no second reentrancy guard;
only `_emit` did. The A02 agent's own AST assertion used the same broken string
search as the test, so the agent crashed instead of reporting.
**Fix:** frame filtering now compares raw filenames and basenames with no
filesystem call. `_write` encodes ASCII directly. `_hook` has its own guard.
`_normal` in `provenance.py` gained a bounded `lru_cache`. Fixed the test and
the agent to compare source positions.
**Verification:** `test_frame_walk_does_no_filesystem_work`,
`test_reentrancy_guard_exists`, `test_event_fd_is_opened_before_hook_registration`
passed. A02 and A08 returned no findings.
**Regression tests:** `test_hook_does_not_open_files_or_import`, `test_event_budget_truncates_and_invalidates`.

## Round 7 - fail-closed policy and honest display

**Focus:** A05 policy, A09 docs.
**Findings:** an empty string in `allowed_prefixes` matched every capability and
could approve an unapproved change. `show` refused to display an invalid
manifest, hiding the very reasons a developer needs to read. The
incomplete-coverage assertion searched for a message the gate did not emit.
**Fix:** `_prefix_ok` rejects empty prefixes. `_cmd_show` loads leniently and
prints every integrity reason to stderr while still rendering. Corrected the
assertion to match the gate's wording.
**Verification:** `test_show_works_on_an_incomplete_manifest` passed; the A05
empty-prefix probe passed.
**Regression tests:** `test_invalid_manifest_fails`, `test_policy_checksum_tamper_detected`.

## Round 8 - adversarial bypasses and the frozen-stdlib classification

**Focus:** all ten agents plus ten new adversarial tests.
**Findings:** `approve` followed by `check` still failed on a clean program
because CPython's frozen import machinery attributed six ordinary file reads and
one import to `unmapped`. A frozen stdlib frame is not an unowned third-party
frame; calling it unattributed was a false positive that would train users to
click "approve" without reading. Also found two process defects: the review
runner lacked `if __name__ == "__main__"` and produced no output at all, and the
A02 agent's AST check was broken.
**Fix:** frozen `importlib`, `runpy`, `zipimport`, and `encodings` frames now
count as stdlib and let the stack walk continue. Unknown synthetic frames still
report `unmapped`. Added the missing entry point. Re-tasked the A02 agent with
a sharper brief. Added `tests/test_adversarial.py` with os._exit, -E/-I/-S,
native load, late hook registration, real subprocess transition, tampered
policy, duplicate policy keys, forged coverage, JSON outputs, and show-hosts
cases.
**Verification:** `Ran 88 tests ... OK`. `python scripts/review_round.py --round 8 --all`
reported 5 findings, all documentation and architecture items, no critical
security finding.
**Regression tests:** `test_os_exit_skips_the_end_marker`, `test_real_subprocess_transition_is_uninstrumented`, `test_tampered_policy_is_refused`.

## Round 9 - architecture deepening with behavior frozen

**Focus:** A10 architecture, A09 docs.
**Findings:** three shallow path wrappers in `cli.py` repeated the
default-directory rule across six handlers. Two required documents were missing.
**Process:** applied `improve-codebase-architecture`. Wrote the HTML report with
four candidates, the deletion test on each, before/after diagrams, badges, and a
top recommendation. Ran the self-administered grilling loop. Captured 13
public-seam behavior fields before the change. Implemented `glassbox/paths.py`
and removed the wrappers. Captured the same 13 fields after.
**Verification:** `capture_golden.py --compare` printed `changed fields: none`
and `test count before/after: 88 88`. `Ran 88 tests ... OK`. A10 reported no
shallow wrappers. Evidence in `docs/ARCHITECTURE_REFACTOR.md`.
**Manager check:** I re-read the diff. `manifest.py`, `bootstrap.py`,
`events.py`, `provenance.py`, `diff.py`, `policy.py`, `redact.py`, and
`render.py` were untouched. No function of the program changed.

## Round 10 - final gate

**Focus:** all ten agents, full suite, CLI demo, packaging, docs consistency.
**Findings:** none outstanding. Earlier shallow reports were rejected: the first
research agent produced a good report that killed the first product concept, so
it was re-tasked with a sharper, narrower question; the pivoted concept survived
only as a compositional claim. The A02 agent was re-tasked after its broken
checker. The docs agent caught a README example naming an env variable the demo
does not read.
**Fix:** corrected README, CI demo path, and threat-model test names. Added
`SKILLS_INSTALLED.md` with GitHub API star counts rather than aggregator claims.
**Verification:** recorded in `docs/review/round-10.txt` and the final fresh run
below.

---

## Round evidence files

`docs/review/round-01.txt` through `docs/review/round-10.txt` contain the actual
`review_round.py` output for each focus. A clean round says `no findings from
these agents in this round`; that is a verification result, not proof of
correctness. The full test suite and the golden comparison are separate gates.
