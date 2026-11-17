# Architecture refactor record

Date: 2026-11-12. Method: `improve-codebase-architecture` from the vendored
`mattpocock/skills` repository, applied by the A10 architecture agent and signed
off by the manager. The HTML report is `docs/architecture-review.html`; a copy
was also written to the OS temp directory as the skill specifies.

## Scope and vocabulary

The manager named `cli.py` as the direction. No commit history existed yet, so
the hot spots came from the first nine review rounds. I used the `GLOSSARY.md`
vocabulary: **module**, **interface**, **depth**, **seam**, **adapter**,
**leverage**, **locality**. The **deletion test** asked of each candidate:
would deleting this module concentrate complexity, or just move it?

## Candidates and the deletion test

| ID | Files | Finding | Deletion test | Strength | Outcome |
|---|---|---|---|---|---|
| C1 | `cli.py` | Three path helpers are shallow: one-line interfaces, rule repeated across six handlers | Deleting and inlining moves complexity; replacing them with one `Paths` module concentrates it | **Strong** | Implemented |
| C2 | `events.py` | One function maps 20+ audit event shapes | Deleting spreads event knowledge across CLI and manifest; the module is already deep | Worth exploring | Rejected |
| C3 | `manifest.py` | `build` does normalization, coverage, and integrity | Splitting creates three shallow modules that leak fail-closed state across seams | Speculative | Rejected, ADR conflict recorded |
| C4 | `runner.py` | `run` owns the private workspace lifecycle | A `Workspace` adapter would change `$WORKSPACE` redaction and therefore manifest bytes | Worth exploring | Deferred |

C3's warning: it contradicts ADR-0002 (fail-closed coverage) and ADR-0003 (raw
events in the child, normalization in the parent). The card in the HTML report
marks this so a future explorer does not re-suggest it. No ADR was written for
an ephemeral "not worth it now" decision.

## Grilling loop

The user delegated every decision to the manager and asked for autonomous
execution, so the grilling ran as a self-administered adversarial pass. Each
answer was attacked before acceptance.

- **Constraint:** no observable behavior change. Attack: a new module can change
  default paths. Answer: `Paths.from_args` reproduces the exact strings the three
  helpers produced. Evidence: golden comparison below.
- **Dependencies:** `cli.py` only. Attack: `runner` or `manifest` might import it.
  Answer: neither does; dependency direction stays one way.
- **Shape behind the seam:** one frozen dataclass, one class method, three string
  fields, no I/O and no new validation. Attack: that is a shallow wrapper with a
  class around it. Answer: the depth comes from owning three defaults plus
  override precedence plus the artifact-name table behind one interface, not
  from the number of methods. Six commands now share one rule.
- **What tests survive:** all 88. Attack: tests might assert the removed helpers.
  Answer: no test references a private helper; every assertion sits at a public
  seam.
- **What we refuse to change:** any capability string, any manifest byte, any
  checksum, any exit code, any redaction label, any coverage rule.

## What changed

New module `glassbox/paths.py` with `Paths.from_args(args)`. Removed
`_manifest_path`, `_base_path`, `_policy_path`, and the unreachable `_path`
helper from `cli.py`. The six command handlers now resolve paths once through
`Paths`. `manifest.py`, `policy.py`, `runner.py`, `bootstrap.py`, `events.py`,
`provenance.py`, `diff.py`, `redact.py`, and `render.py` were not edited in this
pass.

## Behavior preservation evidence

The capture script `scripts/capture_golden.py` records 13 public-seam fields:
two full manifests, five rendered outputs, one diff result, one approved policy,
the normalized event table, the provenance table, two verification results, and
the test count.

Commands run:

```
python scripts/capture_golden.py --phase before     # before the refactor
# ... applied C1 ...
python scripts/capture_golden.py --phase after
python scripts/capture_golden.py --compare
```

Fresh output:

```
behavior fields compared: 13
changed fields: none
test count before/after: 88 88
```

`python -m unittest discover -s tests -q` after the refactor: `Ran 88 tests ...
OK`. `python scripts/review_round.py --round 9 --all` reported only two findings,
both missing documents (`docs/ARCHITECTURE_REFACTOR.md` and `REVIEW_LOG.md`),
which this file and its companion resolve. A10 reported no shallow wrappers
after the change.

## Top recommendation, recorded

Ship C1. It is the only candidate that concentrates complexity without touching
a fail-closed rule, a redaction rule, or the parent/child seam. Re-run the
deletion test whenever a new handler needs a fourth artifact.
