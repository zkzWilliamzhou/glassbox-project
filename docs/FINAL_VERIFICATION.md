# Final verification

Date: 2026-11-12 (Asia/Shanghai). Manager sign-off after review round 10.

## Gates

| Gate | Command | Result |
|---|---|---|
| Full test suite | `python -m unittest discover -s tests -q` | Ran 88 tests, OK |
| All ten review agents | `python scripts/review_round.py --round 10 --all` | 0 findings, 0 critical, 0 major |
| Behavior preservation | `python scripts/capture_golden.py --compare` | 13 public-seam fields compared, 0 changed, test count 88 -> 88 |
| Clean offline demo | `python -m glassbox run -- python examples/clean_app.py` | exit 0 |
| Sneaky offline demo | `python -m glassbox run --python-path examples/fake_site --track-env -- python examples/sneaky_app.py` | exit 0 |
| Attribution | `python -m glassbox blame net.connect:127.0.0.1:9` | telemetry-sdk 1.4.2, `client.py:8 ping`, status resolved |
| Baseline approval | `python -m glassbox approve ...` | exit 0 |
| CI gate | `python -m glassbox check ...` | `check: PASS` |
| Adversarial suite | `tests/test_adversarial.py` (10 cases) | included in the 88 passing tests |

Baseline before any fix: `Ran 77 tests ... FAILED (failures=19, errors=2)`.
Ten review rounds and their agent outputs are in `REVIEW_LOG.md` and
`docs/review/round-01.txt` ... `round-10.txt`.

## Workflow diagram (archify)

- Type: `workflow`, schema v2, quality profile `showcase`.
- `validate`: 9/9 artifact checks pass, 0 composition errors, 0 warnings.
- `deliver`: specification SHA-256
  `741214377681749a6d6238715146bb5bfcc93282d900db70ebf93a54556fdbf1`
  (3693 bytes); artifact SHA-256
  `ad2dc84d965caf34e9b6b120620c61164ad24ec5b6215886a5fe148633374cd6`
  (810462 bytes). File: `docs/workflow.html`.
- Automated browser evidence: `visual-check` returned `ok=true`,
  `status=pass`, 0 diagnostics, on the exact delivered HTML.
- Perceptual visual review: **performed** on the 1440x900 light screenshot
  (`docs/workflow.visual-check.1440x900.light.png`). The single main path is
  readable, all node labels and relationship labels are legible, no content is
  clipped, and the legend does not collide with the navigation dock. One minor
  observation: a sparse lower band remains below the diagram at the desktop
  width cap; it does not obscure any content. Accepted, not counterfeited with
  hidden overflow or reduced typography. Other viewport sizes were covered by
  the automated `visual-check` containment and readability receipts.

## Architecture pass

`docs/ARCHITECTURE_REFACTOR.md` records the deletion test on four candidates.
Only the `Paths` deepening was shipped. Golden comparison proves no observable
behavior changed: no capability string, manifest byte, checksum, exit code,
redaction label, or coverage rule was altered.

## Honest limits

- 105k GitHub stars is an ambition, not a prediction. Nothing in this repo
  guarantees adoption.
- `docs/NOVELTY.md` is a bounded "no direct evidence located" claim, not a
  proof that no similar tool exists.
- Known attribution and monitoring gaps are listed in `docs/THREAT_MODEL.md`
  and `docs/NOVELTY.md`. Glassbox fails closed and reports `unmapped`,
  `ambiguous`, or `no-python-frame` rather than guessing.
- Installed upstream skills live outside this archive in
  `/data/workspace/.agent-skills/`; curated vendored copies and their SHA-256
  provenance are in `.claude/skills/`, listed in `SKILLS_INSTALLED.md`.
