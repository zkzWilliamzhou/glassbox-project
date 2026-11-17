# Contributing

Start with [CONTEXT.md](CONTEXT.md) and [GLOSSARY.md](GLOSSARY.md). The vocabulary there is load bearing: capability, provenance, attribution status, coverage, seam, depth.

Before you change behavior, run:

```
python -m unittest discover -s tests -v
python scripts/review_round.py --list
```

The review agents in `scripts/agents.py` encode the acceptance criteria in [docs/AGENTS.md](docs/AGENTS.md). A change that makes an agent fail does not merge.

Tests sit at public seams. Do not test private helpers. Do not write a test that recomputes the expected value the same way the production code does.

The architecture pass in [docs/ARCHITECTURE_REFACTOR.md](docs/ARCHITECTURE_REFACTOR.md) records the deletion test and the behavior-preservation evidence. If you deepen a module, add the same evidence again.

Repository skills live in `.claude/skills/`. Their provenance and digests are in `.claude/skills/_SOURCES.md`. Do not edit a vendored skill in place.
