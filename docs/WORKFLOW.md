# Workflow

```
G0 research ──> G1 design ──> G2 workflow + agents
                                    │
                                    v
                          G3 core (launcher, hook, provenance)
                                    │
                                    v
                          G4 product (manifest, diff, policy, CLI)
                                    │
                                    v
                          G5 eight-plus review rounds  <── rejects ──> agents redo
                                    │
                                    v
                          G6 architecture deepening (behavior frozen)
                                    │
                                    v
                          G7 release verification
```

The manager owns every gate. An agent submits a specific artifact. The manager checks it against the charter in `docs/AGENTS.md`. A shallow, missing, or fabricated artifact goes back with a sharper brief. Nothing advances on an agent's own claim of success.

## Round protocol

1. Name the round and the defect class it hunts.
2. Run `python scripts/review_round.py --round N --focus <class>`.
3. Run the full test suite.
4. Read the findings. Fix each real one. Add a regression test that fails without the fix.
5. Re-run the round and the suite. Record the evidence in `REVIEW_LOG.md`.
6. Only then close the round.

## Agent roster

| Agent | Specialization | Failure it is accountable for |
|---|---|---|
| A01 Correctness | Public-seam behavior, event normalization | Wrong capability strings, lost events |
| A02 Security | Hook safety, injection, permissions | A callback that recurses or leaks a value |
| A03 Redaction | Secret and identifier handling | Any value, URL, or full argv in a manifest |
| A04 Coverage | Fail-closed semantics | A clean manifest produced from an uncertain window |
| A05 Policy | CI gate and policy schema | A bypass that makes `check` return 0 |
| A06 Diff | Semantic comparison | Noise from ordering, or a missed new capability |
| A07 Packaging | Imports, pyproject, CI matrix | A broken install or unsupported interpreter |
| A08 Performance | Hot-path cost and event budget | Unbounded growth in the hook |
| A09 Docs | Consistency and honesty | A claim the code does not support |
| A10 Architecture | Module depth and seams | Shallow wrappers and leaked internals |

## Skills installed into the program

`.claude/skills/` carries curated skills from the vendored GitHub repos: brainstorming, grilling, improve-codebase-architecture, codebase-design, tdd, verification-before-completion, systematic-debugging, requesting-code-review, and stop-slop. `.claude/skills/_SOURCES.md` records the repository, path, and SHA-256 of each file so a contributor can verify provenance without trusting a copy.
