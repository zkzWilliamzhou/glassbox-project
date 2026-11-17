# Project context

Glassbox answers one question: which installed Python distribution caused this runtime side effect, and where in its code?

The program ships as a CLI. It runs a Python target inside a launcher that installs a CPython audit hook before user code. The launcher writes raw events to a private file. A parent process normalizes those events, resolves provenance against the child's installed-distribution metadata, redacts, and writes a manifest.

Hard constraints:

- Python 3.10+, standard library only, no root, no eBPF, no strace, no source changes to the target.
- Never claim to be a sandbox.
- Never record secret values, file contents, headers, URLs, or full command argument vectors.
- Never convert an ambiguous attribution into a single answer.
- Fail closed when the observation window is uncertain.
- A CI gate operates on capabilities and coverage, not on package reputation.

Decisions are recorded in `docs/adr/`. The design spec is `docs/superpowers/specs/2026-11-12-runtime-attribution-design.md`.

Non-goals: other languages, kernel-level completeness, malware containment, runtime blocking of dangerous calls, GUI dashboards, hosted services, and telemetry upload.
