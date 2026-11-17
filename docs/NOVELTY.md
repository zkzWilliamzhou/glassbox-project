# Novelty claim, with its limits

**Claim.** As of 2026-11-12, no direct evidence was located that a generally available, rootless CPython tool produces a capability provenance graph of the form `capability -> [(distribution, version, file, line, function, count)]` for arbitrary interpreter-audited operations by combining live `sys.addaudithook` events with Python frame inspection and installed-distribution metadata, without modifying the target, loading a kernel module, or attaching with eBPF.

**What is not new.** Audit events (PEP 578), frame inspection, `importlib.metadata`, redaction, snapshot diffing, CI gating, capability manifests, APM spans, SBOMs, OS-level provenance, and policy enforcement. `import-effects`, `fastaudit`, Deno, Node, Falco, OpenTelemetry, Socket, `pip-audit`, `syft`, `grype`, SPADE, CamFlow, and approval testing all do parts of this.

**What is narrow and possibly new.** The composition into a reviewable, redacted, checksummed provenance artifact with a coverage-aware CI gate on an unprivileged stock CPython interpreter.

**Falsifiers.** A maintained tool documenting that exact output schema and deployment constraint; a published evaluation resolving frozen modules, zipimport, vendored packages, namespace packages, and editable installs to distribution versions; a released artifact doing the same with redaction and CI exit codes.

**Search limits.** Public English-language primary sources indexed by the research tools, on or before 2026-11-12. Proprietary products, unpublished code, private repositories, and anything published later are outside the boundary. "No direct evidence located" is not "does not exist".

**Known failure modes of attribution.** C-extension frames, frozen and zipimport paths, vendored code, namespace packages, editable installs, wrapper frames, thread and async handoffs, monkeypatching, and incomplete RECORD data. Glassbox reports `ambiguous`, `unmapped`, or `no-python-frame` rather than guessing.

Full audits: `docs/research/novelty-gap-audit.md`, `docs/research/attribution-novelty-audit.md`, `docs/research/threat-model-research.md`.
