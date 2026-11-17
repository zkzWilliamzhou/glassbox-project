# Self-administered grilling log

The user asked the manager to grill itself. No human turn was available, so each question was answered by an adversarial pass and each answer was attacked. Claims are labelled.

**Q1. What are you actually building, in one sentence?** A CLI that names the installed distribution and source line responsible for each runtime side effect. (decision)

**Attack:** That is a profiler with extra steps. **Answer:** A profiler samples where time goes. This attaches a capability to a specific call site in a specific version of a specific package. Different artifact, different question.

**Q2. Does it already exist?** First answer: no. (assumption) **Attack:** Search. **Result:** `import-effects` records the events; `fastaudit` gates them; APM traces calls; SCA lists packages. The first concept, "record and gate", was killed. (located evidence) The pivot to provenance survived as "no direct evidence located", not "does not exist". (decision)

**Q3. Would a one-liner do it?** Yes for the mechanism: hook plus `sys._getframe()` plus `importlib.metadata`. (located evidence) **Attack:** Then the product is trivial. **Answer:** The one-liner does not resolve file ownership, namespace ambiguity, vendored code, editable installs, or wrapper frames; does not redact; does not produce a checksummed manifest; does not fail closed. (idea, tested in `tests/test_provenance.py`)

**Q4. What is the most dangerous false assumption a developer could make?** That an empty manifest proves no capability was exercised. (located evidence, from the threat model) **Mitigation:** every manifest carries coverage state; `check` refuses incomplete coverage; README says audit hooks are not a sandbox. (decision)

**Q5. Can it be bypassed?** Yes. `ctypes`, native extensions, `fork`, `exec`, `-E`, `-I`, `-S`, a child interpreter that drops the launcher. (located evidence) **Mitigation:** record a degrading event, mark coverage incomplete, fail closed. Reject interpreter flags the launcher cannot verify. Never call this a sandbox. (decision)

**Q6. What leaks?** Host names, internal paths, argv with tokens, env values, URLs. (located evidence) **Mitigation:** hosts hashed by default, paths classified and redacted, argv recorded as a count and a hash only, env values never written, files mode 0600 in a 0700 directory. (decision)

**Q7. Why would anyone care enough to star it?** The demo answers a question in ten seconds that currently takes an afternoon of `strace` and source reading. (prediction) **Attack:** Prediction, not evidence. **Answer:** Correct. Stars are a distribution outcome. `docs/PLAN.md` lists the conditions and marks them unverified. (decision)

**Q8. Can you build it here, honestly?** Yes for CPython 3.10+, stdlib only, with a labelled evaluation corpus. (assumption, verified by running the suite) Unknown: accuracy on real frozen, zipped, and C-extension-heavy trees. (uncertainty)

**Q9. What would make you stop?** A primary source documenting the same provenance graph with the same deployment constraints. (decision) A second audit did not find one. Search boundaries are recorded. (located evidence)

**Q10. What are you refusing to do?** Claim 105k stars as an engineering result. Claim absolute novelty. Claim security containment. Record secret values. Guess a single distribution when metadata is ambiguous. (decision)

**Q11. What changes after the architecture pass?** Nothing a user can observe. (decision) Evidence: identical golden manifests, identical CLI output, identical exit codes, same test count. See `docs/ARCHITECTURE_REFACTOR.md`.

## Decision log

| Decision | Rationale | Rejected alternative | Revisit trigger |
|---|---|---|---|
| Pivot from record-and-gate to provenance | Prior art killed the first concept | Ship the weaker claim anyway | A source proving the pivot is also taken |
| Rootless CPython audit hooks | One-command install, no platform code | eBPF for coverage | Users need kernel-grade completeness |
| Fail closed on coverage loss | A false clean bill is worse than a failed CI run | Best-effort warning | Users accept a detection-only mode |
| Report ambiguity, never guess | A false single answer creates a false CI gate | Pick the first candidate | Metadata APIs become unambiguous |
| Stdlib only, Python 3.10+ | Reproducible here and in CI | Require 3.12 `sys.monitoring` | 3.10 support is dropped |
