# Written design: runtime dependency attribution

Date: 2026-11-12. Decision owner: the user delegated all decisions to the manager agent and asked for autonomous execution. The brainstorming skill's question gate is therefore opted out; the questions were self-administered in `docs/GRILLING.md` and every default is stated here as a manager call, not as user agreement.

## Intent and why

A developer adds a dependency and loses the ability to say what their program does. Static tools describe what code could do. Firewalls describe what a process did. APM describes which service handled a span. None of them attach a distribution name, version, and source line to a socket connect, a file write, or a subprocess spawn.

The felt pain: "Something in my 400 dependencies is phoning home. Which one, and where?" The timely version: AI agents install packages and write code that calls them; nobody reads the whole tree.

## Goals

1. Produce `capability -> distribution@version -> file:line:function -> count` for arbitrary CPython audit events, without modifying the target.
2. Make the artifact redacted, checksummed, reviewable, and diffable.
3. Gate CI on new capabilities and on coverage regression, failing closed.
4. Run on a stock Python 3.10 interpreter with zero dependencies.
5. Report incompleteness as data.

## Non-goals

Not a sandbox. Not a blocker. Not a scanner for other languages. Not a hosted product. Not a claim of exhaustive observation. Not a vulnerability scanner.

## Anti-goals

A false single attribution. A clean manifest read as proof of safety. A manifest that leaks a value. A noisy diff that engineers learn to click "approve" without reading.

## Approaches considered

**A. Record and gate side effects.** Observe audit events, write a manifest, enforce a policy. Rejected. `import-effects` already observes the same event classes with redaction and CI exit codes. `fastaudit` already gates with `sys.addaudithook`. A first prior-art audit killed this concept; see `docs/research/novelty-gap-audit.md`.

**B. Kernel or eBPF tracing.** Broadest coverage. Rejected. It needs root or capabilities, a recent kernel, and platform-specific code. It also destroys the one-command install story.

**C. Static call graph plus SBOM.** Rejected. It describes possible behavior, not an observed run, and cannot resolve dynamic imports, plugin loading, or generated calls.

**D. Runtime provenance graph (chosen).** Combine audit events with frame inspection and installed-distribution metadata. Keep recording, diffing, redaction, and policy as supporting features, not as the novelty claim. A second prior-art audit found no direct evidence of a generally available tool documenting this exact artifact; see `docs/research/attribution-novelty-audit.md`.

Manager call: D. It is the narrowest surviving gap, it is buildable with the standard library, and its failure modes are reported rather than hidden.

## Constraints

Real: CPython only; audit hooks are not a security boundary; frame mapping is ambiguous for namespace packages, vendored code, zipimport, frozen modules, and editable installs.

Assumed: the target is trusted development code; the CI runner uses the same interpreter family; the manifest is private.

Negotiable: event classes tracked; host redaction level; size of the retained caller stack.

Unknown: attribution accuracy on real third-party trees until the evaluation corpus runs.

## What is left to the builder

Event selection table, frame selector, distribution index layout, redaction tiers, manifest schema, policy grammar, launcher flag whitelist, and the evaluation corpus. All are specified in `docs/ARCHITECTURE.md` and `docs/PLAN.md`.

## Success criteria

- `python -m glassbox run -- python examples/sneaky_app.py` attributes a socket connect to `telemetry-sdk==1.4.2` at a known file, line, and function.
- A pure-stdlib target reports `stdlib` or `target` attribution and never invents a distribution.
- An ambiguous namespace package reports `ambiguous` with a candidate list.
- `glassbox check` exits 1 for a truncated manifest, a missing end marker, a checksum mismatch, and an unapproved new capability.
- No secret value, full argv, URL, or file content appears in any generated manifest.
- The full test suite passes before and after the architecture refactor, and golden manifests are byte-identical.
