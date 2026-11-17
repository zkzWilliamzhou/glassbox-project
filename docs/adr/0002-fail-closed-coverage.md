# ADR-0002: fail closed on an uncertain observation window

**Status:** accepted.

**Context.** A clean manifest is easy to misread. CPython audit hooks can be bypassed. A monitor that fails open is worse than no monitor.

**Decision.** Every manifest carries `coverage`. Degrading events, a missing probe, a missing end marker, truncation, and checksum failure all invalidate the run. `glassbox check` returns 1 for an invalid run even if the capability set matches the policy.

**Consequences.** Noisy CI for programs that legitimately fork or load native extensions. A policy may explicitly allow a named degradation. The default stays strict.
