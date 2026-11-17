# ADR-0004: report attribution ambiguity instead of resolving it by guesswork

**Status:** accepted.

**Context.** One import name can belong to several distributions. Vendored code sits inside another distribution. Editable installs lack reliable top-level names. C-extension callers leave no Python frame.

**Decision.** Provenance resolution returns a status and, when appropriate, a bounded candidate list. `resolved` requires either exact file ownership by one distribution or a single distribution for the frame's top-level module. Everything else is `ambiguous`, `unmapped`, `no-python-frame`, `stdlib`, or `third-party-unversioned`.

**Consequences.** Some capabilities have no single owner. That is the truthful result. `glassbox check` can be configured to allow unattributed capabilities, but does not do so by default.
