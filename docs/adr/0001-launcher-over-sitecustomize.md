# ADR-0001: use an explicit launcher, not sitecustomize

**Status:** accepted.

**Context.** The hook must be installed before any user code. `sitecustomize` is imported during `site` initialization, but `-S`, `-E`, and `-I` disable it, an existing `sitecustomize` can shadow it, and import-time side effects can precede it.

**Decision.** `glassbox run` parses the target command, rejects unknown interpreter flags, and executes a generated launcher with `sys.executable`. The launcher installs the hook, verifies it with a probe event, then dispatches with `runpy`.

**Consequences.** Only Python targets are supported. A non-Python command is refused instead of silently producing an uninstrumented run. Subprocesses started by the target remain uninstrumented and are recorded as degrading events. This is a narrower tool with an honest failure mode.
