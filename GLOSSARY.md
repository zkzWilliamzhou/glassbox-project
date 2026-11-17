# Glossary

These names are used in code, tests, issues, and architecture notes. Do not invent synonyms.

- **capability**: a normalized, redacted description of an observed side effect. Written `kind:target`, for example `net.connect:127.0.0.1:9`. It is evidence about one run, not a permission grant.
- **event**: one CPython audit event as delivered to the hook, before normalization. Events are raw and never exported.
- **provenance**: the mapping from a capability to the Python frame that caused it, including distribution, version, file, line, function, and count.
- **attribution status**: one of `resolved`, `ambiguous`, `unmapped`, `no-python-frame`, `stdlib`, `third-party-unversioned`. Ambiguity is reported, never collapsed into a guess.
- **coverage**: a statement about the observation window, not about the target. Complete coverage means the hook was installed before user code, the probe fired, the end marker is present, and no degrading event occurred.
- **degrading event**: `proc.exec`, `os.exec`, `proc.fork`, `native.load`, or `monitor.hook-added`. Any of these makes full process-tree coverage false.
- **manifest**: the versioned, redacted, checksummed artifact written after a run.
- **policy**: the committed rules `glassbox check` enforces.
- **seam**: the public interface where a test observes behavior without reaching inside a module.
- **module depth**: how much complexity an interface hides. A deep module hides a lot behind a small interface.
- **deletion test**: would deleting this module concentrate complexity, or just move it? A "yes, concentrates" is the signal for deepening.
- **adapter**: the code that translates an external shape into the module's own vocabulary.
- **leverage**: how much behavior one decision at a seam controls.
- **locality**: how close related decisions sit to each other in the code.
