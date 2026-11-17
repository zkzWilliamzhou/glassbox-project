# ADR-0003: raw events in the child, all normalization in the parent

**Status:** accepted.

**Context.** A hook that calls `open`, `import`, `importlib.metadata`, or `os.path.realpath` can trigger further audit events and recurse. It also makes the hot path expensive.

**Decision.** The child hook writes only bounded scalars: event name, whitelisted arguments, a bounded frame list, thread id, and a sequence number. The parent builds the distribution index from metadata serialized by the child at startup, then normalizes, resolves provenance, and redacts.

**Consequences.** The event file contains raw paths and argument fragments before redaction. It lives in a 0700 temporary directory, is mode 0600, and is deleted after the parent reads it. The exported manifest is redacted; the raw file is not an artifact.
