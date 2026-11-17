# Threat model summary

The full review is `docs/research/threat-model-research.md`. It catalogued 45 risks. These are the ones that changed the design.

| Risk | Design response | Verification |
|---|---|---|
| Audit hooks are not a sandbox | README and SECURITY say so; no blocking claim | Docs agent checks every claim |
| Empty manifest read as "safe" | Coverage state on every manifest; `check` fails closed | `test_incomplete_coverage_fails`, `test_valid_run_produces_trustworthy_manifest` |
| Native code, `ctypes`, `fork`, `exec` bypass hooks | Recorded as degrading events; coverage becomes incomplete | `test_degrading_event_marks_coverage_incomplete`, `test_native_load_is_a_degrading_event` |
| `-E`, `-I`, `-S` drop the launcher | Launcher controls argv and rejects unknown flags | `test_rejects_flags_that_drop_the_launcher`, `test_hostile_interpreter_flag_is_refused_before_spawning` |
| Recursion inside the hook | fd opened before registration; two reentrancy guards; callback only does `os.write` of pre-serialized scalars | `test_reentrancy_guard_exists`, A02 AST check |
| Secret values in output | Names only; hosts hashed; argv as count plus length; files 0600/0700 | `test_manifest_text_contains_no_secret_values`, `test_os_system_does_not_echo_the_command` |
| Truncated or forged manifest | End marker, monotonic sequence, checksum | `test_tampering_is_detected`, `test_manifest_with_a_forged_coverage_field_is_refused` |
| Event flood filling the disk | Event budget and string caps; truncation invalidates the run | `test_event_budget_truncates_and_invalidates`, `test_truncation_invalidates_the_run` |
| Dual use for reconnaissance | No network calls, no upload, no policy from target, visible notice | Docs agent check |
| Supply-chain risk from vendored skills | `.claude/skills/_SOURCES.md` with SHA-256 per file | Packaging agent check |

**Single most dangerous false assumption:** that an unchanged or empty manifest proves the target is safe. The whole coverage model exists to make that assumption impossible to hold quietly.
