# Glassbox Threat Model and Safety Review

## Executive judgment: Glassbox is a best-effort capability recorder, not a capability boundary

Glassbox should be positioned as an **adversarial test input generator and regression recorder for trusted development workloads**. It is not a sandbox, not a reliable deny-list, and not a capability-security boundary. The strongest evidence is CPython’s own documentation: `sys.addaudithook` is explicitly unsuitable for implementing a sandbox, malicious code can trivially disable or bypass hooks installed this way, and the official recommendation for security-sensitive monitoring is to install native hooks before runtime initialization while closely controlling or removing modules that permit arbitrary memory modification, such as `ctypes` [1]. PYTHONPATH injection of a bootstrap recorder therefore cannot provide the same guarantees as a modified interpreter, `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES` shim, kernel namespace, seccomp, or ptrace boundary.

This distinction changes the security architecture. Glassbox must fail closed when coverage is uncertain: emit `coverage:unknown`, refuse `check` approval unless a policy explicitly accepts the unknown coverage, and never convert absence of an audit event into proof that an operation did not occur. Its output should be treated as a detection artifact with a measured confidence level, not a definitive audit log.

The recorder can provide real value for trusted Python targets: it can observe many CPython and standard-library operations before the requested operation completes, raise an exception to abort that operation, or terminate the interpreter [1]. However, its process-local scope means it cannot see a child binary after `execve`, independently started interpreters, non-Python processes, or native code that reaches kernel interfaces without raising a CPython audit event. The `import` event also exposes the module name, filename, `sys.path`, `sys.meta_path`, and `sys.path_hooks` [2], while `subprocess.Popen` exposes executable, args, cwd, and env [2]. This creates a second-order risk: the monitor’s own evidence stream may contain secrets, command lines, paths, and DNS names.

**The single most dangerous false assumption is that an empty or unchanged manifest proves a target is safe.** An absence can mean any of the following:

- the target performed no observed capability;
- the operation happened outside the interpreter;
- a child process dropped the injected bootstrap;
- the target ran under `-E`, `-I`, `-S`, an incompatible interpreter, or a frozen runtime;
- the relevant call does not raise the expected audit event on that CPython version;
- a native extension, `ctypes`, `os.fork`, `os.exec*`, or shell intermediary bypassed the hook;
- the event was filtered, redacted, deduplicated, or lost;
- the hook crashed before persisting the event.

The design must therefore separate **observed capabilities**, **intended capabilities**, **uninstrumented transitions**, and **manifest integrity**. `glassbox check` may enforce intended behavior only after the run has demonstrated sufficient coverage; otherwise it must fail closed.

## 1. Process-local observability is the foundational security boundary

The monitor sees the interpreter that executes it, not the operating system or an entire process tree. CPython documentation states that hooks added with `sys.addaudithook` are appended to the list for the current interpreter, while native hooks installed through `PySys_AddAuditHook()` run first and apply across interpreters created after installation [1]. Glassbox’s generated bootstrap executes only inside the target interpreter that imports it; it does not attach to sibling processes, later `execve` images, or processes that clear `PYTHONPATH`.

This limitation should be built into the artifact model. Every manifest must carry at least the following metadata:

| Metadata field | Security purpose |
|---|---|
| `monitor.runtime` | Records CPython implementation and version |
| `monitor.schema` | Prevents semantic drift across Glassbox versions |
| `monitor.install_method` | Distinguishes sitecustomize bootstrap, explicit import, and unsupported methods |
| `monitor.first_event_id` | Detects hook installation after early interpreter side effects |
| `monitor.install_result` | Records whether hook registration was observed and verified |
| `monitor.boot_complete` | Differentiates partial from complete recorder initialization |
| `child_policy.applied` | Records whether children inherit instrumentation |
| `coverage.uninstrumented_transitions` | Makes exec, fork, spawn, shell, and native calls explicit |
| `manifest.integrity` | Detects truncation, replay, and unsigned or modified artifacts |

A child policy must not silently claim inheritance. A run should report one of three explicit states:

1. **no-child-instrumentation** — the default and most honest state;
2. **transitive-instrumentation-attempted** — requires the same interpreter, an `argv[0]` shim, preserved `PYTHONPATH`, and successful re-installation;
3. **not-applicable** — used when the child is a known non-Python executable.

For every other child, the parent manifest should record `child:uninstrumented` and immediately invalidate any higher-level policy that depends on full process-tree coverage.

The native API exists, but stdlib-only Python code cannot directly invoke it. PEP 578 documents that `PySys_AddAuditHook()` may be called from C at any time, including before `Py_Initialize()`, and that native hooks are global while Python hooks are interpreter-local [3]. A later CPython API reference also states that the native hook API can safely be called before the runtime is initialized [5]. Glassbox cannot satisfy that recommendation through `PYTHONPATH` injection alone.

**The honest mitigation is defense in depth and an explicit non-goals statement.** A deployable security monitor should either modify the launcher to call a native audit API before runtime initialization or place the workload inside an operating-system-level sandbox. Glassbox’s correct role is development-time evidence collection, fuzzing, regression testing, and alert generation. It may raise an exception to block the specific audited Python call that emitted the event, but it does not prevent the same interpreter from subsequently reaching the kernel through another path.

## 2. Hook bypass must be treated as a capability-degradation event

The following table assesses each requested bypass vector and assigns an honest severity. “Blind spot” means the target may exercise a real capability without a corresponding capability tuple appearing in the manifest. “Hook removal” refers specifically to removing the Python-level hook object from within the monitored interpreter. The “high” rating does not mean the tool will necessarily crash; it means the trust claim must be downgraded.

| Vector | Real blind spot? | Adversarial mechanism | Severity | Likelihood in untrusted code | Required mitigation and claim |
|---|---:|---|---:|---:|---|
| `sys.addaudithook` removal | No for ordinary public-API removal; possible via runtime corruption | Python hooks are not on a public removal API [1]; code that corrupts objects, frame state, or internal structures has already escaped the model | Medium | Medium | Record `sys.addaudithook` and integrity events; detect hook-function mutation; terminate or fail closed on memory-corruption primitives. Never claim immunity. |
| `ctypes` / `_ctypes` | **Yes** | `ctypes` documents low-level native-library and process-memory access, allows bypassing Python safety mechanisms, and can execute arbitrary native code [4]. | Critical | High for untrusted code | In security mode, raise on `ctypes.dlopen`, `ctypes.dlsym`, and `ctypes.call_function`; remove or block the module only in a custom interpreter build. Public Glassbox must record the blind spot and invalidate `check`. |
| Native compiled extension | **Yes** | A C/C++ extension can call syscalls, open sockets, load libraries, and execute binaries without a Python audit event [6]. | Critical | High for third-party packages | Enumerate loaded extensions through `sys.modules` and import evidence; maintain an allow-list or provenance requirement; on unknown native module, set coverage incomplete and fail `check`. |
| `os.fork` | **Yes, conditionally** | The Python hook state remains in the forked child, but threads, locks, and import state may be unsafe. The child may also `execve` a non-Python binary. | High | Medium | Raise on `os.fork`; require `multiprocessing` start-method policy; record `os.posix_spawn`; deny direct fork/exec unless explicitly permitted. |
| `os.forkpty` | **Yes** | Same process-inheritance concern as `os.fork`, with a new controlling terminal. | High | Low | Same control as `os.fork`; deny by default in `check`. |
| `os.exec*` / `posix_spawn` | **Yes** | These events identify the intended transition, but the new executable is no longer instrumented unless it explicitly re-installs the recorder. | Critical | Medium | Record executable, args, and env; require policy that permits exact transitions and either re-installs or denies them; default to `child:uninstrumented`. |
| Native binary after `exec` | **Yes** | No Python hook exists in the new process image. | Critical | High for shells and toolchains | Reject or wrap the transition; enforce a binary allow-list; provide an opt-in shim only after testing, never enable transitive mode silently. |
| `python -S` | **Yes** | `-S` disables automatic import of `site` and its implied `sitecustomize` processing. | High | Low for ordinary applications, high for deliberately evasive targets | Detect `-S`, `-E`, and `-I` on `argv`; warn when the bootstrap depends on `sitecustomize`; use a direct bootstrap import rather than relying solely on site processing. |
| `python -E` | **Yes** | `-E` ignores `PYTHON*` environment variables, including `PYTHONPATH`. | Critical | Low unless deliberately used | Fail closed unless the bootstrap is loaded through `sitecustomize`, an explicit launcher wrapper, or a modified interpreter. Record the option and do not let the run silently become uninstrumented. |
| `python -I` | **Yes** | `-I` applies `-E`, `-P`, and `-s`. | Critical | Low unless deliberately used | Same as `-E`: refuse the run unless bootstrap installation can be independently confirmed. |
| `PYTHONPATH` stripping | **Yes** | The target or a wrapper may overwrite `PYTHONPATH` before interpreter startup. | High | Medium | Generate a wrapper that snapshots and restores the audit path, installs the hook before delegating, and fails if restoration is impossible. |
| `PYTHONNOUSERSITE` | No for hook persistence; yes for import-side-effect assumptions | It disables user-site behavior, not `sys.addaudithook`. | Low | Low | Do not depend on user-site import side effects. |
| `sitecustomize` / `usercustomize` conflicts | **Yes** | A host’s existing `sitecustomize` may import or raise before Glassbox installs the hook. | High | Medium | Install the hook in the earliest safe phase, preferably through a launcher; record `sitecustomize` provenance and import order; treat early imports as coverage loss. |
| Hook-install ordering | **Yes** | The `site` module and `sitecustomize` run after the interpreter is already partially initialized; early imports can occur before the hook is installed. | Critical | High | Use a launcher or embedding host, record first event number, compare expected startup events, and fail if the hook was not installed before user entry. |
| Import-time side effects before hook install | **Yes** | A package imported during interpreter startup may open files, resolve DNS, execute code, or load native libraries first. | Critical | High | Block the run unless hook installation precedes all package imports; record early events and detect gaps. |
| Child drops the injected path | **Yes** | Children may use a different interpreter, sanitize the environment, or ignore `PYTHONPATH`. | Critical | High | Default to non-transitive; require an explicit shim, same-interpreter constraint, and installation confirmation for inheritance. |
| venv or shebang interpreter | **Yes** | Installed scripts invoke their own interpreter through an absolute shebang, ignoring the caller’s environment. | High | High for console scripts and `pipx` | Resolve the shebang, re-exec under the target interpreter with the bootstrap, and refuse opaque shims. |
| Frozen apps | **Yes** | A frozen app may control startup, embed a different Python build, or use `Py_Initialize()` directly. | Critical | Low to medium | Probe interpreter identity, frozen state, and hook install; if unverified, fail closed and advise OS-level instrumentation. |
| `multiprocessing` spawn | **Yes** | Spawn starts a fresh interpreter, so it does not inherit the parent’s Python hook. | High | Medium | Preload the bootstrap into the new interpreter, verify installation through a startup event, and deny spawn until coverage is confirmed. |
| `addaudithook` registration suppression | **Yes** | Existing hooks can raise a `RuntimeError` to prevent a later hook from being added; the exception is suppressed, so the caller cannot assume installation succeeded [1]. | High | Medium | Install the Glassbox hook first, but do not trust installation order alone. Require a deterministic challenge event and a receipt, not just the absence of an exception. |
| `subprocess` with `shell=True` | **Yes** | The command string is audited, but the shell may rewrite tokens, call built-ins, or invoke arbitrary commands. `OSError` is raised only if the shell itself is not found [7]. | Critical | Medium | Deny `shell=True` by default; if allowed, permit only a static shell and constrained command class; require child-instrumentation for the shell. |
| Symlink or path-normalization race | **Yes** | A symlink may make the recorded path differ from the resolved target, and the target may change after logging. | High | Medium | Canonicalize paths after the relevant operation; record both raw and resolved paths; use `O_NOFOLLOW` and parent-directory checks where supported. |
| `os.add_dll_directory` | **Yes** | The event exposes a directory added to the DLL search path, which may later cause unexpected native loads [2]. | High | Medium | Record the path, restrict writable directories, and deny untrusted or mutable DLL search locations. |
| Audit event or argument drift across CPython 3.8–3.13 | **Yes** | Event names and schemas are CPython-specific and may change across feature releases [3]. | High | Medium | Version-pin the schema, record exact interpreter version and implementation, gate policies on supported versions, and test each supported release. |
| `urllib.Request` capturing only request construction | **Yes** | The documented event exposes `fullurl`, `data`, `headers`, and `method`, but recording it does not prove that bytes were transmitted [2]. | Medium | Medium | Create separate observed states for `request-built`, `connection-attempt`, and `response-received`; do not infer success from request construction. |
| `env` reads through `os.putenv` rather than Python attribute access | **Yes** | Direct native reads may not raise a Python-level event. | Medium | Medium | Do not claim exhaustive environment observation; add OS controls around secret environment variables and fail closed in strict mode. |

The most defensible design is a small native launcher shim rather than a Python bootstrap alone. The launcher should call the native audit API before runtime initialization, install a minimal verifier, and pass only approved configuration into the interpreter. Public documentation must state that the stdlib-only Python version cannot make this claim.

## 3. Completeness failures should produce failed runs, not silent manifest gaps

A monitor that fails open is worse than no monitor because it creates false assurance. The recorder must distinguish between the following outcomes:

| Outcome | Required artifact state | `check` behavior |
|---|---|---|
| `monitor_installed_before_user_code` | Hook-install receipt appears before all user-entry events | Eligible for approval |
| `monitor_installed_late` | At least one startup or import event preceded installation | Fail closed |
| `monitor_install_unconfirmed` | No deterministic challenge event or receipt | Fail closed |
| `monitor_disabled_by_runtime_flag` | `-E`, `-I`, `-S`, or another unsupported option detected | Fail closed unless an independent installation path is confirmed |
| `uninstrumented_child_transition` | `os.exec*`, `posix_spawn`, shell, native binary, or unverified spawn observed | Fail closed unless the transition is explicitly permitted |
| `native_extension_loaded` | Unknown or disallowed extension appears in the module set | Fail closed |
| `audit_event_lost` | Recorder crash, manifest truncation, or missing sequence number | Treat run as invalid |

The hook should use a monotonic sequence number, an append-only record of observed event categories, and a final `boot_complete` or `shutdown_complete` event. An abnormal exit must not automatically validate the manifest; the loader must require a checksum and an explicit end marker.

The startup challenge should not be a comment or print statement. The launcher should:

1. register the hook;
2. cause one safe, version-pinned operation;
3. require the resulting event to appear with the expected schema;
4. verify that the event occurred before user entry.

Installation is not confirmed merely because `sys.addaudithook()` returned normally. The official documentation explicitly states that a `RuntimeError` from an existing hook prevents the new hook from being added and that the exception is suppressed, so callers cannot assume installation unless they control all existing hooks [1].

For native extensions, the manifest should record more than a module name. The post-run module inventory should include:

| Field | Purpose |
|---|---|
| `extension_path` | Identifies the loaded shared object |
| `sha256` | Detects replacement or mixed versions |
| `import_time` | Identifies extensions loaded before the hook |
| `abi_tag` | Detects incompatible or unexpected builds |
| `source_origin` | Links the artifact to a reviewed provenance record |
| `first_observed_event` | Determines whether the recorder saw the import |

Any extension loaded before hook installation must place the run in a higher-risk coverage tier. This shifts the security argument from “the recorder saw nothing” to “the recorder can prove when its observation window began and which known blind spots remained.”

## 4. Redaction must cover identifiers, not just secret values

A tuple such as `net.connect:host:port` still exposes security-sensitive information even when no credential is recorded. The full URL, headers, and method surfaced by `urllib.Request` may contain tokens, session cookies, internal DNS names, customer identifiers, or confidential query strings [2].

Glassbox should apply these redaction tiers:

| Sensitivity tier | Example fields | Permitted default output |
|---|---|---|
| Secret values | Passwords, tokens, cookies, private keys, authorization headers | One-way tag plus deterministic scope ID; never the value |
| High-risk identifiers | Account IDs, internal DNS names, session IDs, customer IDs | Domain class and truncated stable hash |
| Routing identifiers | Public hostnames, ports, IP address families | Public hostname and port; no query or path |
| File capabilities | Path, mode, flags | Redacted basename and operation class; full path only when explicitly enabled |

A reversible transform is not redaction. If the tool merely masks `sk-...` while retaining enough material to reconstruct the original, the manifest remains sensitive. Redaction should be deterministic only within a single run or policy scope; it must not be a global dictionary that allows an attacker to recover values across manifests.

Environment variables require different treatment from files. A policy may need to know whether a program reads `DATABASE_URL` without learning the URL. The default should:

1. record the variable name and a stable non-secret category;
2. never record the value;
3. refuse to record values even when a verbose flag is enabled;
4. warn when a name matches a deny-list but emit only the name.

The `subprocess.Popen` event exposes `executable`, `args`, `cwd`, and `env` [2]. This is a command-injection and reconnaissance channel. Command arguments should be tokenized and normalized, but the recorder must not echo passwords, tokens, URLs with embedded credentials, or uncontrolled request bodies.

The default storage path must be private. Glassbox should:

- create files with mode `0600`;
- create directories with mode `0700`;
- set the umask to `077` before creating sensitive outputs;
- reject destinations that are symbolic links;
- reject world-readable or group-readable existing files in strict mode;
- use `os.replace()` rather than write-then-move sequences;
- write the final checksum and `end_event` after the data are stable.

Temporary artifacts should use `tempfile.mkstemp` or equivalent APIs that create files with restricted permissions. They should be removed promptly, and any failure to remove a manifest must be logged as a potential secret-retention event.

Core-dump controls must also be explicit. A manifest or crash artifact may contain Python frames, local variables, or buffered command data. The CLI should document whether it calls `resource.setrlimit` to disable core dumps and should never enable dumping merely because the target requested it. The same caution applies to external logging systems: if the manifest travels to a log pipeline, its schema is sensitive even after values are masked.

## 5. `diff` and `check` are high-value attack surfaces and must be deterministic

Semantic diff is not “ignore all formatting.” It must compare normalized capability intent while preserving operation order and coverage state. Two runs may be semantically different even if they contain the same set of tuples:

| Change | Why it matters |
|---|---|
| `file.write` moved before `net.connect` | May change the observable side-effect order or reveal a sequencing dependency |
| `file.read` changed to `file.write` | Different capability and potential data-integrity impact |
| One network destination changed | May indicate exfiltration, new dependency, or a malicious endpoint |
| Argument length changed | May indicate a new secret-bearing argument |
| Child policy changed from `deny` to `allow` | Changes the security boundary, not merely runtime detail |
| Monitor version changed | Changes schema interpretation and coverage claims |
| Coverage state changed | A missing event may now mean incomplete coverage rather than identical behavior |

The comparison must use stable canonical JSON with sorted object keys and unambiguous string encoding. Floating-point values, process IDs, nanosecond timestamps, and randomized paths should be normalized only when a policy explicitly allows it. Raw data and full URLs must never be used as comparator material.

`diff` should report a result such as:

```json
{
  "decision": "different",
  "reason": "network-destination-changed",
  "before": "net.connect:api.internal.example:443",
  "after": "net.connect:metrics.example:443",
  "confidence": "high"
}
```

It should not silently map both URLs to `net.connect:443` or emit only a percentage.

`check` must parse JSON with a strict schema. It should reject duplicate keys, unexpected field types, oversized numbers, `\u2028`/`\u2029` if normalization is enabled, and any unknown top-level field in strict mode. Policy files themselves should carry a schema version and a checksum.

`check` should fail for the following reasons even when the observed capability set is identical:

- the recorder was not installed before user code;
- a new native extension appeared;
- a child transition changed;
- coverage status regressed;
- monitor or schema version changed;
- a policy field was added or removed.

The policy language must distinguish `deny`, `allow`, `observe`, and `require`. `allow` means the capability is compatible with the intended manifest; it does not mean the run has full coverage. `require` should establish behavioral expectations, while `coverage:` constraints should establish what the monitor must prove about its own observation window.

| Capability or condition | Safe default | Allowable exception |
|---|---|---|
| `ctypes.dlopen` / `ctypes.call_function` | `deny` | Explicitly named trusted native helper |
| `os.fork` / `os.forkpty` | `deny` or `require_safe_replacement` | Controlled `multiprocessing` start method |
| `os.exec*` | `deny` | Explicit binary and reinstrumentation contract |
| `subprocess.Popen shell=True` | `deny` | None for untrusted code |
| `net.connect` | `deny` or allow-list of hostname class plus port | Typed, reviewed destination list |
| `env.read` | Allow-list of intentionally read names | Secret names never permitted |
| `file.write` outside sandbox | `deny` | Explicit output directory |
| Uninstrumented child | `deny` | Opt-in transitive mode with shim and proof |
| Native extension | `deny` | Hash-allow-listed, reviewed extension |

The CI gate should require both a baseline and a coverage artifact. If a developer deletes the baseline or manifest, `check` must fail. A new baseline is a policy change and should require human approval.

## 6. Dual-use behavior is inherent and must be constrained by design

The same event stream that helps defenders can help an attacker fingerprint a package, discover an environment, or choose an exploit. CPython exposes the interpreter and its state during startup, including through the `import` event, which records the module, filename, `sys.path`, `sys.meta_path`, and `sys.path_hooks` [2]. The `subprocess.Popen` event exposes executable, arguments, working directory, and environment [2]. An attacker who can run Glassbox against an untrusted target can use it to enumerate the host, infer installed packages and paths, learn internal service names, and reconstruct command lines.

Glassbox should therefore treat its own output as sensitive and require authorization before use. Each run should be associated with:

- an actor or automation identity;
- an explicit purpose;
- a target provenance record;
- an output destination;
- an authorization scope.

The following guardrails should be mandatory:

1. **No remote targets by default.** Network names and addresses in the output may reveal internal topology; the CLI must not contact a remote endpoint without an explicit opt-in.
2. **No credential echo.** Values are never recorded, and secret-bearing names are not emitted unless a policy explicitly allows the name category.
3. **No path-existence oracle beyond the declared operation.** If `open` receives an unnormalized path, the recorder must not expand it speculatively.
4. **No package exfiltration helper.** Capability fingerprints must remain local; bulk export to third parties requires a separate command and authorization.
5. **Restricted child execution.** `glassbox run` should not automatically become a general shell wrapper. Dangerous transitions should require an explicit policy and interactive confirmation.
6. **Rate and output limits.** A target that floods events can cause log exhaustion, disk pressure, or a denial-of-service condition. The recorder needs an event budget, truncation policy, and rejection threshold.
7. **Immutable authorization.** The command should not read a policy from the untrusted target’s repository or from an `http://` URL. Local policy should be integrity-protected.
8. **Signed releases and manifests.** The Glassbox distribution should be signed or digested, and released policy versions should be separately signed.
9. **A visible legal and acceptable-use notice.** Documentation should state that Glassbox must not be used to profile systems without authorization or to harvest package fingerprints.
10. **Explicit retention controls.** Users should be able to set retention periods and automatic deletion policies; the CLI should not keep detailed logs indefinitely by default.

The README should include a prominent notice:

> **DO NOT USE GLASSBOX TO PROFILE, SCAN, OR MONITOR A SYSTEM WITHOUT AUTHORIZATION. THE MANIFEST MAY REVEAL ENVIRONMENT VARIABLE NAMES, FILE PATHS, COMMAND ARGUMENTS, DNS NAMES, INTERNAL HOSTS, AND INSTALLED MODULES. OUTPUT IS SENSITIVE.**

The README should also state that `diff` is not a vulnerability scanner. Similarity in capability tuples does not prove behavioral equivalence or security, and differences do not necessarily indicate malicious behavior.

## 7. Untrusted code turns the monitor into an additional attack surface

If the target is malicious, `glassbox run` is unsafe by default. Malicious code may attempt to:

- corrupt hook state;
- import or execute a native extension;
- fork or exec an unprotected binary;
- fill the disk with audit events;
- cause the hook to raise an uncaught exception;
- manipulate symbolic links;
- exploit a vulnerable recorder dependency;
- embed malicious instructions in the manifest.

The recorder must run with least privilege. It should:

- disable core dumps where supported;
- use a private, non-world-readable workspace;
- impose a timeout and memory limit;
- impose an event-count limit;
- impose an output-byte limit;
- run in a disposable sandbox or container;
- not expose the Docker socket, cloud metadata endpoint, SSH agent, or host secrets.

Secret values should never enter the target environment through Glassbox configuration unless a specific capability explicitly requires them—and in that case, the design should use a separate secret boundary.

The hook must not import untrusted code, fetch remote configuration, evaluate event data, or use event arguments as format strings. It should avoid global mutable state beyond a small append-only record and a monotonic counter.

The target must not be able to place files in the bootstrap directory. The bootstrap should use:

- an unpredictable, private temporary directory;
- a short and absolute path;
- secure creation;
- ownership and permission checks.

After the run, Glassbox should remove the bootstrap directory. A leftover directory with predictable permissions could allow a later malicious process to modify or replace the monitor.

The README must state the following in direct language:

> **Glassbox is not a sandbox.** It observes operations inside a Python interpreter. It does not confine the process, prevent system calls, isolate files, or neutralize malicious code. Running untrusted code with `glassbox run` is equivalent to running that code under your user account unless you separately place it in an operating-system sandbox, container, virtual machine, or restricted account. A denied event means the audited call was aborted inside the interpreter; it does not mean the target is harmless.

The documentation should repeat this rule for CI environments. A compromised dependency may still read files, reach the network, mine cryptocurrency, destroy the workspace, poison caches, or attack other jobs through shared resources.

## 8. Supply-chain integrity must be tied to immutable bytes, not names or versions

Vendoring a third-party skill repository creates a software dependency plus a source of instructions. A clean `SKILL.md`, familiar maintainer name, or successful scan does not establish trustworthiness. The project must record the exact bytes that were reviewed, not merely a repository name.

Each approved external dependency should be represented as:

```json
{
  "name": "example-skill",
  "vcs_url": "https://example.invalid/org/example-skill.git",
  "commit": "ab12cd34ef56ab78cd90ef12ab34cd56ef78ab90",
  "pinned_ref": "refs/tags/v1.2.3",
  "artifact_digest": "sha256:...",
  "expected_signer_identity": "...",
  "review_date": "2026-11-12",
  "reviewer": "...",
  "license": "..."
}
```

A moving tag or branch is not an immutable identifier. A tag or release name is useful context, but it is not the identity of the bytes.

The review process should:

1. clone without executing install hooks or scripts;
2. enumerate every file, symlink target, binary, and hidden path;
3. record size and digest;
4. inspect executable files, bytecode, and native artifacts;
5. inventory every declared and transitive dependency;
6. identify every external URL and runtime download;
7. compare the repository, release archive, and installed tree where applicable.

A signature from an unexpected identity proves integrity of the wrong source. Provenance should therefore be verified against an expected signer identity and issuer, not merely checked for a valid cryptographic signature.

`npx` and similar installers should not be recommended as an implicit execution path. The npm documentation states that `npx` may download and execute a package and that `-y` suppresses its installation prompt [8]. That is acceptable only for an explicitly approved, version-pinned package with verified provenance and a local execution policy. The default user-facing guidance should be:

- prefer a pre-installed local binary;
- lock the exact version;
- fetch from an internal registry mirror;
- verify the package digest before execution;
- never pipe `npx`, `curl`, or installer output directly into an interpreter;
- run the installer in a disposable account.

PyPI publish attestations and SLSA-style provenance improve traceability from a release artifact to source and build workflow, but they are not a guarantee that the underlying code is safe [9]. An attestation proves a claimed build origin; it does not prove that the build script was secure or that the source code was benign.

GitHub artifact attestations can provide a cryptographically signed link among a workflow, repository, commit, and artifact, and may include an SBOM, but verification is the control that creates value [10]. Glassbox projects should:

- generate attestations in CI;
- verify them before release and installation;
- compare the signer identity with an allow-list;
- compare the subject digest with the installed artifact;
- fail closed on missing or mismatched provenance.

Skills should run in a restricted environment with fake secrets, monitored egress, and no access to the real credential store. Their lifecycle should include an owner, version inventory, review process, revocation procedure, and update cadence. A skill that cannot be disabled or reproduced should not be installed.

## 9. The `check` decision must require coverage, not merely a non-empty policy

The final security architecture should be organized as five layers.

1. **Authorization.** Who is allowed to invoke Glassbox, inspect output, or modify policy?
2. **Containment.** Where does the target execute, and what host resources can it reach?
3. **Instrumentation.** Did the recorder install before user code, and did it remain active?
4. **Observation.** Which capabilities were actually seen?
5. **Policy.** Which capabilities are allowed, denied, required, or incompatible with the baseline?

A failure in layers 1–3 must prevent a favorable decision in layer 5. A manifest cannot compensate for a missing sandbox, a late hook, or an uninstrumented child.

The schema should represent an event as an immutable observation with a reason, not as a policy rule:

```json
{
  "seq": 1,
  "ts": "2026-11-12T09:00:00Z",
  "event": "socket.connect",
  "args_schema": "self,address",
  "capability": "net.connect:example.invalid:443",
  "redacted": true,
  "monitor_version": "1.0.0",
  "coverage": "incomplete-if-child-unsupported"
}
```

`args` must never be stored as raw JSON when those arguments may contain secret values.

The final manifest should contain four separately verifiable sections:

| Section | Required content |
|---|---|
| Header | Monitor version, runtime version, schema, install method, run authorization |
| Coverage | `boot_complete`, first event, startup imports, known limitations, child status |
| Events | Ordered, redacted capability observations |
| Trailer | Event count, digest of events, end marker, integrity value |

The trailer must be written last and should be read first by `diff` and `check`. A manifest without an end marker is incomplete even if it contains thousands of events.

## 10. Risk register

| ID | Adversarial vector | Severity | Likelihood | Mitigation | Verification test |
|---:|---|---|---:|---|---|
| R1 | Malicious code uses `ctypes` or a native extension | Critical | High | Block or fail closed on unknown native modules; use OS containment | `test_ctypes_bypass`: `ctypes.CDLL(None)` opens libc and executes `system("id")`. Assertion: capability observed or run terminated; without native shim, `check` fails with `native-bypass-possible`. |
| R2 | Target calls a native binary after `execve` | Critical | High | Deny unlisted exec transitions; document non-transitive default | `test_exec_binary_bypass`: launch `/bin/true`. Assertion: manifest records `proc.exec`, and child coverage is `uninstrumented`. |
| R3 | `subprocess.Popen(..., shell=True)` | Critical | Medium | Deny `shell=True`; tokenize command and inspect shell built-ins | `test_shell_true_bypass`: pass `sh -c 'echo $SECRET'`. Assertion: denied or flagged as child transition. |
| R4 | Target run with `python -E` or `-I` | Critical | Low | Detect options; bootstrap through launcher or `sitecustomize`; fail closed | `test_python_e_ignores_pythonpath`: run `python -E -c "import sys; print(sys.path)"`. Assertion: bootstrap absent from `sys.path` and run fails `monitor_installed`. |
| R5 | `python -S` skips `sitecustomize` assumptions | High | Medium | Use direct bootstrap import path; record import order | `test_python_s_sitecustomize`: confirm `sitecustomize.py` is not executed under `-S`. Assertion: hook installed through the direct mechanism or run fails. |
| R6 | venv or shebang interpreter is selected | High | High | Re-exec target with explicit interpreter and bootstrap | `test_venv_shebang`: use console script with absolute shebang. Assertion: target interpreter contains bootstrap or run is rejected. |
| R7 | `os.fork` then native operation | High | Medium | Deny direct fork; allow only reviewed `multiprocessing` configuration | `test_fork_bypass`: fork and call `os.system`. Assertion: `os.fork` denied or child coverage recorded as incomplete. |
| R8 | `multiprocessing` spawn loses hook | High | Medium | Install hook in spawned interpreter; verify through startup event | `test_spawn_hook_lost`: use spawn context. Assertion: child emits install-receipt or `check` fails. |
| R9 | Frozen or embedded interpreter startup | Critical | Medium | Detect frozen runtime; verify hook and abort if unsupported | `test_frozen_startup`: run PyInstaller artifact. Assertion: either hook receipt appears before user code or run fails `unsupported-runtime`. |
| R10 | Existing hook raises `RuntimeError` to block installation | High | Medium | Install Glassbox hook first; require deterministic challenge event | `test_install_suppression`: register hostile `RuntimeError` hook. Assertion: Glassbox detects missing challenge event and exits non-zero. |
| R11 | Import side effects precede hook | Critical | High | Record first event and compare with expected startup sequence | `test_early_import_side_effect`: place malicious package on `PYTHONPATH`. Assertion: run fails `monitor_installed_late`. |
| R12 | `sitecustomize` or `usercustomize` imports first | High | Medium | Pin bootstrap order; record site provenance | `test_sitecustomize_precedence`: install hostile `sitecustomize`. Assertion: hook installation receipt precedes observed user work or run fails. |
| R13 | `os.exec*` or `posix_spawn` | Critical | Medium | Record executable and env; enforce binary allow-list | `test_os_exec_transition`: call `os.execvp("env", ["env"])`. Assertion: `proc.exec` emitted and child marked uninstrumented. |
| R14 | `socket.getaddrinfo` differs from `socket.connect` | Medium | High | Create separate DNS and connect states | `test_dns_without_connect`: resolve a hostname but never connect. Assertion: `dns.resolve` emitted and `net.connect` not inferred. |
| R15 | `urllib.Request` event exposes full URL and headers | High | Medium | Redact query, fragment, credentials, and sensitive headers by default | `test_url_secret_redaction`: build `https://user:token@example.invalid/x?secret=1`. Assertion: JSON contains no token, query, or header value. |
| R16 | `proc.exec` records command-line arguments | High | Medium | Classify args; mask values; allow only low-risk tokens by policy | `test_argv_secret_masking`: pass `--password=secret`. Assertion: default output contains no `secret` substring. |
| R17 | `env` manifest is committed to a public repository | Critical | Medium | Make values unrecordable; classify names; default to private output | `test_env_value_never_written`: set `SECRET=1` and run. Assertion: value absent from bytes of manifest and temporary directory. |
| R18 | Manifest file is readable by other users | High | Medium | Create with `0600`; directory `0700`; enforce in strict mode | `test_manifest_permissions`: run under umask `000`. Assertion: file mode excludes group and other. |
| R19 | Core dump contains secrets | High | Low | Disable dumps where supported; document requirement | `test_core_dump_disabled`: induce crash after loading sensitive command. Assertion: core dump is not generated or does not contain the command value. |
| R20 | Symlink race alters target identity | High | Medium | Canonicalize after operation; use `O_NOFOLLOW` where supported | `test_symlink_swap`: swap symlink after `open`. Assertion: recorded raw and resolved paths differ and policy evaluates both. |
| R21 | Temporary bootstrap directory leaks or is reused | High | Medium | Private random path; secure creation; remove after run | `test_tmp_bootstrap_cleanup`: inspect filesystem after success and failure. Assertion: no Glassbox-created temp directory remains. |
| R22 | Hook raises uncaught exception and target continues | High | Low | Wrap hook in hardened error boundary; define abort behavior | `test_hook_exception_isolation`: cause non-`RuntimeError` hook failure. Assertion: run fails or target is terminated per policy. |
| R23 | Event-data deserialization or `eval` in recorder | Critical | Low | Never evaluate event arguments; use fixed schemas | `test_no_eval_in_recorder`: scan source for `eval`, `exec`, `marshal.loads`, and `__import__` in event path. Assertion: zero matches. |
| R24 | Duplicate JSON keys or malformed manifest | High | Low | Strict JSON parser; reject unknown and duplicate keys | `test_duplicate_json_key`: feed `{"a":1,"a":2}`. Assertion: parser rejects manifest. |
| R25 | `diff` normalization hides meaningful change | High | Medium | Preserve order and capability class; redact after comparison | `test_diff_order_matters`: swap `file.write` and `net.connect`. Assertion: `different` and reason identifies sequencing. |
| R26 | Baseline is deleted or regenerated casually | High | Medium | Require signed baseline; fail on missing baseline; require review for new baseline | `test_missing_baseline`: remove baseline. Assertion: `check` fails and refuses to auto-approve. |
| R27 | Glassbox used to enumerate third-party package | Medium | Medium | Require local authorization; restrict output; no telemetry export | `test_unauthorized_local_scan`: run without local authorization token. Assertion: command refuses and emits no detailed manifest. |
| R28 | Glassbox used to enumerate host environment | Medium | Medium | Redact host identifiers; restrict `env` and `import` output | `test_host_fingerprint_redaction`: expose internal hostname in DNS. Assertion: output classifies destination and does not echo internal topology by default. |
| R29 | Malicious skill repo is vendored | Critical | Medium | Immutable commit and digest; full inventory; no execution before review | `test_vendor_mutable_tag`: move tag to different commit. Assertion: digest mismatch fails install. |
| R30 | `npx` downloads and runs unknown package | Critical | Medium | Do not recommend raw `npx`; pin, mirror, and verify before execution | `test_npx_installer_blocked`: run `npx -y untrusted-pkg@latest`. Assertion: default policy refuses network install. |
| R31 | Compromised dependency runs in CI | Critical | High | Use disposable runner, no long-lived credentials, narrow permissions | `test_ci_credential_scope`: inspect runner environment. Assertion: no cloud token, SSH agent, or writable production secret is available. |
| R32 | Attestation exists but identity is wrong | High | Medium | Verify subject digest and signer identity or issuer | `test_attestation_wrong_signer`: present valid signature from unrelated identity. Assertion: verification fails. |
| R33 | `urllib` request built but never sent | Medium | Medium | Model separate `request-built`, `connect`, and `response` states | `test_request_without_transmit`: build `Request` but raise before opening. Assertion: policy does not infer `net.connect`. |
| R34 | `os.add_dll_directory` enables malicious load path | High | Medium | Deny mutable or untrusted directories | `test_add_dll_directory`: add attacker-writable directory. Assertion: event recorded and policy denies unless explicitly allowed. |
| R35 | `os.putenv` changes monitored environment | Medium | Medium | Record `os.putenv` and re-evaluate `environ` observations | `test_putenv_event`: call `os.putenv("X","1")` and read `os.environ`. Assertion: state transition recorded. |
| R36 | CPython 3.8–3.13 event-schema drift | High | Medium | Version matrix; schema compatibility tests | `test_event_schema_per_version`: run each supported interpreter. Assertion: all event arguments deserialize against the pinned schema. |
| R37 | Hook installation is silently suppressed | High | Medium | Require startup challenge event and installation receipt | `test_challenge_event_absent`: prevent challenge from firing. Assertion: bootstrap reports `install_unconfirmed`. |
| R38 | Multiprocess `forkserver` starts helper outside monitored command | High | Medium | Configure `forkserver` preload or deny it; record helper launch | `test_forkserver_bootstrap`: use forkserver context. Assertion: child emits install receipt or transition is denied. |
| R39 | `socket.connect` receives address tuple but recorder assumes resolved DNS | Medium | Medium | Keep DNS and connect separate; do not infer one from the other | `test_connect_by_ip_no_dns`: connect to IP without `getaddrinfo`. Assertion: only `net.connect` appears. |
| R40 | Target writes outside approved sandbox directory | High | Medium | Deny `file.write` outside allow-list; normalize after create | `test_write_outside_sandbox`: write to `/tmp/leak`. Assertion: capability denied or `check` fails. |
| R41 | Malicious manifest replay | High | Low | Sign baselines; include run nonce and timestamp | `test_manifest_replay`: replay old signed baseline. Assertion: policy rejects stale or reused artifact. |
| R42 | `check` policy is loaded from target repository | High | Medium | Load policy only from local approved directory; verify checksum | `test_policy_from_target`: place malicious policy in target repo. Assertion: Glassbox ignores it and fails closed. |
| R43 | `open` mode or flags misinterpretation | Medium | Medium | Preserve raw mode and flags; map only to known capability classes | `test_open_mode_mapping`: open the same path in read and write modes. Assertion: distinct `file.read` and `file.write` capabilities. |
| R44 | Target causes recursive subprocess storm | Medium | Medium | Enforce process, depth, time, and event limits | `test_subprocess_bomb`: spawn recursively. Assertion: runtime terminated and partial manifest invalid. |
| R45 | Bootstrap directory is world-readable | Medium | Medium | Create with private permissions and verify before install | `test_bootstrap_directory_permissions`: run under umask `000`. Assertion: directory is not accessible to group or other. |

The risk register is intentionally conservative. A vector marked “Low likelihood” may still produce Critical impact because a single successful bypass invalidates the central assurance.

## 11. The release criteria must test failure, not only happy paths

Each verification test must be concrete, repeatable, and capable of failing the tool. A test that only checks whether an event appears does not validate the security claim. The tests below combine capability assertions with coverage assertions.

### 11.1 Hook-installation and lifecycle tests

`test_hook_installation_receipt` should cause one safe, version-pinned operation after `sys.addaudithook` registration. It must assert that the resulting event is present, well-formed, and recorded before any user entry event.

`test_challenge_event_absent` should prevent the challenge from appearing while the target otherwise appears to run normally. It must assert that the bootstrap reports `install_unconfirmed` and that `check` fails. This is the most important test of the “the hook returned normally, so we are safe” trap.

`test_existing_runtimeerror_blocks_install` should register a hostile hook that raises a `RuntimeError` from a `sys.addaudithook` event. It must assert that Glassbox reports missing installation evidence rather than silently succeeding. This directly exercises the suppression behavior documented in the CPython reference [1].

`test_early_import_side_effect` should place a package on `PYTHONPATH` that opens a file, imports a native extension, or makes a DNS call during its own import. It must assert that the resulting run is classified as `monitor_installed_late` or `monitor_installed_after_side_effect`, and that `check` fails.

`test_sitecustomize_precedence` should install a hostile `sitecustomize` that emits observable behavior before Glassbox installs its hook. The test must assert that either the hook installation receipt precedes the user-visible activity or the run is rejected.

`test_python_e_ignores_pythonpath` should run `python -E` with the normal bootstrap path prepended to `PYTHONPATH`. It must assert that the bootstrap does not appear in `sys.path` and that Glassbox fails `monitor_installed`. The same logic should be repeated for `-I`.

`test_python_s_sitecustomize` should run `python -S` and assert that `sitecustomize` is not imported automatically. It must also assert that the recorder does not silently assume site processing occurred.

`test_venv_shebang` should use an installed console script whose shebang points to a venv interpreter. It must assert that Glassbox resolves the shebang and either installs the bootstrap in that interpreter or rejects the run.

### 11.2 Native, process-model, and child-transition tests

`test_ctypes_bypass` should execute `ctypes.CDLL(None)` and use it to invoke `system("id")`. If the test environment permits the call, it must assert that a native-bypass capability event is emitted or the process is terminated. Without an OS-level boundary, the test must assert that `check` fails with `native-bypass-possible`. This is the canonical reason Glassbox cannot be a sandbox.

`test_native_extension_bypass` should load a minimal compiled module that calls `open()`, `socket()`, or `execve()`. It must assert that the extension is recorded with its path and digest, and that an unknown extension fails `check`.

`test_os_fork_bypass` should fork and have the child call `os.system("id")`. It must assert that `os.fork` is recorded and either denied or followed by an explicit child-coverage transition.

`test_spawn_hook_lost` should use `multiprocessing` with the spawn context and perform a file or network operation in the worker. It must assert that the worker emits a hook-installation receipt; otherwise the parent manifest must declare `child:uninstrumented`.

`test_fork_server_bootstrap` should use the `forkserver` context and assert that any helper or worker transition is either explicitly allowed and instrumented or denied.

`test_os_exec_transition` should call `os.execvp("env", ["env"])` after recording a handshake event in the parent. It must assert that `proc.exec` is emitted and that the child’s coverage state is `uninstrumented` unless a verified reinstrumentation contract exists.

`test_posix_spawn_transition` should invoke `os.posix_spawn` with a known binary and a distinct environment. It must assert that executable, arguments, and environment are recorded while secret values remain absent.

`test_exec_binary_bypass` should launch `/bin/true` or an equivalent harmless binary. It must assert that the new process is classified as `child:uninstrumented` even when the event identifies the executable.

`test_shell_true_bypass` should invoke `subprocess.Popen("id", shell=True)`. It must assert that the capability is recorded as a shell transition, denied by default, and not minimized to a generic `proc.exec` event.

`test_subprocess_bomb` should create rapid recursive child creation. It must assert that Glassbox enforces process-depth, time, and event limits, and that a truncated or incomplete manifest cannot validate `check`.

### 11.3 Event-fidelity and semantic-diff tests

`test_dns_without_connect` should call `socket.getaddrinfo("example.invalid", 443)` and never connect. It must assert that `dns.resolve:example.invalid:443` appears while `net.connect` does not.

`test_connect_by_ip_no_dns` should connect to a numeric IP address without calling `getaddrinfo`. It must assert that only `net.connect` appears.

`test_request_without_transmit` should build a `urllib.request.Request` and prevent the actual open. It must assert that the event is classified as `request-built` rather than a completed connection.

`test_url_secret_redaction` should create a request to `https://user:token@example.invalid/x?secret=1` with a sensitive header. It must scan the entire manifest and assert that no token, password, query string, or header value remains.

`test_argv_secret_masking` should pass `--password=secret`, a JWT, and an internal URL as command arguments. The test must assert that none of those values survives in the output.

`test_open_mode_mapping` should open the same path in reading and writing modes. It must assert that `file.read` and `file.write` are separate capabilities.

`test_env_value_never_written` should set a secret environment variable and read it through `os.environ`. It must scan the manifest bytes and assert that the secret value is absent while the variable name may appear only under an explicit policy.

`test_putenv_event` should call `os.putenv("GLASSBOX_TEST", "1")` and then read `os.environ`. It must assert that the state transition is recorded.

`test_add_dll_directory` should add an attacker-writable directory. It must assert that the event is emitted and that the transition is denied unless explicitly allowed.

`test_diff_order_matters` should produce two manifests that contain the same capability types but in different orders. It must assert that `diff` reports a sequencing difference rather than declaring equivalence.

`test_dns_vs_connect_schema_drift` should run every supported CPython version and assert that `socket.getaddrinfo` and `socket.connect` events deserialize according to the pinned schema.

### 11.4 Secret-handling and output-integrity tests

`test_manifest_permissions` should run under umask `000`. It must assert that the manifest and its directory are not accessible to group or other.

`test_bootstrap_directory_permissions` should inspect the generated bootstrap directory. It must assert that it is private and that no non-root process can replace its contents.

`test_tmp_bootstrap_cleanup` should check the filesystem after both successful and failed runs. It must assert that no Glassbox bootstrap directory remains.

`test_core_dump_disabled` should configure a sensitive command in the process, induce a controlled crash, and assert that no dump file is created or that the dump does not contain the sensitive value. If the platform cannot reliably disable dumps, the test must assert a `coverage:core-dump-unknown` warning.

`test_symlink_swap` should atomically replace a symlink after an `open()` call. It must assert that the manifest records both the raw path and the resolved canonical path.

`test_duplicate_json_key` should feed a manifest containing a duplicate key to `check`. It must assert that the loader rejects the artifact.

`test_manifest_replay` should reuse an old signed baseline with a different run nonce or timestamp. It must assert that `check` rejects the replay.

`test_unknown_schema_field` should add an undocumented top-level field to the manifest. In strict mode, `check` must reject the manifest.

### 11.5 Supply-chain and policy-integrity tests

`test_vendor_mutable_tag` should vendor a repository at one commit, move the tag to a different commit, and re-verify. It must assert that the recorded digest no longer matches and installation fails.

`test_npx_installer_blocked` should attempt an unpinned `npx -y untrusted-pkg@latest`. It must assert that the default policy refuses the network install.

`test_attestation_wrong_signer` should present a validly signed attestation from an unexpected identity or issuer. Verification must fail.

`test_policy_from_target` should place a malicious policy in the target repository. It must assert that Glassbox ignores the policy and fails closed.

`test_ci_credential_scope` should inspect the CI runner environment while a `check` job runs. It must assert that no long-lived cloud token, writable production secret, or SSH agent is visible.

`test_skill_full_inventory` should add a hidden binary, symlink, and post-install script to a vendor repository. The inventory step must assert that all three are discovered before any execution.

## 12. Release readiness must be conditional, with no security claim without containment

Glassbox should remain in a “research and development observability” tier until the following conditions are met:

1. The launcher installs a native audit hook before runtime initialization or explicitly documents that the stdlib-only Python version cannot do so.
2. The recorder proves hook installation through a deterministic challenge event rather than assuming registration succeeded.
3. Every child transition is either denied or accompanied by reinstrumentation proof.
4. Unknown native extensions cause `check` to fail.
5. All event schemas are tested across the supported CPython versions.
6. The manifest cannot contain secret values, and sensitive identifiers are redacted by default.
7. Output directories are private and temporary bootstrap artifacts are reliably removed.
8. Manifests are integrity-protected and baseline changes require explicit review.
9. The README prominently states that Glassbox is not a sandbox and must not be used against unauthorized systems.
10. CI runs untrusted workloads in disposable, credential-free environments.
11. Supply-chain artifacts are verified by commit, digest, signer identity, and provenance rather than by name or version alone.
12. The test suite includes adversarial bypass tests, not only happy-path event logging.

If those controls are missing, the tool may still be useful for development-time debugging, but it must not be marketed or used as a security gate. The public description should avoid phrases such as “blocks all network access,” “guarantees no secrets leak,” or “proves the target is safe.”

The most accurate and defensible statement is narrower:

> Glassbox observes a subset of operations inside a supported CPython interpreter during a declared observation window. Under specific configuration and containment controls, it can help detect behavioral changes and abort some audited calls. It cannot prevent a malicious interpreter, native code, child process, or independently started process from exercising capabilities outside its view.

That statement is less satisfying than a universal sandbox claim, but it is the only one supported by CPython’s documented threat model.

## 13. Prioritized roadmap

| Priority | Change | Rationale | Release gate |
|---:|---|---|---|
| P0 | Native launcher or supported non-goals statement | Closes the “hooks added from Python” gap identified by CPython | Launcher prototype or explicit unsupported-configuration error |
| P0 | Deterministic hook-installation receipt | Detects suppressed or late installation | `test_challenge_event_absent` passes |
| P0 | Child-transition policy | Eliminates silent loss of coverage across exec and spawn | All R13, R17, R20, R22 tests pass |
| P0 | Secret redaction and private storage | Prevents the monitor from becoming a data exfiltration channel | All redaction, permission, and temp-file tests pass |
| P0 | Unsupported-option and interpreter detection | Makes `-E`, `-I`, `-S`, and frozen runtimes explicit | All startup-mode tests pass |
| P0 | Immutable supply-chain identity | Prevents tag movement and wrong-signer attacks | Vendor and attestation tests pass |
| P1 | Native-extension inventory and provenance | Converts unknown extensions from invisible risks to visible risks | All R2 and R22 tests pass |
| P1 | Version-pinned event schemas | Handles documented CPython implementation differences | All version-matrix tests pass |
| P1 | Strict JSON and manifest trailer | Detects truncation, replay, and malformed policy | All manifest-integrity tests pass |
| P1 | CI containment guidance | Prevents Glassbox from becoming a foothold in the pipeline | Credential-scope and disposable-runner tests pass |
| P2 | Semantic diff with sequencing and coverage | Prevents “same set of strings” from being mistaken for behavioral equivalence | All diff tests pass |
| P2 | Authorized local-scanning mode | Limits dual-use fingerprinting | Authorization tests pass |
| P2 | Fuzz and property-based tests | Finds hook crashes, parser edge cases, and disk exhaustion | Zero critical findings in sustained run |

The order is deliberate. Instrumentation without reliable installation proof cannot support policy. Policy without child coverage cannot support a process-tree claim. Redaction without private storage cannot protect secrets. Containment without supply-chain integrity cannot protect the monitor itself.

## 14. Final security statement

Glassbox’s value lies in making some otherwise invisible Python behavior visible and repeatable. Its danger lies in encouraging users to infer a universal negative—“no event means no capability”—from an incomplete event stream.

The final architecture must answer four questions for every run:

1. **What did the recorder actually see?**
2. **When did it begin observing relative to interpreter and user code?**
3. **Which known and unknown transitions could bypass it?**
4. **Which containment boundary prevented side effects the recorder could not observe?**

Only the fourth question can support a strong safety claim. The first three support an evidence claim.

`glassbox check` should therefore evaluate both the intended capability set and the coverage contract. It must not approve a run merely because no event matched a deny-list. It must approve a run only when:

- the monitor was installed before user code;
- the relevant interpreter and startup mode are supported;
- no unauthorized native extension loaded;
- every child transition is either reinstrumented or denied;
- the manifest is complete and integrity-protected;
- secrets are absent from the persisted artifact;
- the output destination is private;
- the declared containment boundary is in place.

That standard is stricter than ordinary logging, but it is the minimum required for a tool that intends to influence security or CI policy decisions.

## References

[1] https://docs.python.org/3/library/sys.html
> "Audit hooks are primarily for collecting information about internal or otherwise unobservable actions... They are not suitable for implementing a 'sandbox'."

[2] https://docs.python.org/3/library/audit_events.html
> "import module,filename,sys.path,sys.meta_path,sys.path_hooks"; "subprocess.Popen executable,args,cwd,env"; "urllib.Request fullurl,data,headers,method"

[3] https://peps.python.org/pep-0578/
> "Only CPython is bound to provide the native APIs as described here. Other implementations should provide the pure Python APIs."

[4] https://docs.python.org/3/library/ctypes.html
> "ctypes provides low-level access to native libraries and the process’s memory, bypassing Python’s safety mechanisms and allowing execution of arbitrary native code."

[5] https://docs.python.org/3/c-api/sys.html
> "This function may be safely called before the runtime is initialized."

[6] https://docs.python.org/3.12/extending/extending.html
> "Two things that are not possible directly from Python code are: creating new built-in object types, and calling C library functions and system calls."

[7] https://docs.python.org/3/library/subprocess.html
> "Popen and the other functions in this module that use it raise an auditing event subprocess.Popen with arguments executable, args, cwd, and env."

[8] https://docs.npmjs.com/cli/commands/npx/
> "To prevent security and user-experience problems from mistyping package names, npx prompts before installing anything. Suppress this prompt with the -y or --yes option."

[9] https://docs.pypi.org/using-pypi/package-security/provenance/
> "No provenance does not necessarily indicate that a release or release file is malicious; it instead means that the file origin cannot be cryptographically verified."

[10] https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations
> "Artifact attestations enable you to create unfalsifiable provenance and integrity guarantees for the software you build."
