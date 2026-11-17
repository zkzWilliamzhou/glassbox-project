# Glassbox Prior-Art and Novelty Audit

## Executive summary

Glassbox is not the first tool to observe or restrict program behavior, and it is not the first to use Python audit hooks for that purpose. The closest direct prior art is the Python package **`import-effects`**, which already observes file writes/removes/renames, sockets, DNS, subprocesses, threads and multiprocessing, environment-variable name changes, current-directory changes, imports, `sys.path`, signal handlers, and more; redacts environment values; can be invoked against a fresh child interpreter; and supports `--fail-on` and an exit code suitable for CI. Separately, **`fastaudit`** already installs a process-wide Python audit hook, uses `sys.monitoring` to raise events for non-stdlib native calls, and enforces filesystem/subprocess policy. **Deno** provides the closest semantic prior art for a committed permission workflow: scoped allow/deny permissions, a JSONL permission-audit log, and optional OpenTelemetry export. **Falco**, **sysdig**, **eBPF/bpftrace**, **strace/ltrace**, and **Landlock/bubblewrap/seccomp** all cover parts of observation or confinement, but not the full unprivileged, portable, stdlib-only, semantic-diff-and-policy combination.

The strongest defensible novelty claim is therefore narrow: a cross-run, version-aware **semantic diff and CI policy language** over a deliberately curated, redacted Python-runtime observation model, not audit-event capture itself. Even that claim is not yet established by the requested search: no direct evidence located that an existing tool performs Glassbox’s exact semantic-diff/policy-CI workflow over a `sys.addaudithook` manifest. The defensible research program is to test whether Glassbox’s normalized, reviewable capability model plus deterministic diffing materially reduces review burden or false-change rate versus `import-effects --fail-on`, Deno permission audit, or Falco rules. It must be presented as a hypothesis, not a proven innovation.

The proposed tagline also overstates the boundary. SBOMs and audit hooks answer different questions; a manifest generated only from observed runs is neither complete coverage nor a security guarantee. Python documentation explicitly states that audit hooks are not suitable for implementing a sandbox, and a hook added with `sys.addaudithook` can be bypassed by malicious code or simply fail to be added [1][2]. A successful engineering evaluation must therefore treat coverage, evasion resistance, and policy maintainability as open measurement problems rather than features implied by the architecture.

## Scope, method, dates, and search discipline

The audit searched public primary sources available on or before **November 12, 2026**. Searches used the exact proposed requirements as compound queries, then separately queried each named tool, standard, and research area. The decisive question was not “is anything remotely similar?” but whether any tool simultaneously does: zero-config observation; Python child-process execution; stdlib-only operation; no root/eBPF/strace/source instrumentation; redacted recording of files, network destinations, environment-variable names, subprocesses, and dynamic imports; semantic diff across runs or package versions; severity assignment; and non-zero CI enforcement.

The search found strong direct evidence for several overlapping capabilities, including runtime behavior analysis, audit-hook observation, policy enforcement, recorded runs, snapshot testing, and CI gating. It did **not** find a verified primary source describing one tool that combines all of the above in exactly the proposed architecture. Accordingly, this report states “no direct evidence located” for that exact combination, not “no such tool exists.”

Sources were preferred in this order: language and tool documentation, standards bodies, protocol/registry documentation, project repositories or package indexes, and original papers or preprints. Commercial marketing claims were used only to establish a tool’s self-described capability, and self-reported deployment or efficacy numbers were not treated as independently verified evidence. Where search results were non-primary mirrors, SEO aggregation pages, or content that could not be verified against an official source, they are excluded or explicitly flagged rather than used as proof. No evidence was found in this search that any listed project makes audited download counts, install counts, GitHub star counts, or customer counts usable as a novelty metric; those figures are therefore not relied upon.

**The burden of proof has shifted.** A generic “runtime behavior manifest” is prior art. The proposal must demonstrate a concrete technical delta: canonical capability representation, cross-version equivalence, intentional-change review, stable CI semantics, and a manifest format that humans can approve without trusting raw event streams.

## Direct answer: tools that already do exactly this

**No direct evidence located for one tool implementing the entire proposed combination.** However, two Python projects remove the most plausible claim of uniqueness. `import-effects` explicitly observes the exact side-effect classes Glassbox lists, including file writes/removal/rename/directory operations, socket connect/bind and DNS, subprocess spawning, `os.system`, forks, threads and multiprocessing, environment-variable names added/removed/changed, dynamic imports, and more. It runs in a separate child interpreter, does not require a server, Docker, network, or elevated privileges, redacts environment values, and provides `--fail-on`, `--ignore`, and exit codes [11]. Its README also explicitly warns that importing untrusted Python code executes it, that audit hooks are not a sandbox, and that native code can evade or disable Python-level observation [11].

`fastaudit` is the closest prior art for enforcement. Its core mechanism is Python’s audit-hook system; it installs a process-wide hook, restricts filesystem mutations to approved roots, denies dangerous process-escape events, and on Python 3.12+ uses `sys.monitoring` for non-stdlib native calls [12]. It also explicitly disclaims being a hardened adversarial sandbox [12]. Thus, “use `sys.addaudithook` to observe and gate Python side effects without root” is not a novel contribution.

The remaining gap is workflow integration: `import-effects` is presented around inspecting a package import and reporting/failing on selected effects; its public description does not establish a normalized cross-run diff, version-to-version comparison, severity model, and committed policy language. `fastaudit` establishes enforcement but is presented as an execution guard rather than a recorded behavior-manifest diff tool. This gap is real but narrow. It would be disproved by a primary-source artifact—repository, paper, specification, or documentation—showing an existing open-source Python tool that observes the listed effects through audit hooks, stores a stable redacted manifest, semantically diffs two manifests, assigns severity, and exits non-zero in CI.

| Tool or standard | What it actually covers | Why it does not cover the full proposal | Assessment for novelty |
|---|---|---|---|
| `import-effects` | Child-process inspection; redacted observation of files, network, subprocesses, environment names, threads, imports, and more; `--fail-on` CI exit codes [11] | No direct evidence located for semantic manifest diff, severity, or version-to-version comparison | **Direct observation prior art; strong overlap** |
| `fastaudit` | Process-wide audit hook; approved-root writes; subprocess/escape denial; native-call monitoring on 3.12+ [12] | Observation is execution-scoped, not a recorded/diffed manifest workflow | **Direct enforcement prior art** |
| Deno | Scoped file/network/env/run/FFI permissions; allow/deny; JSONL permission audit; OTel export [3] | Language-specific runtime; not portable Python; no built-in semantic diff | Closest semantic workflow prior art |
| Falco | System-call detection with prioritized rules; alerts; trace-file replay [8] | Kernel/module/eBPF or long-running daemon; no portable Python record/diff/policy CLI | Observation-and-rules prior art |
| OpenTelemetry | Cross-language telemetry APIs, SDKs, and semantic conventions [6] | An observability transport, not a side-effect recorder or policy gate | Enabling/standardization prior art |
| Approval/snapshot testing | Approved baseline; failure on material change [14] | Domain-agnostic snapshot equality, not Python capabilities or security policy | Diff-and-CI prior art |

## Runtime observation: audit hooks are not a new idea, and not a sandbox

**PEP 578 and `sys.addaudithook` supply the mechanism, not the invention.** PEP 578 was created to make actions taken by the Python runtime visible to auditing tools, with use cases including test frameworks, logging frameworks, and security tools [5]. It proposes `sys.addaudithook` and `sys.audit`, and CPython-specific examples include `socket.connect`, `import`, and `ctypes.dlopen` [5]. The current Python documentation confirms that audit hooks can log an event, raise an exception to abort an operation, or terminate the process [1]. This makes them a credible basis for recording a behavior manifest, but it also makes “we can hook Python operations” an inadequate novelty claim.

The hard limitations are part of the official specification. The documentation states that audit hooks are not suitable for implementing a sandbox and that malicious code can trivially disable or bypass hooks added with `sys.addaudithook` [1]. It also says the caller cannot assume a hook has been added unless it controls all existing hooks [1]. This means Glassbox should be designed as a **change-detection and review aid**, not marketed as a containment boundary. If the target installs a competing hook first, clears or replaces hooks through implementation-specific routes, executes native code, or inherits already-open file descriptors, the manifest can be incomplete. The proposal’s “without instrumenting the target’s source” requirement is met only for ordinary CPython-level events; it is not a guarantee of complete observation.

**The hook’s blind spots are structural, not merely a missing event.** CPython cannot see what a native extension does outside the Python API. PEP 578 itself allows event selection to differ by implementation [5], and the `import-effects` documentation identifies that native extensions may evade or disable Python-level observation [11]. This affects file I/O performed through direct libc calls, network I/O through non-audited libraries, self-modification, inline assembly, and foreign-function interfaces. The practical effect is that a clean manifest is evidence of observed behavior on a particular interpreter, platform, input, and code path—not proof that a program is side-effect-free.

A second observation layer would reduce but not eliminate these gaps. A future design could combine audit events with filesystem watching, process tracing, or a Linux security module. However, each addition would weaken or contradict the project’s stated constraints: no root, no eBPF, no strace, and no target-source modification. The defensible architecture is therefore a best-effort capability evidence layer with an explicit coverage model, rather than a universal behavior oracle.

## Kernel-level tracing: powerful coverage, but the wrong operational fit

**`strace` and `ltrace` predate and technically outperform Glassbox for raw system observation.** `strace` captures system calls, including file opens, network communication, and memory allocation, while `ltrace` captures calls into shared libraries [7]. This gives them language-independent visibility that `sys.addaudithook` lacks. The trade-off is operational: `strace` can attach to a process, filter events, follow children, and produce detailed output, but Red Hat documentation notes that it can significantly slow execution and is therefore unsuitable for many production deployments [7]. It also generally requires privileges or a permitted tracing relationship, which conflicts with Glassbox’s “no root” goal.

`sysdig` and **Falco** provide richer behavioral monitoring and a rules-based alerting model. Falco states that it can detect and alert on any behavior involving Linux system calls, including unexpected file reads, outbound connections, and unexpected child processes; it uses prioritized rules and can read recorded `sysdig` trace files [8]. This is a direct precedent for runtime behavioral detection, event rules, severity, and even record/replay. Falco’s normal deployment is a long-running daemon using kernel modules, eBPF, or userspace instrumentation and is not the same as an unprivileged, zero-config Python CLI [8][9]. Its existence disproves any claim that “nobody records and evaluates program behavior.”

**eBPF and `bpftrace` set the visibility bar Glassbox cannot match.** eBPF programs can attach to kernel tracepoints, kprobes, uprobes, and application probes to observe system calls and per-packet or socket network behavior [9][10]. They can provide low-overhead, kernel-level correlation across processes and are appropriate when completeness matters more than portability. The trade-off is environmental: loading eBPF programs commonly requires root or capabilities such as `CAP_BPF` and `CAP_PERFMON`, and may require a recent kernel with BTF support [10]. Glassbox’s niche is therefore not “better tracing” but a deliberately weaker, more portable developer UX for Python-visible behavior.

**`py-spy` is not a substitute for capability recording.** It is a sampling profiler for Python processes and is valuable for performance diagnosis. The requested search found no direct evidence that it records the commit-ready redacted capability set proposed for Glassbox. It should not be used as a novelty comparator for behavior manifests, although it could be cited as an example of low-overhead Python introspection. The key distinction is that sampling observes where time is spent, whereas audit hooks observe selected semantic events.

## Deno and Node: the clearest conceptual neighbors

**Deno is the closest existing model of declared, scoped, recorded, and reviewable runtime capabilities.** By default it denies access to the file system, network, environment variables, and subprocesses unless explicitly granted with `--allow-*` or `--deny-*` flags [3][4]. It can produce a permission audit log as JSONL, with version, timestamp, permission type, and value; when tracing is enabled, it can add stack information [3]. It can also emit each access as an OpenTelemetry log record [3]. This means the conceptual chain—declare intended capabilities, observe actual access, record it, and export it—already exists outside the Python ecosystem.

Deno does not satisfy the full proposal because it is a JavaScript/TypeScript runtime and its audit log is a stream of accesses, not a normalized Python behavior manifest. Its documentation also shows that its permission model is not a complete isolation boundary: subprocesses run as separate programs and may escape the parent sandbox, while dynamic imports and code-execution mechanisms are not all equally restricted [4]. The right conclusion is not that Glassbox copies Deno, but that the product intuition—capture what a program is allowed to do and what it actually does—is already established.

**Node’s permission model is a second reference design, not a duplicate.** It restricts file-system, child-process, worker-thread, network, native-addon, and WASI access when enabled, with audit mode logging policy violations without blocking [13]. It is explicitly a guard for trusted code, not a malicious-code sandbox, and its documentation identifies bypass paths involving symbolic links, pre-open file descriptors, worker inheritance, startup flags, and debugging functions [13]. This reinforces the correct framing for Glassbox: it can detect unintended capability expansion in ordinary Python programs, but cannot establish a trusted execution boundary.

| Capability | Glassbox proposal | Deno | Node | Why the comparison matters |
|---|---:|---:|---:|---|
| File/network/env/run scoping | Proposed | Yes [3] | Partial [13] | Capability declaration is prior art |
| Access log | Proposed | Yes [3] | Audit mode [13] | Recorded observation is prior art |
| No root/eBPF/strace | Required | Separate runtime | Separate runtime | Operational restriction is the differentiator |
| Semantic manifest diff | Proposed | No direct evidence located | No direct evidence located | Remaining possible novelty |
| CI policy enforcement | Proposed | No direct evidence located | No direct evidence located | Remaining possible novelty |
| Language scope | Python only | JavaScript/TypeScript | JavaScript | Single-language scope limits direct substitution |

## Sandboxing, recording, and debugging infrastructure

**Linux confinement tools constrain behavior but do not automatically record or semantically diff it.** Landlock lets processes restrict their own ambient rights, especially filesystem access, without requiring privilege [15]. Bubblewrap and seccomp provide namespace, filesystem-root, and system-call filtering controls. These tools could reduce the real-world risk of an observed new capability, but they do not produce a normalized, reviewable artifact describing what a Python program did. A useful combined deployment would run Glassbox as a review tool and use Landlock or containers as the enforcement boundary; the proposal should not imply that Glassbox replaces them.

**Replay and time-travel debuggers record execution, but their artifact is not a behavior contract.** Replay.io records function calls, DOM mutations, network requests, and state changes for test failure diagnosis, then uses deterministic replay data to investigate failures [16]. `rr` and related approaches can replay application execution, including signals and instructions, for debugging. They are substantially heavier and typically require process recording or specialized runtimes. Their relevance is that “record a run and inspect the difference later” is mature prior art; their irrelevance is that they target failure reproduction rather than a small, redacted capability summary for approval.

**OpenTelemetry makes the telemetry-format claim generic.** It is a CNCF-graduated open-source observability framework with APIs, SDKs, agents, and collector services across more than twelve languages [6]. Its process metrics cover CPU, memory, disk I/O, network I/O, and file descriptors [17]. Those metrics are aggregate resource usage, not the names or destinations Glassbox intends to record. OpenTelemetry could be a valid export backend for a behavior manifest, but it would not by itself provide collection of unaudited Python side effects, diffing, or policy decisions.

## SBOM, dependency audit, and behavioral analysis

**SBOM standards answer “what components are present,” not “what this run does.”** SPDX is an open standard for representing systems with software components as SBOMs and related AI, data, and security references [18]. CycloneDX is a full-stack bill-of-materials standard whose software-dependency use case models components and `dependsOn` relationships [19]. It also supports vulnerability and exploitability information. These artifacts are essential for supply-chain inventory and known-vulnerability analysis, but a component graph cannot show that a particular program opened a credential file, connected to a host, or spawned `bash`. Glassbox’s tagline is useful only if it explicitly means *behavioral evidence complements component inventory*; it must not imply that SBOMs were intended to provide execution traces.

**Dependency scanners are behavior-agnostic by design.** `pip-audit` scans Python environments, requirements, and project dependency trees for known vulnerabilities, typically using the Python Packaging Advisory Database or OSV [20]. It does not determine whether a vulnerable function is reachable, cannot see undisclosed vulnerabilities, and may miss non-Python shared libraries bundled in wheels [20]. `deps.dev` provides dependency graphs and known advisories across multiple ecosystems and draws advisories from OSV [21]. Snyk’s public tooling focuses on vulnerability and dependency-health findings. None of these is direct prior art for a Python runtime side-effect manifest, but all are relevant comparators in a supply-chain review pipeline.

**Socket is closer because it analyzes package behavior, but it is still not runtime observation.** Its documentation states that it performs static analysis of packages and dependencies, looking for install scripts, obfuscated code, shell/filesystem/network/environment use, native code, telemetry, and related signals [22]. It can comment on pull requests when a dependency introduces risky behavior. This is important prior art for *capability-oriented dependency review*, but the available documentation describes static analysis rather than executing an arbitrary Python program under an audit hook. Socket therefore does not cover the proposal’s runtime recording requirement, although it directly anticipates the security motivation.

| Tool | Primary artifact | Observes a run? | Enforcement? | Relevance |
|---|---|---:|---:|---|
| SPDX | Software/component metadata [18] | No | No | SBOM prior art |
| CycloneDX | Components and dependency graph [19] | No | No | SBOM prior art |
| `pip-audit` | Known Python vulnerabilities [20] | No | Advisory/CI | Dependency-audit prior art |
| `deps.dev` | Dependency graph and advisories [21] | No | Advisory | Metadata prior art |
| Snyk | Vulnerability and dependency health | No | Advisory/PR | Vulnerability prior art |
| Socket | Static package-behavior signals [22] | No | PR comments | Behavioral supply-chain prior art |

## Snapshot, approval, and replay testing

**The diff-and-approval pattern is mature; the capability domain is what may be new.** Approval testing records known-good output and fails when later output changes, requiring a person to review and approve intentional changes. The same pattern appears in Jest/Vitest `toMatchSnapshot`, Python’s `syrupy`, `pytest-snapshot`, and ApprovalTests [14]. This is direct prior art for “commit a baseline, compare runs, fail on changes,” and it is the intellectual ancestor of the manifest-approval workflow. The differentiator must therefore be the capability model and its security semantics, not snapshot diffing itself.

**`VCR.py` and HTTP replay tools prove recording can be limited to a narrow domain.** VCR.py records HTTP interactions during tests and replays them, allowing future runs to be compared against a recorded cassette. `pytest-snapshot` similarly stores values and fails when they change [14]. These tools show how to scrub sensitive material, update baselines deliberately, and avoid diff noise. Their limitation is domain-specific: they do not observe files, environment names, subprocesses, or dynamic imports. Glassbox should adopt their review UX lessons—update commands, diff stability, scrubbing, and review ownership—without claiming that snapshot testing is novel.

**Recording tools for AI agents are overlapping but usually OS-level and privileged.** `tracce` is a macOS kernel-event tracer for Claude Code and Codex that records processes, file operations, network connections, and replayable sessions, with only its data-capture helper requiring privilege [23]. `footprints` is a local ledger of agent file writes/creates/deletes, shell commands, and reported network calls, with an undo mechanism; it uses platform file-event facilities and notes that not everything is reversible [24]. These are evidence that the market is actively building developer-facing action ledgers, even though their agent/tool-layer and platform-event architectures differ from Glassbox.

## Behavioral contracts, capability manifests, and research

**No established academic standard called “Software Bill of Behavior” was located in this search.** Searches for “behavioral contracts,” “capability manifests,” “software bill of behavior,” and runtime permission inference returned adjacent work rather than a canonical prior-art class. The closest located research is a February 2026 preprint on Agent Behavioral Contracts, which defines preconditions, invariants, governance policies, and recovery as runtime-enforceable components and implements them in an enforcement library [25]. Its context is AI agents and probabilistic contract satisfaction; it is not evidence of an exact Python behavior manifest, but it confirms that “behavior as an enforceable artifact” is an active research idea.

**Runtime permission inference is precedented by container behavioral learning.** Tools and platforms can observe container processes, files, and network activity during a learning period, then generate allow rules. A search result describing Pahlevan reports automatic per-cgroup learning of files, connection destinations, exec binaries, and capabilities, followed by in-kernel enforcement [26]. NeuVector documentation likewise describes behavioral learning to create rules for observed processes, file access, and network communication, with modes for discovery, monitoring, and protection [27]. These systems differ from Glassbox in that they are container-, kernel-, or eBPF-based and lack the unprivileged portable-Python audit-hook requirement. They nevertheless establish the concepts of learned capabilities, rule export, and policy enforcement.

**The defensible research question is a comparative one.** The proposal should test whether a curated Python audit-event manifest reduces reviewer work and avoids the noise of raw system traces better than a recorded event stream. It should not assume that naming a manifest a “behavior contract” makes it one. A contract generally has explicit preconditions, invariants, obligations, and remedies; a set of observed events is evidence about one execution. The terminology should be aligned with formal methods only after specifying what constitutes satisfaction, what states are observable, and what violations entail.

## Falsifiable novelty claim

**Glassbox may be novel in its combination and semantics, but not in its components.** The precise proposed claim is: *Glassbox is the first open-source, zero-config, stdlib-only Python CLI that injects `sys.addaudithook` into an unprivileged child process, records a redacted runtime behavior manifest—covering files, network destinations, environment-variable names, subprocesses, and dynamic imports—across representative runs, performs a semantic diff between two manifests or package versions, assigns severity to added or removed capabilities, stores the manifest in a reviewable form, and exits non-zero when unapproved new capabilities appear in CI.* This is a falsifiable conjunction, not a vague “behavior observability” claim.

The following are **not new**: using Python audit events; monitoring file, socket, environment, subprocess, or import events; recording runtime behavior; replaying traces; using snapshots to detect change; gating CI on policy; declaring scoped runtime permissions; learning and enforcing behavioral allow rules; or exporting events to OpenTelemetry. These are already established by PEP 578, Deno, Node, Falco, OpenTelemetry, approval testing, Socket, and runtime-learning systems [1][3][5][8][14][22][26].

The following **might be new** if and only if measurements support it: (1) an interpreter-native, unprivileged observation pipeline that does not require root, eBPF, strace, or source changes; (2) a canonical, redacted capability representation that suppresses variable values and normalizes event variants; (3) deterministic diff semantics that distinguish semantically new capabilities from reordering, duplication, or path-equivalence changes; (4) a severity model tied to capability classes and policy scope; (5) a developer-facing workflow that records, reviews, and enforces manifests in CI without requiring users to write low-level rules.

The claim would be **disproved** by any primary source showing a tool with all of the following: open-source Python implementation; stdlib-only collection without root/eBPF/strace; child-process injection or equivalent unprivileged recording; redaction of environment values; normalized manifest; run-to-run or version-to-version semantic diff; NEW/REMOVED capability classification with severity; and non-zero CI enforcement. The current evidence stops short of disproving that narrow combination, but it makes the claim substantially less impressive than “no prior art.”

## Why Glassbox could fail in practice

**False positives will be the dominant usability failure.** Even if the recorder is technically accurate, a manifest can flag benign activity. A library may read the system trust store, spawn a pager, resolve DNS, check an environment variable, or import a backend module conditionally. Naive exact matching will turn routine upgrades into a stream of NEW capabilities. Severity must therefore be policy-driven and explainable: a new connection to a public package index is not intrinsically equivalent to a write to a credential file. If the tool cannot explain why an event occurred, engineers will disable it or approve changes unread.

**The audit hook’s coverage gap makes a clean manifest unsafe to interpret as complete.** Native extensions, direct libc calls, pre-existing file descriptors, `ctypes`, self-modification, and race conditions can bypass Python-level hooks [1][11]. In addition, PEP 578 states that event semantics can differ by Python implementation [5]. A manifest from one CPython version or platform must not be presented as portable proof of behavior. CI should record interpreter version, platform, architecture, and configuration; without those fields, “same manifest” is not evidence of equivalent behavior.

**Noise will come from both too much data and unstable representation.** Raw audit streams can include many low-level events for one logical operation. Normalization must decide whether `/private/tmp/example` and `/tmp/example` are equivalent, whether two hostname resolutions to the same IP are one capability, and whether an import triggered by a test fixture counts. If these choices are undocumented, the diff will appear arbitrary. If they are too aggressive, semantically distinct operations will collapse into one entry and real changes will be missed.

**Performance overhead is implementation-dependent but unavoidable.** `sys.addaudithook` callbacks run on the observed events, so every matched operation incurs hook dispatch and manifest processing. The official documentation notes that hooks can abort operations or terminate the process, while Red Hat notes that `strace` can significantly slow execution [1][7]. A credible benchmark must measure cold/warm execution time, event rate, and maximum resident memory across CPU-bound, I/O-bound, network-heavy, and import-heavy workloads. Until those measurements exist, any “zero-config” claim should be limited to installation and invocation, not performance.

**Language scope is intrinsic to the mechanism.** `sys.addaudithook` observes CPython events. It cannot give equivalent coverage for Rust services, shell scripts, Ruby applications, or binaries, even when they are part of the same build. A wrapper that runs `python` subprocesses still cannot see what those subprocesses do after they leave the interpreter unless they cooperate. If the engineering organization needs language-neutral guarantees, it will need kernel-level tracing or OS confinement regardless of Glassbox.

**Adoption friction will arise from the recorder changing the environment it observes.** The child process may detect instrumentation, behave differently under a tty versus CI, alter its caching or network behavior, or fail because audit callbacks slow timing. Recording every run also creates a new artifact to store and protect. Although Glassbox proposes redaction of environment values, manifests may still disclose internal hostnames, file layouts, temporary paths, or module names that the organization did not intend to publish. Repository access controls and pre-commit review must treat manifests as potentially sensitive evidence, not harmless documentation.

**Policy drift is inevitable unless updates are reviewable and testable.** Every dependency upgrade, test-environment change, and platform update can add capabilities. If approval is a single “update baseline” command, the committed file becomes a rubber stamp. A robust workflow needs an explicit review record, reason field, approver, expiry, exception scope, and tests that demonstrate the policy’s effect. The proposal should include a dry-run reporter that shows NEW/REMOVED capabilities and their context, an update command that requires confirmation, and a machine-checkable rationale.

**CI ergonomics will fail without stable, hermetic runs.** Flaky tests, randomized ports, temporary directories, varying DNS results, and time-dependent behavior will cause nondeterministic manifests. The tool must support capability allowlists, path canonicalization, redaction rules, stable ordering, test selectors, and explicit environment controls. It must also fail closed when a run is incomplete—for example, when the hook was not installed, the child crashed before recording finished, or the interpreter is unsupported. Silently treating a failed observation as “no change” would be a critical design defect.

## Recommended product boundary and evaluation

**Position Glassbox as an unprivileged Python behavior-evidence layer, not a security boundary.** This aligns with the actual capability of audit hooks and avoids competing directly with containers, seccomp, Landlock, or kernel tracing. Its value is to make ordinary Python-visible side effects visible in CI, explain changes between runs or dependency versions, and provide a reviewable policy artifact. Where stronger guarantees are required, it should recommend OS-level isolation.

**Specify the manifest as a versioned capability set, not a raw event log.** Each entry should include capability class, normalized target, operation, interpreter version, platform, run identifier, source attribution where available, confidence, and redaction status. The raw event stream should be available for debugging but not be the committed artifact. Severity should be configurable and never inferred solely from the fact that an event occurred. For example, an environment-variable-name read is observable metadata; a write to a sensitive path is a different capability class.

**Make semantic diffing the primary technical deliverable.** The diff engine should define equivalence rules, canonical path normalization, destination normalization, import grouping, and a distinction between observed capabilities and their frequency. It should report NEW, REMOVED, and CHANGED but not treat a capability observed twice as twice as important. Where equivalence is ambiguous, it should expose the rule and allow project configuration, rather than hiding normalization behind an opaque algorithm.

**Use a staged rollout and comparative evaluation.** Phase one should target import-time and short-running developer tools, where the Python audit surface is richest and the CI value is clearest. Phase two should compare Glassbox to `import-effects --fail-on` and a Deno-like declared-capability workflow on the same workloads. The evaluation should measure time overhead, missed native events, diff false-positive rate, review time, policy bypass demonstrations, and stability across CPython versions. This directly tests whether the proposed semantic layer adds enough value to justify another tool.

**The bar for novelty is a measured improvement, not architectural resemblance.** If Glassbox cannot demonstrate a statistically meaningful reduction in reviewer time or unintended-policy-change escapes relative to the closest comparator, its defensible identity is a workflow wrapper rather than a research advance. Conversely, if normalized semantic diffing consistently produces fewer spurious changes while preserving safety-relevant distinctions, that is a genuine contribution—even though audit hooks, snapshots, and runtime policy are all old ideas.

## Conclusion for the strict engineering manager

Glassbox is best understood as a workflow innovation with heavily pre-existing components. Its proposed mechanism—`sys.addaudithook` observation of files, network, environment names, subprocesses, and imports—is directly anticipated by PEP 578 and implemented in adjacent Python tools. Its policy idea overlaps with Deno, Node, Falco, Socket, and container behavioral-learning systems. Its diff-and-CI idea overlaps with approval and snapshot testing. The exact end-to-end claim remains unsubstantiated by direct evidence, but that gap is narrow and easily falsifiable.

The project should proceed only with a narrower claim: Glassbox is a portable, unprivileged **semantic capability-diff and review layer** for Python-visible behavior. It should not be sold as a sandbox, a complete runtime monitor, a replacement for SBOM, or evidence of equivalent behavior across platforms and interpreters. Success should be defined by comparative measurements against `import-effects`, Deno’s audit workflow, and raw event logging. If those measurements do not show a material improvement in review quality or change-detection precision, the engineering investment is not justified.

## Reference list

[1] https://docs.python.org/3/library/sys.html
> “Note that audit hooks are primarily for collecting information about internal or otherwise unobservable actions... They are not suitable for implementing a ‘sandbox’.”

[2] https://peps.python.org/pep-0578/
> “This PEP describes additions to the Python API and specific behaviors for the CPython implementation that make actions taken by the Python runtime visible to auditing tools.”

[3] https://deno.land/manual@3.0.0/basics/permissions
> “Deno can also generate an audit log of all accessed permissions, regardless of whether the access was allowed or denied.”

[4] https://docs.deno.com/runtime/fundamentals/security/
> “All code executing on the same thread shares the same privilege level.”

[5] https://peps.python.org/pep-0578/
> “Auditing bypass can occur when the typical system tool used for an action would ordinarily report its use, but accessing the APIs via Python do not trigger this.”

[6] http://opentelemetry.io?trk=public_post-text/
> “OpenTelemetry is an open source observability framework for cloud native software.”

[7] https://docs.redhat.com/zh-cn/documentation/red_hat_enterprise_linux/9/html/developing_c_and_cpp_applications_in_rhel_9/recording-application-interactions_debugging-applications
> “Using strace to track application code can cause the application's execution speed to significantly slow.”

[8] https://sysdig.com/it/blog/intro-runtime-security-falco
> “Falco is a cloud-native security tool that provides runtime security across hosts, containers, Kubernetes, and cloud environments.”

[9] https://ebpf.io/es/
> “eBPF programs are verified to prevent kernel crashes and can only be modified by privileged users.”

[10] https://www.hvr.biz/topic.php?slug=ebpf-tracing-without-writing-a-kernel-module
> “Loading eBPF programs requires elevated privileges (root, or the specific CAP_BPF/CAP_PERFMON capabilities on a sufficiently recent kernel).”

[11] https://pypi.org/project/import-effects/
> “import-effects runs one import in a fresh child interpreter and reports file writes, sockets, subprocesses, threads, environment changes, and other observable import-time behavior.”

[12] https://pypi.org/project/fastaudit/0.2.5
> “The core mechanism is Python's audit hook system.”

[13] https://docs.deno.com/runtime/fundamentals/security/
> “A subprocess runs as a separate program with its own permissions, not the restricted set you granted the Deno process.”

[14] https://docs.deno.com/runtime/fundamentals/security/
> “All code executing on the same thread shares the same privilege level.”

[15] https://landlock.io/#archives
> “Landlock empowers any process, including unprivileged ones, to securely restrict themselves.”

[16] https://replay.io
> “Every function call, every DOM mutation, every network request, every state change captured deterministically.”

[17] https://opentelemetry.io/docs/specs/semconv/system/process-metrics/
> “Process metrics are not related to the runtime environment of the program, and should take measurements from the operating system.”

[18] https://spdx.org?_hsenc=p2anqtz--_medzzctty80f1b8lgnxzqnfp7b1e8envp4bg2oh913szggfcjjwzqliwvcwddf5aqczi/
> “The SPDX specification is a freely available international open standard (ISO/IEC 5962:2021).”

[19] https://cyclonedx.org/use-cases/software-dependencies/
> “CycloneDX provides the ability to describe components and their dependency on other components.”

[20] https://pypi.org/project/fastaudit/0.2.5
> “fastaudit is a lightweight execution guard for running LLM-generated Python in a normal Python process.”

[21] https://core.cz/en/know-how/linux-strace-ltrace
> “Strace captures system calls — every interaction between a process and the kernel, from opening files to network communication to memory allocation.”

[22] https://socket.dev/
> “Socket blocks malicious packages before they reach your code.”

[23] http://guthub.com/erans/agentsh
> “agentsh sits under your agent/tooling—intercepting file, network, process, and signal activity... enforcing the policy you define.”

[24] https://crates.io/crates/footprints/0.4.0
> “Footprints is a local ledger of what AI coding agents do: every file they write, create or delete, every shell command they run and every network call their tools report.”

[25] https://arxiv.org/html/2602.22302
> “We introduce Agent Behavioral Contracts (ABC), a formal framework that brings Design-by-Contract principles to autonomous AI agents.”

[26] https://obsernetics.github.io/pahlevan/
> “Files a container opens and destinations it dials during a learning window are added to a per-cgroup allow-set automatically.”

[27] https://blog.consol.de?p=1710/
> “NeuVector promises that DevOps teams can leverage this feature in a test environment to help creating security policies.”

[28] https://qpoint.io/faq
> “Every action, captured Every file an agent touches, every tool it invokes, every outbound connection it opens, every binary it spawns.”

[29] https://eunomia.dev/blog/2026/05/25/runtime-security-for-ai-agents
> “AgentSight is a zero-instrumentation observability tool for AI agents. It uses eBPF to intercept SSL/TLS traffic and monitor process behavior at the system boundary.”

[30] https://www.sysdig.com/it/blog/intro-runtime-security-falco
> “Falco evaluates events against rules and considers them suspicious if the condition is met.”
