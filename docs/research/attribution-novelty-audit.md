# Runtime Attribution Novelty Audit

## Executive conclusion

The claim **survives only in a narrow, engineered form**. “Record a side effect,” “enforce a policy,” “walk a stack,” “look up a package version,” and “produce a graph” are all old pieces. CPython’s audit system already exposes events such as `socket.connect`; Python callers can use `sys._getframe()` to recover file, line, and function; and `importlib.metadata` can map some module names to distributions and versions [1][2][3]. The unaudited one-liner in the audit prompt proves that the mechanism is accessible, not that the complete product is solved.

The defensible novelty is the **reproducible composition** of: process-local, source-unmodified, rootless, non-eBPF observation of interpreter-level capabilities; reliable Python frame-to-installed-distribution/version attribution; provenance aggregation; redaction; and a CI gate. That bundle is not directly solved by Sentry, Datadog, New Relic, OpenTelemetry, `pip-audit`, `syft`, `grype`, Snyk, Socket.dev, FOSSA, SCANOSS, SPADE, or CamFlow. APM tools generally attribute to services, transactions, spans, frameworks, or dependency lists; SCA tools generally work from manifests, source, vulnerabilities, or reachability; kernel provenance tools work at process, file, packet, or system-call level and typically require root or kernel access [4][5][6][7][8][9][10][11].

However, the claim is **not a breakthrough in stack inspection**. It is an engineering novelty claim whose strongest version must be limited to *CPython* and ordinary installed Python code. C-extension execution can omit relevant Python frames; frozen and zipimport paths, missing metadata, vendored code, namespace packages, and unsupported install layouts can prevent reliable mapping to one distribution. The claim should therefore be “package-level runtime provenance with documented incompleteness and ambiguity,” not “exact dependency attribution in all Python programs.”

## 1. Audit-hook capture and stack walking are established; package-level accuracy is not

CPython has observed files, sockets, DNS, subprocesses, imports, and code objects through `sys.addaudithook` since Python 3.8. PEP 578 describes a hook mechanism intended to expose otherwise unobservable interpreter operations; the audit-event table lists `socket.__new__`, `socket.bind`, `socket.connect`, `socket.getaddrinfo`, `subprocess.Popen`, and related events [1][2]. The prompt states that an earlier audit already established this capability for `import-effects`, while `fastaudit` uses `sys.addaudithook` for policy enforcement. Those facts are accepted for this audit and are not re-litigated here.

What changes in the pivoted claim is the **provenance question**: not only “what operation occurred?” but “which installed distribution and which frame inside it caused the operation?” The conceptual path is short enough that it should not be patented as a mysterious discovery. In CPython, an audit callback can call `sys._getframe()` or `inspect.currentframe()` and follow `f_back` links to obtain filename, line number, and function name. The one-liner supplied by the audit prompt demonstrates the pattern: register an audit hook, ignore non-target events, find the first non-stdlib frame, and report its file, line, and function. It is a small piece of Python, not a scientific advance.

The additional step—resolving a frame to an installed distribution and version—is also available through public APIs. `importlib.metadata.packages_distributions()` returns a mapping from top-level import names to distribution names; `distribution(name).version` returns a version string [3]. An attribution tool can therefore use a frame’s module or file path to identify a likely top-level package, then query the corresponding installed distribution.

That combination is plausible, but this audit found **no direct evidence located** that a published tool explicitly promises the full artifact described in the claim: live interpreter audit events correlated with the first non-stdlib frame, attribution to a PyPI-style distribution name and exact installed version, aggregation into `capability -> [(distribution, version, file, line, function, count)]`, redaction, and a CI exit gate. A plausible technique is not the same as an existing, documented implementation. The novelty claim should therefore remain a hypothesis until implementation results prove the mapping on real environments.

## 2. Closest matches solve adjacent problems, not the exact attribution graph

| Tool or system | What it demonstrably does | Why it is not the same claim |
|---|---|---|
| CPython `sys.addaudithook` | Delivers named runtime events and arguments; callbacks may abort operations [1][2] | Provides the trigger and interpreter context, not the file/line/function-to-distribution mapping or provenance graph. |
| `import-effects` | Records import-time side effects. | According to the audit context, it already observes operations but does not establish package-version call-site attribution as the new contribution. |
| `fastaudit` | Uses audit hooks to guard LLM-generated execution within a process. | Its accepted scope is policy enforcement rather than producing a distribution-level provenance graph. |
| `sys.setprofile` / `sys.settrace` | Observe calls, returns, lines, and exceptions. | Sampling or tracing is older and more general; it does not itself turn frames into distribution/version edges or emit a CI capability manifest. |
| `coverage.py` | Records which lines were executed. | Measures coverage, not the capability that each line caused. |
| `py-spy` | Samples CPython stacks in another process and produces flame graphs. | Attaches from outside, commonly needs `ptrace` privileges, does not attribute frames to distribution versions, and is not a CI capability-policy system [12]. |
| Austin | Samples CPython stacks for profiling. | It is a sampling profiler; it does not map stacks to installed distributions or enforce capability policy. |
| Scalene | Profiles CPU, GPU, and memory. | Measures resource use by line; it does not prove which distribution caused a socket, file, subprocess, or DNS event. |
| `pyinstrument`, `pycallgraph2`, `code2flow`, `pydeps` | Produce call graphs, visualizations, or static dependency graphs. | They optimize for performance or code structure. None was found to attribute a live `socket.connect` to a distribution/version call site. |
| `pip-audit` | Finds known vulnerabilities in dependencies. | Vulnerability scanning does not observe runtime behavior or attribute a network call to a line of dependency code. |
| `syft` / `grype` | Generate SBOMs and match vulnerabilities. | Analyze software composition or vulnerabilities; they do not provide live interpreter-level provenance for capability events. |
| Socket.dev | Performs deep static reachability analysis across application and dependency code. | Reduces noise by identifying called functions; its published full-reachability method is static and repository-/build-oriented, not a live audit-hook provenance graph [5]. |
| Snyk Runtime Monitoring | Hooks vulnerable functions and reports whether they are invoked. | Attributes runtime use to *vulnerable functions*, not generally to the distribution and version of every side-effect call site [6]. |
| `pipdeptree`, `deps.dev`, `auditwheel` | Inspect dependency trees, package repositories, or wheel binaries. | These are pre-runtime or artifact analyses; they do not observe live capabilities or create a runtime call-to-package graph. |
| OpenTelemetry auto-instrumentation | Creates spans around supported libraries and frameworks without code changes. | Produces trace context and latency/error telemetry; it does not promise a distribution/version provenance manifest with a CI policy gate [7]. |
| Sentry Modules integration | Adds loaded-library names and versions to error events; the Python implementation can use `importlib.metadata` or `pkg_resources` [8]. | Attaches a module list to an event; it does not attribute every socket, file, DNS, or subprocess capability to a frame or package version. |
| Datadog / New Relic APM | Auto-instrument supported libraries and collect distributed traces and profiles. | APM attributes work to services, spans, frameworks, and endpoints; it is not a package-level capability provenance system with a CI gate. |
| SPADE | Collects cross-platform operating-system provenance and stores process, file, and network relationships [9]. | Works at the OS object/process/flow level and generally requires kernel or system access; it does not claim Python frame-to-distribution attribution. |
| CamFlow | Uses Linux Security Module and NetFilter hooks for whole-system provenance [10]. | Kernel-level system provenance, not a rootless CPython interpreter mechanism. |
| `Goodman` | Describes eBPF-based package@version syscall attribution for Node and Python. | Explicitly relies on eBPF, CPython perf maps, and `/proc/*/maps`; the claim excludes eBPF and is limited to Python stack introspection [13]. |
| OpenSnitch / Little Snitch / Portmaster | Monitor and filter network connections, often with application and process context. | Focus on firewall decisions and network endpoints, not Python package-version source locations. |
| CDE | Uses `ptrace` to capture code, data, and environment for portable packages [11]. | Solves deployment reproducibility through system-call interposition, not package-version attribution of each Python capability. |
| `yyds-pip-audit` | Statically parses imports and maps them to PyPI distributions. | Static AST-only import mapping; it does not observe live runtime capabilities or call sites. |
| `envcore` | Traces imports during execution and maps loaded modules to distributions/versions. | Captures loaded modules, not arbitrary audited capabilities or the first third-party call site of each operation. |

**The killer use case is not satisfied by span-level APM.** OpenTelemetry can show an HTTP client span and may indicate a framework or library name, but its primary artifact is a trace and span hierarchy. Sentry can enrich an event with loaded modules and their versions, but that produces a *set* of libraries associated with an event, not the exact frame that called `socket.connect`. Datadog and New Relic provide runtime instrumentation and distributed traces, yet no public documentation reviewed here promises the required `capability -> distribution -> version -> file -> line -> function -> count` output.

**SCA reachability is closer, but still conceptually different.** Socket’s full-application reachability scans source and dependency code, may identify calls into reachable vulnerabilities, and can dramatically reduce irrelevant CVE alerts [5]. Snyk’s runtime agent hooks selected vulnerable functions [6]. Neither, based on the located documentation, creates a universal runtime graph across file opens, DNS, subprocesses, environment-variable names, and sockets with distribution versioning for every side-effect frame.

**Kernel provenance is more powerful at the OS layer but misses the claimed deployment constraint.** SPADE explicitly records processes, files, network connections, users, and containers [9]. CamFlow builds provenance from LSM and NetFilter [10]. Those systems can link a `connect` to a process, binary, file, or data flow. They generally do not resolve a Python source location to a PyPI distribution and version inside an unprivileged CPython process. The existence of stronger kernel tools therefore does not disprove the narrower claim; it only limits its differentiator to interpreter-level deployment simplicity.

## 3. The strongest disproof is that each component is already documented

The cleanest attempt to kill the claim is to say: “`sys.addaudithook` fires on `socket.connect`; `sys._getframe()` exposes the caller; `inspect.getframeinfo()` exposes filename, line, and function; `importlib.metadata` exposes the distribution and version. Therefore the whole product is trivial.” This argument is **partially correct**. The prompt’s one-liner does produce file, line, and function. It also demonstrates that no new interpreter feature is required.

The counterargument is that a public demo is not the same as a correct, complete, production-ready mapping engine. The trivial version:

1. does not prove the first relevant frame is third-party;
2. does not resolve that frame’s filename to a distribution;
3. does not resolve import names to distributions when the filename is generated, zipped, vendored, or namespace-derived;
4. does not deduplicate identical source locations across threads, coroutines, or repeated calls;
5. does not distinguish a library author from a caller that merely re-exports or delegates;
6. does not emit a shareable manifest or enforce a policy.

So the strongest disproof would not be a paper. It would be a maintained tool that **documents** this exact pipeline and shows reliable evaluation on common Python packaging patterns. If such a tool is located after this audit, the novelty claim collapses from “unoccupied function” to “better implementation of an existing function.”

The search also found SEO pages, mirror pages, AI-generated summaries, and repository-style landing pages. These sources were not treated as evidence of unique functionality. GitHub and package-index mirror pages can change, duplicate each other, or infer features. No repository star counts were used as evidence.

## 4. Falsifiable novelty statement

**Novelty claim:** *As of 9 November 2026, no direct evidence was located that a generally available, rootless Python tool produces a capability provenance graph of the form `capability -> [(distribution, version, file, line, function, count)]` for arbitrary interpreter-audited operations by combining live `sys.addaudithook` events with Python frame inspection and `importlib.metadata`, without modifying the target, loading a kernel module, or attaching with eBPF.*

The claim is deliberately limited in four ways:

1. **Novelty is compositional and empirical.** It is not the use of audit hooks, tracing, profiling, call graphs, package metadata, SBOMs, or provenance graphs individually.
2. **“Unoccupied” means no direct evidence located.** It does not mean mathematically impossible or absent from every private codebase.
3. **“Without root” means the CPython process does not require privileged kernel instrumentation.** The user still needs permission to run and install software in their own environment.
4. **“Package” means a distribution package name and version** as discovered by Python’s metadata system, not necessarily the PyPI project name after normalization or the original upstream source repository.

The following observations would **disprove** the novelty claim:

- A generally available tool whose documentation explicitly supports live attribution of arbitrary audited capabilities to `(distribution, version, file, line, function)` for ordinary CPython installations.
- A published evaluation showing it resolves at least Python source files, namespace packages, vendored modules, zipimport paths, frozen imports, and editable installs.
- A released artifact that emits a capability manifest with redaction and a CI failure policy, and that does not require root, kernel modules, eBPF, or changes to target source code.
- A peer-reviewed paper, official standards document, or production product description demonstrating that exact output schema and deployment constraint.

The following observations would instead **weaken but not falsify** the claim:

- A tool that resolves frames to module names but not distribution versions.
- A tool that produces call graphs without capability events.
- A tool that instruments only HTTP libraries rather than interpreter-level events.
- A tool that creates OS-level provenance but cannot map Python frames to installed distributions.
- An internal or proof-of-concept repository that does not document reliability on the failure modes below.

## 5. Core attribution can fail; completeness will often fail

The following table distinguishes failures that break the central promise from failures that merely reduce coverage. “Core attribution” means identifying a responsible Python distribution, version, file, line, and function for an observed capability. “Completeness” means achieving that result for every eligible event in a complex environment.

| Failure reason | Effect on core attribution | Why it matters | Required handling |
|---|---:|---|---|
| C-extension frame omission | Potentially fatal for that event | A call implemented in a C extension may not leave a Python frame on the stack; the immediate caller may be stdlib or another C function. A hook may observe `socket.connect` without a usable Python culprit. | Label these events `python-frame-unknown`; fall back to native call instrumentation only where available; do not invent a package. |
| Frozen modules and frozen imports | Fatal for that event unless a side table exists | `__file__` may be `"<frozen>"`, a synthetic path, or absent, so path-based metadata lookup cannot work. | Use a frozen-module manifest, prebuilt source map, or record `unmapped-frozen`. |
| Zipimport and packed wheels | Fatal for path-based mapping | A frame filename may be inside a `.zip` or wheel archive without a clean `site-packages` directory. | Add an archive-to-distribution index and preserve archive member paths; otherwise emit `archive-path-unresolved`. |
| Vendored packages | Often fatal for ownership | A frame inside `requests.packages.urllib3` may belong to the vendoring distribution, not standalone `urllib3`. Local vendoring makes `site-packages` inspection insufficient. | Record file path, module identity, and a vendor-relationship table rather than guessing from the innermost module. |
| Namespace packages | Fatal to one-name mapping | One import name can be provided by multiple distributions with separate versions [14]. | Output a list of candidate distributions; require evidence beyond the top-level name before selecting one. |
| Distribution name differs from import name | Completeness failure | `Pillow` provides `PIL`; many distributions ship several modules. Metadata APIs may need distribution discovery rather than a simple name lookup. | Resolve via file ownership, RECORD/SOURCE metadata, and distribution files; cache results carefully. |
| Missing RECORD, SOURCES.txt, or dist-info | Fatal for file-ownership resolution | `importlib.metadata.files()` can return `None`, and editable installs may not supply reliable top-level names [3]. | Treat distribution version and frame-level ownership separately; record `metadata-incomplete`. |
| Editable installs | Frequent completeness failure | Source paths may be outside `site-packages`; `packages_distributions()` may not reliably supply top-level names [3]. | Use PEP 610 origin data where available, then map the editable source path to the distribution; otherwise mark unknown. |
| Stdlib frames dominate | Completeness failure, not necessarily core failure | The first interesting frame may be buried under `ssl`, `socket`, `urllib3`, or `http.client`. The audit event may fire after control returns through many stdlib layers. | Define an explicit frame selector: first frame owned by a non-stdlib distribution, plus the full stack for review. |
| `functools` and wrapper frames | Completeness failure | `functools.wraps`, partials, Cython wrappers, and generated functions can obscure the original function name. | Use `__wrapped__`, code-object metadata, and wrapper-chain traversal; preserve the raw and resolved function. |
| `sys._getframe` availability | Fatal only on non-supporting implementations | The claim is CPython-specific. PyPy, GraalPy, WASI builds, and stripped interpreters may not expose the expected frames. | Detect the runtime; gate the mechanism on supported CPython versions and document unsupported platforms. |
| File-to-distribution ambiguity | Core failure when no tie-break is correct | Two distributions can contain overlapping paths, or a file may be shadowed on `sys.path`. Top-level names are not globally unique. | Prefer exact installed-file ownership and `sys.path` resolution; output ambiguity rather than guessing. |
| Monkeypatching and late patching | Core failure for source identity | A method may be copied, replaced, or bound from another distribution. The code object may belong to the patching distribution, while the operational behavior comes from elsewhere. | Record the object’s defining class, module, code-file/line, and `sys.path` snapshot; allow manual review. |
| Threads and async scheduling | Completeness and correctness failure | The audit hook runs on the calling thread, but cross-thread handoff and deferred continuations can make the active frame misleading. Thread IDs may be more reliable than async task IDs. | Capture thread ID, optional task ID, and timestamp; use async frames as contextual rather than causal proof. |
| Performance | Implementation failure, not conceptual failure | Walking the full stack, formatting tracebacks, and reading metadata on every event can materially slow I/O-heavy workloads. | Cache metadata, sample or pre-filter events, resolve distribution lazily, and benchmark hot paths. |
| Hook ordering and hook removal | Correctness failure | PEP 578 notes Python-added hooks are interpreter-local and another hook can suppress a new hook’s registration [1][2]. | Install first where possible, verify installation, and fail closed or report missing coverage in CI. |
| Policy enforcement | Not the novel contribution | PEP 578 and the audit context already establish hook-based enforcement; hooks are not a general adversarial sandbox. | Keep policy and provenance as separate features; do not market attribution as a security boundary. |
| Redaction | Not the novel contribution | Redacting hostnames, paths, arguments, and stack frames is a reporting feature. | Define redaction rules before export; prove no raw event is emitted after redaction. |

The key design rule is **never map ambiguity to a single answer**. When two distributions provide the same namespace, when a vendored module is found, or when a C extension has no Python caller, the output should contain a bounded candidate set and an `attribution_status` field. A false single answer is worse than an explicit unknown because it creates a CI gate that appears authoritative.

## 6. A credible design must make provenance a first-class output

A credible implementation should emit one normalized event for every selected audit event:

```json
{
  "capability": "socket.connect",
  "target": {
    "host": "[redacted]",
    "ip": "[redacted]",
    "port": 443
  },
  "caused_by": {
    "distribution": "example-dep",
    "version": "1.4.2",
    "file": "site-packages/example_dep/transport.py",
    "line": 87,
    "function": "connect",
    "code_hash": "sha256:..."
  },
  "caller_stack": [
    {"file": "...", "line": 87, "function": "connect"},
    {"file": "...", "line": 214, "function": "fetch"}
  ],
  "thread_id": 140560010000000,
  "task_id": null,
  "attribution_status": "resolved",
  "evidence": ["audit-event", "python-frame", "metadata-file-ownership"]
}
```

Aggregation should occur only after raw evidence is recorded. The graph is then:

```text
capability
  -> distribution@version
       -> file:line:function
            -> count
```

This separation matters because CI decisions should be reproducible from the same evidence. Redaction should apply to the exported artifact, not erase fields needed for audit. For example, retain a hash or normalized label for an unknown host while removing the raw DNS name. Path redaction must handle home directories, temporary files, tokens, and container-internal paths.

The CI gate should operate on capability rules, not on package reputation alone. A sensible policy is: “fail if any transitive distribution opens an outbound TCP connection to a host outside an allowed set” or “fail if an unexpected distribution reads a secret file.” The gate is enforceable from a complete manifest, but the audit must separately report whether attribution was complete enough to support the rule.

## 7. Evaluation is the decisive novelty test, not another diagram

The claim should not be accepted on architectural argument alone. It needs an evaluation corpus with labeled ground truth:

1. A pure-Python dependency that opens a socket in a known function.
2. A C-extension dependency whose socket use leaves no Python caller frame.
3. A zipapp or zipimport dependency.
4. A frozen module.
5. A namespace package split across two distributions.
6. A vendored dependency inside another distribution.
7. An editable install with source outside `site-packages`.
8. A monkeypatched stdlib or third-party class.
9. A dependency using `functools.wraps` and `functools.partial`.
10. An async workflow crossing task boundaries.
11. A multi-threaded workload.
12. Distributions with incomplete RECORD data or nonstandard install layouts.

For each test, the tool should report: correct distribution name, correct version, correct file, correct line, correct function, unknown status when appropriate, and processing time per event. A confusion matrix for `resolved`, `ambiguous`, `attributed-to-stdlib`, `no-python-frame`, and `incorrect` is more valuable than a flame graph.

The evaluation must also measure overhead under a realistic workload, such as a FastAPI or HTTP-client application with many short connections. Stack inspection, metadata lookups, and JSON serialization can turn a low-overhead audit hook into an expensive interceptor. The design should therefore avoid `inspect.stack()` on every event: resolve only the first relevant frame, use `sys._getframe()`, precompute the `site-packages` ownership table, and cache distribution metadata.

## 8. Search boundary, dates, and evidence limitations

The search was performed on 9 November 2026 and covered the product, project, documentation, and repository sources listed below, together with a broad targeted search across audit, tracing, profiling, SCA, SBOM, runtime monitoring, and provenance systems. Search depth was deliberately wide rather than exhaustive: no proprietary customer documentation, internal security-products backlog, academic thesis archive, or every GitHub commit history was searched. The results reflect English-language public web material indexed by the search system on that date.

The claim’s date is effectively the same: it concerns the state of publicly documented capability as of 9 November 2026. New releases after that date could invalidate the “no direct evidence located” finding. The absence of evidence is not a claim that no such implementation exists in a private repository, a pull request, an unpublished paper, or an SEO-suppressed page.

No source was accepted merely because it appeared in an aggregator, repository landing page, or AI-generated article. Star counts, download counts, and unverified feature lists were excluded. The official Python documentation, official product documentation, official support articles, and directly quoted source-level documentation were preferred.

## References

[1] https://peps.python.org/pep-0578/
> “When an event is audited, each hook is called in the order it was added … The typical responses will be to log the event, abort the operation with an exception, or to immediately terminate the process.”

[2] https://docs.python.org/release/3.8.1/library/audit_events.html
> “This table contains all events raised by sys.audit() or PySys_Audit() calls throughout the CPython runtime and the standard library.”

[3] https://docs.python.org/release/3.13.0/library/importlib.metadata.html
> “Some editable installs, do not supply top-level names, and thus this function is not reliable with such installs.”

[4] https://docs.datadoghq.com/tracing/trace_collection/
> “Auto-instrumentation automatically creates spans for supported frameworks and libraries, providing essential observability with no additional work.”

[5] https://docs.socket.dev/docs/full-application-reachability
> “Full application Reachability enhances the precomputed reachability by filtering out CVEs that affect functions never called in both the application source code and the dependency code.”

[6] https://support.snyk.io/hc/en-us/articles/360003737297
> “The agent inspects every dependency of your application. It then creates an execution hook on vulnerable functions in relevant dependencies.”

[7] https://opentelemetry.io/docs/languages/python/
> “OpenTelemetry Python provides a set of APIs, libraries, agents, and instrumentation to enable the creation and collection of telemetry data.”

[8] https://develop.sentry.dev/sdk/foundations/client/integrations/modules/
> “The Modules integration attaches a list of loaded libraries (packages, modules) and their versions to events.”

[9] https://d4n.org/
> “SPADE provides cross-platform distributed data provenance collection, filtration, storage, and querying.”

[10] https://camflow.org/
> “CamFlow is a Linux Security Module (LSM) designed to capture data provenance for the purpose of system audit.”

[11] https://hci.stanford.edu/cstr/reports/2011-01.pdf
> “CDE … uses system call interposition to monitor the execution of x86-Linux programs and package up the Code, Data, and Environment required to run them.”

[12] https://github.com/benfred/py-spy
> “py-spy is a sampling profiler for Python programs. It lets you visualize what your Python program is spending time on without restarting the program or modifying the code in any way.”

[13] https://devpost.com/software/goodman-918pjr
> “Goodman watches Node/Python processes with CO-RE eBPF … and maps the deepest node_modules/ or site-packages/ frame to a real version.”

[14] https://packaging.python.org/en/latest/guides/packaging-namespace-packages/
> “Namespace packages allow you to split the sub-packages and modules within a single package across multiple, separate distribution packages.”
